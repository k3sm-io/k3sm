/*
Copyright The k3sm Authors.

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
*/

package addons

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"strings"
	"time"

	corev1 "k8s.io/api/core/v1"
	discoveryv1 "k8s.io/api/discovery/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/dynamic"
)

// AggregatedAPIFieldManager is the server-side-apply field manager reserved for
// an aggregated API that k3sm registers from Go. Everything of that
// registration is applied under it: the APIService, its Service and each
// server's EndpointSlice. It is what RemoveUnserved selects by, so nothing else
// may ever apply under it. The embedded add-ons use FieldManager, so
// metrics.k8s.io is never a candidate.
const AggregatedAPIFieldManager = "k3sm-aggregated-api"

// AggregatedAPISliceName is the name of nodeName's own EndpointSlice of the
// Service behind an aggregated API. Each server writes only its own slice, and
// RemoveUnserved recognizes this node's slice by this name.
func AggregatedAPISliceName(service, nodeName string) string {
	return service + "-" + nodeName
}

// The resources the unserved-API clean-up reads and deletes. All are served by
// every apiserver k3sm runs, so they need no RESTMapper.
var (
	apiServiceGVR    = schema.GroupVersionResource{Group: "apiregistration.k8s.io", Version: "v1", Resource: "apiservices"}
	serviceGVR       = corev1.SchemeGroupVersion.WithResource("services")
	endpointSliceGVR = discoveryv1.SchemeGroupVersion.WithResource("endpointslices")
	nodeGVR          = corev1.SchemeGroupVersion.WithResource("nodes")
)

// registration identifies one aggregated API as a pass read it. A change of any
// field makes it another registration, whose passes are counted afresh.
type registration struct {
	apiService types.UID
	group      string
	service    types.NamespacedName
	serviceUID types.UID // "" while the Service does not exist
}

// candidate is what RemoveUnserved remembers of one APIService between passes.
type candidate struct {
	reg registration
	// unreadyPass is the last pass that found no ready backend, 0 for none. A
	// pass that found one, or that failed, leaves it behind, so only the
	// directly following pass can confirm it.
	unreadyPass uint64
	// kept is the reason last logged for keeping it, "" when none holds.
	kept string
}

// CleanUnserved runs RemoveUnserved once at once and then once per value
// received from ticks, until ctx ends or ticks is closed. A failure is logged
// and the next tick retries. The pass at start never deletes an APIService or a
// Service, because that takes two consecutive passes.
func (r *Reconciler) CleanUnserved(ctx context.Context, ticks <-chan time.Time) {
	for {
		if _, err := r.RemoveUnserved(ctx); err != nil && ctx.Err() == nil {
			r.log().WarnContext(ctx, "remove aggregated APIs this build does not serve", "err", err)
		}
		select {
		case <-ctx.Done():
			return
		case _, ok := <-ticks:
			if !ok {
				return
			}
		}
	}
}

// WithNode names the node this server runs on, whose own stale EndpointSlices
// RemoveUnserved may remove, and returns r. Without it no slice is removed.
func (r *Reconciler) WithNode(name string) *Reconciler {
	r.nodeName = name
	return r
}

// WithServedGroups declares API groups that this build registers from Go rather
// than from an embedded manifest, and returns r. RemoveUnserved never touches a
// declared group. Declare a group whenever the build contains it, even if this
// server ends up not serving it.
//
// Each group must use a Service name of its own. A Service shared by two groups
// ties their registrations together: a ready backend of one keeps the other, and
// this node's stale slice stays while either group is served.
//
// Call it before CleanUnserved or RemoveUnserved starts: the first pass runs at
// once, and a group declared later would look unserved to it. It is not safe to
// call concurrently with them.
func (r *Reconciler) WithServedGroups(groups ...string) *Reconciler {
	r.servedFromGo = append(r.servedFromGo, groups...)
	return r
}

// RemoveUnserved cleans up every aggregated API that another k3sm build
// registered and this one does not serve, and returns how many APIServices it
// deleted. Such an APIService with no backend makes API discovery slow or
// failing for every client and blocks namespace deletion.
//
// A candidate is an APIService whose managedFields record an apply by
// AggregatedAPIFieldManager, that names a backing Service, and whose group this
// build does not register (servedGroups). Labels play no part. For each one:
//
//  1. This node's own EndpointSlice of the Service is removed (ownSlice). A
//     build that crashed or was replaced can leave it behind still marked
//     ready, and it would keep the APIService forever. It stays while an
//     APIService that is not a candidate names the same Service.
//  2. The APIService is deleted when two consecutive passes find no ready
//     backend (readyBackends) for the same registration. A ready one belongs to
//     another server, which may still serve the group. A pass that finds one or
//     fails, and a change of the UID of the APIService or of its Service, start
//     the count again.
//  3. The Service is deleted in the same pass when it is the one both passes
//     saw, was applied by the same field manager, no remaining APIService names
//     it and still nothing ready is behind it.
//
// The EndpointSlices are listed again immediately before each of the deletes in
// steps 2 and 3 (readyBackends), so a server that became ready since the pass
// began keeps its API. A failure on one APIService does not stop the others.
//
// What is remembered between passes is dropped once the APIService is gone or no
// longer a candidate. It is not safe to call concurrently with itself.
func (r *Reconciler) RemoveUnserved(ctx context.Context) (int, error) {
	r.pass++
	served, err := r.servedGroups()
	if err != nil {
		return 0, fmt.Errorf("remove unserved APIServices: %w", err)
	}
	// Unfiltered, so that the Service of an APIService that stays is known.
	list, err := r.dyn.Resource(apiServiceGVR).List(ctx, metav1.ListOptions{})
	if err != nil {
		return 0, fmt.Errorf("remove unserved APIServices: list: %w", err)
	}
	users := map[types.NamespacedName]int{}  // the APIServices naming each Service
	inUse := map[types.NamespacedName]bool{} // the Services a non-candidate names
	listed := map[string]bool{}              // the candidates, by name
	for i := range list.Items {
		if svc, ok := backingService(&list.Items[i]); ok {
			users[svc]++
			if !unservedCandidate(&list.Items[i], served) {
				inUse[svc] = true
				continue
			}
			listed[list.Items[i].GetName()] = true
		}
	}
	for name := range r.candidates {
		if !listed[name] {
			delete(r.candidates, name)
		}
	}
	var errs []error
	removed := 0
	for i := range list.Items {
		name := list.Items[i].GetName()
		if !listed[name] {
			continue
		}
		reg, gone, err := r.removeUnservedOne(ctx, name, served, inUse)
		if err != nil {
			errs = append(errs, fmt.Errorf("remove unserved APIService %s: %w", name, err))
			continue
		}
		if !gone {
			continue
		}
		removed++
		r.log().InfoContext(ctx, "removed an aggregated API that this build does not serve and that has no ready backend",
			"apiservice", name, "group", reg.group, "service", reg.service.String(), "removed", removed)
		users[reg.service]--
		if users[reg.service] > 0 {
			continue
		}
		if err := r.removeBackingService(ctx, reg); err != nil {
			errs = append(errs, fmt.Errorf("remove the Service of unserved APIService %s: %w", name, err))
		}
	}
	return removed, errors.Join(errs...)
}

// removeUnservedOne re-reads the named APIService, because a list can be stale,
// and when it is still a candidate removes this node's own slice and then, if
// this pass and the one before it found nothing ready, the APIService. It
// returns the registration it read and whether this call deleted the APIService.
func (r *Reconciler) removeUnservedOne(ctx context.Context, name string, served map[string]bool, inUse map[types.NamespacedName]bool) (registration, bool, error) {
	var none registration
	ri := r.dyn.Resource(apiServiceGVR)
	live, err := ri.Get(ctx, name, metav1.GetOptions{})
	if apierrors.IsNotFound(err) {
		delete(r.candidates, name)
		return none, false, nil
	}
	if err != nil {
		return none, false, fmt.Errorf("get: %w", err)
	}
	if !unservedCandidate(live, served) {
		delete(r.candidates, name)
		return none, false, nil
	}
	svc, _ := backingService(live) // a candidate always names one
	backing, err := r.getService(ctx, svc)
	if err != nil {
		return none, false, err
	}
	reg := registration{apiService: live.GetUID(), group: apiServiceGroup(live), service: svc}
	if backing != nil {
		reg.serviceUID = backing.GetUID()
	}
	c := r.candidates[name]
	if c == nil || c.reg != reg {
		c = &candidate{reg: reg}
		if r.candidates == nil {
			r.candidates = map[string]*candidate{}
		}
		r.candidates[name] = c
	}
	if !inUse[svc] {
		if err := r.removeOwnSlices(ctx, reg); err != nil {
			return none, false, err
		}
	}
	b, err := r.readyBackends(ctx, svc)
	if err != nil {
		return none, false, err
	}
	if b.keep() {
		r.logKept(ctx, name, c, b)
		return none, false, nil
	}
	c.kept = ""
	confirmed := c.unreadyPass != 0 && c.unreadyPass == r.pass-1
	c.unreadyPass = r.pass
	if !confirmed {
		return none, false, nil
	}
	gone, err := deleteAsRead(ctx, ri, live)
	if err != nil {
		return none, false, err
	}
	delete(r.candidates, name)
	return reg, gone, nil
}

// logKept logs why b keeps the named APIService, when that differs from what was
// last logged for c. It is a warning when nothing but an unreadable node keeps
// it, because the backend may then be long gone.
func (r *Reconciler) logKept(ctx context.Context, name string, c *candidate, b backends) {
	level, msg, by := slog.LevelInfo, "kept an aggregated API that this build does not serve: it has a ready backend", b.ready
	if len(b.ready) == 0 {
		level, msg, by = slog.LevelWarn, "kept an aggregated API that this build does not serve: the node of its backend could not be read", b.unread
	}
	var sliceNames, nodeNames []string
	for _, e := range by {
		sliceNames = append(sliceNames, e.slice)
		if e.node == "" {
			e.node = "(none named)"
		}
		nodeNames = append(nodeNames, e.node)
	}
	inSlices, onNodes := joinUnique(sliceNames), joinUnique(nodeNames)
	reason := level.String() + " " + inSlices + " " + onNodes
	if reason == c.kept {
		return
	}
	c.kept = reason
	attrs := []any{"apiservice", name, "group", c.reg.group, "service", c.reg.service.String(), "endpointslices", inSlices, "nodes", onNodes}
	if level == slog.LevelWarn {
		attrs = append(attrs, "err", b.readErr)
	}
	r.log().Log(ctx, level, msg, attrs...)
}

// joinUnique returns the distinct names, sorted and joined by commas.
func joinUnique(names []string) string {
	slices.Sort(names)
	return strings.Join(slices.Compact(names), ",")
}

// removeOwnSlices deletes this node's own EndpointSlice of reg's Service, if
// there is one. It does not wait for a second pass: this build does not serve
// the group, so the slice sends clients to a backend that is not there.
func (r *Reconciler) removeOwnSlices(ctx context.Context, reg registration) error {
	svc := reg.service
	items, err := r.listSlices(ctx, svc)
	if err != nil {
		return err
	}
	for i := range items {
		own, err := r.ownSlice(&items[i], svc)
		if err != nil {
			return err
		}
		if !own {
			continue
		}
		gone, err := deleteAsRead(ctx, r.dyn.Resource(endpointSliceGVR).Namespace(svc.Namespace), &items[i])
		if err != nil {
			return err
		}
		if gone {
			r.log().InfoContext(ctx, "removed this node's own EndpointSlice of an aggregated API that this build does not serve",
				"endpointslice", describe(&items[i]), "group", reg.group, "service", svc.String())
		}
	}
	return nil
}

// ownSlice reports whether obj, an EndpointSlice of svc, is the one this node
// wrote: applied by AggregatedAPIFieldManager, named AggregatedAPISliceName for
// this node, and with no endpoint that names another node.
func (r *Reconciler) ownSlice(obj *unstructured.Unstructured, svc types.NamespacedName) (bool, error) {
	if r.nodeName == "" || obj.GetName() != AggregatedAPISliceName(svc.Name, r.nodeName) ||
		!appliedBy(obj, AggregatedAPIFieldManager) {
		return false, nil
	}
	slice, err := decodeSlice(obj)
	if err != nil {
		return false, err
	}
	for _, ep := range slice.Endpoints {
		if ep.NodeName != nil && *ep.NodeName != r.nodeName {
			return false, nil
		}
	}
	return true, nil
}

// getService reads svc by name. It returns nil when svc does not exist.
func (r *Reconciler) getService(ctx context.Context, svc types.NamespacedName) (*unstructured.Unstructured, error) {
	live, err := r.dyn.Resource(serviceGVR).Namespace(svc.Namespace).Get(ctx, svc.Name, metav1.GetOptions{})
	if apierrors.IsNotFound(err) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("get Service %s: %w", svc, err)
	}
	return live, nil
}

// removeBackingService deletes reg's Service when it is still the object reg
// names, was applied by AggregatedAPIFieldManager and still has no ready
// backend.
func (r *Reconciler) removeBackingService(ctx context.Context, reg registration) error {
	live, err := r.getService(ctx, reg.service)
	if err != nil {
		return err
	}
	if live == nil || live.GetUID() != reg.serviceUID || !appliedBy(live, AggregatedAPIFieldManager) {
		return nil
	}
	b, err := r.readyBackends(ctx, reg.service)
	if err != nil || b.keep() {
		return err
	}
	gone, err := deleteAsRead(ctx, r.dyn.Resource(serviceGVR).Namespace(reg.service.Namespace), live)
	if err != nil {
		return err
	}
	if gone {
		r.log().InfoContext(ctx, "removed the Service of an aggregated API that this build does not serve",
			"service", reg.service.String(), "group", reg.group)
	}
	return nil
}

// deleteAsRead deletes live only while it is still exactly the object that was
// read, so one re-registered or changed since is kept and the delete fails with
// a conflict. It reports whether this call deleted it; an object that is
// already gone is not an error.
func deleteAsRead(ctx context.Context, ri dynamic.ResourceInterface, live *unstructured.Unstructured) (bool, error) {
	uid, version := live.GetUID(), live.GetResourceVersion()
	err := ri.Delete(ctx, live.GetName(), metav1.DeleteOptions{
		Preconditions: &metav1.Preconditions{UID: &uid, ResourceVersion: &version},
	})
	if apierrors.IsNotFound(err) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("delete %s %s: %w", live.GetKind(), describe(live), err)
	}
	return true, nil
}

// backend is one ready endpoint: the EndpointSlice that holds it and the node it
// names, "" when it names none.
type backend struct{ slice, node string }

// backends is what keeps a registration.
type backends struct {
	ready   []backend // on a Ready node, or naming no node
	unread  []backend // on a node that could not be read
	readErr error     // the first failed node read
}

// keep reports whether anything keeps the registration. An unreadable node does:
// only positive evidence that nothing is ready may delete.
func (b backends) keep() bool { return len(b.ready)+len(b.unread) != 0 }

// readyBackends returns the ready endpoints in the EndpointSlices of svc, whether
// or not svc itself exists. An endpoint that does not state its readiness counts
// as ready, as the EndpointSlice API defines. One on a node that does not exist
// or is not Ready does not count: nothing is left there to mark it unready.
//
// It reads the apiserver every time (listSlices, nodeReady) and nothing in this
// process caches the answer, so call it immediately before the delete it decides.
func (r *Reconciler) readyBackends(ctx context.Context, svc types.NamespacedName) (backends, error) {
	items, err := r.listSlices(ctx, svc)
	if err != nil {
		return backends{}, err
	}
	var b backends
	for i := range items {
		slice, err := decodeSlice(&items[i])
		if err != nil {
			return backends{}, err
		}
		for _, ep := range slice.Endpoints {
			if ep.Conditions.Ready != nil && !*ep.Conditions.Ready {
				continue
			}
			if ep.NodeName == nil || *ep.NodeName == "" {
				b.ready = append(b.ready, backend{slice: slice.Name})
				continue
			}
			found := backend{slice: slice.Name, node: *ep.NodeName}
			ready, err := r.nodeReady(ctx, found.node)
			switch {
			case ctx.Err() != nil:
				return backends{}, ctx.Err()
			case err != nil:
				b.unread = append(b.unread, found)
				if b.readErr == nil {
					b.readErr = err
				}
			case ready:
				b.ready = append(b.ready, found)
			}
		}
	}
	return b, nil
}

// nodeReady reads the named Node and reports whether it exists and its Ready
// condition is True.
func (r *Reconciler) nodeReady(ctx context.Context, name string) (bool, error) {
	live, err := r.dyn.Resource(nodeGVR).Get(ctx, name, metav1.GetOptions{})
	if apierrors.IsNotFound(err) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("get Node %s: %w", name, err)
	}
	node := &corev1.Node{}
	if err := runtime.DefaultUnstructuredConverter.FromUnstructured(live.Object, node); err != nil {
		return false, fmt.Errorf("decode Node %s: %w", name, err)
	}
	for _, c := range node.Status.Conditions {
		if c.Type == corev1.NodeReady {
			return c.Status == corev1.ConditionTrue, nil
		}
	}
	return false, nil
}

// listSlices lists the EndpointSlices of svc from the apiserver. The unset
// resourceVersion asks for a quorum-consistent read; "0" would accept any cached
// state. doc.go § Aggregated APIs this build does not serve says what that is
// worth on kine.
func (r *Reconciler) listSlices(ctx context.Context, svc types.NamespacedName) ([]unstructured.Unstructured, error) {
	list, err := r.dyn.Resource(endpointSliceGVR).Namespace(svc.Namespace).List(ctx, metav1.ListOptions{
		LabelSelector: discoveryv1.LabelServiceName + "=" + svc.Name,
	})
	if err != nil {
		return nil, fmt.Errorf("list the EndpointSlices of Service %s: %w", svc, err)
	}
	return list.Items, nil
}

// decodeSlice converts obj to a typed EndpointSlice.
func decodeSlice(obj *unstructured.Unstructured) (*discoveryv1.EndpointSlice, error) {
	slice := &discoveryv1.EndpointSlice{}
	if err := runtime.DefaultUnstructuredConverter.FromUnstructured(obj.Object, slice); err != nil {
		return nil, fmt.Errorf("decode EndpointSlice %s: %w", describe(obj), err)
	}
	return slice, nil
}

// servedGroups returns the API groups this build registers: the declared ones
// (WithServedGroups) and the spec.group of every APIService in the embedded
// manifest set, applied or not. It fails when
// any manifest does not decode, because a partial answer would make a served
// group look unserved.
func (r *Reconciler) servedGroups() (map[string]bool, error) {
	files, errs := r.loadFiles()
	if len(errs) != 0 {
		return nil, errors.Join(errs...)
	}
	served := map[string]bool{}
	for _, group := range r.servedFromGo {
		served[group] = true
	}
	for _, f := range files {
		for _, obj := range f.objs {
			if obj.GetKind() == apiServiceKind {
				served[apiServiceGroup(obj)] = true
			}
		}
	}
	return served, nil
}

// unservedCandidate reports whether obj is an APIService applied by
// AggregatedAPIFieldManager, backed by a Service, for a group not in served, and
// not already being deleted.
func unservedCandidate(obj *unstructured.Unstructured, served map[string]bool) bool {
	_, backed := backingService(obj)
	return backed && appliedBy(obj, AggregatedAPIFieldManager) &&
		obj.GetDeletionTimestamp() == nil && !served[apiServiceGroup(obj)]
}

// apiServiceGroup returns an APIService's spec.group.
func apiServiceGroup(obj *unstructured.Unstructured) string {
	group, _, _ := unstructured.NestedString(obj.Object, "spec", "group") // the apiserver validates the type
	return group
}

// backingService returns the Service an APIService names. ok is false when it
// names none.
func backingService(obj *unstructured.Unstructured) (svc types.NamespacedName, ok bool) {
	// The apiserver validates the types, so a mistyped field reads as absent.
	svc.Namespace, _, _ = unstructured.NestedString(obj.Object, "spec", "service", "namespace")
	svc.Name, _, _ = unstructured.NestedString(obj.Object, "spec", "service", "name")
	return svc, svc.Namespace != "" && svc.Name != ""
}
