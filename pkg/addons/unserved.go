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

// managedLabel marks an object k3sm provisioned, with the value "true". It is
// the label pkg/rbac, pkg/policy and the other provisioners stamp.
const managedLabel = "k3sm.io/managed"

// The resources the unserved-API clean-up reads and deletes. All are served by
// every apiserver k3sm runs, so they need no RESTMapper.
var (
	apiServiceGVR    = schema.GroupVersionResource{Group: "apiregistration.k8s.io", Version: "v1", Resource: "apiservices"}
	serviceGVR       = corev1.SchemeGroupVersion.WithResource("services")
	endpointSliceGVR = discoveryv1.SchemeGroupVersion.WithResource("endpointslices")
)

// CleanUnserved runs RemoveUnserved once at once and then once per value
// received from ticks, until ctx ends or ticks is closed. A failure is logged
// and the next tick retries.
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

// RemoveUnserved deletes every aggregated API that another k3sm build
// registered and nothing serves any more, and returns how many APIServices it
// deleted. Such an APIService makes API discovery slow or failing for every
// client and blocks namespace deletion.
//
// An APIService is deleted only when all of these hold:
//
//   - it carries k3sm.io/managed=true;
//   - it names a backing Service (one that does not is served by the apiserver
//     itself);
//   - no embedded manifest registers its group (servedGroups);
//   - its Service is absent, or has no ready endpoint. A ready one may be
//     another server of a mixed-version cluster that still serves the group.
//
// Its Service is deleted after it, when that Service carries the label too and
// no remaining APIService names it. A failure on one APIService does not stop
// the others.
func (r *Reconciler) RemoveUnserved(ctx context.Context) (int, error) {
	served, err := r.servedGroups()
	if err != nil {
		return 0, fmt.Errorf("remove unserved APIServices: %w", err)
	}
	// Unfiltered, so that the Service of an APIService that stays is known.
	list, err := r.dyn.Resource(apiServiceGVR).List(ctx, metav1.ListOptions{})
	if err != nil {
		return 0, fmt.Errorf("remove unserved APIServices: list: %w", err)
	}
	users := map[types.NamespacedName]int{}
	for i := range list.Items {
		if svc, ok := backingService(&list.Items[i]); ok {
			users[svc]++
		}
	}
	var errs []error
	removed := 0
	for i := range list.Items {
		if !unservedCandidate(&list.Items[i], served) {
			continue
		}
		name := list.Items[i].GetName()
		svc, gone, err := r.removeUnservedOne(ctx, name, served)
		if err != nil {
			errs = append(errs, fmt.Errorf("remove unserved APIService %s: %w", name, err))
			continue
		}
		if !gone {
			continue
		}
		removed++
		r.log().InfoContext(ctx, "removed an aggregated API that this build does not serve and that has no ready backend",
			"apiservice", name, "service", svc.String(), "removed", removed)
		users[svc]--
		if users[svc] > 0 {
			continue
		}
		if err := r.removeManagedService(ctx, svc); err != nil {
			errs = append(errs, fmt.Errorf("remove the Service of unserved APIService %s: %w", name, err))
		}
	}
	return removed, errors.Join(errs...)
}

// removeUnservedOne re-reads the named APIService, because a list can be stale,
// and deletes it when it is still a candidate without a ready backend. It
// returns the APIService's Service and whether this call deleted the APIService.
func (r *Reconciler) removeUnservedOne(ctx context.Context, name string, served map[string]bool) (types.NamespacedName, bool, error) {
	var none types.NamespacedName
	ri := r.dyn.Resource(apiServiceGVR)
	live, err := ri.Get(ctx, name, metav1.GetOptions{})
	if apierrors.IsNotFound(err) {
		return none, false, nil
	}
	if err != nil {
		return none, false, fmt.Errorf("get: %w", err)
	}
	if !unservedCandidate(live, served) {
		return none, false, nil
	}
	svc, _ := backingService(live) // a candidate always names one
	ready, err := r.hasReadyBackend(ctx, svc)
	if err != nil || ready {
		return none, false, err
	}
	gone, err := deleteAsRead(ctx, ri, live)
	return svc, gone, err
}

// removeManagedService deletes svc when it exists and carries managedLabel.
func (r *Reconciler) removeManagedService(ctx context.Context, svc types.NamespacedName) error {
	ri := r.dyn.Resource(serviceGVR).Namespace(svc.Namespace)
	live, err := ri.Get(ctx, svc.Name, metav1.GetOptions{})
	if apierrors.IsNotFound(err) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("get %s: %w", svc, err)
	}
	if live.GetLabels()[managedLabel] != "true" {
		return nil
	}
	_, err = deleteAsRead(ctx, ri, live)
	return err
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

// hasReadyBackend reports whether svc exists and an EndpointSlice of it holds a
// ready endpoint. An endpoint that does not state its readiness counts as ready,
// as the EndpointSlice API defines.
func (r *Reconciler) hasReadyBackend(ctx context.Context, svc types.NamespacedName) (bool, error) {
	_, err := r.dyn.Resource(serviceGVR).Namespace(svc.Namespace).Get(ctx, svc.Name, metav1.GetOptions{})
	if apierrors.IsNotFound(err) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("get Service %s: %w", svc, err)
	}
	list, err := r.dyn.Resource(endpointSliceGVR).Namespace(svc.Namespace).List(ctx, metav1.ListOptions{
		LabelSelector: discoveryv1.LabelServiceName + "=" + svc.Name,
	})
	if err != nil {
		return false, fmt.Errorf("list the EndpointSlices of Service %s: %w", svc, err)
	}
	for i := range list.Items {
		var slice discoveryv1.EndpointSlice
		if err := runtime.DefaultUnstructuredConverter.FromUnstructured(list.Items[i].Object, &slice); err != nil {
			return false, fmt.Errorf("decode EndpointSlice %s: %w", describe(&list.Items[i]), err)
		}
		for _, ep := range slice.Endpoints {
			if ep.Conditions.Ready == nil || *ep.Conditions.Ready {
				return true, nil
			}
		}
	}
	return false, nil
}

// servedGroups returns the API groups this build registers: the spec.group of
// every APIService in the embedded manifest set, applied or not. It fails when
// any manifest does not decode, because a partial answer would make a served
// group look unserved.
func (r *Reconciler) servedGroups() (map[string]bool, error) {
	files, errs := r.loadFiles()
	if len(errs) != 0 {
		return nil, errors.Join(errs...)
	}
	served := map[string]bool{}
	for _, f := range files {
		for _, obj := range f.objs {
			if obj.GetKind() == apiServiceKind {
				served[apiServiceGroup(obj)] = true
			}
		}
	}
	return served, nil
}

// unservedCandidate reports whether obj is an APIService k3sm labelled, backed
// by a Service, for a group not in served, and not already being deleted.
func unservedCandidate(obj *unstructured.Unstructured, served map[string]bool) bool {
	_, backed := backingService(obj)
	return backed && obj.GetLabels()[managedLabel] == "true" &&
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
