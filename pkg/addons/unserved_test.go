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
	"bytes"
	"context"
	"log/slog"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	dynamicfake "k8s.io/client-go/dynamic/fake"
	k8stesting "k8s.io/client-go/testing"
)

const (
	unservedName = "v1.widgets.example.test"
	backendName  = "widgets"
	backendNS    = "kube-system"
	ownNode      = "node-a"
	otherNode    = "node-b"
)

// appliedAs records a server-side apply by manager as o's only managed fields.
func appliedAs(manager string, o *unstructured.Unstructured) *unstructured.Unstructured {
	o.SetManagedFields([]metav1.ManagedFieldsEntry{{Manager: manager, Operation: metav1.ManagedFieldsOperationApply, APIVersion: o.GetAPIVersion()}})
	return o
}

// reserved records an apply by the manager reserved for aggregated APIs.
func reserved(o *unstructured.Unstructured) *unstructured.Unstructured {
	return appliedAs(AggregatedAPIFieldManager, o)
}

// labelled stamps the label many k3sm packages put on what they provision.
func labelled(o *unstructured.Unstructured) *unstructured.Unstructured {
	o.SetLabels(map[string]string{"k3sm.io/managed": "true"})
	return o
}

// apiServiceObj builds an APIService v1.<group> backed by backendNS/service, or
// served by the apiserver itself when service is "".
func apiServiceObj(group, service string) *unstructured.Unstructured {
	o := unstructuredObj("apiregistration.k8s.io/v1", apiServiceKind, "", "v1."+group)
	o.SetUID(types.UID("uid-" + o.GetName()))
	o.SetResourceVersion("7")
	spec := map[string]any{"group": group, "version": "v1"}
	if service != "" {
		spec["service"] = map[string]any{"namespace": backendNS, "name": service}
	}
	o.Object["spec"] = spec
	return o
}

func backendService() *unstructured.Unstructured {
	return unstructuredObj("v1", "Service", backendNS, backendName)
}

// backendSlice builds node's EndpointSlice of service, applied by the reserved
// manager, with one endpoint whose conditions are the given ones.
func backendSlice(service, node string, conditions map[string]any) *unstructured.Unstructured {
	o := unstructuredObj("discovery.k8s.io/v1", "EndpointSlice", backendNS, AggregatedAPISliceName(service, node))
	o.SetLabels(map[string]string{"kubernetes.io/service-name": service})
	o.SetUID(types.UID("uid-" + o.GetName()))
	o.SetResourceVersion("7")
	o.Object["addressType"] = "IPv4"
	o.Object["endpoints"] = []any{map[string]any{
		"addresses":  []any{"192.0.2.10"},
		"conditions": conditions,
	}}
	return reserved(o)
}

// onNode sets the nodeName of the slice's endpoint.
func onNode(node string, slice *unstructured.Unstructured) *unstructured.Unstructured {
	slice.Object["endpoints"].([]any)[0].(map[string]any)["nodeName"] = node
	return slice
}

// unservedHarness is a Reconciler over a fake cluster, with its log captured.
type unservedHarness struct {
	r    *Reconciler
	dyn  *dynamicfake.FakeDynamicClient
	logs *bytes.Buffer
}

func newUnservedHarness(seed ...*unstructured.Unstructured) *unservedHarness {
	objs := make([]runtime.Object, 0, len(seed))
	for _, o := range seed {
		objs = append(objs, o)
	}
	dyn := dynamicfake.NewSimpleDynamicClientWithCustomListKinds(runtime.NewScheme(), map[schema.GroupVersionResource]string{
		apiServiceGVR:    "APIServiceList",
		serviceGVR:       "ServiceList",
		endpointSliceGVR: "EndpointSliceList",
	}, objs...)
	h := &unservedHarness{dyn: dyn, logs: &bytes.Buffer{}}
	h.r = New(FS(), dyn, metricsServerMapper()).WithNode(ownNode)
	h.r.logger = slog.New(slog.NewTextHandler(h.logs, nil))
	return h
}

// deletes returns the deletes issued, in order, as "resource/name".
func (h *unservedHarness) deletes() []string {
	var out []string
	for _, a := range h.dyn.Actions() {
		if d, ok := a.(k8stesting.DeleteActionImpl); ok {
			out = append(out, d.GetResource().Resource+"/"+d.GetName())
		}
	}
	return out
}

// TestUnservedAPIServiceRemovedOnlyWithoutReadyServer is the gate on the one
// clean-up that is not driven by an embedded manifest: an APIService goes only
// when the reserved field manager applied it, this build does not register its
// group, and no server is ready behind it once this node's own stale slice is
// gone. Every other combination is kept.
func TestUnservedAPIServiceRemovedOnlyWithoutReadyServer(t *testing.T) {
	const (
		apiServiceDelete = "apiservices/" + unservedName
		serviceDelete    = "services/" + backendName
		ownSliceDelete   = "endpointslices/" + backendName + "-" + ownNode
	)
	group := strings.TrimPrefix(unservedName, "v1.")
	unserved := func() *unstructured.Unstructured { return apiServiceObj(group, backendName) }
	ready := map[string]any{"ready": true}
	notReady := map[string]any{"ready": false}

	for _, tc := range []struct {
		name   string
		groups []string // declared through WithServedGroups
		seed   []*unstructured.Unstructured
		want   []string // the deletes, in order
	}{
		{
			name: "reserved manager, Service absent: removed",
			seed: []*unstructured.Unstructured{reserved(unserved())},
			want: []string{apiServiceDelete},
		},
		{
			name: "reserved manager, no EndpointSlice: removed with its Service",
			seed: []*unstructured.Unstructured{reserved(unserved()), reserved(backendService())},
			want: []string{apiServiceDelete, serviceDelete},
		},
		{
			name: "another node's endpoint not ready: removed, that slice kept",
			seed: []*unstructured.Unstructured{reserved(unserved()), reserved(backendService()), backendSlice(backendName, otherNode, notReady)},
			want: []string{apiServiceDelete, serviceDelete},
		},
		{
			name: "only another Service has a ready endpoint: removed with its Service",
			seed: []*unstructured.Unstructured{reserved(unserved()), reserved(backendService()), backendSlice("other", otherNode, ready)},
			want: []string{apiServiceDelete, serviceDelete},
		},
		{
			name: "own stale ready slice: removed first, then the APIService and its Service",
			seed: []*unstructured.Unstructured{reserved(unserved()), reserved(backendService()), backendSlice(backendName, ownNode, ready)},
			want: []string{ownSliceDelete, apiServiceDelete, serviceDelete},
		},
		{
			name: "own stale slice and another node's ready slice: only the own slice goes",
			seed: []*unstructured.Unstructured{
				reserved(unserved()), reserved(backendService()),
				onNode(ownNode, backendSlice(backendName, ownNode, ready)), onNode(otherNode, backendSlice(backendName, otherNode, ready)),
			},
			want: []string{ownSliceDelete},
		},
		{
			name: "another node's ready slice: kept",
			seed: []*unstructured.Unstructured{reserved(unserved()), reserved(backendService()), backendSlice(backendName, otherNode, ready)},
		},
		{
			name: "another node's ready slice, Service absent: kept",
			seed: []*unstructured.Unstructured{reserved(unserved()), backendSlice(backendName, otherNode, ready)},
		},
		{
			name: "endpoint readiness unstated: kept",
			seed: []*unstructured.Unstructured{reserved(unserved()), reserved(backendService()), backendSlice(backendName, otherNode, map[string]any{})},
		},
		{
			name: "a slice with this node's name but another manager: kept",
			seed: []*unstructured.Unstructured{reserved(unserved()), reserved(backendService()), appliedAs("operator", backendSlice(backendName, ownNode, ready))},
		},
		{
			name: "a slice with this node's name but another node's endpoint: kept",
			seed: []*unstructured.Unstructured{reserved(unserved()), reserved(backendService()), onNode(otherNode, backendSlice(backendName, ownNode, ready))},
		},
		{
			name: "the Service was applied by another manager: the Service is kept",
			seed: []*unstructured.Unstructured{reserved(unserved()), labelled(appliedAs(FieldManager, backendService()))},
			want: []string{apiServiceDelete},
		},
		{
			name: "the Service is kept while another APIService names it",
			seed: []*unstructured.Unstructured{reserved(unserved()), apiServiceObj("operator.example.test", backendName), reserved(backendService())},
			want: []string{apiServiceDelete},
		},
		{
			name:   "own slice kept while a served APIService shares the Service",
			groups: []string{"served.example.test"},
			seed: []*unstructured.Unstructured{
				reserved(unserved()), reserved(apiServiceObj("served.example.test", backendName)),
				reserved(backendService()), backendSlice(backendName, ownNode, ready),
			},
		},
		{
			name: "label present but another field manager: kept",
			seed: []*unstructured.Unstructured{labelled(appliedAs(FieldManager, unserved())), reserved(backendService()), backendSlice(backendName, ownNode, ready)},
		},
		{
			name: "no managed fields: kept",
			seed: []*unstructured.Unstructured{labelled(unserved())},
		},
		{
			name:   "group declared as served from Go: kept with its own slice",
			groups: []string{group},
			seed:   []*unstructured.Unstructured{reserved(unserved()), reserved(backendService()), backendSlice(backendName, ownNode, notReady)},
		},
		{
			name: "group served by an embedded manifest: kept",
			seed: []*unstructured.Unstructured{reserved(apiServiceObj("metrics.k8s.io", backendName))},
		},
		{
			name: "served by the apiserver itself: kept",
			seed: []*unstructured.Unstructured{reserved(apiServiceObj(group, ""))},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := newUnservedHarness(tc.seed...)
			h.r.WithServedGroups(tc.groups...)
			removed, err := h.r.RemoveUnserved(context.Background())
			if err != nil {
				t.Fatalf("RemoveUnserved: %v", err)
			}
			got := h.deletes()
			if !equalStrings(got, tc.want) {
				t.Errorf("deletes = %v, want %v", got, tc.want)
			}
			wantRemoved := 0
			for _, d := range tc.want {
				if d == apiServiceDelete {
					wantRemoved++
				}
			}
			if removed != wantRemoved {
				t.Errorf("removed = %d, want %d", removed, wantRemoved)
			}
			if logs := h.logs.String(); strings.Count(logs, "apiservice="+unservedName) != wantRemoved {
				t.Errorf("want %d lines naming the removed APIService, got:\n%s", wantRemoved, logs)
			}
		})
	}

	// readyFrom makes the nth list of the EndpointSlices, and every later one,
	// show another node's ready slice; the earlier ones show none.
	readyFrom := func(h *unservedHarness, nth int) {
		lists := 0
		h.dyn.PrependReactor("list", "endpointslices", func(k8stesting.Action) (bool, runtime.Object, error) {
			lists++
			l := &unstructured.UnstructuredList{Object: map[string]any{"apiVersion": "discovery.k8s.io/v1", "kind": "EndpointSliceList"}}
			if lists >= nth {
				l.Items = append(l.Items, *backendSlice(backendName, otherNode, ready))
			}
			return true, l, nil
		})
	}
	t.Run("not ready at first, ready on the re-read before the delete: kept", func(t *testing.T) {
		h := newUnservedHarness(reserved(unserved()), reserved(backendService()))
		readyFrom(h, 2)
		if _, err := h.r.RemoveUnserved(context.Background()); err != nil {
			t.Fatalf("RemoveUnserved: %v", err)
		}
		if got := h.deletes(); len(got) != 0 {
			t.Errorf("deletes = %v, want none", got)
		}
	})
	t.Run("ready again before the Service delete: the Service is kept", func(t *testing.T) {
		h := newUnservedHarness(reserved(unserved()), reserved(backendService()))
		readyFrom(h, 3)
		if _, err := h.r.RemoveUnserved(context.Background()); err != nil {
			t.Fatalf("RemoveUnserved: %v", err)
		}
		if got, want := h.deletes(), []string{apiServiceDelete}; !equalStrings(got, want) {
			t.Errorf("deletes = %v, want %v", got, want)
		}
	})

	t.Run("without a node name no slice is removed", func(t *testing.T) {
		h := newUnservedHarness(reserved(unserved()), backendSlice(backendName, "", ready))
		h.r.WithNode("")
		if _, err := h.r.RemoveUnserved(context.Background()); err != nil {
			t.Fatalf("RemoveUnserved: %v", err)
		}
		if got := h.deletes(); len(got) != 0 {
			t.Errorf("deletes = %v, want none", got)
		}
	})

	t.Run("each delete is bound to the object that was read", func(t *testing.T) {
		h := newUnservedHarness(reserved(unserved()), backendSlice(backendName, ownNode, ready))
		if _, err := h.r.RemoveUnserved(context.Background()); err != nil {
			t.Fatalf("RemoveUnserved: %v", err)
		}
		checked := 0
		for _, a := range h.dyn.Actions() {
			d, ok := a.(k8stesting.DeleteActionImpl)
			if !ok {
				continue
			}
			checked++
			pc := d.DeleteOptions.Preconditions
			if pc == nil || pc.UID == nil || *pc.UID != types.UID("uid-"+d.GetName()) || pc.ResourceVersion == nil || *pc.ResourceVersion != "7" {
				t.Errorf("delete %s: preconditions = %+v, want the UID and resourceVersion that were read", d.GetName(), pc)
			}
		}
		if checked != 2 {
			t.Errorf("%d deletes, want the own slice and the APIService", checked)
		}
	})

	t.Run("a failed slice list or own-slice delete keeps the APIService", func(t *testing.T) {
		for _, verb := range []string{"list", "delete"} {
			h := newUnservedHarness(reserved(unserved()), reserved(backendService()), backendSlice(backendName, ownNode, ready))
			h.dyn.PrependReactor(verb, "endpointslices", func(k8stesting.Action) (bool, runtime.Object, error) {
				return true, nil, apierrors.NewInternalError(&internalErr{"injected"})
			})
			if _, err := h.r.RemoveUnserved(context.Background()); err == nil {
				t.Errorf("%s endpointslices failed: want an error", verb)
			}
			for _, d := range h.deletes() {
				if d != ownSliceDelete {
					t.Errorf("%s endpointslices failed: deleted %s", verb, d)
				}
			}
		}
	})

	t.Run("an undecodable embedded manifest removes nothing", func(t *testing.T) {
		h := newUnservedHarness(reserved(unserved()), backendSlice(backendName, ownNode, ready))
		h.r.fsys = fstest.MapFS{"broken.yaml": &fstest.MapFile{Data: []byte("kind: APIService\n")}}
		if _, err := h.r.RemoveUnserved(context.Background()); err == nil {
			t.Error("want an error: the served groups are unknown")
		}
		if got := h.deletes(); len(got) != 0 {
			t.Errorf("deletes = %v, want none", got)
		}
	})

	t.Run("checked at start and again on a tick", func(t *testing.T) {
		h := newUnservedHarness(reserved(unserved()), reserved(backendService()), backendSlice(backendName, otherNode, ready))
		ticks := make(chan time.Time)
		done := make(chan struct{})
		go func() {
			defer close(done)
			h.r.CleanUnserved(context.Background(), ticks)
		}()
		ticks <- time.Time{} // received only once the pass at start has finished
		ticks <- time.Time{} // and this one once the first tick's pass has
		if got := h.deletes(); len(got) != 0 {
			t.Errorf("deletes with a ready backend = %v, want none", got)
		}
		// The delete goes through the tracker, so it is not a recorded action.
		if err := h.dyn.Tracker().Delete(endpointSliceGVR, backendNS, AggregatedAPISliceName(backendName, otherNode), metav1.DeleteOptions{}); err != nil {
			t.Fatalf("delete the EndpointSlice: %v", err)
		}
		ticks <- time.Time{}
		close(ticks)
		<-done
		if got, want := h.deletes(), []string{apiServiceDelete, serviceDelete}; !equalStrings(got, want) {
			t.Errorf("deletes once the backend is gone = %v, want %v", got, want)
		}
	})
}
