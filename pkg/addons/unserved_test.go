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
)

// managed stamps k3sm's ownership label on o.
func managed(o *unstructured.Unstructured) *unstructured.Unstructured {
	o.SetLabels(map[string]string{managedLabel: "true"})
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

// backendSlice builds an EndpointSlice of service with one endpoint whose
// conditions are the given ones.
func backendSlice(service string, conditions map[string]any) *unstructured.Unstructured {
	o := unstructuredObj("discovery.k8s.io/v1", "EndpointSlice", backendNS, service+"-node")
	o.SetLabels(map[string]string{"kubernetes.io/service-name": service})
	o.Object["addressType"] = "IPv4"
	o.Object["endpoints"] = []any{map[string]any{
		"addresses":  []any{"192.0.2.10"},
		"conditions": conditions,
	}}
	return o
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
	h.r = New(FS(), dyn, metricsServerMapper())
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
// delete that is not driven by an embedded manifest: an APIService goes only
// when k3sm labelled it, this build does not serve its group, and nothing ready
// is behind it. Every other combination is kept.
func TestUnservedAPIServiceRemovedOnlyWithoutReadyServer(t *testing.T) {
	const (
		apiServiceDelete = "apiservices/" + unservedName
		serviceDelete    = "services/" + backendName
	)
	group := strings.TrimPrefix(unservedName, "v1.")
	unserved := func() *unstructured.Unstructured { return apiServiceObj(group, backendName) }
	ready := map[string]any{"ready": true}
	notReady := map[string]any{"ready": false}

	for _, tc := range []struct {
		name string
		seed []*unstructured.Unstructured
		want []string // the deletes, in order
	}{
		{
			name: "label present, Service absent: removed",
			seed: []*unstructured.Unstructured{managed(unserved())},
			want: []string{apiServiceDelete},
		},
		{
			name: "label present, no EndpointSlice: removed with its Service",
			seed: []*unstructured.Unstructured{managed(unserved()), managed(backendService())},
			want: []string{apiServiceDelete, serviceDelete},
		},
		{
			name: "label present, endpoint not ready: removed with its Service",
			seed: []*unstructured.Unstructured{managed(unserved()), managed(backendService()), backendSlice(backendName, notReady)},
			want: []string{apiServiceDelete, serviceDelete},
		},
		{
			name: "only another Service has a ready endpoint: removed with its Service",
			seed: []*unstructured.Unstructured{managed(unserved()), managed(backendService()), backendSlice("other", ready)},
			want: []string{apiServiceDelete, serviceDelete},
		},
		{
			name: "label present, unlabelled Service: the Service is kept",
			seed: []*unstructured.Unstructured{managed(unserved()), backendService()},
			want: []string{apiServiceDelete},
		},
		{
			name: "the Service is kept while another APIService names it",
			seed: []*unstructured.Unstructured{managed(unserved()), apiServiceObj("operator.example.test", backendName), managed(backendService())},
			want: []string{apiServiceDelete},
		},
		{
			name: "label present, backend ready: kept",
			seed: []*unstructured.Unstructured{managed(unserved()), managed(backendService()), backendSlice(backendName, ready)},
		},
		{
			name: "label present, endpoint readiness unstated: kept",
			seed: []*unstructured.Unstructured{managed(unserved()), managed(backendService()), backendSlice(backendName, map[string]any{})},
		},
		{
			name: "no label, backend gone: kept",
			seed: []*unstructured.Unstructured{unserved()},
		},
		{
			name: "no label, backend not ready: kept",
			seed: []*unstructured.Unstructured{unserved(), managed(backendService()), backendSlice(backendName, notReady)},
		},
		{
			name: "no label, backend ready: kept",
			seed: []*unstructured.Unstructured{unserved(), managed(backendService()), backendSlice(backendName, ready)},
		},
		{
			name: "label present, group served by this build, backend gone: kept",
			seed: []*unstructured.Unstructured{managed(apiServiceObj("metrics.k8s.io", backendName))},
		},
		{
			name: "label present, served by the apiserver itself: kept",
			seed: []*unstructured.Unstructured{managed(apiServiceObj(group, ""))},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := newUnservedHarness(tc.seed...)
			removed, err := h.r.RemoveUnserved(context.Background())
			if err != nil {
				t.Fatalf("RemoveUnserved: %v", err)
			}
			if got := h.deletes(); !equalStrings(got, tc.want) {
				t.Errorf("deletes = %v, want %v", got, tc.want)
			}
			wantRemoved := 0
			if len(tc.want) > 0 {
				wantRemoved = 1
			}
			if removed != wantRemoved {
				t.Errorf("removed = %d, want %d", removed, wantRemoved)
			}
			logs := h.logs.String()
			if n := strings.Count(logs, "level=INFO"); n != wantRemoved || strings.Count(logs, "apiservice="+unservedName) != wantRemoved {
				t.Errorf("want %d Info lines naming the APIService, got:\n%s", wantRemoved, logs)
			}
		})
	}

	t.Run("the delete is bound to the object that was read", func(t *testing.T) {
		h := newUnservedHarness(managed(unserved()))
		if _, err := h.r.RemoveUnserved(context.Background()); err != nil {
			t.Fatalf("RemoveUnserved: %v", err)
		}
		for _, a := range h.dyn.Actions() {
			d, ok := a.(k8stesting.DeleteActionImpl)
			if !ok {
				continue
			}
			pc := d.DeleteOptions.Preconditions
			if pc == nil || pc.UID == nil || *pc.UID != "uid-"+unservedName || pc.ResourceVersion == nil || *pc.ResourceVersion != "7" {
				t.Errorf("preconditions = %+v, want the UID and resourceVersion that were read", pc)
			}
			return
		}
		t.Fatal("no delete issued")
	})

	t.Run("an unreadable backend keeps the APIService", func(t *testing.T) {
		for _, read := range []struct{ verb, resource string }{{"get", "services"}, {"list", "endpointslices"}} {
			h := newUnservedHarness(managed(unserved()), managed(backendService()))
			h.dyn.PrependReactor(read.verb, read.resource, func(k8stesting.Action) (bool, runtime.Object, error) {
				return true, nil, apierrors.NewInternalError(&internalErr{"injected"})
			})
			if _, err := h.r.RemoveUnserved(context.Background()); err == nil {
				t.Errorf("%s %s failed: want an error", read.verb, read.resource)
			}
			if got := h.deletes(); len(got) != 0 {
				t.Errorf("%s %s failed: deletes = %v, want none", read.verb, read.resource, got)
			}
		}
	})

	t.Run("an undecodable embedded manifest removes nothing", func(t *testing.T) {
		h := newUnservedHarness(managed(unserved()))
		h.r.fsys = fstest.MapFS{"broken.yaml": &fstest.MapFile{Data: []byte("kind: APIService\n")}}
		if _, err := h.r.RemoveUnserved(context.Background()); err == nil {
			t.Error("want an error: the served groups are unknown")
		}
		if got := h.deletes(); len(got) != 0 {
			t.Errorf("deletes = %v, want none", got)
		}
	})

	t.Run("checked at start and again on a tick", func(t *testing.T) {
		h := newUnservedHarness(managed(unserved()), managed(backendService()), backendSlice(backendName, ready))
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
		if err := h.dyn.Tracker().Delete(endpointSliceGVR, backendNS, backendName+"-node", metav1.DeleteOptions{}); err != nil {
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
