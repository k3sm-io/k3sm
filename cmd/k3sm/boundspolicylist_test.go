//go:build k3sm_flag_namespace_bounds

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

package main

import (
	"context"
	"log/slog"
	"net/http"
	"slices"
	"strings"
	"testing"

	"k8s.io/client-go/kubernetes/fake"

	"k3sm.io/k3sm/pkg/hostnet"
	"k3sm.io/k3sm/pkg/policy"
)

// TestBoundsPolicyListMatchesProvisioning holds policy.NamespaceBoundsPolicies, which the
// status report reads, to what bringing the cluster up creates: every admission policy and
// binding but the ones that a build without the flag has too. A provisioning step that is
// not in the list fails here, whichever way bring-up calls it.
func TestBoundsPolicyListMatchesProvisioning(t *testing.T) {
	const (
		validating = "validatingadmissionpolicies/"
		mutating   = "mutatingadmissionpolicies/"
	)
	// objects returns a policy and its binding, each as its collection and its name.
	objects := func(collection, policyName, bindingName string) []string {
		bindings := strings.TrimSuffix(collection, "policies/") + "policybindings/"
		return []string{collection + policyName, bindings + bindingName}
	}

	// What every build provisions.
	var common []string
	for _, name := range wantClusterPolicies {
		if !slices.Contains(wantExtraClusterPolicyNames, name) {
			common = append(common, objects(validating, name, name+"-binding")...)
		}
	}
	for _, name := range []string{"k3sm-inject-daemonset-provider-toleration", "k3sm-inject-daemonset-template-provider-toleration"} {
		common = append(common, objects(mutating, name, name+"-binding")...)
	}

	var listed []string
	for _, p := range policy.NamespaceBoundsPolicies(nil) {
		collection := validating
		if p.Mutating {
			collection = mutating
		}
		listed = append(listed, objects(collection, p.Policy, p.Binding)...)
	}

	// Bring-up builds its own client for the policies, so an in-process API server records
	// what it creates.
	var created []string
	api := &createRecorder{}
	cfg := stubServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		before := len(api.created)
		api.ServeHTTP(w, r)
		collection, ok := strings.CutPrefix(r.URL.Path, "/apis/admissionregistration.k8s.io/v1/")
		if ok && len(api.created) > before {
			created = append(created, collection+"/"+api.created[before].name)
		}
	}))
	cfg.ContentType = "application/json"
	mode, err := hostnet.ResolveFor("none", 501)
	if err != nil {
		t.Fatalf("hostnet.ResolveFor: %v", err)
	}
	stop, err := provisionServerCluster(context.Background(), serverPlan{opts: parseServerOptions(t), mode: mode}, cfg, fake.NewClientset(), slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatalf("provisionServerCluster: %v", err)
	}
	defer stop()

	// The pod rules admit a host share on a stamped pod, so the stamp comes before them.
	rules := slices.Index(created, validating+"k3sm-namespace-pod-bounds")
	for _, object := range slices.Concat(
		objects(mutating, "k3sm-namespace-bounds-stamp", "k3sm-namespace-bounds-stamp-binding"),
		objects(validating, "k3sm-namespace-bounds-stamp-required", "k3sm-namespace-bounds-stamp-required-binding"),
		objects(validating, "k3sm-namespace-bounds-stamp-check", "k3sm-namespace-bounds-stamp-check-binding")) {
		if i := slices.Index(created, object); i < 0 || i > rules {
			t.Errorf("bring-up creates %s at place %d and the pod rules at %d, want it before them", object, i, rules)
		}
	}
	for _, object := range created {
		if !slices.Contains(common, object) && !slices.Contains(listed, object) {
			t.Errorf("bring-up creates %s, which policy.NamespaceBoundsPolicies does not list", object)
		}
	}
	for _, object := range listed {
		if !slices.Contains(created, object) {
			t.Errorf("policy.NamespaceBoundsPolicies lists %s, which bring-up does not create", object)
		}
		if slices.Contains(common, object) {
			t.Errorf("policy.NamespaceBoundsPolicies lists %s, which every build provisions", object)
		}
	}
}
