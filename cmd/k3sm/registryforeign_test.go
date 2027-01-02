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
	"bytes"
	"context"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"strings"
	"testing"

	corev1 "k8s.io/api/core/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/kubernetes/fake"
	k8stesting "k8s.io/client-go/testing"

	"k3sm.io/k3sm/pkg/executor"
	"k3sm.io/k3sm/pkg/hostnet"
)

// TestBringupWarnsOfForeignRegistryObjects runs the bring-up phase that provisions the
// cluster, on a cluster that already holds objects, and reads its log: one warning when the
// registry's namespace holds something k3sm did not create, and none for what the phase
// itself creates there.
func TestBringupWarnsOfForeignRegistryObjects(t *testing.T) {
	meta := func(ns, name string) metav1.ObjectMeta { return metav1.ObjectMeta{Namespace: ns, Name: name} }
	const (
		holds     = "holds objects that k3sm did not create"
		unchecked = "could not check the registry's namespace"
	)
	for _, tt := range []struct {
		name    string
		stored  []runtime.Object
		listErr bool
		want    []string // in the one warning; no warning when empty
	}{
		{name: "nothing but what k3sm creates"},
		{name: "objects in another namespace", stored: []runtime.Object{
			&corev1.Pod{ObjectMeta: meta("team", "app")}, &rbacv1.RoleBinding{ObjectMeta: meta("team", "devs")}, &rbacv1.Role{ObjectMeta: meta("team", "dev")}}},
		{name: "a Pod", stored: []runtime.Object{&corev1.Pod{ObjectMeta: meta("k3sm-registry", "old")}}, want: []string{holds, "[Pod/old]"}},
		{name: "a RoleBinding", stored: []runtime.Object{&rbacv1.RoleBinding{ObjectMeta: meta("k3sm-registry", "devs")}}, want: []string{holds, "[RoleBinding/devs]"}},
		{name: "a Role", stored: []runtime.Object{&rbacv1.Role{ObjectMeta: meta("k3sm-registry", "dev")}}, want: []string{holds, "[Role/dev]"}},
		{name: "one of each", stored: []runtime.Object{
			&corev1.Pod{ObjectMeta: meta("k3sm-registry", "old")}, &rbacv1.RoleBinding{ObjectMeta: meta("k3sm-registry", "devs")}, &rbacv1.Role{ObjectMeta: meta("k3sm-registry", "dev")}},
			want: []string{holds, "[Pod/old RoleBinding/devs Role/dev]"}},
		{name: "a failed read", listErr: true, want: []string{unchecked, "injected list failure"}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			cs := fake.NewClientset(tt.stored...)
			if tt.listErr {
				cs.PrependReactor("list", "rolebindings", func(k8stesting.Action) (bool, runtime.Object, error) {
					return true, nil, errors.New("injected list failure")
				})
			}
			// The policies go through a client of their own. Every create there succeeds.
			cfg := stubServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusCreated)
				_, _ = io.Copy(w, r.Body)
			}))
			cfg.ContentType = "application/json"
			mode, err := hostnet.ResolveFor("none", 501)
			if err != nil {
				t.Fatalf("hostnet.ResolveFor: %v", err)
			}
			var logged bytes.Buffer
			stop, err := provisionServerCluster(context.Background(), serverPlan{opts: serverOptions{kinePort: executor.DefaultKinePort}, mode: mode},
				cfg, cs, slog.New(slog.NewTextHandler(&logged, nil)))
			if err != nil {
				t.Fatalf("provisionServerCluster: %v", err)
			}
			stop()

			var warnings []string
			for line := range strings.Lines(logged.String()) {
				if strings.Contains(line, holds) || strings.Contains(line, unchecked) {
					warnings = append(warnings, line)
				}
			}
			if len(tt.want) == 0 {
				if len(warnings) != 0 {
					t.Errorf("logged %q, want no warning", warnings)
				}
				return
			}
			if len(warnings) != 1 || !strings.Contains(warnings[0], "level=WARN") {
				t.Fatalf("logged %q, want one warning", warnings)
			}
			for _, text := range tt.want {
				if !strings.Contains(warnings[0], text) {
					t.Errorf("the warning %q does not hold %q", warnings[0], text)
				}
			}
			for _, a := range cs.Actions() {
				if a.GetVerb() == "delete" || a.GetVerb() == "delete-collection" {
					t.Errorf("bring-up sent a %s of %s", a.GetVerb(), a.GetResource().Resource)
				}
			}
		})
	}
}
