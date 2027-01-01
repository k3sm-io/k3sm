//go:build k3sm_flag_cluster_member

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
	"encoding/json"
	"flag"
	"io"
	"log/slog"
	stdmaps "maps"
	"strings"
	"testing"
	"testing/synctest"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/kubernetes/fake"
	"k8s.io/client-go/rest"
	k8stesting "k8s.io/client-go/testing"

	"k3sm.io/apis/clusterid"
)

func init() {
	wantServerOperators = append(wantServerOperators, "member-node-labels")
	wantExtraServerFlags = append(wantExtraServerFlags, memberNameFlag)
}

// TestClusterIDStableAcrossRestartNeverRewritten runs the operator twice over one
// cluster, as a server restart does. The second run finds the same ID and writes
// nothing, and neither run does more to a namespace than read kube-system.
func TestClusterIDStableAcrossRestartNeverRewritten(t *testing.T) {
	const (
		id      = "0f8fad5b-d9cb-469f-a165-70867728950e"
		otherID = "7c9e6679-7425-40de-944b-e07fc1f90ae7"
		idKey   = clusterid.LabelMemberClusterID
		nameKey = clusterid.LabelMemberCluster
	)
	nodes := map[string]map[string]string{
		"unlabelled": nil,
		"right":      {idKey: id, nameKey: "studio"},
		"wrong-id":   {idKey: otherID, nameKey: "studio"},
		"stale-name": {idKey: id, nameKey: "attic"},
		"foreign":    {"example.com/rack": "4", "kubernetes.io/os": "darwin"},
	}
	for _, tc := range []struct {
		name    string
		member  clusterid.MemberName
		patched int // Nodes the first run writes to
	}{
		{"with a member name", "studio", 4},
		{"without a member name", "", 5},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cs := fake.NewClientset(&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: metav1.NamespaceSystem, UID: types.UID(id)}})
			want := map[string]map[string]string{}
			for name, have := range nodes {
				n := &corev1.Node{ObjectMeta: metav1.ObjectMeta{Name: name, Labels: stdmaps.Clone(have)}}
				if _, err := cs.CoreV1().Nodes().Create(context.Background(), n, metav1.CreateOptions{}); err != nil {
					t.Fatal(err)
				}
				w := map[string]string{}
				stdmaps.Copy(w, have)
				w[idKey] = id
				delete(w, nameKey)
				if tc.member != "" {
					w[nameKey] = tc.member.String()
				}
				want[name] = w
			}

			for run, patched := range []int{tc.patched, 0} {
				cs.ClearActions()
				synctest.Test(t, func(t *testing.T) {
					stop := runMemberNodeLabels(t.Context(), cs, tc.member, slog.New(slog.NewTextHandler(io.Discard, nil)))
					synctest.Wait() // the first pass is over
					stop()
				})

				reads, patches := 0, 0
				for _, a := range cs.Actions() {
					switch a.GetResource().Resource {
					case "namespaces":
						get, ok := a.(k8stesting.GetAction)
						if !ok || a.GetVerb() != "get" || get.GetName() != metav1.NamespaceSystem {
							t.Errorf("run %d: %s on a namespace, want only a get of %s", run, a.GetVerb(), metav1.NamespaceSystem)
						}
						reads++
					case "nodes":
						p, ok := a.(k8stesting.PatchAction)
						if !ok {
							if a.GetVerb() != "list" {
								t.Errorf("run %d: %s on nodes", run, a.GetVerb())
							}
							continue
						}
						patches++
						checkMemberPatch(t, p.GetPatch())
					default:
						t.Errorf("run %d: %s on %s", run, a.GetVerb(), a.GetResource().Resource)
					}
				}
				if reads != 1 {
					t.Errorf("run %d: the namespace was read %d times, want 1", run, reads)
				}
				if patches != patched {
					t.Errorf("run %d: %d patches, want %d", run, patches, patched)
				}

				list, err := cs.CoreV1().Nodes().List(context.Background(), metav1.ListOptions{})
				if err != nil {
					t.Fatal(err)
				}
				if len(list.Items) != len(want) {
					t.Errorf("run %d: %d nodes, want %d", run, len(list.Items), len(want))
				}
				for _, n := range list.Items {
					if !stdmaps.Equal(n.Labels, want[n.Name]) {
						t.Errorf("run %d: node %s: labels = %v, want %v", run, n.Name, n.Labels, want[n.Name])
					}
				}
			}

			ns, err := cs.CoreV1().Namespaces().Get(context.Background(), metav1.NamespaceSystem, metav1.GetOptions{})
			if err != nil {
				t.Fatal(err)
			}
			if ns.UID != types.UID(id) || len(ns.Labels) != 0 || len(ns.Annotations) != 0 {
				t.Errorf("the namespace was changed: %+v", ns.ObjectMeta)
			}
		})
	}
}

// checkMemberPatch holds that a patch writes the two labels and nothing else.
func checkMemberPatch(t *testing.T, patch []byte) {
	t.Helper()
	dec := json.NewDecoder(bytes.NewReader(patch))
	dec.DisallowUnknownFields()
	var body struct {
		Metadata struct {
			Labels map[string]*string `json:"labels"`
		} `json:"metadata"`
	}
	if err := dec.Decode(&body); err != nil {
		t.Errorf("patch %s: %v", patch, err)
		return
	}
	for key := range body.Metadata.Labels {
		if key != clusterid.LabelMemberCluster && key != clusterid.LabelMemberClusterID {
			t.Errorf("patch %s writes the label %q", patch, key)
		}
	}
}

// TestMemberNameFlag holds that the server takes a valid name, refuses any other while
// it parses its arguments, and has no name when none is given.
func TestMemberNameFlag(t *testing.T) {
	saved := memberName
	t.Cleanup(func() { memberName = saved })
	for _, tc := range []struct {
		name string
		args []string
		want clusterid.MemberName
		ok   bool
	}{
		{"none", nil, "", true},
		{"valid", []string{"--" + memberNameFlag, "studio-2"}, "studio-2", true},
		{"empty", []string{"--" + memberNameFlag + "="}, "", false},
		{"upper case", []string{"--" + memberNameFlag, "Studio"}, "", false},
		{"dotted", []string{"--" + memberNameFlag, "studio.lan"}, "", false},
		{"too long", []string{"--" + memberNameFlag, strings.Repeat("a", 64)}, "", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			memberName = ""
			fs := flag.NewFlagSet("server", flag.ContinueOnError)
			fs.SetOutput(io.Discard)
			_ = registerServerFlags(fs, &serverOptions{})
			err := fs.Parse(tc.args)
			if (err == nil) != tc.ok {
				t.Fatalf("Parse(%q) = %v, want ok %v", tc.args, err, tc.ok)
			}
			if err != nil && !strings.Contains(err.Error(), clusterid.ErrInvalidMemberName.Error()) {
				t.Errorf("Parse(%q) = %v, want it to say %q", tc.args, err, clusterid.ErrInvalidMemberName)
			}
			if memberName != tc.want {
				t.Errorf("the name is %q, want %q", memberName, tc.want)
			}
		})
	}
}

// TestMemberNodeLabelsWithoutAClient holds that an operator that cannot build its client
// says so and leaves a stop to call.
func TestMemberNodeLabelsWithoutAClient(t *testing.T) {
	var logs bytes.Buffer
	stop := startMemberNodeLabels(t.Context(), &rest.Config{Host: "http://\x7f"}, slog.New(slog.NewTextHandler(&logs, nil)))
	stop()
	if got := strings.Count(logs.String(), "level=ERROR"); got != 1 {
		t.Errorf("%d errors logged, want 1:\n%s", got, &logs)
	}
}
