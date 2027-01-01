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

package status

import (
	"context"
	"encoding/json"
	"errors"
	"reflect"
	"slices"
	"strings"
	"testing"

	corev1 "k8s.io/api/core/v1"

	"k3sm.io/apis/clusterid"
)

const testClusterID = "0f8fad5b-d9cb-469f-a165-70867728950e"

// systemNamespace is the namespace as the apiserver serves it, with the given UID.
func systemNamespace(uid string) []byte {
	return []byte(`{"apiVersion":"v1","kind":"Namespace","metadata":{"name":"kube-system","uid":"` + uid + `"}}`)
}

// memberKube is a healthy apiserver whose one Node, this Mac's, carries the member name
// label, unless name is empty. raw is its answer to a read of the namespace.
func memberKube(raw []byte, name string) fakeKube {
	k := healthyKube()
	k.raw[systemNamespacePath] = raw
	k.nodes[0].Name = "k3sm-my-mac"
	if name != "" {
		k.nodes[0].Labels = map[string]string{clusterid.LabelMemberCluster: name}
	}
	return k
}

// otherNode is a list of one Node with the given name and member name label.
func otherNode(name, member string) []corev1.Node {
	n := readyNode(name)
	n.Labels = map[string]string{clusterid.LabelMemberCluster: member}
	return []corev1.Node{n}
}

// TestStatusReportsMemberClusterInfo holds when the report carries the object, and
// what it says.
func TestStatusReportsMemberClusterInfo(t *testing.T) {
	t.Parallel()

	server := func(k Kube) func(*testing.T) Collector {
		return func(t *testing.T) Collector {
			return contractServer(t, "launchctl_netd_running.txt", "launchctl_netd_running.txt", k, nil)
		}
	}
	unreadable := memberKube(nil, "studio")
	unreadable.rawErr = map[string]error{systemNamespacePath: errors.New("forbidden")}
	down := downKube()
	down.raw = map[string][]byte{systemNamespacePath: systemNamespace(testClusterID)}
	otherMac := memberKube(systemNamespace(testClusterID), "studio")
	otherMac.nodes[0].Name = "a-my-mac" // ends in this Mac's host name
	bareHost := memberKube(systemNamespace(testClusterID), "studio")
	bareHost.nodes[0].Name = "my-mac"
	both := memberKube(systemNamespace(testClusterID), "studio")
	both.nodes = append(otherNode("a-my-mac", "attic"), both.nodes...)
	renamed := memberKube(systemNamespace(testClusterID), "attic")
	renamed.nodes = append(renamed.nodes, otherNode("rack-4", "studio")...)
	host := func(collector func(*testing.T) Collector, hostname string) func(*testing.T) Collector {
		return func(t *testing.T) Collector {
			c := collector(t)
			c.Hostname = hostname
			return c
		}
	}
	nodeName := func(collector func(*testing.T) Collector, name string) func(*testing.T) Collector {
		return func(t *testing.T) Collector {
			c := collector(t)
			fsys := c.FS.(fakeFS)
			fsys.contents = map[string][]byte{c.plistPath(c.Paths.ServerLabel): []byte("--node-name " + name)}
			c.FS, c.ServerArgs = fsys, fakeServerArgs
			return c
		}
	}

	idOnly := map[string]any{"clusterID": testClusterID}
	named := map[string]any{"clusterID": testClusterID, "memberName": "studio"}
	for _, tc := range []struct {
		name      string
		collector func(*testing.T) Collector
		want      map[string]any // nil when the object is absent
	}{
		{"a server with a name", server(memberKube(systemNamespace(testClusterID), "studio")), named},
		{"no name label", server(memberKube(systemNamespace(testClusterID), "")), idOnly},
		{"an invalid name label", server(memberKube(systemNamespace(testClusterID), "Not_A_Label")), idOnly},
		{"only a Node whose name ends in the host name", server(otherMac), idOnly},
		{"only a Node named as the bare host name", server(bareHost), idOnly},
		{"a Node whose name ends in the host name comes first", server(both), named},
		{"a full host name", host(server(both), "My-Mac.local"), named},
		{"no host name", host(server(both), ""), idOnly},
		{"a configured node name", nodeName(server(renamed), "rack-4"), named},
		{"a configured node name that is not listed", nodeName(server(both), "rack-4"), idOnly},
		{"the node list fails", server(nodesErrKube{fakeKube: memberKube(systemNamespace(testClusterID), "studio"), err: errors.New("forbidden")}), idOnly},
		{"the namespace read fails", server(unreadable), nil},
		{"the answer is not JSON", server(memberKube([]byte("ok"), "studio")), nil},
		{"an empty UID", server(memberKube(systemNamespace(""), "studio")), nil},
		{"the nil UUID", server(memberKube(systemNamespace("00000000-0000-0000-0000-000000000000"), "studio")), nil},
		{"an upper-case UID", server(memberKube(systemNamespace(strings.ToUpper(testClusterID)), "studio")), nil},
		{"the apiserver does not answer", server(down), nil},
		{"an agent", func(t *testing.T) Collector {
			c := contractAgent(t, func(_ *testing.T, _ Paths, fsys fakeFS) fakeFS { return fsys })
			c.Kube, c.KubeErr = memberKube(systemNamespace(testClusterID), "studio"), nil
			return c
		}, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			var got map[string]any
			if err := json.Unmarshal([]byte(marshal(t, tc.collector(t).Collect(context.Background()))), &got); err != nil {
				t.Fatal(err)
			}
			info, present := got["memberClusterInfo"]
			if present != (tc.want != nil) {
				t.Fatalf("memberClusterInfo = %v, want %v", info, tc.want)
			}
			if present && !reflect.DeepEqual(info, any(tc.want)) {
				t.Errorf("memberClusterInfo = %v, want %v", info, tc.want)
			}
		})
	}
}

// TestMemberClusterInfoFailureChangesNoRow holds that a namespace that cannot be read
// leaves the rest of the report as it is.
func TestMemberClusterInfoFailureChangesNoRow(t *testing.T) {
	t.Parallel()
	collect := func(k Kube) Report {
		return contractServer(t, "launchctl_netd_running.txt", "launchctl_netd_running.txt", k, nil).Collect(context.Background())
	}
	failing := memberKube(nil, "")
	failing.rawErr = map[string]error{systemNamespacePath: errors.New("forbidden")}
	with, without := collect(memberKube(systemNamespace(testClusterID), "")), collect(failing)
	isMember := func(x reportExtra) bool { _, ok := x.(memberBlock); return ok }
	if !slices.ContainsFunc(with.extras, isMember) || slices.ContainsFunc(without.extras, isMember) {
		t.Fatalf("blocks = %v and %v, want the object only in the first", with.extras, without.extras)
	}
	with.extras, without.extras = nil, nil
	if !reflect.DeepEqual(with, without) {
		t.Errorf("the reports differ in more than the object:\n%+v\n%+v", with, without)
	}
}

// TestMemberClusterInfoPlace holds that the object sits between the budget and the
// version, and that every other byte of the report is as it is without the object.
func TestMemberClusterInfoPlace(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name string
		info MemberClusterInfo
		want string
	}{
		{"with a name", MemberClusterInfo{ClusterID: testClusterID, MemberName: "studio"}, `"memberClusterInfo":{"clusterID":"` + testClusterID + `","memberName":"studio"},`},
		{"without a name", MemberClusterInfo{ClusterID: testClusterID}, `"memberClusterInfo":{"clusterID":"` + testClusterID + `"},`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			rep := plainReport()
			plain := marshal(t, rep)
			const version = `"version":{`
			if n := strings.Count(plain, version); n != 1 {
				t.Fatalf("the report carries %d version objects, want 1:\n%s", n, plain)
			}
			rep.extras = []reportExtra{memberBlock{info: tc.info}}
			if got, want := marshal(t, rep), strings.Replace(plain, version, tc.want+version, 1); got != want {
				t.Errorf("the report encodes as\n%s\nwant\n%s", got, want)
			}
		})
	}
}
