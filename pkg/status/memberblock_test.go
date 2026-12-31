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
	"strings"
	"testing"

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
	if name != "" {
		k.nodes[0].Labels = map[string]string{clusterid.LabelMemberCluster: name}
	}
	return k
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
	otherMac.nodes[0].Name = "node-a"

	idOnly := map[string]any{"clusterID": testClusterID}
	for _, tc := range []struct {
		name      string
		collector func(*testing.T) Collector
		want      map[string]any // nil when the object is absent
	}{
		{"a server with a name", server(memberKube(systemNamespace(testClusterID), "studio")), map[string]any{"clusterID": testClusterID, "memberName": "studio"}},
		{"no name label", server(memberKube(systemNamespace(testClusterID), "")), idOnly},
		{"an invalid name label", server(memberKube(systemNamespace(testClusterID), "Not_A_Label")), idOnly},
		{"only another Mac's Node", server(otherMac), idOnly},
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
	if with.MemberClusterInfo == nil || without.MemberClusterInfo != nil {
		t.Fatalf("objects = %v and %v, want only the first", with.MemberClusterInfo, without.MemberClusterInfo)
	}
	with.memberBlock = memberBlock{}
	if !reflect.DeepEqual(with, without) {
		t.Errorf("the reports differ in more than the object:\n%+v\n%+v", with, without)
	}
}
