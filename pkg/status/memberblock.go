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

	corev1 "k8s.io/api/core/v1"

	"k3sm.io/apis/clusterid"
	"k3sm.io/k3sm/pkg/dataroot"
)

// systemNamespacePath is the namespace whose UID is the cluster's ID.
const systemNamespacePath = "/api/v1/namespaces/kube-system"

// memberBlock is the part of the report that says which cluster this Mac serves.
type memberBlock struct {
	// MemberClusterInfo is present on a server that read a valid cluster ID, and
	// absent otherwise. It adds no verdict or state word.
	MemberClusterInfo *MemberClusterInfo `json:"memberClusterInfo,omitempty"`
}

// MemberClusterInfo is the identity of the cluster this Mac serves.
type MemberClusterInfo struct {
	// ClusterID is the cluster's ID, read from its kube-system namespace.
	ClusterID clusterid.ID `json:"clusterID"`
	// MemberName is the member name on this Mac's own Node label. It is omitted when
	// the Node carries none or an invalid one, and when the Node was not found.
	MemberName clusterid.MemberName `json:"memberName,omitempty"`
}

// member reads the cluster ID and takes the member name from nodes, the node list the
// report already read. read is whether the apiserver was asked for that list. Whatever
// cannot be read is left out, and no row changes. Like workers, it finds this Mac's
// Node by name alone, so that it never reports another Mac's label.
func (c Collector) member(ctx context.Context, role dataroot.Role, read bool, nodes []corev1.Node) memberBlock {
	if role != dataroot.RoleServer || !read {
		return memberBlock{}
	}
	raw, err := c.Kube.RawGet(ctx, systemNamespacePath)
	if err != nil {
		return memberBlock{}
	}
	var ns corev1.Namespace
	if err := json.Unmarshal(raw, &ns); err != nil {
		return memberBlock{}
	}
	id, err := clusterid.FromNamespaceUID(string(ns.UID))
	if err != nil {
		return memberBlock{}
	}
	info := &MemberClusterInfo{ClusterID: id}
	if mine, ok := matchNodeByName(nodes, c.Hostname); ok {
		if name, err := clusterid.ParseMemberName(mine.Labels[clusterid.LabelMemberCluster]); err == nil {
			info.MemberName = name
		}
	}
	return memberBlock{MemberClusterInfo: info}
}
