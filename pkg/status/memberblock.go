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
	"strings"

	corev1 "k8s.io/api/core/v1"

	"k3sm.io/apis/clusterid"
	"k3sm.io/k3sm/pkg/dataroot"
	"k3sm.io/k3sm/pkg/install"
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
// cannot be read is left out, and no row changes. The name comes from the Node called
// exactly what this Mac's server registers (ownNodeName), and from no other.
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
	own := c.ownNodeName()
	for i := range nodes {
		if own == "" || nodes[i].Name != own {
			continue
		}
		if name, err := clusterid.ParseMemberName(nodes[i].Labels[clusterid.LabelMemberCluster]); err == nil {
			info.MemberName = name
		}
	}
	return memberBlock{MemberClusterInfo: info}
}

// ownNodeName returns the name this Mac's server registers its Node under: the
// --node-name of the installed server, or else the default, "k3sm-" and the host name
// in lower case without ".local". It is empty when the host name is not known. A host
// name that the server has to rewrite to make it valid matches no Node here, which
// leaves the member name out. Unlike matchNodeByName it takes no name that only ends in
// the host name, since that can be another Mac's.
func (c Collector) ownNodeName() string {
	if name := install.ServerArgValue(c.installedServerArgs(), "node-name"); name != "" {
		return strings.ToLower(name)
	}
	host := strings.TrimSuffix(strings.TrimRight(strings.ToLower(strings.TrimSpace(c.Hostname)), "."), ".local")
	if host == "" {
		return ""
	}
	return "k3sm-" + host
}
