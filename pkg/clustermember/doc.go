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

// Package clustermember labels every Node of a cluster with the cluster's ID and,
// when its owner chose one, its member name. The two labels, the ID and the name are
// those of k3sm.io/apis/clusterid.
//
// The ID is the UID of the kube-system namespace. A Labeler reads it once, on the
// first read that succeeds, and keeps that value for as long as it lives. It is
// stored nowhere but in the Node labels, and nothing here writes to the namespace.
// While the ID cannot be read, or is not a valid one, no Node is labelled.
//
// The Labeler owns both label keys on every Node. A Node with another ID or another
// name is corrected, and with no name chosen a name label is removed. A Node that is
// already right is not written to. Every other label is left alone.
//
// A node may write these labels on its own Node object, and what it writes stands
// until the next pass. They are for selecting Nodes, and prove nothing.
//
// Every server runs a Labeler, and there is no election. Servers that were given
// different names overwrite each other's on every pass, and log it.
//
// Every file of the package carries the build tag of the cluster_member flag. A build
// without the tag holds none of it.
package clustermember
