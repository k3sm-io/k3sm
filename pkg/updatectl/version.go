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

package updatectl

import (
	"errors"
	"fmt"
	"strings"

	corev1 "k8s.io/api/core/v1"

	"k3sm.io/k3sm/pkg/version"
)

// nodeVersionMarker separates the Kubernetes version from the k3sm release in
// a node's kubeletVersion (pkg/version's NodeVersion: v1.37.1+k3sm.0.2.0).
const nodeVersionMarker = "+k3sm."

// buildMetadata is the k3sm part pkg/version's NodeVersion writes for tag: the
// leading "v" dropped, "+" turned into ".", and every other character outside
// [0-9A-Za-z.-] turned into "-". It mirrors that unexported sanitizer, so the
// two must change together.
func buildMetadata(tag string) string {
	s := strings.ReplaceAll(strings.TrimPrefix(tag, "v"), "+", ".")
	var b strings.Builder
	b.Grow(len(s))
	for _, r := range s {
		switch {
		case r >= '0' && r <= '9', r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r == '.', r == '-':
			b.WriteRune(r)
		default:
			b.WriteRune('-')
		}
	}
	return b.String()
}

// nodeRelease is the k3sm part of the node's kubeletVersion, or "" when the
// node does not report one.
func nodeRelease(n *corev1.Node) string {
	kv := n.Status.NodeInfo.KubeletVersion
	i := strings.Index(kv, nodeVersionMarker)
	if i < 0 {
		return ""
	}
	return kv[i+len(nodeVersionMarker):]
}

// onTarget reports whether the node's kubeletVersion carries tag.
func onTarget(n *corev1.Node, tag string) bool {
	rel := nodeRelease(n)
	return rel != "" && rel == buildMetadata(tag)
}

// fromRelease is the release a node runs, as the From column shows it: the
// tag form ("v" + the k3sm part) when the kubeletVersion carries one, the raw
// kubeletVersion otherwise.
func fromRelease(n *corev1.Node) string {
	if rel := nodeRelease(n); rel != "" {
		return "v" + rel
	}
	return n.Status.NodeInfo.KubeletVersion
}

// checkMove says why n may not be moved to tag, a canonical release tag, without
// spec.allowDowngrade: n runs a newer release, runs a build that has no order
// against a release, or reports no k3sm version. It returns "" when n runs tag or
// an older release. overridable is false for a node with no k3sm version: the flag
// would let it into the roll, but nothing says that k3sm there could apply it.
//
// Only the k3sm part of the kubeletVersion is compared. A node that reports none
// has no order, although its Kubernetes version alone would read as a release.
func checkMove(n *corev1.Node, tag string) (refusal string, overridable bool) {
	rel := nodeRelease(n)
	if rel == "" {
		return fmt.Sprintf("node %s reports no k3sm version (kubeletVersion %.128q): wait for k3sm to register it, or remove it, then create a new Update",
			n.Name, n.Status.NodeInfo.KubeletVersion), false
	}
	cmp, ok := version.CompareReleases(tag, rel)
	switch {
	case !ok:
		// The node writes its own kubeletVersion, so it is clipped and quoted.
		return fmt.Sprintf("node %s runs %.128q, which is not a k3sm release or release candidate and cannot be compared with %s",
			n.Name, fromRelease(n), tag), true
	case cmp < 0:
		return fmt.Sprintf("node %s runs %s and %s is older", n.Name, fromRelease(n), tag), true
	}
	return "", true
}

// checkMoves refuses a roll of nodes to tag that spec.allowDowngrade does not
// permit, naming every node that refuses it: the flag covers them all, so whoever
// sets it has to know them all.
func checkMoves(nodes []*corev1.Node, tag string) error {
	var refusals []string
	anyOverridable := false
	for _, n := range nodes {
		if r, overridable := checkMove(n, tag); r != "" {
			refusals = append(refusals, r)
			anyOverridable = anyOverridable || overridable
		}
	}
	if len(refusals) == 0 {
		return nil
	}
	msg := joinCapped(refusals, "; ")
	if anyOverridable {
		msg += "; spec.allowDowngrade turns this check off for every node"
	}
	return errors.New(msg)
}

// maxListed is how many nodes a condition message lists. With the longest names
// and versions a list stays under half of the 32768 bytes a condition holds.
const maxListed = 8

// joinCapped joins the first maxListed items and counts the rest.
func joinCapped(items []string, sep string) string {
	if len(items) <= maxListed {
		return strings.Join(items, sep)
	}
	return fmt.Sprintf("%s%sand %d more", strings.Join(items[:maxListed], sep), sep, len(items)-maxListed)
}
