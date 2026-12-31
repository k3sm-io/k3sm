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

// checkMove reports why n may not be moved to tag, a canonical release tag,
// without spec.allowDowngrade: n runs a newer release, or a build that has no
// order against a release. It returns nil when n runs tag or an older release.
//
// Only the k3sm part of the kubeletVersion is compared. A node that reports none
// has no order, although its Kubernetes version alone would read as a release.
func checkMove(n *corev1.Node, tag string) error {
	cmp, ok := version.CompareReleases(tag, nodeRelease(n))
	switch {
	case !ok:
		// The node writes its own kubeletVersion, so it is clipped and quoted.
		return fmt.Errorf("node %s runs %.128q, which is not a k3sm release or release candidate and cannot be compared with %s; set spec.allowDowngrade to move it anyway",
			n.Name, fromRelease(n), tag)
	case cmp < 0:
		return fmt.Errorf("node %s runs %s and %s is older; set spec.allowDowngrade to move it back", n.Name, fromRelease(n), tag)
	}
	return nil
}
