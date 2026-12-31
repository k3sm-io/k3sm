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

package version

import (
	"strings"

	"k3sm.io/apis/buildversion"
)

// ValidTag reports whether tag is a usable release tag: non-empty, at most 128
// bytes, not starting with "-", and only the characters a git version tag
// carries (install.sh's valid_tag). A tag read off the network passes this
// before it is used anywhere.
func ValidTag(tag string) bool {
	if tag == "" || len(tag) > 128 || strings.HasPrefix(tag, "-") {
		return false
	}
	for _, c := range tag {
		switch {
		case c >= 'A' && c <= 'Z', c >= 'a' && c <= 'z', c >= '0' && c <= '9', c == '.', c == '+', c == '_', c == '-':
		default:
			return false
		}
	}
	return true
}

// CanonicalTag reports whether tag is a final release or a cut release candidate
// in the one spelling a release channel offers: vX.Y.Z, or vX.Y.Z-rc.N with N
// from 1. It is narrower than ValidTag, which says only that a tag is safe to
// handle: another prerelease name, a build of a build tier (-rc.0.C, -full.C,
// -test.C), a Go pseudo-version or a development build is valid and not
// canonical, and neither is -rc.0, which is never cut. Every canonical tag orders
// under CompareReleases. testdata/release-tags.txt is the corpus every reader of
// the grammar is held to.
func CanonicalTag(tag string) bool {
	_, ok := releaseVersion(tag)
	return ok && strings.HasPrefix(tag, "v")
}

// nodeK3smMarker separates the Kubernetes version from the k3sm release in a
// node's kubelet version (Info.NodeVersion).
const nodeK3smMarker = "+k3sm."

// NodeRelease is the k3sm release a kubelet version names: the part after
// "+k3sm." (NodeVersion's encoding), or false when it names none.
func NodeRelease(kubelet string) (string, bool) {
	_, rel, ok := strings.Cut(kubelet, nodeK3smMarker)
	return rel, ok && rel != ""
}

// releaseVersion reads s, with or without its leading "v", and reports whether it
// is a release or a cut release candidate. The class alone decides, so the reason
// buildversion gives for an unknown version is not needed.
func releaseVersion(s string) (buildversion.Version, bool) {
	v, _ := buildversion.Parse(s)
	switch v.Class {
	case buildversion.ClassRelease, buildversion.ClassCandidate:
		return v, true
	default:
		return v, false
	}
}

// CompareReleases orders two release versions: -1, 0 or 1 as a is older than, the
// same as or newer than b. ok is false when either is not a release or a cut
// release candidate, which a caller reports as unknown or refuses, and never
// takes for an order: a build of a build tier, even against another of its own
// tier, a Go pseudo-version, a development build, a build from a modified tree,
// -rc.0, or anything else.
func CompareReleases(a, b string) (cmp int, ok bool) {
	va, okA := releaseVersion(a)
	vb, okB := releaseVersion(b)
	if !okA || !okB {
		return 0, false
	}
	switch buildversion.Relate(va, vb) {
	case buildversion.Older:
		return -1, true
	case buildversion.Same:
		return 0, true
	case buildversion.Newer:
		return 1, true
	default:
		return 0, false
	}
}
