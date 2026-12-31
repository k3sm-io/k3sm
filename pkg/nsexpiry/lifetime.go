//go:build k3sm_flag_namespace_expiry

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

package nsexpiry

import (
	"fmt"
	"regexp"
	"slices"
	"strings"
	"time"

	corev1 "k8s.io/api/core/v1"
)

const (
	// ExpireAfterAnnotation, on a Namespace, declares its lifetime without a
	// renewal.
	ExpireAfterAnnotation = "k3sm.io/expire-after"

	// LeaseName is the Lease, in the namespace itself, whose writes renew it.
	LeaseName = "k3sm-namespace-renewal"

	// MinLifetime and MaxLifetime bound the annotation's value, both inclusive.
	MinLifetime = 10 * time.Minute
	MaxLifetime = 720 * time.Hour
)

// lifetimePattern is the accepted spelling of a lifetime: a Go duration with no
// sign. The admission policy matches the same pattern.
const lifetimePattern = `^([0-9]+(\.[0-9]+)?(h|m|s|ms|us|ns))+$`

var lifetimeRE = regexp.MustCompile(lifetimePattern)

// protectedNames and protectedPrefixes are the namespaces that never expire. Both
// Protected and the admission policy's expression are made from them.
var (
	protectedNames    = []string{"default"}
	protectedPrefixes = []string{"kube-", "k3sm-"}
)

// Protected reports whether the namespace called name can never expire.
func Protected(name string) bool {
	return slices.Contains(protectedNames, name) ||
		slices.ContainsFunc(protectedPrefixes, func(p string) bool { return strings.HasPrefix(name, p) })
}

// protectedExpr is Protected as a CEL expression over the string expression name.
func protectedExpr(name string) string {
	var terms []string
	for _, n := range protectedNames {
		terms = append(terms, fmt.Sprintf("%s == '%s'", name, n))
	}
	for _, p := range protectedPrefixes {
		terms = append(terms, fmt.Sprintf("%s.startsWith('%s')", name, p))
	}
	return "(" + strings.Join(terms, " || ") + ")"
}

// ParseLifetime parses a value of ExpireAfterAnnotation.
func ParseLifetime(v string) (time.Duration, error) {
	if !lifetimeRE.MatchString(v) {
		return 0, fmt.Errorf("%.64q is not an unsigned Go duration", v)
	}
	d, err := time.ParseDuration(v)
	if err != nil {
		return 0, fmt.Errorf("%.64q is not a Go duration", v)
	}
	if d < MinLifetime || d > MaxLifetime {
		return 0, fmt.Errorf("%.64q is not between %s and %s", v, MinLifetime, MaxLifetime)
	}
	return d, nil
}

// declared returns ns's lifetime, and whether ns may expire at all: it is not
// protected, it carries the annotation, and it is not being deleted already. The
// error is a lifetime that does not parse. A protected name is answered before any
// annotation is read.
func declared(ns *corev1.Namespace) (lifetime time.Duration, ok bool, err error) {
	if Protected(ns.Name) {
		return 0, false, nil
	}
	v, marked := ns.Annotations[ExpireAfterAnnotation]
	if !marked {
		return 0, false, nil
	}
	lifetime, err = ParseLifetime(v)
	if err != nil {
		return 0, false, err
	}
	if ns.DeletionTimestamp != nil || ns.Status.Phase == corev1.NamespaceTerminating {
		return 0, false, nil
	}
	return lifetime, true, nil
}
