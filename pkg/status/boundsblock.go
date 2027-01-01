//go:build k3sm_flag_namespace_bounds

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
	"fmt"
	"strings"

	corev1 "k8s.io/api/core/v1"

	"k3sm.io/k3sm/pkg/dataroot"
	"k3sm.io/k3sm/pkg/policy"
)

// The collections that hold the namespace bounds policies and their bindings.
const (
	admissionAPIPath             = "/apis/admissionregistration.k8s.io/v1/"
	validatingPoliciesPath       = admissionAPIPath + "validatingadmissionpolicies"
	validatingPolicyBindingsPath = admissionAPIPath + "validatingadmissionpolicybindings"
	mutatingPoliciesPath         = admissionAPIPath + "mutatingadmissionpolicies"
	mutatingPolicyBindingsPath   = admissionAPIPath + "mutatingadmissionpolicybindings"
)

// rowBoundsPolicies is the name of the block's line on the text screen.
const rowBoundsPolicies = "namespace bounds policies"

// statePresent is the line's state when every object exists. It says no more than that,
// because only the names are compared.
const statePresent RowState = "present"

func init() { extraCollectors = append(extraCollectors, collectBounds) }

// ObjectPresence says whether the API has an object.
type ObjectPresence string

// The values of ObjectPresence. ObjectUnknown is an object whose collection could not
// be read.
const (
	ObjectPresent ObjectPresence = "present"
	ObjectMissing ObjectPresence = "missing"
	ObjectUnknown ObjectPresence = "unknown"
)

// BoundsPolicyStatus is whether one namespace bounds policy and its binding are in the
// API. It does not say that their content is what this k3sm provisions.
type BoundsPolicyStatus struct {
	Label   string         `json:"label"`
	Policy  ObjectPresence `json:"policy"`
	Binding ObjectPresence `json:"binding"`
}

// NamespaceBoundsPolicies is the JSON object of the block: every policy that a server
// provisions for the namespace bounds control.
type NamespaceBoundsPolicies struct {
	Policies []BoundsPolicyStatus `json:"policies"`
}

// boundsBlock is the part of the report that says whether the namespace bounds policies
// exist. Only an installed server has it.
type boundsBlock struct {
	policies []BoundsPolicyStatus
	// err is the first failed read, or nil.
	err error
}

func (b boundsBlock) key() string { return "namespaceBoundsPolicies" }

func (b boundsBlock) value() any { return NamespaceBoundsPolicies{Policies: b.policies} }

// row states the block in one line. A policy counts as missing when it or its binding
// is, and what could not be read never counts as present. A policy with one object
// missing and the other unread counts as both, so a failed read always shows.
func (b boundsBlock) row() (Row, bool) {
	var missing []string
	unknown := 0
	for _, p := range b.policies {
		switch {
		case p.Policy == ObjectMissing && p.Binding == ObjectMissing:
			missing = append(missing, p.Label)
		case p.Policy == ObjectMissing:
			missing = append(missing, p.Label+" (policy)")
		case p.Binding == ObjectMissing:
			missing = append(missing, p.Label+" (binding)")
		}
		if p.Policy == ObjectUnknown || p.Binding == ObjectUnknown {
			unknown++
		}
	}
	unread := fmt.Sprintf("%d of %d could not be read: %s", unknown, len(b.policies), errText(b.err))
	row := Row{Name: rowBoundsPolicies}
	switch {
	case len(missing) > 0:
		row.State, row.Severity = RowState(fmt.Sprintf("missing: %d", len(missing))), SeverityWarn
		row.Detail = strings.Join(missing, ", ")
		if unknown > 0 {
			row.Detail += " · " + unread
		}
	case unknown > 0:
		row.State, row.Severity, row.Detail = StateUnknown, SeverityUnknown, unread
	default:
		row.State, row.Severity = statePresent, SeverityOK
		row.Detail = fmt.Sprintf("%d policies, each with its binding (names only, content not checked)", len(b.policies))
	}
	return row, true
}

// collectBounds is the extraCollector of the block. It returns nil on a worker, which
// does not provision the policies, and on a Mac with no install. On a server whose
// apiserver was not asked, every object is unknown.
func collectBounds(ctx context.Context, c Collector, role dataroot.Role, read bool, _ []corev1.Node) reportExtra {
	if _, installed, _ := c.installedRole(); !installed || role != dataroot.RoleServer {
		return nil
	}
	var b boundsBlock
	stored := map[string]map[string]bool{} // the names in each collection that was read
	if !read {
		b.err = errors.New("the apiserver is not ready, or this account has no credential for it")
	} else {
		for _, path := range []string{validatingPoliciesPath, validatingPolicyBindingsPath, mutatingPoliciesPath, mutatingPolicyBindingsPath} {
			names, err := c.objectNames(ctx, path)
			if err != nil {
				if b.err == nil {
					b.err = err
				}
				continue
			}
			stored[path] = names
		}
	}
	presence := func(path, name string) ObjectPresence {
		names, ok := stored[path]
		switch {
		case !ok:
			return ObjectUnknown
		case names[name]:
			return ObjectPresent
		default:
			return ObjectMissing
		}
	}
	for _, p := range policy.NamespaceBoundsPolicies() {
		policies, bindings := validatingPoliciesPath, validatingPolicyBindingsPath
		if p.Mutating {
			policies, bindings = mutatingPoliciesPath, mutatingPolicyBindingsPath
		}
		b.policies = append(b.policies, BoundsPolicyStatus{
			Label:   p.Label,
			Policy:  presence(policies, p.Policy),
			Binding: presence(bindings, p.Binding),
		})
	}
	return b
}

// objectNames returns the names of the objects in the collection at path. An answer that
// is not a list is an error, so that it does not read as an empty collection.
func (c Collector) objectNames(ctx context.Context, path string) (map[string]bool, error) {
	raw, err := c.Kube.RawGet(ctx, path)
	if err != nil {
		return nil, err
	}
	var list struct {
		Kind  string `json:"kind"`
		Items []struct {
			Metadata struct {
				Name string `json:"name"`
			} `json:"metadata"`
		} `json:"items"`
	}
	if err := json.Unmarshal(raw, &list); err != nil {
		return nil, fmt.Errorf("decode %s: %w", path, err)
	}
	if !strings.HasSuffix(list.Kind, "List") {
		return nil, fmt.Errorf("%s did not answer with a list", path)
	}
	names := make(map[string]bool, len(list.Items))
	for _, item := range list.Items {
		names[item.Metadata.Name] = true
	}
	return names, nil
}
