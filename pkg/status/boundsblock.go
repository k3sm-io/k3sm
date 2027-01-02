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
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"slices"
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

// The line's states besides unknown.
const (
	stateEnforced    RowState = "enforced"
	stateNotEnforced RowState = "not enforced"
)

// boundsProblemHint ends the line's detail when an object is missing or altered: where to
// look, and when the server provisions it again. An object also reads as altered when
// another version of k3sm, or a server with other port flags, provisioned it last.
const boundsProblemHint = "check the server log; the server retries a failed step about once a minute, and provisions a deleted or changed object again at its next start"

func init() { extraCollectors = append(extraCollectors, collectBounds) }

// BoundsPolicyStatus is whether one namespace bounds policy and its binding are in the
// API as this k3sm provisions them.
type BoundsPolicyStatus struct {
	Label string `json:"label"`
	PolicyObjects
}

// NamespaceBoundsPolicies is the JSON object of the block: every policy that a server
// provisions for the namespace bounds control, and what they amount to together.
type NamespaceBoundsPolicies struct {
	Condition Enforcement          `json:"condition"`
	Policies  []BoundsPolicyStatus `json:"policies"`
}

// boundsBlock is the part of the report that says whether the namespace bounds are
// enforced. Only an installed server has it.
type boundsBlock struct {
	policies []BoundsPolicyStatus
}

func (b boundsBlock) key() string { return "namespaceBoundsPolicies" }

func (b boundsBlock) value() any {
	return NamespaceBoundsPolicies{Condition: b.condition(), Policies: b.policies}
}

// condition is NotEnforced when any policy is, and what could not be checked never counts
// as enforced.
func (b boundsBlock) condition() Enforcement {
	condition := Enforced
	for _, p := range b.policies {
		switch p.Enforcement() {
		case NotEnforced:
			return NotEnforced
		case EnforcementUnknown:
			condition = EnforcementUnknown
		}
	}
	return condition
}

// row states the block in one line, which names each policy with a problem. A policy with
// one object missing and the other unread counts as both, so a failed read always shows.
//
// SameState compares the line, so it holds the class of a failed read and not its text.
func (b boundsBlock) row() (Row, bool) {
	var problems, reasons []string
	unknown := 0
	for _, p := range b.policies {
		if problem := p.Problem(); problem != "" {
			problems = append(problems, p.Label+" ("+problem+")")
		}
		if p.Unknown() {
			unknown++
			if reason := string(p.Reason); !slices.Contains(reasons, reason) {
				reasons = append(reasons, reason)
			}
		}
	}
	unchecked := fmt.Sprintf("%d of %d could not be checked (%s)", unknown, len(b.policies), strings.Join(reasons, ", "))
	row := Row{Name: rowBoundsPolicies}
	switch b.condition() {
	case NotEnforced:
		row.State, row.Severity = stateNotEnforced, SeverityWarn
		row.Detail = fmt.Sprintf("%d of %d policies: %s", len(problems), len(b.policies), strings.Join(problems, ", "))
		if unknown > 0 {
			row.Detail += " · " + unchecked
		}
		row.Detail += " · " + boundsProblemHint
	case EnforcementUnknown:
		row.State, row.Severity, row.Detail = StateUnknown, SeverityUnknown, unchecked
	default:
		row.State, row.Severity = stateEnforced, SeverityOK
		row.Detail = fmt.Sprintf("%d policies, each with its binding, as this k3sm provisions them", len(b.policies))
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
	stored := map[string]map[string]json.RawMessage{} // the objects of each collection that was read, by name
	unread := map[string]UnreadReason{}               // why each of the others was not
	for _, path := range []string{validatingPoliciesPath, validatingPolicyBindingsPath, mutatingPoliciesPath, mutatingPolicyBindingsPath} {
		if !read {
			unread[path] = UnreadUnavailable
			continue
		}
		objects, err := c.objectsByName(ctx, path)
		if err != nil {
			unread[path] = UnreadReasonOf(err)
			continue
		}
		stored[path] = objects
	}
	check := func(path, name string, current func([]byte) (bool, error)) (ObjectPresence, UnreadReason) {
		objects, ok := stored[path]
		if !ok {
			return ObjectUnknown, unread[path]
		}
		object, ok := objects[name]
		if !ok {
			return ObjectMissing, ""
		}
		same, err := current(object)
		switch {
		case err != nil:
			return ObjectUnknown, UnreadOther
		case !same:
			return ObjectAltered, ""
		default:
			return ObjectPresent, ""
		}
	}
	var b boundsBlock
	for _, p := range policy.NamespaceBoundsPolicies(c.installedServicePorts()) {
		policies, bindings := validatingPoliciesPath, validatingPolicyBindingsPath
		if p.Mutating {
			policies, bindings = mutatingPoliciesPath, mutatingPolicyBindingsPath
		}
		pol, polReason := check(policies, p.Policy, p.PolicyCurrent)
		binding, bindingReason := check(bindings, p.Binding, p.BindingCurrent)
		b.policies = append(b.policies, BoundsPolicyStatus{
			Label:         p.Label,
			PolicyObjects: PolicyObjects{Policy: pol, Binding: binding, Reason: cmp.Or(polReason, bindingReason)},
		})
	}
	return b
}

// installedServicePorts returns the ports that the installed server provisions the policy
// on Service ports with, or nil when they cannot be read. They are the ports of the
// installed arguments, which a server that has not restarted since does not have yet.
func (c Collector) installedServicePorts() []int {
	if c.BoundedServicePorts == nil {
		return nil
	}
	args, err := c.readServerArgs()
	if err != nil {
		return nil
	}
	ports, err := c.BoundedServicePorts(args)
	if err != nil {
		return nil
	}
	return ports
}

// objectsByName returns the objects in the collection at path by their names. An answer
// that is not a list is an error, so that it does not read as an empty collection.
func (c Collector) objectsByName(ctx context.Context, path string) (map[string]json.RawMessage, error) {
	raw, err := c.Kube.RawGet(ctx, path)
	if err != nil {
		return nil, err
	}
	var list struct {
		Kind  string            `json:"kind"`
		Items []json.RawMessage `json:"items"`
	}
	if err := json.Unmarshal(raw, &list); err != nil {
		return nil, fmt.Errorf("decode %s: %w", path, err)
	}
	if !strings.HasSuffix(list.Kind, "List") {
		return nil, fmt.Errorf("%s did not answer with a list", path)
	}
	objects := make(map[string]json.RawMessage, len(list.Items))
	for _, item := range list.Items {
		var object struct {
			Metadata struct {
				Name string `json:"name"`
			} `json:"metadata"`
		}
		if err := json.Unmarshal(item, &object); err != nil {
			return nil, fmt.Errorf("decode an object of %s: %w", path, err)
		}
		objects[object.Metadata.Name] = item
	}
	return objects, nil
}
