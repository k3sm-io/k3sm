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
	"errors"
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
// look, and when the server provisions it again.
const boundsProblemHint = "check the server log; the server retries a failed step about once a minute, and provisions a deleted or changed object again at its next start"

// boundsAlteredHint comes before boundsProblemHint when an object is altered.
const boundsAlteredHint = "altered can also mean that another k3sm version stored the object, that a server with other port flags did, or that the installed arguments changed and the server has not restarted since, not only that someone edited it"

// boundsAdminHint follows the reasons when UnreadNeedsAdmin is one of them. The mode of the
// server's LaunchDaemon plist is why (install.ServerPlistMode).
const boundsAdminHint = "needs sudo: the installed server's arguments are readable by root only; run " + needsAdminRemedy

// servicePortRulesLabel is the label of the one policy whose content depends on the
// server's arguments (policy.NamespaceBoundsPolicies).
const servicePortRulesLabel = "Service port rules"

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
//
// It is EnforcementUnknown at best for a reader that is not root: the policy on Service
// ports is compared with the server's arguments, which only root can read. Such a reader
// gets UnreadNeedsAdmin for that policy, and should go by the entries of the policies and
// not by this.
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
	unknown, altered := 0, false
	for _, p := range b.policies {
		if problem := p.Problem(); problem != "" {
			problems = append(problems, p.Label+" ("+problem+")")
		}
		altered = altered || p.Altered()
		if p.Unknown() {
			unknown++
			if reason := string(p.Reason); !slices.Contains(reasons, reason) {
				reasons = append(reasons, reason)
			}
		}
	}
	unchecked := fmt.Sprintf("%d of %d could not be checked (%s)", unknown, len(b.policies), strings.Join(reasons, ", "))
	if slices.Contains(reasons, string(UnreadNeedsAdmin)) {
		unchecked += " · " + boundsAdminHint
	}
	row := Row{Name: rowBoundsPolicies}
	switch b.condition() {
	case NotEnforced:
		row.State, row.Severity = stateNotEnforced, SeverityWarn
		row.Detail = fmt.Sprintf("%d of %d policies: %s", len(problems), len(b.policies), strings.Join(problems, ", "))
		if unknown > 0 {
			row.Detail += " · " + unchecked
		}
		if altered {
			row.Detail += " · " + boundsAlteredHint
		}
		row.Detail += " · " + boundsProblemHint
	case EnforcementUnknown:
		if len(reasons) == 1 && reasons[0] == string(UnreadNeedsAdmin) {
			needsAdmin(&row, unchecked)
			break
		}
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
		object, found := stored[path][name]
		return StoredPresence(object, found, unread[path], current)
	}
	servicePorts, portsErr := c.installedServicePorts()
	var b boundsBlock
	for _, p := range policy.NamespaceBoundsPolicies(servicePorts) {
		policies, bindings := validatingPoliciesPath, validatingPolicyBindingsPath
		if p.Mutating {
			policies, bindings = mutatingPoliciesPath, mutatingPolicyBindingsPath
		}
		policyCurrent := p.PolicyCurrent
		if portsErr != nil && p.Label == servicePortRulesLabel {
			policyCurrent = func([]byte) (bool, error) { return false, portsErr }
		}
		pol, polReason := check(policies, p.Policy, policyCurrent)
		binding, bindingReason := check(bindings, p.Binding, p.BindingCurrent)
		b.policies = append(b.policies, BoundsPolicyStatus{
			Label:         p.Label,
			PolicyObjects: PolicyObjects{Policy: pol, Binding: binding, Reason: cmp.Or(polReason, bindingReason)},
		})
	}
	return b
}

// installedServicePorts returns the ports that the installed server provisions the policy
// on Service ports with. They are the ports of the installed arguments, which a server that
// has not restarted since does not have yet. Only root can read those, so for another
// account the error is fs.ErrPermission.
func (c Collector) installedServicePorts() ([]int, error) {
	if c.BoundedServicePorts == nil {
		return nil, errors.New("no reader for the ports of the server's arguments")
	}
	args, err := c.readServerArgs()
	if err != nil {
		return nil, err
	}
	ports, err := c.BoundedServicePorts(args)
	if err != nil {
		return nil, fmt.Errorf("ports of the server's arguments: %w", err)
	}
	return ports, nil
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
