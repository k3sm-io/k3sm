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

package status

import (
	"cmp"
	"context"
	"encoding/json"
	"fmt"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"

	"k3sm.io/k3sm/pkg/dataroot"
	"k3sm.io/k3sm/pkg/nsexpiry"
)

// The two objects that the namespace expiry control rests on.
const (
	expiryPolicyPath  = "/apis/admissionregistration.k8s.io/v1/validatingadmissionpolicies/" + nsexpiry.PolicyName
	expiryBindingPath = "/apis/admissionregistration.k8s.io/v1/validatingadmissionpolicybindings/" + nsexpiry.BindingName
)

// rowExpiryPolicy is the name of the block's line on the text screen.
const rowExpiryPolicy = "namespace expiry policy"

// The line's detail ends with expiryMissingHint or expiryAlteredHint, and then
// expiryProblemHint. A running server goes by what its own version provisions, so one that
// has not restarted since an upgrade can still expire namespaces by a policy that reads as
// altered here.
const (
	expiryMissingHint = "no namespace expires meanwhile"
	expiryAlteredHint = "altered can also mean that another k3sm version stored the object, not only that someone edited it; no namespace expires meanwhile, unless the server has not restarted since k3sm was upgraded"
)

// expiryProblemHint is when the server provisions the objects again. It does so once per
// start, and a namespace older than them is never deleted.
const expiryProblemHint = "the server provisions a deleted or changed object again at its next start, and a namespace created before that never expires"

func init() { extraCollectors = append(extraCollectors, collectExpiry) }

// NamespaceExpiryPolicy is the JSON object of the block.
type NamespaceExpiryPolicy struct {
	Condition Enforcement `json:"condition"`
	PolicyObjects
}

// expiryBlock is the part of the report that says whether the admission policy of
// namespace expiry is enforced. Only an installed server has it.
type expiryBlock struct {
	objects PolicyObjects
}

func (b expiryBlock) key() string { return "namespaceExpiryPolicy" }

func (b expiryBlock) value() any {
	return NamespaceExpiryPolicy{Condition: b.objects.Enforcement(), PolicyObjects: b.objects}
}

// row states the block in one line. SameState compares it, so it holds the class of a
// failed read and not its text.
func (b expiryBlock) row() (Row, bool) {
	row := Row{Name: rowExpiryPolicy}
	unchecked := "could not be checked (" + string(b.objects.Reason) + ")"
	switch b.objects.Enforcement() {
	case NotEnforced:
		row.State, row.Severity = "not enforced", SeverityWarn
		row.Detail = b.objects.Problem()
		if b.objects.Unknown() {
			row.Detail += " · the other object " + unchecked
		}
		hint := expiryMissingHint
		if b.objects.Altered() {
			hint = expiryAlteredHint
		}
		row.Detail += " · " + hint + "; " + expiryProblemHint
	case EnforcementUnknown:
		row.State, row.Severity, row.Detail = StateUnknown, SeverityUnknown, unchecked
	default:
		row.State, row.Severity = "enforced", SeverityOK
		row.Detail = "the policy and its binding are as this k3sm provisions them"
	}
	return row, true
}

// collectExpiry is the extraCollector of the block. It returns nil on a worker, which does
// not provision the policy, and on a Mac with no install. On a server whose apiserver was
// not asked, both objects are unknown.
func collectExpiry(ctx context.Context, c Collector, role dataroot.Role, read bool, _ []corev1.Node) reportExtra {
	if _, installed, _ := c.installedRole(); !installed || role != dataroot.RoleServer {
		return nil
	}
	if !read {
		return expiryBlock{PolicyObjects{Policy: ObjectUnknown, Binding: ObjectUnknown, Reason: UnreadUnavailable}}
	}
	pol, polReason := checkObject(ctx, c.Kube, expiryPolicyPath, nsexpiry.PolicyCurrent)
	binding, bindingReason := checkObject(ctx, c.Kube, expiryBindingPath, nsexpiry.BindingCurrent)
	return expiryBlock{PolicyObjects{Policy: pol, Binding: binding, Reason: cmp.Or(polReason, bindingReason)}}
}

// checkObject reads the object at path and returns what the API has of it, and why when
// that is unknown. current says whether it is as this k3sm provisions it.
func checkObject[T any](ctx context.Context, k Kube, path string, current func(*T) bool) (ObjectPresence, UnreadReason) {
	raw, err := k.RawGet(ctx, path)
	var unread UnreadReason
	if err != nil && !apierrors.IsNotFound(err) {
		unread = UnreadReasonOf(err)
	}
	return StoredPresence(raw, err == nil, unread, func(stored []byte) (bool, error) {
		var object T
		if err := json.Unmarshal(stored, &object); err != nil {
			return false, fmt.Errorf("decode %s: %w", path, err)
		}
		return current(&object), nil
	})
}
