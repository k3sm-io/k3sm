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
	"errors"
	"net"
	"strings"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
)

// Enforcement says whether a control that admission policies enforce is in force as this
// k3sm provisions it.
type Enforcement string

// The values of Enforcement.
const (
	// Enforced is every object present, with the content this k3sm provisions.
	Enforced Enforcement = "enforced"
	// NotEnforced is at least one object missing or altered. The other objects of the
	// control may still be in force.
	NotEnforced Enforcement = "notEnforced"
	// EnforcementUnknown is no object known to be missing or altered, and at least one
	// that could not be checked.
	EnforcementUnknown Enforcement = "unknown"
)

// ObjectPresence says whether the API has an object, as this k3sm provisions it.
type ObjectPresence string

// The values of ObjectPresence.
const (
	ObjectPresent ObjectPresence = "present"
	// ObjectAltered is an object whose content is not what this k3sm provisions.
	ObjectAltered ObjectPresence = "altered"
	ObjectMissing ObjectPresence = "missing"
	// ObjectUnknown is an object that could not be read or compared.
	ObjectUnknown ObjectPresence = "unknown"
)

// UnreadReason is the class of a failed check. It stands in for the error's text, which
// can name a host and can differ between two reads that fail in the same way.
type UnreadReason string

// The values of UnreadReason.
const (
	// UnreadForbidden is a credential that the apiserver refused, or did not let read
	// the object.
	UnreadForbidden UnreadReason = "forbidden"
	// UnreadUnavailable is an apiserver that did not answer, answered that it cannot
	// serve now, or was not asked: it is not ready, or this account has no credential.
	UnreadUnavailable UnreadReason = "unavailable"
	// UnreadOther is every other failure, such as an answer that does not decode, or
	// server arguments that cannot be read where the content depends on them.
	UnreadOther UnreadReason = "other"
)

// UnreadReasonOf returns the class of err, the error of a failed read.
func UnreadReasonOf(err error) UnreadReason {
	var netErr net.Error
	switch {
	case apierrors.IsForbidden(err) || apierrors.IsUnauthorized(err):
		return UnreadForbidden
	case apierrors.IsServiceUnavailable(err) || apierrors.IsTooManyRequests(err) ||
		apierrors.IsTimeout(err) || apierrors.IsServerTimeout(err),
		errors.Is(err, context.DeadlineExceeded), errors.Is(err, context.Canceled),
		errors.As(err, &netErr):
		return UnreadUnavailable
	default:
		return UnreadOther
	}
}

// PolicyObjects is what the API has of one admission policy and its binding. Without
// either of the two the policy does nothing.
type PolicyObjects struct {
	Policy  ObjectPresence `json:"policy"`
	Binding ObjectPresence `json:"binding"`
	// Reason is why an object is unknown, and the policy's reason when both are. It is
	// omitted when neither is.
	Reason UnreadReason `json:"reason,omitempty"`
}

// Enforcement returns what the two objects amount to.
func (o PolicyObjects) Enforcement() Enforcement {
	switch {
	case o.Problem() != "":
		return NotEnforced
	case o.Unknown():
		return EnforcementUnknown
	default:
		return Enforced
	}
}

// Unknown reports whether either object could not be checked.
func (o PolicyObjects) Unknown() bool {
	return o.Policy == ObjectUnknown || o.Binding == ObjectUnknown
}

// Problem says which of the two objects is missing or altered, such as "policy altered,
// binding missing". It is empty when neither is known to be.
func (o PolicyObjects) Problem() string {
	var problems []string
	for _, object := range []struct {
		name     string
		presence ObjectPresence
	}{{"policy", o.Policy}, {"binding", o.Binding}} {
		if object.presence == ObjectMissing || object.presence == ObjectAltered {
			problems = append(problems, object.name+" "+string(object.presence))
		}
	}
	return strings.Join(problems, ", ")
}
