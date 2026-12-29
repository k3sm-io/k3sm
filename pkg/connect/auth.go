//go:build k3sm_flag_pod_connect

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

package connect

import (
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"net/http"
	"time"

	authzv1 "k8s.io/api/authorization/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apiserver/pkg/authentication/authenticator"
	"k8s.io/apiserver/pkg/authentication/request/headerrequest"
	x509request "k8s.io/apiserver/pkg/authentication/request/x509"
	"k8s.io/apiserver/pkg/authentication/user"

	connectv1alpha1 "k3sm.io/apis/connect/v1alpha1"
	"k3sm.io/apis/connect/wire"

	"k3sm.io/k3sm/pkg/certs"
)

// FrontProxy authenticates requests that kube-apiserver forwards. It reads the
// user from the request headers only when the client's certificate was issued by
// requestHeaderCA (PEM) to the front proxy, and refuses any other certificate and
// none. It takes no bearer token.
func FrontProxy(requestHeaderCA []byte) (authenticator.Request, error) {
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(requestHeaderCA) {
		return nil, errors.New("connect: no request-header CA certificate")
	}
	opts := x509request.DefaultVerifyOptions()
	opts.Roots = roots
	return headerrequest.NewDynamicVerifyOptionsSecure(
		x509request.StaticVerifierFn(opts),
		headerrequest.StaticStringSlice{certs.ProxyClientCN},
		headerrequest.StaticStringSlice{"X-Remote-User"},
		headerrequest.StaticStringSlice{"X-Remote-Uid"},
		headerrequest.StaticStringSlice{"X-Remote-Group"},
		headerrequest.StaticStringSlice{"X-Remote-Extra-"},
	), nil
}

// Authorizer answers whether a user holds a right.
type Authorizer interface {
	Authorize(ctx context.Context, u user.Info, attrs authzv1.ResourceAttributes) (allowed bool, err error)
}

// SubjectAccessReviewer creates SubjectAccessReviews. A clientset's
// AuthorizationV1().SubjectAccessReviews() is one.
type SubjectAccessReviewer interface {
	Create(ctx context.Context, sar *authzv1.SubjectAccessReview, opts metav1.CreateOptions) (*authzv1.SubjectAccessReview, error)
}

// reviewTimeout bounds one access review.
const reviewTimeout = 5 * time.Second

// AccessReviews is an Authorizer that asks kube-apiserver. It keeps no answer, so
// a right that is taken away is gone at the next check.
type AccessReviews struct {
	Client SubjectAccessReviewer
}

// Authorize creates one SubjectAccessReview for u.
func (a AccessReviews) Authorize(ctx context.Context, u user.Info, attrs authzv1.ResourceAttributes) (bool, error) {
	ctx, cancel := context.WithTimeout(ctx, reviewTimeout)
	defer cancel()
	extra := make(map[string]authzv1.ExtraValue, len(u.GetExtra()))
	for k, v := range u.GetExtra() {
		extra[k] = v
	}
	sar, err := a.Client.Create(ctx, &authzv1.SubjectAccessReview{Spec: authzv1.SubjectAccessReviewSpec{
		User:               u.GetName(),
		UID:                u.GetUID(),
		Groups:             u.GetGroups(),
		Extra:              extra,
		ResourceAttributes: &attrs,
	}}, metav1.CreateOptions{})
	if err != nil {
		return false, fmt.Errorf("review access: %w", err)
	}
	if !sar.Status.Allowed && sar.Status.EvaluationError != "" {
		return false, fmt.Errorf("review access: %s", sar.Status.EvaluationError)
	}
	return sar.Status.Allowed && !sar.Status.Denied, nil
}

// right is one right a request needs, and the reason its absence is refused with.
type right struct {
	attrs  authzv1.ResourceAttributes
	reason metav1.StatusReason
}

// own is a right on a resource of this group.
func own(verb, resource, subresource, namespace, name string) right {
	gv := connectv1alpha1.SchemeGroupVersion
	return right{
		attrs: authzv1.ResourceAttributes{
			Verb: verb, Group: gv.Group, Version: gv.Version,
			Resource: resource, Subresource: subresource,
			Namespace: namespace, Name: name,
		},
		reason: metav1.StatusReasonForbidden,
	}
}

// targetRights is what creating a session of a kind on a pod and attaching to one
// both need: use of the kind, and the kind's upstream right on the pod.
func targetRights(kind *connectv1alpha1.ConnectionKind, namespace, pod string) []right {
	use := own("use", connectv1alpha1.ResourceConnectionKinds, "", namespace, kind.Name)
	use.reason = wire.ReasonKindNotPermitted
	up := kind.UpstreamRight
	return []right{use, {
		attrs: authzv1.ResourceAttributes{
			Verb: up.Verb, Version: "v1", Resource: up.Resource, Subresource: up.Subresource,
			Namespace: namespace, Name: pod,
		},
		reason: metav1.StatusReasonForbidden,
	}}
}

// attachRight is the right to attach to a session and receive.
func attachRight(namespace, name string) right {
	return own("create", connectv1alpha1.ResourcePodSessions, connectv1alpha1.SubresourceAttach, namespace, name)
}

// inputRight is the right to send data to a session and take a seat.
func inputRight(namespace, name string) right {
	return own("create", connectv1alpha1.ResourcePodSessions, connectv1alpha1.SubresourceInput, namespace, name)
}

// authorize returns a 403 status error for the first right u does not hold. A
// check that cannot be answered is a denial.
func (s *Server) authorize(ctx context.Context, u user.Info, rights ...right) error {
	for _, r := range rights {
		allowed, err := s.cfg.Authorizer.Authorize(ctx, u, r.attrs)
		if allowed && err == nil {
			continue
		}
		resource := r.attrs.Resource
		if r.attrs.Subresource != "" {
			resource += "/" + r.attrs.Subresource
		}
		if r.attrs.Group != "" {
			resource += "." + r.attrs.Group
		}
		why := "is not allowed to"
		if err != nil {
			s.log.Warn("could not check a right", "user", u.GetName(), "verb", r.attrs.Verb, "resource", resource, "err", err)
			why = "could not be checked for the right to"
		}
		return refuse(http.StatusForbidden, r.reason, "user %q %s %s %s %q in namespace %q",
			u.GetName(), why, r.attrs.Verb, resource, r.attrs.Name, r.attrs.Namespace)
	}
	return nil
}
