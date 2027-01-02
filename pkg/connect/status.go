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
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"strconv"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/util/remotecommand"

	connectv1alpha1 "k3sm.io/apis/connect/v1alpha1"
	"k3sm.io/apis/connect/wire"
	runtimev1 "k3sm.io/apis/runtime/v1"
)

// refuse returns an error that is answered with a Status of that code and reason.
func refuse(code int32, reason metav1.StatusReason, format string, args ...any) *apierrors.StatusError {
	return &apierrors.StatusError{ErrStatus: metav1.Status{
		TypeMeta: metav1.TypeMeta{APIVersion: "v1", Kind: "Status"},
		Status:   metav1.StatusFailure,
		Code:     code,
		Reason:   reason,
		Message:  fmt.Sprintf(format, args...),
	}}
}

func invalid(format string, args ...any) error {
	return refuse(http.StatusUnprocessableEntity, metav1.StatusReasonInvalid, format, args...)
}

func notFound(name string) error {
	return apierrors.NewNotFound(connectv1alpha1.Resource(connectv1alpha1.ResourcePodSessions), name)
}

func linkUnavailable(node string) error {
	return refuse(http.StatusServiceUnavailable, wire.ReasonLinkUnavailable, "node %q does not answer; its sessions may still be running", node)
}

func tooMany(format string, args ...any) error {
	return refuse(http.StatusTooManyRequests, metav1.StatusReasonTooManyRequests, format, args...)
}

func kindNotSupported(format string, args ...any) error {
	return refuse(http.StatusUnprocessableEntity, wire.ReasonKindNotSupported, format, args...)
}

// statusOf returns the Status that answers err. An error that is not a status of
// ours says nothing of its cause.
func statusOf(err error) *metav1.Status {
	var s apierrors.APIStatus
	if !errors.As(err, &s) {
		s = apierrors.NewInternalError(errors.New("the connect server failed; its log says why"))
	}
	st := s.Status()
	st.TypeMeta = metav1.TypeMeta{APIVersion: "v1", Kind: "Status"}
	return &st
}

// runtimeError returns the answer to an error that a node's runtime gave about a
// session. The runtime of a build without sessions holds none, so its
// UNIMPLEMENTED is the same as not found. The runtime's own message may quote a
// command, a path or a user of the host, so only the log has it.
func (s *Server) runtimeError(err error, node, name string) error {
	s.logRuntime(err, node, name)
	switch status.Code(err) {
	case codes.NotFound, codes.Unimplemented:
		return notFound(name)
	case codes.Unavailable, codes.DeadlineExceeded, codes.Canceled:
		return linkUnavailable(node)
	case codes.FailedPrecondition:
		return refuse(http.StatusGone, wire.ReasonSessionEnded, "podsession %q is over, or its name is another session's now", name)
	case codes.InvalidArgument, codes.OutOfRange:
		return invalid("podsession %q: the node refused the request as invalid", name)
	case codes.ResourceExhausted:
		return tooMany("podsession %q: a limit of its node is reached", name)
	}
	return refuse(http.StatusInternalServerError, metav1.StatusReasonInternalError, "the runtime of node %q failed", node)
}

// logRuntime logs what a node's runtime said about a session. What happens every day, a
// session that is not there and a client that left, is for debugging alone.
func (s *Server) logRuntime(err error, node, name string) {
	st := status.Convert(err)
	level := slog.LevelWarn
	switch st.Code() {
	case codes.NotFound, codes.Unimplemented, codes.Canceled:
		level = slog.LevelDebug
	}
	s.log.Log(context.Background(), level, "a node's runtime did not do a session call", "node", node, "session", name, "code", st.Code().String(), "message", st.Message())
}

// exitStatus is the status that ends the stream of a session that is over, in the
// exec protocol's form.
func exitStatus(e *runtimev1.SessionEnded) *metav1.Status {
	st := &metav1.Status{TypeMeta: metav1.TypeMeta{APIVersion: "v1", Kind: "Status"}, Status: metav1.StatusSuccess}
	x := toExit(e.GetExit())
	if x == nil || x.Code == 0 {
		return st
	}
	st.Status = metav1.StatusFailure
	st.Reason = remotecommand.NonZeroExitCodeReason
	st.Message = fmt.Sprintf("command terminated with exit code %d", x.Code)
	st.Details = &metav1.StatusDetails{Causes: []metav1.StatusCause{{
		Type:    remotecommand.ExitCodeCauseType,
		Message: strconv.Itoa(int(x.Code)),
	}}}
	return st
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v) // the client is gone; there is no one to tell
}
