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
	"math"
	"net/http"
	"time"

	"google.golang.org/protobuf/types/known/durationpb"
	"google.golang.org/protobuf/types/known/timestamppb"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/apiserver/pkg/authentication/user"

	connectv1alpha1 "k3sm.io/apis/connect/v1alpha1"
	runtimev1 "k3sm.io/apis/runtime/v1"
)

// subjectOf is the user as the runtime records it.
func subjectOf(u user.Info) *runtimev1.SessionSubject {
	return &runtimev1.SessionSubject{Username: u.GetName(), Uid: u.GetUID()}
}

// checkSpec returns a status error when a value of a decoded spec is out of the
// API's range. DecodeCreate has checked the spec's shape and its command's size.
func checkSpec(spec *connectv1alpha1.PodSessionSpec, kind *connectv1alpha1.ConnectionKind) error {
	if spec.PresenceRequired {
		return refuse(http.StatusForbidden, connectv1alpha1.ReasonPresenceRequired, "spec.presenceRequired: this server cannot check that a person is present")
	}
	if t := spec.IdleTTL; t != nil && (t.Duration <= 0 || t.Duration > connectv1alpha1.MaxIdleTTL) {
		return invalid("spec.idleTTL: %s is not between 0 and %s", t.Duration, connectv1alpha1.MaxIdleTTL)
	}
	if n := spec.ReplayBytes; n != nil {
		switch {
		case *n < 0 || *n > connectv1alpha1.MaxReplayBytes:
			return invalid("spec.replayBytes: %d is not between 0 and %d", *n, connectv1alpha1.MaxReplayBytes)
		case *n != 0 && kind.Replay == connectv1alpha1.ReplayNone:
			return invalid("spec.replayBytes: kind %s replays nothing", kind.Name)
		}
	}
	if t := spec.Terminal; t != nil {
		if len(t.Command) == 0 || t.Command[0] == "" {
			return invalid("spec.terminal.command: a program is required")
		}
		for _, n := range []int32{t.Columns, t.Rows} {
			if n < 0 || n > math.MaxUint16 {
				return invalid("spec.terminal: a size of %d is not between 0 and %d", n, math.MaxUint16)
			}
		}
	}
	return nil
}

// openRequest returns the runtime request that opens a checked spec in pod. The
// opener is u whatever the object said.
func openRequest(spec *connectv1alpha1.PodSessionSpec, pod *corev1.Pod, session string, u user.Info) *runtimev1.OpenSessionRequest {
	req := &runtimev1.OpenSessionRequest{
		PodId:            string(pod.UID),
		Container:        spec.Container,
		Name:             session,
		PresenceRequired: spec.PresenceRequired,
		OpenedBy:         subjectOf(u),
	}
	if spec.IdleTTL != nil {
		req.IdleTtl = durationpb.New(spec.IdleTTL.Duration)
	}
	if spec.ReplayBytes != nil {
		req.ReplayBytes = uint64(*spec.ReplayBytes)
	}
	if t := spec.Terminal; t != nil {
		req.Options = &runtimev1.OpenSessionRequest_Terminal{Terminal: &runtimev1.TerminalOptions{
			Command: t.Command,
			Size:    &runtimev1.TerminalSize{Width: uint32(t.Columns), Height: uint32(t.Rows)},
		}}
	}
	return req
}

// toPodSession rebuilds the public object from what the runtime of pod's node
// says. name is the object's name.
func toPodSession(st *runtimev1.SessionStatus, pod *corev1.Pod, name string) *connectv1alpha1.PodSession {
	replay := toInt64(st.GetReplayBytes())
	out := &connectv1alpha1.PodSession{
		TypeMeta: metav1.TypeMeta{APIVersion: connectv1alpha1.SchemeGroupVersion.String(), Kind: "PodSession"},
		ObjectMeta: metav1.ObjectMeta{
			Name:      name,
			Namespace: pod.Namespace,
			UID:       types.UID(st.GetUid()),
		},
		Spec: connectv1alpha1.PodSessionSpec{
			Kind:             st.GetKind(),
			PodName:          pod.Name,
			Container:        st.GetContainer(),
			PresenceRequired: st.GetPresenceRequired(),
			ReplayBytes:      &replay,
		},
		Status: connectv1alpha1.PodSessionStatus{
			NodeName:        pod.Spec.NodeName,
			OpenedBy:        toSubject(st.GetOpenedBy()),
			Attachments:     int32(min(st.GetAttachments(), math.MaxInt32)),
			Exit:            toExit(st.GetExit()),
			EndReason:       toEndReason(st.GetEndReason()),
			LastAttachedAt:  toTime(st.GetLastAttachedAt()),
			ReplayBytesHeld: toInt64(st.GetReplayBytesHeld()),
			BytesDropped:    toInt64(st.GetBytesDropped()),
			Gaps:            toInt64(st.GetGaps()),
			FramesRefused:   toInt64(st.GetFramesRefused()),
			FramesUnknown:   toInt64(st.GetFramesUnknown()),
		},
	}
	if t := toTime(st.GetCreatedAt()); t != nil {
		out.CreationTimestamp = *t
	}
	if st.GetIdleTtl() != nil {
		out.Spec.IdleTTL = &metav1.Duration{Duration: st.GetIdleTtl().AsDuration()}
	}
	switch st.GetPhase() {
	case runtimev1.SessionPhase_SESSION_PHASE_RUNNING:
		out.Status.Phase = connectv1alpha1.PodSessionRunning
	case runtimev1.SessionPhase_SESSION_PHASE_ENDED:
		out.Status.Phase = connectv1alpha1.PodSessionEnded
	}
	for _, seat := range st.GetSeats() {
		out.Status.Seats = append(out.Status.Seats, toSeat(seat))
	}
	if d := st.GetTerminal(); d != nil {
		out.Spec.Terminal = &connectv1alpha1.TerminalSpec{
			Command: d.GetOptions().GetCommand(),
			Columns: int32(toUint16(d.GetOptions().GetSize().GetWidth())),
			Rows:    int32(toUint16(d.GetOptions().GetSize().GetHeight())),
		}
		out.Status.Terminal = &connectv1alpha1.TerminalStatus{
			Columns: int32(toUint16(d.GetSize().GetWidth())),
			Rows:    int32(toUint16(d.GetSize().GetHeight())),
		}
	}
	return out
}

func toSubject(s *runtimev1.SessionSubject) *connectv1alpha1.SessionSubject {
	if s == nil {
		return nil
	}
	return &connectv1alpha1.SessionSubject{Username: s.GetUsername(), UID: s.GetUid()}
}

func toAttachment(a *runtimev1.SessionAttachment) *connectv1alpha1.SessionAttachment {
	if a == nil {
		return nil
	}
	return &connectv1alpha1.SessionAttachment{
		Subject:      toSubject(a.GetSubject()),
		AttachmentID: a.GetAttachmentId(),
		Label:        a.GetLabel(),
	}
}

func toSeat(s *runtimev1.SessionSeat) connectv1alpha1.SessionSeat {
	return connectv1alpha1.SessionSeat{Name: s.GetName(), Holder: toAttachment(s.GetHolder())}
}

// toExit reports a command that a signal ended as 128 plus the signal.
func toExit(e *runtimev1.SessionExit) *connectv1alpha1.SessionExit {
	if e == nil {
		return nil
	}
	out := &connectv1alpha1.SessionExit{Code: e.GetExitCode()}
	if e.GetSignal() != 0 {
		out.Code = 128 + e.GetSignal()
	}
	if t := toTime(e.GetFinishedAt()); t != nil {
		out.FinishedAt = *t
	}
	return out
}

func toEndReason(r runtimev1.SessionEndReason) connectv1alpha1.SessionEndReason {
	switch r {
	case runtimev1.SessionEndReason_SESSION_END_REASON_COMMAND_EXITED:
		return connectv1alpha1.EndReasonCommandExited
	case runtimev1.SessionEndReason_SESSION_END_REASON_CONTAINER_EXITED:
		return connectv1alpha1.EndReasonContainerExited
	case runtimev1.SessionEndReason_SESSION_END_REASON_OOM_KILLED:
		return connectv1alpha1.EndReasonOOMKilled
	case runtimev1.SessionEndReason_SESSION_END_REASON_DELETED:
		return connectv1alpha1.EndReasonDeleted
	case runtimev1.SessionEndReason_SESSION_END_REASON_IDLE_TIMEOUT:
		return connectv1alpha1.EndReasonIdleTimeout
	}
	return ""
}

func toRefusal(r runtimev1.SessionRefusal) string {
	switch r {
	case runtimev1.SessionRefusal_SESSION_REFUSAL_SEAT_HELD:
		return string(connectv1alpha1.ReasonSeatHeld)
	case runtimev1.SessionRefusal_SESSION_REFUSAL_NOT_PERMITTED:
		return string(metav1.StatusReasonForbidden)
	case runtimev1.SessionRefusal_SESSION_REFUSAL_STALE:
		return connectv1alpha1.ReasonInputTooOld
	case runtimev1.SessionRefusal_SESSION_REFUSAL_ENDED:
		return string(connectv1alpha1.ReasonSessionEnded)
	case runtimev1.SessionRefusal_SESSION_REFUSAL_LIMIT:
		return string(metav1.StatusReasonTooManyRequests)
	case runtimev1.SessionRefusal_SESSION_REFUSAL_UNSUPPORTED:
		return string(metav1.StatusReasonMethodNotAllowed)
	}
	return ""
}

func toTime(t *timestamppb.Timestamp) *metav1.Time {
	if t == nil {
		return nil
	}
	return &metav1.Time{Time: t.AsTime().Truncate(time.Second)}
}

func toInt64(n uint64) int64 { return int64(min(n, math.MaxInt64)) }

func toUint16(n uint32) uint16 { return uint16(min(n, math.MaxUint16)) }
