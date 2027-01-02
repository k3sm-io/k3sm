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
	"encoding/binary"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"testing"
	"time"

	"golang.org/x/net/websocket"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apiserver/pkg/authentication/user"

	"k3sm.io/apis/connect/wire"
	runtimev1 "k3sm.io/apis/runtime/v1"
)

// TestTwoAttachesShareOutputAndSeatMoves attaches two users to one session: both
// see all of its output, only the holder of the writer seat types, and the seat
// goes to the one who takes it, and with it the terminal's size. It does so against
// the runtime itself and over the session routes of its node.
func TestTwoAttachesShareOutputAndSeatMoves(t *testing.T) {
	t.Run("runtime", func(t *testing.T) { twoAttaches(t, newEnv(t)) })
	t.Run("node routes", func(t *testing.T) {
		rt := &fakeRuntime{}
		n := newFakeNode(t, rt, true)
		twoAttaches(t, newEnvWith(t, rt, fakePods{fakePod("default", "web", "n1")}, nodeConns(n.dialer(NodeClientCN).Conn)))
	})
}

func twoAttaches(t *testing.T, e *env) {
	t.Helper()
	e.open()

	alice := e.attach("alice", url.Values{"input": {"true"}, "seat": {"writer"}, "seatClaim": {"Take"}, "attachmentID": {"a"}, "label": {"studio"}})
	if got := alice.control(wire.ControlCursor); got.Offset != 0 {
		t.Fatalf("cursor = %+v, want offset 0", got)
	}
	if got := alice.control(wire.ControlSize); got.Size == nil || *got.Size != (wire.Size{Width: 80, Height: 24}) {
		t.Fatalf("size = %+v", got.Size)
	}
	if h := alice.control(wire.ControlSeat).Holder; h == nil || h.Subject.Username != "alice" || h.Label != "studio" {
		t.Fatalf("seat holder = %+v, want alice at studio", h)
	}
	bob := e.attach("bob", url.Values{"input": {"true"}, "attachmentID": {"b"}})
	bob.control(wire.ControlSize) // the size on attach
	if got := alice.control(wire.ControlAttachments).Attachments; len(got) != 2 {
		t.Fatalf("attachments = %+v, want two", got)
	}

	alice.input(1, "one")
	for _, c := range []*client{alice, bob} {
		if got := c.output(3); got != "one" {
			t.Fatalf("output = %q, want one", got)
		}
	}
	if got := alice.control(wire.ControlAck); got.Sequence != 1 {
		t.Fatalf("ack = %+v, want 1", got)
	}

	bob.input(1, "no")
	if got := bob.control(wire.ControlRefused); got.Sequence != 1 || got.Reason != wire.ReasonSeatHeld {
		t.Fatalf("bob's input without the seat = %+v, want SeatHeld", got)
	}

	bob.resize(10, 10) // not the writer's, so nobody hears of it
	bob.sendControl(wire.Control{Type: wire.ControlTakeSeat, Name: wire.SeatWriter})
	for _, c := range []*client{alice, bob} {
		if h := c.control(wire.ControlSeat).Holder; h == nil || h.Subject.Username != "bob" || h.AttachmentID != "b" {
			t.Fatalf("seat holder = %+v, want bob", h)
		}
	}
	alice.resize(20, 20) // not the writer's any more
	bob.resize(100, 40)
	for _, c := range []*client{alice, bob} {
		if got := c.control(wire.ControlSize).Size; got == nil || *got != (wire.Size{Width: 100, Height: 40}) {
			t.Fatalf("size = %+v, want the writer's 100 by 40", got)
		}
	}
	bob.input(2, "two")
	for _, c := range []*client{alice, bob} {
		if got := c.output(3); got != "two" {
			t.Fatalf("output = %q, want two", got)
		}
	}
	alice.input(2, "no")
	if got := alice.control(wire.ControlRefused); got.Reason != wire.ReasonSeatHeld {
		t.Fatalf("alice's input after losing the seat = %+v, want SeatHeld", got)
	}

	_, starts := e.rt.requests()
	for i, want := range []string{"alice", "bob"} {
		if got := starts[i]; got.GetSubject().GetUsername() != want || got.GetSubject().GetUid() != e.uid(want) || got.GetUid() != "uid-shell" {
			t.Errorf("start %d = %+v, want subject %s on uid-shell", i, got, want)
		}
	}
}

// TestExecRevokedBetweenAttaches holds that every attach checks the upstream right
// again, whatever an earlier one of the same user was allowed.
func TestExecRevokedBetweenAttaches(t *testing.T) {
	e := newEnv(t)
	e.open()
	first := e.attach("alice", nil)
	e.authz.deny("alice", "create pods/exec")
	e.refused(http.MethodGet, shellPath+"/attach", "alice", "", upgradeHeader, http.StatusForbidden, metav1.StatusReasonForbidden)
	if _, starts := e.rt.requests(); len(starts) != 1 {
		t.Fatalf("the runtime saw %d attaches, want the first alone", len(starts))
	}

	// The attachment that is open ends at the next check.
	e.clock.Step(recheckInterval)
	if st := first.end(); st.Reason != metav1.StatusReasonForbidden || st.Code != http.StatusForbidden {
		t.Fatalf("the open attachment ended with %+v, want Forbidden", st)
	}
}

// TestSeatTakeChecksRights holds that a seat take is checked when it is made.
func TestSeatTakeChecksRights(t *testing.T) {
	for _, right := range []string{"create pods/exec", "create podsessions/input", "create podsessions/attach", "use connectionkinds"} {
		t.Run(right, func(t *testing.T) {
			e := newEnv(t)
			e.open()
			c := e.attach("alice", url.Values{"input": {"true"}})
			e.authz.deny("alice", right)
			c.sendControl(wire.Control{Type: wire.ControlTakeSeat, Name: wire.SeatWriter})
			got := c.control(wire.ControlRefused)
			if got.Sequence != 0 || got.Name != wire.SeatWriter || got.Reason != string(metav1.StatusReasonForbidden) {
				t.Fatalf("take = %+v, want refused as Forbidden", got)
			}
		})
	}
}

// TestSeatTakesArePaced holds that a client which takes the seat over and over makes one
// check a second and no more, and is told so each time.
func TestSeatTakesArePaced(t *testing.T) {
	e := newEnv(t)
	e.open()
	c := e.attach("alice", url.Values{"input": {"true"}})
	take := wire.Control{Type: wire.ControlTakeSeat, Name: wire.SeatWriter}
	c.sendControl(take)
	c.control(wire.ControlSeat)
	checked := e.authz.reviews()
	for range 3 {
		c.sendControl(take)
		if got := c.control(wire.ControlRefused); got.Name != wire.SeatWriter || got.Reason != string(metav1.StatusReasonTooManyRequests) {
			t.Fatalf("take = %+v, want refused as TooManyRequests", got)
		}
	}
	if got := e.authz.reviews(); got != checked {
		t.Errorf("the refused takes made %d reviews, want none", got-checked)
	}
	e.clock.Step(seatTakeInterval)
	c.sendControl(take)
	c.control(wire.ControlSeat)
	if got := e.authz.reviews(); got <= checked {
		t.Error("the take after a second was not checked")
	}
}

// TestAttachLimits holds that the attachments of a user and those of a node have a
// limit, that the runtime does not see one over it, and that one that ends makes room.
func TestAttachLimits(t *testing.T) {
	if maxAttachmentsPerUser >= maxAttachmentsPerNode || maxAttachmentsPerNode > 200 {
		t.Errorf("limits %d and %d, want a user's below a node's and that well under the 250 streams of a connection", maxAttachmentsPerUser, maxAttachmentsPerNode)
	}
	named := func(name string) user.Info { return &user.DefaultInfo{Name: name, UID: "uid-of-" + name} }
	for _, tc := range []struct {
		name string
		most int
		node string
		user func(i int) user.Info
	}{
		{"of a user, on another node", maxAttachmentsPerUser, "n2", func(int) user.Info { return named("alice") }},
		{"of a node, by other users", maxAttachmentsPerNode, "n1", func(i int) user.Info { return named("user-" + strconv.Itoa(i)) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := newEnv(t)
			e.open()
			var release func()
			for i := range tc.most {
				var err error
				if release, err = e.server.attachments.take(tc.node, tc.user(i)); err != nil {
					t.Fatalf("attachment %d: %v", i, err)
				}
			}
			e.refused(http.MethodGet, shellPath+"/attach", "alice", "", upgradeHeader, http.StatusTooManyRequests, metav1.StatusReasonTooManyRequests)
			if _, starts := e.rt.requests(); len(starts) != 0 {
				t.Errorf("the runtime saw %d attaches, want none", len(starts))
			}
			release()
			e.attach("alice", nil)
		})
	}
}

// TestInputRightGatesInput holds that a client that did not ask for input, which
// needs no input right, is refused each thing that needs it and still receives.
func TestInputRightGatesInput(t *testing.T) {
	e := newEnv(t)
	e.open()
	e.authz.deny("bob", "create podsessions/input")
	bob := e.attach("bob", nil)

	bob.input(7, "no")
	if got := bob.control(wire.ControlRefused); got.Sequence != 7 || got.Reason != string(metav1.StatusReasonForbidden) {
		t.Fatalf("input = %+v, want 7 refused as Forbidden", got)
	}
	bob.sendControl(wire.Control{Type: wire.ControlTakeSeat, Name: wire.SeatWriter})
	if got := bob.control(wire.ControlRefused); got.Name != wire.SeatWriter || got.Reason != string(metav1.StatusReasonForbidden) {
		t.Fatalf("takeSeat = %+v, want refused as Forbidden", got)
	}
	bob.sendControl(wire.Control{Type: wire.ControlCloseInput})
	if got := bob.control(wire.ControlRefused); got.Name != "" || got.Reason != string(metav1.StatusReasonForbidden) {
		t.Fatalf("closeInput = %+v, want refused as Forbidden", got)
	}

	alice := e.attach("alice", url.Values{"input": {"true"}, "seat": {"writer"}, "seatClaim": {"IfFree"}})
	alice.input(1, "hi")
	if got := bob.output(2); got != "hi" {
		t.Fatalf("bob received %q, want hi", got)
	}
	if _, starts := e.rt.requests(); starts[0].GetAllowInput() || !starts[1].GetAllowInput() {
		t.Fatalf("allow_input = %v, %v, want false, true", starts[0].GetAllowInput(), starts[1].GetAllowInput())
	}
}

// TestAttachRefusedBeforeUpgrade holds that a refusal is an HTTP answer with a
// Status, and that none of these reaches the runtime.
func TestAttachRefusedBeforeUpgrade(t *testing.T) {
	without := func(name string) http.Header {
		h := upgradeHeader.Clone()
		h.Del(name)
		return h
	}
	other := upgradeHeader.Clone()
	other.Set("Sec-Websocket-Protocol", "v5.channel.k8s.io")
	for _, tc := range []struct {
		name, path string
		header     http.Header
		code       int
		reason     metav1.StatusReason
	}{
		{"no upgrade", shellPath + "/attach", without("Upgrade"), 400, metav1.StatusReasonBadRequest},
		{"no subprotocol", shellPath + "/attach", without("Sec-Websocket-Protocol"), 400, metav1.StatusReasonBadRequest},
		{"another subprotocol", shellPath + "/attach", other, 400, metav1.StatusReasonBadRequest},
		{"no such session", sessionsPath + "/web.main.none/attach", upgradeHeader, 404, metav1.StatusReasonNotFound},
		{"no such pod", sessionsPath + "/gone.main.shell/attach", upgradeHeader, 404, metav1.StatusReasonNotFound},
		{"not a session name", sessionsPath + "/shell/attach", upgradeHeader, 404, metav1.StatusReasonNotFound},
		{"another instance", shellPath + "/attach?sessionUID=old", upgradeHeader, 410, wire.ReasonSessionEnded},
		{"offset without uid", shellPath + "/attach?resumeOffset=3", upgradeHeader, 422, metav1.StatusReasonInvalid},
		{"negative offset", shellPath + "/attach?sessionUID=uid-shell&resumeOffset=-1", upgradeHeader, 422, metav1.StatusReasonInvalid},
		{"claim without input", shellPath + "/attach?seat=writer&seatClaim=Take", upgradeHeader, 422, metav1.StatusReasonInvalid},
		{"unknown claim", shellPath + "/attach?input=true&seat=writer&seatClaim=Steal", upgradeHeader, 422, metav1.StatusReasonInvalid},
		{"unknown seat", shellPath + "/attach?input=true&seat=pilot&seatClaim=Take", upgradeHeader, 422, metav1.StatusReasonInvalid},
		{"label with an escape", shellPath + "/attach?label=%1b%5b2J", upgradeHeader, 422, metav1.StatusReasonInvalid},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := newEnv(t)
			e.open()
			e.refused(http.MethodGet, tc.path, "alice", "", tc.header, tc.code, tc.reason)
			if _, starts := e.rt.requests(); len(starts) != 0 {
				t.Fatalf("the runtime saw %d attaches, want none", len(starts))
			}
		})
	}
}

// rawFrame is a masked WebSocket frame whose mask is zero, so its payload is plain.
func rawFrame(first byte, length int, payload []byte) []byte {
	b := binary.BigEndian.AppendUint64([]byte{first, 0x80 | 127}, uint64(length))
	return append(append(b, 0, 0, 0, 0), payload...)
}

// TestClientMessagesThatEndTheStream holds that a message outside the protocol is
// answered with a Status, and by its header alone when it is too long.
func TestClientMessagesThatEndTheStream(t *testing.T) {
	for _, tc := range []struct {
		name string
		send func(*client) error
	}{
		{"output from a client", func(c *client) error {
			return websocket.Message.Send(c.ws, []byte{byte(wire.ChannelOutput), 'x'})
		}},
		{"a text message", func(c *client) error { return websocket.Message.Send(c.ws, "\x05{}") }},
		{"an empty message", func(c *client) error { return websocket.Message.Send(c.ws, []byte{}) }},
		{"a short input header", func(c *client) error { return websocket.Message.Send(c.ws, []byte{0, 1, 2}) }},
		{"a resize that is not JSON", func(c *client) error { return websocket.Message.Send(c.ws, []byte{4, '{'}) }},
		{"a length over the limit", func(c *client) error {
			_, err := c.raw.Write(rawFrame(0x82, 1<<40, nil))
			return err
		}},
		{"fragments over the limit", func(c *client) error {
			half := make([]byte, wire.MaxFrameBytes/2+1)
			if _, err := c.raw.Write(rawFrame(0x02, len(half), half)); err != nil {
				return err
			}
			_, err := c.raw.Write(rawFrame(0x80, len(half), nil))
			return err
		}},
		{"a fragment of nothing", func(c *client) error {
			_, err := c.raw.Write(rawFrame(0x80, 1, []byte{5}))
			return err
		}},
		{"too many unknown channels", func(c *client) error {
			for range wire.MaxUnknownFrames + 1 {
				if err := websocket.Message.Send(c.ws, []byte{200}); err != nil {
					return err
				}
			}
			return nil
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := newEnv(t)
			e.open()
			c := e.attach("alice", nil)
			if err := tc.send(c); err != nil {
				t.Fatal(err)
			}
			if st := c.end(); st.Code != http.StatusBadRequest || st.Reason != metav1.StatusReasonBadRequest {
				t.Fatalf("status = %+v, want BadRequest", st)
			}
		})
	}
}

// TestFragmentedInputIsOneMessage holds that a message in fragments, with a pong
// between them, is put together before it is read.
func TestFragmentedInputIsOneMessage(t *testing.T) {
	e := newEnv(t)
	e.open()
	c := e.attach("alice", url.Values{"input": {"true"}, "seat": {"writer"}, "seatClaim": {"Take"}})
	b, err := wire.InputFrame{Sequence: 1, Data: []byte("whole")}.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	msg := wire.Frame(wire.ChannelInput, b)
	for _, frame := range [][]byte{
		rawFrame(0x02, 5, msg[:5]), {0x8a, 0x80, 0, 0, 0, 0}, rawFrame(0x80, len(msg)-5, msg[5:]),
	} {
		if _, err := c.raw.Write(frame); err != nil {
			t.Fatal(err)
		}
	}
	if got := c.output(5); got != "whole" {
		t.Fatalf("output = %q, want whole", got)
	}
}

// TestMissedPingsEndTheStream reads frames without answering the pings among them.
func TestMissedPingsEndTheStream(t *testing.T) {
	e := newEnv(t)
	e.open()
	c := e.attach("alice", nil)
	next := func(opcode byte) []byte {
		t.Helper()
		for {
			frame, err := c.ws.NewFrameReader()
			if err != nil {
				t.Fatal(err)
			}
			body, err := io.ReadAll(frame)
			if err != nil {
				t.Fatal(err)
			}
			if frame.PayloadType() == opcode && (opcode != websocket.BinaryFrame || body[0] == byte(wire.ChannelStatus)) {
				return body
			}
		}
	}
	for range wire.MaxMissedPings {
		e.clock.Step(wire.PingInterval)
		next(websocket.PingFrame)
	}
	e.clock.Step(wire.PingInterval)
	next(websocket.BinaryFrame)
}

// TestExitEndsTheStream holds the order at a session's end: its output, exit, then
// a status in the exec protocol's form.
func TestExitEndsTheStream(t *testing.T) {
	for _, tc := range []struct {
		name  string
		exit  *runtimev1.SessionExit
		code  int32
		cause string
	}{
		{"success", &runtimev1.SessionExit{}, 0, ""},
		{"exit code", &runtimev1.SessionExit{ExitCode: 3}, 3, "3"},
		{"signal", &runtimev1.SessionExit{Signal: 9}, 137, "137"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := newEnv(t)
			e.open()
			c := e.attach("alice", nil)
			e.rt.push(dataFrame(0, []byte("bye")))
			e.rt.push(&runtimev1.AttachSessionResponse{Frame: &runtimev1.AttachSessionResponse_Exit{Exit: &runtimev1.SessionEnded{
				Exit: tc.exit, EndReason: runtimev1.SessionEndReason_SESSION_END_REASON_COMMAND_EXITED,
			}}})
			if got := c.output(3); got != "bye" {
				t.Fatalf("output = %q, want bye", got)
			}
			got := c.control(wire.ControlExit)
			if got.Exit == nil || got.Exit.Code != tc.code || got.EndReason != wire.EndReasonCommandExited {
				t.Fatalf("exit = %+v, want code %d", got, tc.code)
			}
			st := c.end()
			if tc.cause == "" {
				if st.Status != metav1.StatusSuccess {
					t.Fatalf("status = %+v, want Success", st)
				}
				return
			}
			if st.Reason != "NonZeroExitCode" || st.Details == nil || len(st.Details.Causes) != 1 || st.Details.Causes[0].Message != tc.cause {
				t.Fatalf("status = %+v, want NonZeroExitCode %s", st, tc.cause)
			}
		})
	}
}

// TestGapAndResume holds that a gap moves the offset and that output which skips
// one without a gap ends the stream.
func TestGapAndResume(t *testing.T) {
	e := newEnv(t)
	e.open()
	c := e.attach("alice", nil)
	e.rt.push(&runtimev1.AttachSessionResponse{Frame: &runtimev1.AttachSessionResponse_Gap{Gap: &runtimev1.SessionGap{From: 0, To: 100}}})
	e.rt.push(dataFrame(100, []byte("late")))
	e.rt.push(&runtimev1.AttachSessionResponse{}) // a frame of a later version
	if got := c.control(wire.ControlGap); got.Offset != 0 || got.NextOffset != 100 {
		t.Fatalf("gap = %+v, want 0 to 100", got)
	}
	if got := c.output(4); got != "late" {
		t.Fatalf("output = %q, want late", got)
	}
	e.rt.push(dataFrame(500, []byte("lost")))
	if st := c.end(); st.Code != http.StatusInternalServerError {
		t.Fatalf("status = %+v, want an internal error", st)
	}
}

// TestAttachToUnreachableNode holds the two answers a client can act on: 503 for a
// node that does not answer and 404 for one whose build has no sessions.
func TestAttachToUnreachableNode(t *testing.T) {
	for _, tc := range []struct {
		code   codes.Code
		http   int
		reason metav1.StatusReason
	}{
		{codes.Unavailable, 503, wire.ReasonLinkUnavailable},
		{codes.Unimplemented, 404, metav1.StatusReasonNotFound},
	} {
		t.Run(tc.code.String(), func(t *testing.T) {
			e := newEnv(t)
			e.open()
			e.rt.setFail(status.Error(tc.code, "down"))
			for _, method := range []string{http.MethodGet, http.MethodDelete} {
				e.refused(method, shellPath, "alice", "", nil, tc.http, tc.reason)
			}
			e.refused(http.MethodGet, shellPath+"/attach", "alice", "", upgradeHeader, tc.http, tc.reason)
		})
	}
}

// TestIntervals pins what the user is promised.
func TestIntervals(t *testing.T) {
	if recheckInterval > time.Minute {
		t.Errorf("rights are checked every %s, want at least every minute", recheckInterval)
	}
	if nodeTimeout > 5*time.Second {
		t.Errorf("a node may take %s to answer, want 5s at most", nodeTimeout)
	}
}
