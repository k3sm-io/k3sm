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
	"bytes"
	"context"
	"errors"
	"io"
	"maps"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"testing/iotest"

	"golang.org/x/net/websocket"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/client-go/rest"
	"k8s.io/utils/ptr"

	connectv1alpha1 "k3sm.io/apis/connect/v1alpha1"
	"k3sm.io/apis/connect/wire"
	runtimev1 "k3sm.io/apis/runtime/v1"
)

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func newTestClient(t *testing.T, rt http.RoundTripper) *Client {
	t.Helper()
	c, err := NewClient(&rest.Config{Host: "http://" + host, Transport: rt})
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// as returns a Client of e that the server knows as username.
func (e *env) as(username string) *Client {
	e.t.Helper()
	return newTestClient(e.t, roundTripFunc(func(r *http.Request) (*http.Response, error) {
		r = r.Clone(r.Context())
		r.Header.Set("X-Test-User", username)
		return e.client.Transport.RoundTrip(r)
	}))
}

// TestClientOpensListsAndEnds drives the API with the client that the command uses.
func TestClientOpensListsAndEnds(t *testing.T) {
	e := newEnv(t)
	alice := e.as("alice")
	ctx, cancel := context.WithTimeout(t.Context(), guard)
	defer cancel()

	s := &connectv1alpha1.PodSession{Spec: connectv1alpha1.PodSessionSpec{
		Kind: wire.KindTerminal, PodName: "web", Container: "main",
		Terminal: &connectv1alpha1.TerminalSpec{Command: []string{"zsh", "-l"}},
	}}
	s.Name = "web.main.shell"
	opened, err := alice.Open(ctx, "default", s)
	if err != nil {
		t.Fatal(err)
	}
	if opened.Name != "web.main.shell" || opened.UID != "uid-shell" || opened.Status.NodeName != "n1" {
		t.Errorf("opened = %+v", opened)
	}
	if _, err := alice.Open(ctx, "default", s); !apierrors.IsAlreadyExists(err) {
		t.Errorf("a second open = %v, want AlreadyExists", err)
	}
	for _, tc := range []struct {
		namespace string
		want      int
	}{{"default", 1}, {"", 1}, {"other", 0}} {
		if l, err := alice.List(ctx, tc.namespace); err != nil || len(l.Items) != tc.want {
			t.Errorf("list of %q = %+v, %v, want %d", tc.namespace, l, err, tc.want)
		}
	}
	e.authz.deny("bob", "delete podsessions")
	if err := e.as("bob").End(ctx, "default", "web.main.shell"); !apierrors.IsForbidden(err) {
		t.Errorf("end as bob = %v, want Forbidden", err)
	}
	if err := alice.End(ctx, "default", "web.main.shell"); err != nil {
		t.Fatal(err)
	}
	if err := alice.End(ctx, "default", "web.main.shell"); !apierrors.IsNotFound(err) || errors.Is(err, ErrNotServed) {
		t.Errorf("a second end = %v, want NotFound", err)
	}
}

// TestClientWithoutTheAPI holds that a server without the group is told from one
// without the session.
func TestClientWithoutTheAPI(t *testing.T) {
	c := newTestClient(t, roundTripFunc(func(r *http.Request) (*http.Response, error) {
		return &http.Response{
			StatusCode: http.StatusNotFound, Request: r, Header: http.Header{"Content-Type": {"text/plain"}},
			Body: io.NopCloser(strings.NewReader("404 page not found")),
		}, nil
	}))
	if _, err := c.List(t.Context(), "default"); !errors.Is(err, ErrNotServed) {
		t.Errorf("list = %v, want ErrNotServed", err)
	}
	if err := c.End(t.Context(), "default", "web.main.shell"); !errors.Is(err, ErrNotServed) {
		t.Errorf("end = %v, want ErrNotServed", err)
	}
}

// TestAttachQueryRoundTrips holds that the server reads the options that the client
// wrote.
func TestAttachQueryRoundTrips(t *testing.T) {
	for _, o := range []connectv1alpha1.PodSessionAttachOptions{
		{AttachmentID: "a"},
		{AttachmentID: "a", Input: true, Label: "a label", Seat: wire.SeatWriter, SeatClaim: connectv1alpha1.SeatClaimTake},
		{AttachmentID: "a", SessionUID: "u", ResumeOffset: ptr.To(int64(0))},
	} {
		q := url.Values{}
		for k, v := range attachQuery(&o) {
			q.Set(k, v)
		}
		got, err := parseAttachOptions(q)
		if err != nil {
			t.Fatalf("%v: %v", q, err)
		}
		if !maps.Equal(attachQuery(got), attachQuery(&o)) {
			t.Errorf("read %+v, want %+v", got, o)
		}
	}
}

// messages is a test client's connection as a MessageConn.
type messages struct{ ws *websocket.Conn }

func (m messages) ReadMessage() (int, []byte, error) {
	var msg []byte
	err := websocket.Message.Receive(m.ws, &msg)
	return binaryMessage, msg, err
}

func (m messages) WriteMessage(_ int, data []byte) error { return websocket.Message.Send(m.ws, data) }
func (m messages) Close() error                          { return m.ws.Close() }

type streamResult struct {
	end StreamEnd
	err error
}

func stream(ctx context.Context, conn MessageConn, cfg StreamConfig) <-chan streamResult {
	done := make(chan streamResult, 1)
	go func() {
		end, err := Stream(ctx, conn, cfg)
		done <- streamResult{end, err}
	}()
	return done
}

// TestStream types into a session through the command's stream while another client
// watches, and takes the exit code of the session.
func TestStream(t *testing.T) {
	e := newEnv(t)
	e.open()
	bob := e.attach("bob", nil)
	typed, keys := io.Pipe()
	defer func() { _ = keys.Close() }()
	sizes := make(chan wire.Size, 1)
	sizes <- wire.Size{Width: 120, Height: 50}
	var out bytes.Buffer
	alice := e.join("alice", url.Values{"input": {"true"}, "seat": {"writer"}, "seatClaim": {"IfFree"}, "attachmentID": {"a"}})
	done := stream(t.Context(), messages{alice.ws}, StreamConfig{AttachmentID: "a", Output: &out, Input: typed, Sizes: sizes})

	for size := (wire.Size{}); size != (wire.Size{Width: 120, Height: 50}); {
		size = *bob.control(wire.ControlSize).Size
	}
	if _, err := io.WriteString(keys, "hello"); err != nil {
		t.Fatal(err)
	}
	if got := bob.output(5); got != "hello" {
		t.Fatalf("bob received %q, want hello", got)
	}
	e.rt.push(&runtimev1.AttachSessionResponse{Frame: &runtimev1.AttachSessionResponse_Exit{Exit: &runtimev1.SessionEnded{
		Exit: &runtimev1.SessionExit{ExitCode: 3}, EndReason: runtimev1.SessionEndReason_SESSION_END_REASON_COMMAND_EXITED,
	}}})
	if got := <-done; got.err != nil || got.end != (StreamEnd{ExitCode: 3}) {
		t.Fatalf("stream = %+v, want exit code 3", got)
	}
	if out.String() != "hello" {
		t.Errorf("output = %q, want hello", out.String())
	}
}

// TestStreamDetachLeavesTheSession holds that the two ways to leave are no error, that
// a broken connection is one, and that none ends the session.
func TestStreamDetachLeavesTheSession(t *testing.T) {
	for _, tc := range []struct {
		name  string
		input io.Reader
		leave func(cancel func(), c *client)
		end   StreamEnd
		err   error
	}{
		{"detach key", iotest.ErrReader(ErrDetach), func(func(), *client) {}, StreamEnd{Detached: true}, nil},
		{"cancelled", nil, func(cancel func(), _ *client) { cancel() }, StreamEnd{Detached: true}, nil},
		{"connection lost", nil, func(_ func(), c *client) { _ = c.raw.Close() }, StreamEnd{}, ErrStreamLost},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := newEnv(t)
			e.open()
			c := e.join("alice", nil)
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			done := stream(ctx, messages{c.ws}, StreamConfig{Output: io.Discard, Input: tc.input})
			tc.leave(cancel, c)
			if got := <-done; !errors.Is(got.err, tc.err) || got.end != tc.end {
				t.Errorf("stream = %+v, want %+v and %v", got, tc.end, tc.err)
			}
			if resp := e.do(http.MethodGet, shellPath, "alice", "", nil, nil); resp.StatusCode != http.StatusOK {
				t.Errorf("the session is gone: %d", resp.StatusCode)
			}
		})
	}
}

// TestStreamSaysWhatTheOutputDoesNot holds that a client without the seat learns who
// has it, and that refused input is told of once and not for each key.
func TestStreamSaysWhatTheOutputDoesNot(t *testing.T) {
	e := newEnv(t)
	e.open()
	e.attach("alice", url.Values{"input": {"true"}, "seat": {"writer"}, "seatClaim": {"Take"}, "attachmentID": {"a"}})
	bob := e.join("bob", url.Values{"input": {"true"}, "attachmentID": {"b"}})
	typed, keys := io.Pipe()
	defer func() { _ = keys.Close() }()
	notices := make(chan string, 8)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	done := stream(ctx, messages{bob.ws}, StreamConfig{
		AttachmentID: "b", Output: io.Discard, Input: typed, Notice: func(s string) { notices <- s },
	})
	for range 2 {
		if _, err := io.WriteString(keys, "x"); err != nil {
			t.Fatal(err)
		}
	}
	if got := <-notices; !strings.Contains(got, wire.ReasonSeatHeld) {
		t.Errorf("notice = %q, want SeatHeld", got)
	}
	e.rt.push(&runtimev1.AttachSessionResponse{Frame: &runtimev1.AttachSessionResponse_Gap{Gap: &runtimev1.SessionGap{From: 0, To: 7}}})
	if got := <-notices; !strings.Contains(got, "7 bytes") {
		t.Errorf("notice = %q, want the gap alone after the first refusal", got)
	}
	cancel()
	if got := <-done; got.err != nil || !got.end.Detached {
		t.Errorf("stream = %+v, want detached", got)
	}
}
