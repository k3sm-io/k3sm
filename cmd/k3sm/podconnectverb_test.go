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

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"slices"
	"strings"
	"sync"
	"testing"
	"testing/iotest"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	connectv1alpha1 "k3sm.io/apis/connect/v1alpha1"
	"k3sm.io/apis/connect/wire"

	"k3sm.io/k3sm/pkg/connect"
)

// fakeSessions records what the verb asks of the API.
type fakeSessions struct {
	calls  []string
	opened *connectv1alpha1.PodSession
	attach *connectv1alpha1.PodSessionAttachOptions
	conn   *fakeMessages
	items  []connectv1alpha1.PodSession
	err    error
}

func (f *fakeSessions) Open(_ context.Context, namespace string, s *connectv1alpha1.PodSession) (*connectv1alpha1.PodSession, error) {
	f.calls, f.opened = append(f.calls, "open "+namespace), s
	out := s.DeepCopy()
	if out.Name == "" {
		out.Name = s.Spec.PodName + "." + s.Spec.Container + ".s-random"
	}
	return out, f.err
}

func (f *fakeSessions) List(_ context.Context, namespace string) (*connectv1alpha1.PodSessionList, error) {
	f.calls = append(f.calls, "list "+namespace)
	return &connectv1alpha1.PodSessionList{Items: f.items}, f.err
}

func (f *fakeSessions) End(_ context.Context, namespace, name string) error {
	f.calls = append(f.calls, "end "+namespace+" "+name)
	return f.err
}

func (f *fakeSessions) Attach(_ context.Context, namespace, name string, o *connectv1alpha1.PodSessionAttachOptions) (connect.MessageConn, error) {
	f.calls, f.attach = append(f.calls, "attach "+namespace+" "+name), o
	return f.conn, f.err
}

// fakeMessages is a stream that gives its messages and then waits to be closed.
type fakeMessages struct {
	messages [][]byte
	once     sync.Once
	closed   chan struct{}
}

func (f *fakeMessages) ReadMessage() (int, []byte, error) {
	if len(f.messages) > 0 {
		msg := f.messages[0]
		f.messages = f.messages[1:]
		return 2, msg, nil
	}
	<-f.closed
	return 0, nil, io.ErrClosedPipe
}

func (f *fakeMessages) WriteMessage(int, []byte) error { return nil }

func (f *fakeMessages) Close() error {
	f.once.Do(func() { close(f.closed) })
	return nil
}

// TestConnectVerb holds what each command line asks of the API, and how it exits.
func TestConnectVerb(t *testing.T) {
	now := time.Unix(1700000000, 0)
	pod := func(annotation string, containers ...string) *corev1.Pod {
		p := &corev1.Pod{ObjectMeta: metav1.ObjectMeta{Annotations: map[string]string{"kubectl.kubernetes.io/default-container": annotation}}}
		for _, c := range containers {
			p.Spec.Containers = append(p.Spec.Containers, corev1.Container{Name: c})
		}
		return p
	}
	shell := connectv1alpha1.PodSession{ObjectMeta: metav1.ObjectMeta{
		Name: "web.main.shell", Namespace: "dev", CreationTimestamp: metav1.NewTime(now.Add(-time.Minute * 5)),
	}}
	shell.Spec.Kind, shell.Spec.PodName = wire.KindTerminal, "web"
	shell.Status.NodeName, shell.Status.Phase, shell.Status.Attachments = "mac-1", connectv1alpha1.PodSessionRunning, 2

	for _, tc := range []struct {
		name   string
		args   string
		pod    *corev1.Pod
		err    error
		code   int
		calls  string
		stdout string // a part of it
		stderr string // a part of it
	}{
		{"no command", "", nil, nil, 2, "", "", "Usage:"},
		{"help", "--help", nil, nil, 0, "", "Usage:", ""},
		{"help of a command", "open -h", nil, nil, 0, "", "Usage:", ""},
		{"unknown command", "start", nil, nil, 2, "", "", `unknown command "start"`},
		{"open", "open web --kind terminal -n dev -c side --name shell -- zsh -l --kind x", nil, nil, 0, "open dev", "web.side.shell\n", ""},
		{"open in the only container", "open --kind terminal web -- zsh", pod("", "main"), nil, 0, "open default", "web.main.s-random\n", ""},
		{"open in the first container", "open --kind terminal web -- zsh", pod("gone", "main", "side"), nil, 0, "open default", "web.main.s-random\n", `"main"`},
		{"open in the default container", "open --kind terminal web -- zsh", pod("side", "main", "side"), nil, 0, "open default", "web.side.s-random\n", `"side"`},
		{"open without a kind", "open web -- zsh", nil, nil, 2, "", "", "--kind is required"},
		{"open of an unknown kind", "open web --kind tunnel -- zsh", nil, nil, 2, "", "", `no kind "tunnel"`},
		{"open without a command", "open web --kind terminal", nil, nil, 2, "", "", "needs a command"},
		{"open without a pod", "open --kind terminal -- zsh", nil, nil, 2, "", "", "takes 1 arguments"},
		{"open with a bad name", "open web --kind terminal -c main --name A.b -- zsh", nil, nil, 1, "", "", "A.b"},
		{"open refused", "open web --kind terminal -c main -- zsh", nil, connect.ErrNotServed, 1, "open default", "", "does not serve"},
		{"list", "list -n dev", nil, nil, 0, "list dev", "web.main.shell   terminal   web   mac-1   Running   2          5m", ""},
		{"list everywhere", "ls -A", nil, nil, 0, "list ", "dev         web.main.shell", ""},
		{"list with an argument", "list x", nil, nil, 2, "", "", "takes 0 arguments"},
		{"end", "end web.main.shell -n dev", nil, nil, 0, "end dev web.main.shell", "ended web.main.shell\n", ""},
		{"end refused", "end web.main.shell", nil, errors.New("no right"), 1, "end default web.main.shell", "", "k3sm connect end: no right"},
		{"unknown flag", "end --force web.main.shell", nil, nil, 2, "", "", "force"},
		{"attach refused", "attach web.main.shell", nil, errors.New("no right"), 1, "attach default web.main.shell", "", "no right"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := &fakeSessions{err: tc.err, items: []connectv1alpha1.PodSession{shell}}
			var stdout, stderr bytes.Buffer
			code := runConnectWith(t.Context(), strings.Fields(tc.args), connectEnv{
				clients: func(string) (sessionClient, podGetter, error) {
					return f, func(context.Context, string, string) (*corev1.Pod, error) {
						if tc.pod == nil {
							return nil, errors.New("the pod was read")
						}
						return tc.pod, nil
					}, nil
				},
				now: func() time.Time { return now }, stdout: &stdout, stderr: &stderr,
			})
			if got := strings.Join(f.calls, "; "); code != tc.code || got != tc.calls {
				t.Errorf("exit %d after %q, want %d after %q\n%s", code, got, tc.code, tc.calls, stderr.String())
			}
			if !strings.Contains(stdout.String(), tc.stdout) || (tc.stdout == "" && stdout.Len() > 0) {
				t.Errorf("stdout = %q, want %q", stdout.String(), tc.stdout)
			}
			if !strings.Contains(stderr.String(), tc.stderr) || (tc.stderr == "" && stderr.Len() > 0) {
				t.Errorf("stderr = %q, want %q", stderr.String(), tc.stderr)
			}
			if tc.name == "open" {
				if got, want := f.opened.Spec.Terminal.Command, []string{"zsh", "-l", "--kind", "x"}; !slices.Equal(got, want) {
					t.Errorf("command = %q, want %q", got, want)
				}
			}
		})
	}
}

// TestConnectAttach holds what the flags of attach claim, and that the session's exit
// code is the command's.
func TestConnectAttach(t *testing.T) {
	frame := func(ch wire.Channel, v any) []byte {
		b, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		return wire.Frame(ch, b)
	}
	hello := frame(wire.ChannelControl, wire.Control{Type: wire.ControlAttached, Kind: wire.KindTerminal})
	failed := frame(wire.ChannelStatus, metav1.Status{
		Status: metav1.StatusFailure, Reason: "NonZeroExitCode",
		Details: &metav1.StatusDetails{Causes: []metav1.StatusCause{{Type: "ExitCode", Message: "3"}}},
	})
	over := [][]byte{hello, wire.Frame(wire.ChannelOutput, []byte("bye")), failed}
	for _, tc := range []struct {
		name     string
		args     string
		messages [][]byte
		input    bool
		seat     string
		claim    connectv1alpha1.SeatClaim
		code     int
		stdout   string
	}{
		{"watch", "attach s", over, false, "", "", 3, "bye"},
		{"type", "attach s --input --label studio", over, true, wire.SeatWriter, connectv1alpha1.SeatClaimIfFree, 3, "bye"},
		{"take", "attach s --take writer", over, true, wire.SeatWriter, connectv1alpha1.SeatClaimTake, 3, "bye"},
		{"detach", "attach s --input", [][]byte{hello}, true, wire.SeatWriter, connectv1alpha1.SeatClaimIfFree, 0, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := &fakeSessions{conn: &fakeMessages{messages: tc.messages, closed: make(chan struct{})}}
			var stdout, stderr bytes.Buffer
			typing, restored := false, false
			code := runConnectWith(t.Context(), strings.Fields(tc.args), connectEnv{
				clients: func(string) (sessionClient, podGetter, error) { return f, nil, nil },
				terminal: func(context.Context) (io.Reader, <-chan wire.Size, func(), error) {
					typing = true
					in := io.Reader(strings.NewReader(""))
					if tc.name == "detach" {
						in = iotest.ErrReader(connect.ErrDetach)
					}
					return in, nil, func() { restored = true }, nil
				},
				now: time.Now, stdout: &stdout, stderr: &stderr,
			})
			if code != tc.code || stdout.String() != tc.stdout {
				t.Errorf("exit %d with %q, want %d with %q\n%s", code, stdout.String(), tc.code, tc.stdout, stderr.String())
			}
			o := f.attach
			if o.Input != tc.input || o.Seat != tc.seat || o.SeatClaim != tc.claim || o.AttachmentID == "" {
				t.Errorf("attached with %+v", o)
			}
			if typing != tc.input || restored != tc.input {
				t.Errorf("terminal taken = %v and given back = %v, want %v", typing, restored, tc.input)
			}
		})
	}
}

// TestKeyReader holds that what is typed before the detach key is sent and what is
// typed after it is not.
func TestKeyReader(t *testing.T) {
	for in, want := range map[string]string{"ab": "ab", "a\x1db": "a", "\x1d": "", "\x03\x1b[A": "\x03\x1b[A"} {
		got, err := io.ReadAll(keyReader{strings.NewReader(in)})
		if string(got) != want {
			t.Errorf("typed %q gave %q, want %q", in, got, want)
		}
		if detach := strings.Contains(in, "\x1d"); errors.Is(err, connect.ErrDetach) != detach {
			t.Errorf("typed %q ended with %v, want detach %v", in, err, detach)
		}
	}
}
