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
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/net/websocket"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/status"
	"google.golang.org/grpc/test/bufconn"
	"google.golang.org/protobuf/types/known/timestamppb"
	authzv1 "k8s.io/api/authorization/v1"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/apiserver/pkg/authentication/authenticator"
	"k8s.io/apiserver/pkg/authentication/user"
	testclock "k8s.io/utils/clock/testing"

	"k3sm.io/apis/connect/wire"
	runtimev1 "k3sm.io/apis/runtime/v1"
)

// guard bounds a wait on a connection, so that a broken test fails instead of
// hanging. Nothing is timed with it.
const guard = 20 * time.Second

// fakeRuntime is the runtime of one node. Its sessions echo their input to every
// attached client, and the writer seat decides whose input that is.
type fakeRuntime struct {
	runtimev1.UnimplementedRuntimeServer

	mu       sync.Mutex // guards all below
	fail     error      // answers every call when set
	failEnd  error      // answers EndSession when set
	sessions []*fakeSession
	opened   []*runtimev1.OpenSessionRequest
	starts   []*runtimev1.AttachSessionStart
}

type fakeSession struct {
	req     *runtimev1.OpenSessionRequest
	uid     string
	output  []byte
	clients []*fakeClient
	holder  *fakeClient
}

type fakeClient struct {
	info *runtimev1.SessionAttachment
	out  chan *runtimev1.AttachSessionResponse
}

func (f *fakeRuntime) setFail(err error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.fail = err
}

func (f *fakeRuntime) requests() (opened []*runtimev1.OpenSessionRequest, starts []*runtimev1.AttachSessionStart) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.opened), slices.Clone(f.starts)
}

func (s *fakeSession) statusLocked() *runtimev1.SessionStatus {
	seat := &runtimev1.SessionSeat{Name: wire.SeatWriter}
	if s.holder != nil {
		seat.Holder = s.holder.info
	}
	return &runtimev1.SessionStatus{
		Name: s.req.GetName(), Uid: s.uid, PodId: s.req.GetPodId(), Container: s.req.GetContainer(),
		CreatedAt: timestamppb.New(time.Unix(1700000000, 0)), OpenedBy: s.req.GetOpenedBy(),
		ReplayBytes: wire.DefaultReplayBytes, PresenceRequired: s.req.GetPresenceRequired(),
		Phase:       runtimev1.SessionPhase_SESSION_PHASE_RUNNING,
		Attachments: uint32(len(s.clients)), Seats: []*runtimev1.SessionSeat{seat},
		Kind: wire.KindTerminal,
		Detail: &runtimev1.SessionStatus_Terminal{Terminal: &runtimev1.TerminalDetail{
			Options: s.req.GetTerminal(), Size: &runtimev1.TerminalSize{Width: 80, Height: 24},
		}},
	}
}

func (s *fakeSession) broadcastLocked(m *runtimev1.AttachSessionResponse) {
	for _, c := range s.clients {
		c.out <- m
	}
}

func (s *fakeSession) seatLocked(holder *fakeClient) {
	s.holder = holder
	seat := &runtimev1.SessionSeat{Name: wire.SeatWriter}
	if holder != nil {
		seat.Holder = holder.info
	}
	s.broadcastLocked(&runtimev1.AttachSessionResponse{Frame: &runtimev1.AttachSessionResponse_Seat{Seat: seat}})
}

func (s *fakeSession) attachmentsLocked() {
	m := &runtimev1.SessionAttachments{}
	for _, c := range s.clients {
		m.Attachments = append(m.Attachments, c.info)
	}
	s.broadcastLocked(&runtimev1.AttachSessionResponse{Frame: &runtimev1.AttachSessionResponse_Attachments{Attachments: m}})
}

func (f *fakeRuntime) findLocked(podID, container, name string) *fakeSession {
	for _, s := range f.sessions {
		if s.req.GetPodId() == podID && s.req.GetContainer() == container && s.req.GetName() == name {
			return s
		}
	}
	return nil
}

func (f *fakeRuntime) OpenSession(_ context.Context, req *runtimev1.OpenSessionRequest) (*runtimev1.OpenSessionResponse, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.opened = append(f.opened, req)
	if f.fail != nil {
		return nil, f.fail
	}
	if f.findLocked(req.GetPodId(), req.GetContainer(), req.GetName()) != nil {
		return nil, status.Error(codes.AlreadyExists, "exists")
	}
	s := &fakeSession{req: req, uid: "uid-" + req.GetName()}
	f.sessions = append(f.sessions, s)
	return &runtimev1.OpenSessionResponse{Status: s.statusLocked()}, nil
}

func (f *fakeRuntime) EndSession(_ context.Context, req *runtimev1.EndSessionRequest) (*runtimev1.EndSessionResponse, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.fail != nil {
		return nil, f.fail
	}
	if f.failEnd != nil {
		return nil, f.failEnd
	}
	s := f.findLocked(req.GetPodId(), req.GetContainer(), req.GetName())
	if s == nil {
		return nil, status.Error(codes.NotFound, "none")
	}
	f.sessions = slices.DeleteFunc(f.sessions, func(o *fakeSession) bool { return o == s })
	return &runtimev1.EndSessionResponse{Status: s.statusLocked()}, nil
}

func (f *fakeRuntime) ListSessions(_ context.Context, req *runtimev1.ListSessionsRequest) (*runtimev1.ListSessionsResponse, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.fail != nil {
		return nil, f.fail
	}
	resp := &runtimev1.ListSessionsResponse{}
	for _, s := range f.sessions {
		if (req.GetPodId() == "" || req.GetPodId() == s.req.GetPodId()) && (req.GetContainer() == "" || req.GetContainer() == s.req.GetContainer()) {
			resp.Sessions = append(resp.Sessions, s.statusLocked())
		}
	}
	return resp, nil
}

func (f *fakeRuntime) AttachSession(stream grpc.BidiStreamingServer[runtimev1.AttachSessionRequest, runtimev1.AttachSessionResponse]) error {
	first, err := stream.Recv()
	if err != nil {
		return err
	}
	start := first.GetStart()
	s, c, err := f.join(start)
	if err != nil {
		return err
	}
	gone := make(chan struct{})
	go func() {
		defer close(gone)
		for {
			req, err := stream.Recv()
			if err != nil {
				return
			}
			f.take(s, c, start.GetAllowInput(), req)
		}
	}()
	for {
		select {
		case <-gone:
			f.leave(s, c)
			return nil
		case m := <-c.out:
			if err := stream.Send(m); err != nil {
				f.leave(s, c)
				return err
			}
			if m.GetExit() != nil {
				return nil
			}
		}
	}
}

func (f *fakeRuntime) join(start *runtimev1.AttachSessionStart) (*fakeSession, *fakeClient, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.starts = append(f.starts, start)
	if f.fail != nil {
		return nil, nil, f.fail
	}
	s := f.findLocked(start.GetPodId(), start.GetContainer(), start.GetName())
	if s == nil {
		return nil, nil, status.Error(codes.NotFound, "none")
	}
	c := &fakeClient{
		info: &runtimev1.SessionAttachment{AttachmentId: start.GetAttachmentId(), Subject: start.GetSubject(), Label: start.GetLabel()},
		out:  make(chan *runtimev1.AttachSessionResponse, 256),
	}
	from := start.GetResumeOffset()
	c.out <- &runtimev1.AttachSessionResponse{Frame: &runtimev1.AttachSessionResponse_Attached{Attached: &runtimev1.SessionAttached{
		Status: s.statusLocked(), Offset: from,
	}}}
	if kept := s.output[from:]; len(kept) > 0 {
		c.out <- dataFrame(from, kept)
	}
	s.clients = append(s.clients, c)
	s.attachmentsLocked()
	claim := start.GetSeatClaim().GetMode()
	if claim == runtimev1.SessionSeatClaimMode_SESSION_SEAT_CLAIM_MODE_TAKE ||
		(claim == runtimev1.SessionSeatClaimMode_SESSION_SEAT_CLAIM_MODE_IF_FREE && s.holder == nil) {
		s.seatLocked(c)
	}
	return s, c, nil
}

func (f *fakeRuntime) leave(s *fakeSession, c *fakeClient) {
	f.mu.Lock()
	defer f.mu.Unlock()
	s.clients = slices.DeleteFunc(s.clients, func(o *fakeClient) bool { return o == c })
	if s.holder == c {
		s.holder = nil
	}
}

func dataFrame(offset uint64, data []byte) *runtimev1.AttachSessionResponse {
	return &runtimev1.AttachSessionResponse{Frame: &runtimev1.AttachSessionResponse_Data{Data: &runtimev1.SessionOutput{
		Offset: offset, Data: slices.Clone(data),
	}}}
}

func (f *fakeRuntime) take(s *fakeSession, c *fakeClient, allowInput bool, req *runtimev1.AttachSessionRequest) {
	f.mu.Lock()
	defer f.mu.Unlock()
	refused := func(m *runtimev1.SessionRefused) {
		c.out <- &runtimev1.AttachSessionResponse{Frame: &runtimev1.AttachSessionResponse_Refused{Refused: m}}
	}
	switch m := req.GetFrame().(type) {
	case *runtimev1.AttachSessionRequest_Data:
		switch {
		case !allowInput:
			refused(&runtimev1.SessionRefused{Sequence: m.Data.GetSequence(), Reason: runtimev1.SessionRefusal_SESSION_REFUSAL_NOT_PERMITTED})
		case s.holder != c:
			refused(&runtimev1.SessionRefused{Sequence: m.Data.GetSequence(), Reason: runtimev1.SessionRefusal_SESSION_REFUSAL_SEAT_HELD})
		default:
			offset := uint64(len(s.output))
			s.output = append(s.output, m.Data.GetData()...)
			s.broadcastLocked(dataFrame(offset, m.Data.GetData()))
			c.out <- &runtimev1.AttachSessionResponse{Frame: &runtimev1.AttachSessionResponse_Ack{Ack: &runtimev1.SessionAck{Sequence: m.Data.GetSequence()}}}
		}
	case *runtimev1.AttachSessionRequest_TakeSeat:
		s.seatLocked(c)
	case *runtimev1.AttachSessionRequest_ReleaseSeat:
		if s.holder == c {
			s.seatLocked(nil)
		}
	case *runtimev1.AttachSessionRequest_CloseInput:
		refused(&runtimev1.SessionRefused{Reason: runtimev1.SessionRefusal_SESSION_REFUSAL_UNSUPPORTED})
	}
	if size := req.GetTerminal().GetResize(); size != nil && s.holder == c {
		s.broadcastLocked(&runtimev1.AttachSessionResponse{KindFrame: &runtimev1.AttachSessionResponse_Terminal{Terminal: &runtimev1.TerminalFrame{
			Frame: &runtimev1.TerminalFrame_Resized{Resized: size},
		}}})
	}
}

// push sends every client of the only session a frame.
func (f *fakeRuntime) push(m *runtimev1.AttachSessionResponse) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.sessions[0].broadcastLocked(m)
}

// fakeNodes is the runtimes by node name. A node without one is unreachable.
type fakeNodes map[string]SessionRuntime

func (n fakeNodes) Runtime(_ context.Context, node string) (SessionRuntime, error) {
	if rt := n[node]; rt != nil {
		return rt, nil
	}
	return nil, errors.New("no route")
}

// serveRuntime serves f over an in-memory gRPC connection and returns its client.
func serveRuntime(t *testing.T, f runtimev1.RuntimeServer) SessionRuntime {
	t.Helper()
	lis := bufconn.Listen(1 << 20)
	srv := grpc.NewServer()
	runtimev1.RegisterRuntimeServer(srv, f)
	served := make(chan struct{})
	go func() {
		defer close(served)
		_ = srv.Serve(lis)
	}()
	conn, err := grpc.NewClient("passthrough:///runtime",
		grpc.WithTransportCredentials(insecure.NewCredentials()),
		grpc.WithContextDialer(func(ctx context.Context, _ string) (net.Conn, error) { return lis.DialContext(ctx) }))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = conn.Close()
		srv.Stop()
		<-served
	})
	return runtimev1.NewRuntimeClient(conn)
}

type fakePods []corev1.Pod

func (p fakePods) Get(_ context.Context, namespace, name string) (*corev1.Pod, error) {
	for i := range p {
		if p[i].Namespace == namespace && p[i].Name == name {
			return p[i].DeepCopy(), nil
		}
	}
	return nil, apierrors.NewNotFound(corev1.Resource("pods"), name)
}

func (p fakePods) List(_ context.Context, namespace string) ([]corev1.Pod, error) {
	var out []corev1.Pod
	for _, pod := range p {
		if namespace == "" || pod.Namespace == namespace {
			out = append(out, pod)
		}
	}
	return out, nil
}

func fakePod(namespace, name, node string) corev1.Pod {
	return corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Namespace: namespace, Name: name, UID: types.UID("pod-" + name)},
		Spec:       corev1.PodSpec{NodeName: node, Containers: []corev1.Container{{Name: "main"}}},
	}
}

// fakeAuthorizer allows all but what is denied, by user and rightKey.
type fakeAuthorizer struct {
	mu     sync.Mutex
	denied map[string]bool
	asked  []authzv1.ResourceAttributes
	broken error
}

func rightKey(a authzv1.ResourceAttributes) string {
	k := a.Verb + " " + a.Resource
	if a.Subresource != "" {
		k += "/" + a.Subresource
	}
	return k
}

func (f *fakeAuthorizer) deny(username, key string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.denied == nil {
		f.denied = map[string]bool{}
	}
	f.denied[username+" "+key] = true
}

func (f *fakeAuthorizer) Authorize(_ context.Context, u user.Info, a authzv1.ResourceAttributes) (bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.asked = append(f.asked, a)
	return !f.denied[u.GetName()+" "+rightKey(a)], f.broken
}

// reviews is how many rights were asked about.
func (f *fakeAuthorizer) reviews() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.asked)
}

// env is a Server on an in-memory listener with one node, n1, that runs the pod web.
type env struct {
	t     *testing.T
	rt    *fakeRuntime
	authz *fakeAuthorizer
	clock *testclock.FakeClock

	server *Server       // nil with a real kube-apiserver
	logs   *lockedBuffer // what the Server logs, debugging included

	lis    *bufconn.Listener
	client *http.Client // dials lis, whatever the URL's host

	// live, when it is set, attaches through a real kube-apiserver, which client
	// then calls too. lis is nil.
	live func(username string, query url.Values) MessageConn
	// uidPrefix and the username are the UID that the Server knows a user by.
	uidPrefix string
}

// lockedBuffer is a buffer that one goroutine writes and another reads.
type lockedBuffer struct {
	mu  sync.Mutex // guards buf
	buf bytes.Buffer
}

func (b *lockedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *lockedBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

// uid is the UID that the Server knows username by.
func (e *env) uid(username string) string {
	if e.uidPrefix == "" {
		return ""
	}
	return e.uidPrefix + username
}

// host is the name the clients call the Server by. Nothing resolves it.
const host = "connect.test"

func newEnv(t *testing.T) *env {
	t.Helper()
	rt := &fakeRuntime{}
	return newEnvWith(t, rt, fakePods{fakePod("default", "web", "n1")}, fakeNodes{"n1": serveRuntime(t, rt)})
}

func newEnvWith(t *testing.T, rt *fakeRuntime, pods fakePods, nodes Nodes) *env {
	t.Helper()
	e := &env{t: t, rt: rt, authz: &fakeAuthorizer{}, clock: testclock.NewFakeClock(time.Unix(1700000000, 0)), uidPrefix: "uid-of-", logs: &lockedBuffer{}}
	s, err := NewServer(Config{
		Authenticator: authenticator.RequestFunc(func(r *http.Request) (*authenticator.Response, bool, error) {
			name := r.Header.Get("X-Test-User")
			return &authenticator.Response{User: &user.DefaultInfo{Name: name, UID: e.uid(name)}}, name != "", nil
		}),
		Authorizer: e.authz,
		Pods:       pods,
		Nodes:      nodes,
		Clock:      e.clock,
		Log:        slog.New(slog.NewTextHandler(e.logs, &slog.HandlerOptions{Level: slog.LevelDebug})),
	})
	if err != nil {
		t.Fatal(err)
	}
	e.server = s
	// The base context ends open attachments, so that Close does not wait on them.
	ctx, cancel := context.WithCancel(context.Background())
	srv := &http.Server{Handler: s, BaseContext: func(net.Listener) context.Context { return ctx }}
	e.lis = bufconn.Listen(1 << 20)
	served := make(chan struct{})
	go func() {
		defer close(served)
		_ = srv.Serve(e.lis)
	}()
	t.Cleanup(func() {
		cancel()
		_ = srv.Close()
		<-served
	})
	// One connection per request: between two on one connection, net/http sets a read
	// deadline in the past and clears it, and bufconn can apply the first one late.
	e.client = &http.Client{Transport: &http.Transport{
		DisableKeepAlives: true,
		DialContext:       func(ctx context.Context, _, _ string) (net.Conn, error) { return e.lis.DialContext(ctx) },
	}}
	return e
}

const (
	apiRoot      = "/apis/connect.k3sm.io/v1alpha1"
	sessionsPath = apiRoot + "/namespaces/default/podsessions"
	shellPath    = sessionsPath + "/web.main.shell"
	shellBody    = `{"apiVersion":"connect.k3sm.io/v1alpha1","kind":"PodSession","metadata":{"name":"web.main.shell"},` +
		`"spec":{"kind":"terminal","podName":"web","container":"main","terminal":{"command":["zsh"]}}}`
)

var upgradeHeader = http.Header{
	"Connection": {"Upgrade"}, "Upgrade": {"websocket"}, "Sec-Websocket-Version": {"13"},
	"Sec-Websocket-Key": {"AAAAAAAAAAAAAAAAAAAAAA=="}, "Sec-Websocket-Protocol": {wire.Subprotocol},
}

// do sends one request and decodes the answer into out, when it is not nil.
func (e *env) do(method, path, username, body string, header http.Header, out any) *http.Response {
	e.t.Helper()
	ctx, cancel := context.WithTimeout(e.t.Context(), guard)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, method, "http://"+host+path, strings.NewReader(body))
	if err != nil {
		e.t.Fatal(err)
	}
	for k, v := range header {
		req.Header[k] = v
	}
	if username != "" {
		req.Header.Set("X-Test-User", username)
	}
	resp, err := e.client.Do(req)
	if err != nil {
		e.t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	if out != nil {
		if err := json.NewDecoder(resp.Body).Decode(out); err != nil {
			e.t.Fatalf("%s %s: %d, and the body is not JSON: %v", method, path, resp.StatusCode, err)
		}
	}
	return resp
}

// refused sends a request that must be answered with a Status of that code and
// reason.
func (e *env) refused(method, path, username, body string, header http.Header, code int, reason metav1.StatusReason) metav1.Status {
	e.t.Helper()
	var st metav1.Status
	resp := e.do(method, path, username, body, header, &st)
	if resp.StatusCode != code || st.Code != int32(code) || st.Reason != reason || st.Kind != "Status" {
		e.t.Fatalf("%s %s = %d %+v, want %d %s", method, path, resp.StatusCode, st, code, reason)
	}
	return st
}

// open creates the session web.main.shell as alice.
func (e *env) open() {
	e.t.Helper()
	if resp := e.do(http.MethodPost, sessionsPath, "alice", shellBody, nil, nil); resp.StatusCode != http.StatusCreated {
		e.t.Fatalf("create = %d, want 201", resp.StatusCode)
	}
}

// client is one attached WebSocket client. It reads through a Receiver, as a real
// one does, so a message that only a client may send fails the test.
type client struct {
	t        *testing.T
	conn     MessageConn // the connection, message by message
	raw      net.Conn    // what conn runs over; nil with a real kube-apiserver
	ws       *websocket.Conn
	receiver *wire.Receiver
}

// attach attaches to web.main.shell and reads the first message.
func (e *env) attach(username string, query url.Values) *client {
	e.t.Helper()
	c := e.join(username, query)
	if ch, payload := c.next(); ch != wire.ChannelControl || c.parse(payload).Type != wire.ControlAttached {
		e.t.Fatalf("the first message is %d %q, want attached", ch, payload)
	}
	return c
}

// join attaches to web.main.shell and reads nothing.
func (e *env) join(username string, query url.Values) *client {
	e.t.Helper()
	receiver := wire.NewReceiver(wire.KindTerminal, wire.ToClient)
	if e.live != nil {
		return &client{t: e.t, conn: e.live(username, query), receiver: receiver}
	}
	cfg, err := websocket.NewConfig("ws://"+host+shellPath+"/attach?"+query.Encode(), "http://localhost")
	if err != nil {
		e.t.Fatal(err)
	}
	cfg.Protocol = []string{"other", wire.Subprotocol}
	cfg.Header.Set("X-Test-User", username)
	raw, err := e.lis.DialContext(e.t.Context())
	if err != nil {
		e.t.Fatal(err)
	}
	e.t.Cleanup(func() { _ = raw.Close() })
	_ = raw.SetDeadline(time.Now().Add(guard))
	ws, err := websocket.NewClient(cfg, raw)
	if err != nil {
		e.t.Fatalf("attach as %s: %v", username, err)
	}
	if got := ws.Config().Protocol; !slices.Equal(got, []string{wire.Subprotocol}) {
		e.t.Fatalf("subprotocol = %q", got)
	}
	return &client{t: e.t, conn: messages{ws}, raw: raw, ws: ws, receiver: receiver}
}

func (c *client) parse(payload []byte) wire.Control {
	c.t.Helper()
	ctl, err := wire.ParseControl(payload)
	if err != nil {
		c.t.Fatal(err)
	}
	return ctl
}

func (c *client) next() (wire.Channel, []byte) {
	c.t.Helper()
	_, msg, err := c.conn.ReadMessage()
	if err != nil {
		c.t.Fatalf("read from the server: %v", err)
	}
	ch, payload, known, err := c.receiver.Receive(msg)
	if err != nil || !known {
		c.t.Fatalf("the server sent %q: known %v, %v", msg, known, err)
	}
	return ch, payload
}

// control reads on to the next control message of that type.
func (c *client) control(typ wire.ControlType) wire.Control {
	c.t.Helper()
	for {
		ch, payload := c.next()
		if ch == wire.ChannelStatus {
			c.t.Fatalf("the stream ended before %s: %s", typ, payload)
		}
		if ch == wire.ChannelControl {
			if ctl := c.parse(payload); ctl.Type == typ {
				return ctl
			}
		}
	}
}

// output reads on until n bytes of output have come, and returns them.
func (c *client) output(n int) string {
	c.t.Helper()
	var out []byte
	for len(out) < n {
		ch, payload := c.next()
		switch ch {
		case wire.ChannelOutput:
			out = append(out, payload...)
		case wire.ChannelStatus:
			c.t.Fatalf("the stream ended after %q: %s", out, payload)
		}
	}
	return string(out)
}

// end reads on to the status that ends the stream, and checks that the server then
// closes it.
func (c *client) end() metav1.Status {
	c.t.Helper()
	for {
		ch, payload := c.next()
		if ch != wire.ChannelStatus {
			continue
		}
		var st metav1.Status
		if err := json.Unmarshal(payload, &st); err != nil {
			c.t.Fatal(err)
		}
		var msg []byte
		if err := websocket.Message.Receive(c.ws, &msg); !errors.Is(err, io.EOF) {
			c.t.Fatalf("after the status came %q, %v, want the end", msg, err)
		}
		_ = c.ws.Close()
		return st
	}
}

func (c *client) send(ch wire.Channel, payload []byte) {
	c.t.Helper()
	if err := c.conn.WriteMessage(binaryMessage, wire.Frame(ch, payload)); err != nil {
		c.t.Fatal(err)
	}
}

func (c *client) input(sequence uint64, data string) {
	c.t.Helper()
	b, err := wire.InputFrame{Sequence: sequence, Data: []byte(data)}.MarshalBinary()
	if err != nil {
		c.t.Fatal(err)
	}
	c.send(wire.ChannelInput, b)
}

func (c *client) sendControl(ctl wire.Control) {
	c.t.Helper()
	b, err := json.Marshal(ctl)
	if err != nil {
		c.t.Fatal(err)
	}
	c.send(wire.ChannelControl, b)
}

func (c *client) resize(width, height uint16) {
	c.t.Helper()
	b, err := json.Marshal(wire.Size{Width: width, Height: height})
	if err != nil {
		c.t.Fatal(err)
	}
	c.send(wire.ChannelResize, b)
}
