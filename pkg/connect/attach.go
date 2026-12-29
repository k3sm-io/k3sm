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
	"io"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/net/websocket"
	"google.golang.org/grpc"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/apimachinery/pkg/util/uuid"
	"k8s.io/apiserver/pkg/authentication/user"
	"k8s.io/utils/clock"

	connectv1alpha1 "k3sm.io/apis/connect/v1alpha1"
	runtimev1 "k3sm.io/apis/runtime/v1"
)

const (
	// recheckInterval is how often the rights of an open attachment are checked
	// again.
	recheckInterval = time.Minute
	// writeTimeout is how long a client may leave the connection full before it
	// counts as gone. The runtime tells a client that is only slow what it missed.
	writeTimeout = connectv1alpha1.PingInterval * connectv1alpha1.MaxMissedPings
	// closeTimeout is how long the end of a stream may take, for each of its last
	// write and the client's answer.
	closeTimeout = 5 * time.Second
	// wsControlPayload is the longest payload of a WebSocket control frame.
	wsControlPayload = 125
)

type sessionStream = grpc.BidiStreamingClient[runtimev1.AttachSessionRequest, runtimev1.AttachSessionResponse]

// attach joins the client to a session over a WebSocket. Everything that can be
// refused is refused before the upgrade, as an ordinary Status: the rights, the
// options and the runtime's own answer.
func (s *Server) attach(w http.ResponseWriter, r *http.Request, u user.Info) error {
	namespace, name := r.PathValue("namespace"), r.PathValue("name")
	if err := s.authorize(r.Context(), u, attachRight(namespace, name)); err != nil {
		return err
	}
	if err := checkUpgrade(w, r); err != nil {
		return err
	}
	opts, err := parseAttachOptions(r.URL.Query())
	if err != nil {
		return err
	}
	t, err := s.target(r.Context(), namespace, name)
	if err != nil {
		return err
	}
	st, err := s.find(r.Context(), t)
	if err != nil {
		return err
	}
	kind, ok := connectv1alpha1.LookupKind(st.GetKind())
	if !ok {
		return kindNotSupported("podsession %q is of kind %q", name, st.GetKind())
	}

	rights := append([]right{attachRight(namespace, name)}, targetRights(kind, namespace, t.pod.Name)...)
	if opts.Input {
		rights = append(rights, inputRight(namespace, name))
	}
	authorize := func(ctx context.Context) error { return s.authorize(ctx, u, rights...) }
	if err := authorize(r.Context()); err != nil {
		return err
	}
	if opts.Input && st.GetPresenceRequired() {
		return refuse(http.StatusForbidden, connectv1alpha1.ReasonPresenceRequired, "podsession %q takes input only from a person who is present, and this server cannot check that", name)
	}
	if opts.Seat != "" && !slices.ContainsFunc(kind.Seats, func(k connectv1alpha1.KindSeat) bool { return k.Name == opts.Seat }) {
		return invalid("seat: a session of kind %s has no seat %q", kind.Name, opts.Seat)
	}
	if opts.SessionUID != "" && string(opts.SessionUID) != st.GetUid() {
		return refuse(http.StatusGone, connectv1alpha1.ReasonSessionEnded, "podsession %q is another session now", name)
	}

	ctx, cancel := context.WithCancel(r.Context())
	defer cancel()
	stream, attached, err := s.openStream(ctx, cancel, t, startFrame(t, st, opts, u))
	if err != nil {
		return err
	}
	a := &attachment{
		server:    s,
		node:      t.pod.Spec.NodeName,
		name:      name,
		kind:      kind,
		input:     opts.Input,
		authorize: authorize,
		stream:    stream,
		receiver:  connectv1alpha1.NewReceiver(kind.Name, connectv1alpha1.ToServer),
	}
	websocket.Server{
		// The origin is not checked: kube-apiserver has authenticated the request,
		// and never by a cookie.
		Handshake: func(c *websocket.Config, _ *http.Request) error {
			c.Protocol = []string{connectv1alpha1.Subprotocol}
			return nil
		},
		Handler: func(ws *websocket.Conn) {
			a.ws = ws
			a.run(ctx, cancel, attached)
		},
	}.ServeHTTP(w, r)
	return nil
}

// checkUpgrade returns a status error unless r is a WebSocket handshake that offers
// the subprotocol, on a connection that can be upgraded.
func checkUpgrade(w http.ResponseWriter, r *http.Request) error {
	bad := func(format string, args ...any) error {
		return refuse(http.StatusBadRequest, metav1.StatusReasonBadRequest, "attach: "+format, args...)
	}
	if !strings.EqualFold(r.Header.Get("Upgrade"), "websocket") || !headerHas(r.Header, "Connection", "upgrade") {
		return bad("a WebSocket upgrade is required")
	}
	if r.Header.Get("Sec-Websocket-Version") != "13" || r.Header.Get("Sec-Websocket-Key") == "" {
		return bad("the WebSocket handshake is not of version 13, or has no key")
	}
	if !headerHas(r.Header, "Sec-Websocket-Protocol", connectv1alpha1.Subprotocol) {
		return bad("the client must offer the WebSocket subprotocol %s", connectv1alpha1.Subprotocol)
	}
	if _, ok := w.(http.Hijacker); !ok || r.ProtoMajor != 1 {
		return bad("the connection must be HTTP/1.1")
	}
	return nil
}

// headerHas reports whether a comma-separated header holds token.
func headerHas(h http.Header, name, token string) bool {
	return slices.ContainsFunc(strings.Split(strings.Join(h.Values(name), ","), ","), func(v string) bool {
		return strings.EqualFold(strings.TrimSpace(v), token)
	})
}

// parseAttachOptions reads the query of an attach. None of it names a user, and a
// parameter that is not an option is ignored.
func parseAttachOptions(q url.Values) (*connectv1alpha1.PodSessionAttachOptions, error) {
	o := &connectv1alpha1.PodSessionAttachOptions{
		AttachmentID: q.Get("attachmentID"),
		Label:        q.Get("label"),
		Seat:         q.Get("seat"),
		SeatClaim:    connectv1alpha1.SeatClaim(q.Get("seatClaim")),
		SessionUID:   types.UID(q.Get("sessionUID")),
	}
	if v := q.Get("input"); v != "" {
		input, err := strconv.ParseBool(v)
		if err != nil {
			return nil, invalid("input: %q is not a boolean", v)
		}
		o.Input = input
	}
	if v := q.Get("resumeOffset"); v != "" {
		n, err := strconv.ParseInt(v, 10, 64)
		if err != nil || n < 0 {
			return nil, invalid("resumeOffset: %q is not an offset", v)
		}
		if o.SessionUID == "" {
			return nil, invalid("resumeOffset: sessionUID is required with it")
		}
		o.ResumeOffset = &n
	}
	switch o.SeatClaim {
	case "":
	case connectv1alpha1.SeatClaimIfFree, connectv1alpha1.SeatClaimTake:
		if !o.Input || o.Seat == "" {
			return nil, invalid("seatClaim: input and seat are required with it")
		}
	default:
		return nil, invalid("seatClaim: %q is not a claim", o.SeatClaim)
	}
	if err := connectv1alpha1.CheckAttachment(o.AttachmentID, o.Label); err != nil {
		return nil, invalid("%v", err)
	}
	if o.AttachmentID == "" {
		o.AttachmentID = string(uuid.NewUUID())
	}
	return o, nil
}

// startFrame names the session and the client. It pins the instance whose kind the
// rights were checked for, and its subject is the authenticated user.
func startFrame(t *target, st *runtimev1.SessionStatus, o *connectv1alpha1.PodSessionAttachOptions, u user.Info) *runtimev1.AttachSessionStart {
	start := &runtimev1.AttachSessionStart{
		PodId:        string(t.pod.UID),
		Container:    t.container,
		Name:         t.session,
		Uid:          st.GetUid(),
		Subject:      subjectOf(u),
		AttachmentId: o.AttachmentID,
		AllowInput:   o.Input,
		Label:        o.Label,
	}
	if o.ResumeOffset != nil {
		n := uint64(*o.ResumeOffset)
		start.ResumeOffset = &n
	}
	switch o.SeatClaim {
	case connectv1alpha1.SeatClaimIfFree:
		start.SeatClaim = &runtimev1.SessionSeatClaim{Name: o.Seat, Mode: runtimev1.SessionSeatClaimMode_SESSION_SEAT_CLAIM_MODE_IF_FREE}
	case connectv1alpha1.SeatClaimTake:
		start.SeatClaim = &runtimev1.SessionSeatClaim{Name: o.Seat, Mode: runtimev1.SessionSeatClaimMode_SESSION_SEAT_CLAIM_MODE_TAKE}
	}
	return start
}

// openStream attaches to the runtime and returns its first answer. cancel ends
// ctx, which the stream lives in.
func (s *Server) openStream(ctx context.Context, cancel func(), t *target, start *runtimev1.AttachSessionStart) (sessionStream, *runtimev1.SessionAttached, error) {
	node := t.pod.Spec.NodeName
	timer := time.AfterFunc(nodeTimeout, cancel)
	defer timer.Stop()
	stream, err := t.runtime.AttachSession(ctx)
	if err != nil {
		return nil, nil, s.runtimeError(err, node, t.name)
	}
	// io.EOF from Send means that the runtime has refused; Recv says how.
	err = stream.Send(&runtimev1.AttachSessionRequest{Frame: &runtimev1.AttachSessionRequest_Start{Start: start}})
	if err != nil && !errors.Is(err, io.EOF) {
		return nil, nil, s.runtimeError(err, node, t.name)
	}
	first, err := stream.Recv()
	if errors.Is(err, io.EOF) || !timer.Stop() {
		return nil, nil, linkUnavailable(node)
	}
	if err != nil {
		return nil, nil, s.runtimeError(err, node, t.name)
	}
	attached := first.GetAttached()
	if attached == nil || attached.GetStatus().GetUid() != start.GetUid() {
		return nil, nil, refuse(http.StatusInternalServerError, metav1.StatusReasonInternalError, "the runtime of node %q did not attach to the session it was asked for", node)
	}
	return stream, attached, nil
}

// attachment is one client on one session, from the upgrade to the close.
type attachment struct {
	server    *Server
	node      string
	name      string // the session object's
	kind      *connectv1alpha1.ConnectionKind
	input     bool // the client holds the input right
	authorize func(context.Context) error
	stream    sessionStream
	receiver  *connectv1alpha1.Receiver // fromClient's alone
	ws        *websocket.Conn

	next  uint64      // offset of the next output byte; fromRuntime's alone
	heard atomic.Bool // the client sent something since the last ping

	mu      sync.Mutex  // orders the messages to the client; held while one is written
	closing atomic.Bool // only the last status may still be written
}

// errClosing reports a message that came after the stream's end was decided.
var errClosing = errors.New("connect: the stream is closing")

// run bridges the client and the runtime until either ends, a right is gone or ctx
// is done. When it returns, all that it started has ended.
func (a *attachment) run(ctx context.Context, cancel func(), attached *runtimev1.SessionAttached) {
	a.heard.Store(true)
	pings := a.server.cfg.Clock.NewTicker(connectv1alpha1.PingInterval)
	defer pings.Stop()
	rechecks := a.server.cfg.Clock.NewTicker(recheckInterval)
	defer rechecks.Stop()

	// Each part returns the status to end the stream with, or nil when the client
	// is gone and there is nobody to tell.
	parts := []func() *metav1.Status{
		func() *metav1.Status { return a.fromRuntime(attached) },
		func() *metav1.Status { return a.fromClient(ctx) },
		func() *metav1.Status { return a.ping(ctx, pings) },
		func() *metav1.Status { return a.recheck(ctx, rechecks) },
	}
	ends := make(chan *metav1.Status, len(parts))
	var wg sync.WaitGroup
	for _, part := range parts {
		wg.Go(func() { ends <- part() })
	}
	var end *metav1.Status
	select {
	case end = <-ends:
	case <-ctx.Done():
		end = statusOf(refuse(http.StatusServiceUnavailable, metav1.StatusReasonServiceUnavailable, "the connect server is stopping"))
	}
	cancel() // detaches: the runtime takes nothing more from this client
	a.finish(end)
	wg.Wait()
	// Closing with the client's data unread would reset the connection and could
	// lose the status on its way.
	_, _ = io.Copy(io.Discard, a.ws)
}

// finish writes the last status, if there is one, and the WebSocket close frame.
func (a *attachment) finish(end *metav1.Status) {
	a.closing.Store(true)
	// This also cuts short a write that holds mu, and the read in fromClient.
	_ = a.ws.SetDeadline(time.Now().Add(closeTimeout))
	a.mu.Lock()
	defer a.mu.Unlock()
	if end != nil {
		if b, err := json.Marshal(end); err == nil {
			_ = websocket.Message.Send(a.ws, connectv1alpha1.Frame(connectv1alpha1.ChannelStatus, b))
		}
	}
	const normalClosure = 1000
	_ = a.ws.WriteClose(normalClosure)
}

// send writes one message.
func (a *attachment) send(codec websocket.Codec, msg []byte) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	// The order matters: finish sets closing first and its shorter deadline after.
	_ = a.ws.SetWriteDeadline(time.Now().Add(writeTimeout))
	if a.closing.Load() {
		_ = a.ws.SetWriteDeadline(time.Now().Add(closeTimeout))
		return errClosing
	}
	return codec.Send(a.ws, msg)
}

func (a *attachment) control(c connectv1alpha1.Control) error {
	b, err := json.Marshal(c)
	if err != nil {
		return err
	}
	return a.send(websocket.Message, connectv1alpha1.Frame(connectv1alpha1.ChannelControl, b))
}

// pingCodec sends a WebSocket ping.
var pingCodec = websocket.Codec{Marshal: func(any) ([]byte, byte, error) { return nil, websocket.PingFrame, nil }}

// ping pings the client and ends the attachment of one that misses too many in a
// row. Anything the client sends counts as an answer.
func (a *attachment) ping(ctx context.Context, t clock.Ticker) *metav1.Status {
	for missed := 0; ; {
		select {
		case <-ctx.Done():
			return nil
		case <-t.C():
		}
		if a.heard.Swap(false) {
			missed = 0
		} else if missed++; missed >= connectv1alpha1.MaxMissedPings {
			return statusOf(refuse(http.StatusGatewayTimeout, metav1.StatusReasonTimeout, "the client missed %d pings", missed))
		}
		if err := a.send(pingCodec, nil); err != nil {
			return nil
		}
	}
}

// recheck checks the attachment's rights again and ends it when one is gone.
func (a *attachment) recheck(ctx context.Context, t clock.Ticker) *metav1.Status {
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-t.C():
		}
		if err := a.authorize(ctx); err != nil {
			st := statusOf(err)
			st.Reason = metav1.StatusReasonForbidden
			return st
		}
	}
}

// fromClient passes the client's messages to the runtime.
func (a *attachment) fromClient(ctx context.Context) *metav1.Status {
	malformed := func(err error) *metav1.Status {
		return statusOf(refuse(http.StatusBadRequest, metav1.StatusReasonBadRequest, "%v", err))
	}
	for {
		msg, err := a.read()
		if errors.Is(err, connectv1alpha1.ErrMalformedFrame) {
			return malformed(err)
		}
		if err != nil {
			return nil
		}
		ch, payload, known, err := a.receiver.Receive(msg)
		if err != nil {
			return malformed(err)
		}
		if !known {
			continue
		}
		req, refused, err := a.request(ctx, ch, payload)
		if err != nil {
			return malformed(err)
		}
		if refused != nil {
			if err := a.control(*refused); err != nil {
				return nil
			}
			continue
		}
		if req == nil {
			continue
		}
		if err := a.stream.Send(req); err != nil {
			// The stream is over; fromRuntime learns why.
			<-ctx.Done()
			return nil
		}
	}
}

// request turns a message that the Receiver took into a frame for the runtime, or
// into the refusal that answers it. Both are nil for one that asks for nothing.
func (a *attachment) request(ctx context.Context, ch connectv1alpha1.Channel, payload []byte) (*runtimev1.AttachSessionRequest, *connectv1alpha1.Control, error) {
	forbidden := func(sequence uint64, seat string) *connectv1alpha1.Control {
		return &connectv1alpha1.Control{
			Type: connectv1alpha1.ControlRefused, Sequence: sequence, Name: seat,
			Reason: string(metav1.StatusReasonForbidden),
		}
	}
	switch ch {
	case connectv1alpha1.ChannelInput:
		var f connectv1alpha1.InputFrame
		if err := f.UnmarshalBinary(payload); err != nil {
			return nil, nil, err
		}
		if !a.input {
			return nil, forbidden(f.Sequence, ""), nil
		}
		return &runtimev1.AttachSessionRequest{Frame: &runtimev1.AttachSessionRequest_Data{Data: &runtimev1.SessionInput{
			Sequence: f.Sequence, AgeMillis: uint32(f.Age.Milliseconds()), Data: f.Data,
		}}}, nil, nil
	case connectv1alpha1.ChannelResize:
		var size connectv1alpha1.Size
		if err := json.Unmarshal(payload, &size); err != nil {
			return nil, nil, fmt.Errorf("%w: resize: %w", connectv1alpha1.ErrMalformedFrame, err)
		}
		return &runtimev1.AttachSessionRequest{KindFrame: &runtimev1.AttachSessionRequest_Terminal{Terminal: &runtimev1.TerminalFrame{
			Frame: &runtimev1.TerminalFrame_Resize{Resize: &runtimev1.TerminalSize{Width: uint32(size.Width), Height: uint32(size.Height)}},
		}}}, nil, nil
	case connectv1alpha1.ChannelControl:
		c, err := connectv1alpha1.ParseControl(payload)
		if err != nil {
			return nil, nil, err
		}
		switch c.Type {
		case connectv1alpha1.ControlTakeSeat:
			if !a.input || a.authorize(ctx) != nil {
				return nil, forbidden(0, c.Name), nil
			}
			return &runtimev1.AttachSessionRequest{Frame: &runtimev1.AttachSessionRequest_TakeSeat{TakeSeat: &runtimev1.TakeSessionSeat{Name: c.Name}}}, nil, nil
		case connectv1alpha1.ControlReleaseSeat:
			return &runtimev1.AttachSessionRequest{Frame: &runtimev1.AttachSessionRequest_ReleaseSeat{ReleaseSeat: &runtimev1.ReleaseSessionSeat{Name: c.Name}}}, nil, nil
		case connectv1alpha1.ControlCloseInput:
			if !a.input {
				return nil, forbidden(0, ""), nil
			}
			return &runtimev1.AttachSessionRequest{Frame: &runtimev1.AttachSessionRequest_CloseInput{CloseInput: &runtimev1.CloseSessionInput{}}}, nil, nil
		}
	}
	return nil, nil, nil
}

// read returns the client's next message, put together from its fragments. It is
// ErrMalformedFrame when the message is not binary, is longer than the protocol
// allows or does not follow the WebSocket protocol; any other error means that the
// client is gone. A length is checked before anything of that length is read.
//
// It does not use the package's own Codec.Receive, which takes each fragment for a
// message and a frame cut short by a lost connection for a whole one.
func (a *attachment) read() ([]byte, error) {
	var msg []byte
	for started := false; ; {
		frame, err := a.ws.NewFrameReader()
		if err != nil {
			return nil, err
		}
		header, err := io.ReadAll(frame.HeaderReader())
		if err != nil {
			return nil, err
		}
		size := frame.Len() - len(header)
		final, reserved, opcode := header[0]&0x80 != 0, header[0]&0x70 != 0, header[0]&0x0f
		control := opcode == websocket.CloseFrame || opcode == websocket.PingFrame || opcode == websocket.PongFrame
		if reserved || (control && (!final || size < 0 || size > wsControlPayload)) {
			return nil, fmt.Errorf("%w: not a WebSocket frame", connectv1alpha1.ErrMalformedFrame)
		}
		a.heard.Store(true)
		// HandleFrame checks the mask, answers a ping and skips a pong.
		body, err := a.ws.HandleFrame(frame)
		if err != nil {
			return nil, err
		}
		if control {
			continue
		}
		if (opcode == websocket.ContinuationFrame) != started || (!started && opcode != websocket.BinaryFrame) {
			return nil, fmt.Errorf("%w: not a binary message", connectv1alpha1.ErrMalformedFrame)
		}
		started = true
		if size < 0 || size > connectv1alpha1.MaxFrameBytes-len(msg) {
			return nil, fmt.Errorf("%w: a message of more than %d bytes", connectv1alpha1.ErrMalformedFrame, connectv1alpha1.MaxFrameBytes)
		}
		n := len(msg)
		msg = append(msg, make([]byte, size)...)
		if _, err := io.ReadFull(body, msg[n:]); err != nil {
			return nil, err
		}
		if final {
			return msg, nil
		}
	}
}

// fromRuntime passes the runtime's frames to the client, starting with its answer
// to the attach.
func (a *attachment) fromRuntime(attached *runtimev1.SessionAttached) *metav1.Status {
	if err := a.greet(attached); err != nil {
		return nil
	}
	for unknown := 0; ; {
		resp, err := a.stream.Recv()
		if errors.Is(err, io.EOF) {
			return statusOf(linkUnavailable(a.node))
		}
		if err != nil {
			return statusOf(a.server.runtimeError(err, a.node, a.name))
		}
		if resp.GetFrame() == nil && resp.GetKindFrame() == nil {
			if unknown++; unknown > connectv1alpha1.MaxUnknownFrames {
				return statusOf(refuse(http.StatusInternalServerError, metav1.StatusReasonInternalError, "the runtime of node %q sent too many frames this server does not know", a.node))
			}
			continue
		}
		if err := a.forward(resp); err != nil {
			if errors.Is(err, errOffset) {
				a.server.log.Error("a node's runtime skipped output without saying so", "node", a.node, "session", a.name)
				return statusOf(refuse(http.StatusInternalServerError, metav1.StatusReasonInternalError, "the runtime of node %q lost its place in the output", a.node))
			}
			return nil
		}
		if e := resp.GetExit(); e != nil {
			return exitStatus(e)
		}
	}
}

// greet sends what every client gets first: the session, where its output starts,
// and a terminal's size.
func (a *attachment) greet(attached *runtimev1.SessionAttached) error {
	st := attached.GetStatus()
	hello := connectv1alpha1.Control{Type: connectv1alpha1.ControlAttached, SessionUID: st.GetUid(), Kind: st.GetKind()}
	for _, seat := range st.GetSeats() {
		hello.Seats = append(hello.Seats, toSeat(seat))
	}
	a.next = attached.GetOffset()
	msgs := []connectv1alpha1.Control{hello, {
		Type: connectv1alpha1.ControlCursor, Offset: attached.GetOffset(), Sequence: attached.GetLastInputSequence(),
	}}
	if size := st.GetTerminal().GetSize(); size != nil {
		msgs = append(msgs, sizeControl(size))
	}
	for _, m := range msgs {
		if err := a.control(m); err != nil {
			return err
		}
	}
	return nil
}

func sizeControl(s *runtimev1.TerminalSize) connectv1alpha1.Control {
	return connectv1alpha1.Control{Type: connectv1alpha1.ControlSize, Size: &connectv1alpha1.Size{
		Width: toUint16(s.GetWidth()), Height: toUint16(s.GetHeight()),
	}}
}

// errOffset reports output that does not start where the last ended. A client
// counts offsets itself, so it would resume from a wrong one.
var errOffset = errors.New("connect: output out of order")

// forward sends the client what one frame of the runtime says.
func (a *attachment) forward(resp *runtimev1.AttachSessionResponse) error {
	switch f := resp.GetFrame().(type) {
	case *runtimev1.AttachSessionResponse_Data:
		data := f.Data.GetData()
		if f.Data.GetOffset() != a.next {
			return errOffset
		}
		a.next += uint64(len(data))
		for chunk := range slices.Chunk(data, connectv1alpha1.MaxFrameBytes-1) {
			if err := a.send(websocket.Message, connectv1alpha1.Frame(connectv1alpha1.ChannelOutput, chunk)); err != nil {
				return err
			}
		}
		return nil
	case *runtimev1.AttachSessionResponse_Gap:
		a.next = f.Gap.GetTo()
		return a.control(connectv1alpha1.Control{Type: connectv1alpha1.ControlGap, Offset: f.Gap.GetFrom(), NextOffset: f.Gap.GetTo()})
	case *runtimev1.AttachSessionResponse_Attachments:
		c := connectv1alpha1.Control{Type: connectv1alpha1.ControlAttachments}
		for _, one := range f.Attachments.GetAttachments() {
			if one != nil {
				c.Attachments = append(c.Attachments, *toAttachment(one))
			}
		}
		return a.control(c)
	case *runtimev1.AttachSessionResponse_Seat:
		return a.control(connectv1alpha1.Control{Type: connectv1alpha1.ControlSeat, Name: f.Seat.GetName(), Holder: toAttachment(f.Seat.GetHolder())})
	case *runtimev1.AttachSessionResponse_Ack:
		return a.control(connectv1alpha1.Control{Type: connectv1alpha1.ControlAck, Sequence: f.Ack.GetSequence()})
	case *runtimev1.AttachSessionResponse_Refused:
		return a.control(connectv1alpha1.Control{
			Type: connectv1alpha1.ControlRefused, Sequence: f.Refused.GetSequence(), Name: f.Refused.GetSeat(), Reason: toRefusal(f.Refused.GetReason()),
		})
	case *runtimev1.AttachSessionResponse_Exit:
		return a.control(connectv1alpha1.Control{Type: connectv1alpha1.ControlExit, Exit: toExit(f.Exit.GetExit()), EndReason: toEndReason(f.Exit.GetEndReason())})
	}
	if size := resp.GetTerminal().GetResized(); size != nil {
		return a.control(sizeControl(size))
	}
	return nil
}
