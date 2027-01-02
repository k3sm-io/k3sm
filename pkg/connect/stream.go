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
	"strconv"
	"sync"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/util/remotecommand"

	"k3sm.io/apis/connect/wire"
)

// ErrDetach is what a StreamConfig's Input returns to leave the session running and
// end the stream.
var ErrDetach = errors.New("connect: detach")

// ErrStreamLost reports a stream that broke off with no status. The session may well
// be running.
var ErrStreamLost = errors.New("connect: the connection was lost")

// StreamConfig is a client's end of an attachment.
type StreamConfig struct {
	// AttachmentID is the one that was attached with.
	AttachmentID string
	// Output receives the session's output.
	Output io.Writer
	// Input is sent to the session. Nil sends nothing. Its end does not end the
	// stream; ErrDetach does. A Read that blocks outlives Stream.
	Input io.Reader
	// Sizes gives the terminal's size, first at once and then at each change. It
	// may be nil. Nothing may close it.
	Sizes <-chan wire.Size
	// Notice is told, in one line, what a user should know and the output does not
	// say. It may be nil.
	Notice func(string)
}

// StreamEnd is how a stream ended without an error.
type StreamEnd struct {
	// Detached says that the client left and the session stays.
	Detached bool
	// ExitCode is the session's exit code when it ended.
	ExitCode int
}

// Stream runs an attachment over conn until the session ends, the client detaches or
// ctx is done, which detaches too. It closes conn.
func Stream(ctx context.Context, conn MessageConn, cfg StreamConfig) (StreamEnd, error) {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	s := &clientStream{conn: conn, cfg: cfg}
	if s.cfg.Notice == nil {
		s.cfg.Notice = func(string) {}
	}
	var wg sync.WaitGroup
	wg.Go(func() {
		<-ctx.Done()
		_ = conn.Close() // ends the read below; there is nothing left to say
	})
	if cfg.Sizes != nil {
		wg.Go(func() { s.sendSizes(ctx) })
	}
	if cfg.Input != nil {
		go func() {
			if errors.Is(s.sendInput(), ErrDetach) {
				cancel()
			}
		}()
	}
	end, err := s.receive()
	detached := ctx.Err() != nil
	cancel()
	wg.Wait()
	if detached && errors.Is(err, ErrStreamLost) {
		return StreamEnd{Detached: true}, nil
	}
	return end, err
}

// clientStream is one run of Stream.
type clientStream struct {
	conn MessageConn
	cfg  StreamConfig

	mu   sync.Mutex // orders the writes to conn; guards size
	size *wire.Size // the last one the terminal had

	refusal string // the reason last told of; receive's alone
}

func (s *clientStream) send(ch wire.Channel, payload []byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.conn.WriteMessage(binaryMessage, wire.Frame(ch, payload))
}

// sendInput sends what Input gives until it ends, and returns why it ended.
func (s *clientStream) sendInput() error {
	buf := make([]byte, 32<<10)
	for sequence := uint64(1); ; {
		n, err := s.cfg.Input.Read(buf)
		if n > 0 {
			frame, ferr := wire.InputFrame{Sequence: sequence, Data: buf[:n]}.MarshalBinary()
			if ferr != nil {
				return ferr
			}
			if werr := s.send(wire.ChannelInput, frame); werr != nil {
				return werr // receive reports what became of the stream
			}
			sequence++
		}
		if err != nil {
			return err
		}
	}
}

func (s *clientStream) sendSizes(ctx context.Context) {
	for {
		select {
		case <-ctx.Done():
			return
		case size := <-s.cfg.Sizes:
			s.mu.Lock()
			s.size = &size
			s.mu.Unlock()
			if s.sendSize() != nil {
				return // receive reports what became of the stream
			}
		}
	}
}

// sendSize sends the terminal's last size, if it has one.
func (s *clientStream) sendSize() error {
	s.mu.Lock()
	size := s.size
	s.mu.Unlock()
	if size == nil {
		return nil
	}
	b, err := json.Marshal(size)
	if err != nil {
		return err
	}
	return s.send(wire.ChannelResize, b)
}

// receive takes the server's messages until the status that ends the stream.
func (s *clientStream) receive() (StreamEnd, error) {
	// The kind is not known before the first message, which every kind shares.
	receiver := wire.NewReceiver("", wire.ToClient)
	for {
		_, msg, err := s.conn.ReadMessage()
		if err != nil {
			return StreamEnd{}, fmt.Errorf("%w: %w", ErrStreamLost, err)
		}
		ch, payload, known, err := receiver.Receive(msg)
		if err != nil {
			return StreamEnd{}, fmt.Errorf("connect: the server broke the protocol: %w", err)
		}
		if !known {
			continue
		}
		switch ch {
		case wire.ChannelOutput:
			if _, err := s.cfg.Output.Write(payload); err != nil {
				return StreamEnd{}, fmt.Errorf("connect: write the output: %w", err)
			}
		case wire.ChannelStatus:
			return streamEnd(payload)
		case wire.ChannelControl:
			c, err := wire.ParseControl(payload)
			if err != nil {
				return StreamEnd{}, fmt.Errorf("connect: the server broke the protocol: %w", err)
			}
			if c.Type == wire.ControlAttached {
				receiver = wire.NewReceiver(c.Kind, wire.ToClient)
			}
			s.control(c)
		}
	}
}

// control acts on what the server says beside the output.
func (s *clientStream) control(c wire.Control) {
	switch c.Type {
	case wire.ControlGap:
		s.cfg.Notice(fmt.Sprintf("%d bytes of output were dropped", c.NextOffset-c.Offset))
	case wire.ControlRefused:
		// Each key that is typed without the seat is refused.
		if c.Reason != s.refusal {
			s.refusal = c.Reason
			s.cfg.Notice("the session did not take the input: " + strconv.Quote(c.Reason))
		}
	case wire.ControlSeat:
		s.refusal = ""
		if c.Holder == nil {
			return
		}
		if c.Holder.AttachmentID == s.cfg.AttachmentID {
			// A size that was sent before the seat was this client's did nothing.
			_ = s.sendSize() // receive reports what became of the stream
			return
		}
		if s.cfg.Input != nil {
			who := "another client"
			if c.Holder.Subject != nil {
				who = strconv.Quote(c.Holder.Subject.Username)
			}
			s.cfg.Notice("the seat " + strconv.Quote(c.Name) + " is held by " + who)
		}
	}
}

// streamEnd reads the status that ended a stream.
func streamEnd(payload []byte) (StreamEnd, error) {
	var st metav1.Status
	if err := json.Unmarshal(payload, &st); err != nil {
		return StreamEnd{}, fmt.Errorf("connect: the server's last status: %w", err)
	}
	if st.Status == metav1.StatusSuccess {
		return StreamEnd{}, nil
	}
	if st.Reason == remotecommand.NonZeroExitCodeReason && st.Details != nil {
		for _, cause := range st.Details.Causes {
			if cause.Type != remotecommand.ExitCodeCauseType {
				continue
			}
			if code, err := strconv.Atoi(cause.Message); err == nil && code != 0 {
				return StreamEnd{ExitCode: code}, nil
			}
		}
	}
	return StreamEnd{}, &apierrors.StatusError{ErrStatus: st}
}
