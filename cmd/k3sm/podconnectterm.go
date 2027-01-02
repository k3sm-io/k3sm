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
	"fmt"
	"io"
	"os"
	"os/signal"
	"syscall"

	"golang.org/x/sys/unix"

	"k3sm.io/apis/connect/wire"

	"k3sm.io/k3sm/pkg/connect"
)

// detachKey is ctrl-], which leaves a session. Every other key is the session's.
const detachKey = 0x1d

// keyReader reads a terminal until the detach key is typed.
type keyReader struct{ r io.Reader }

// Read returns what was typed before the detach key, and then connect.ErrDetach.
func (k keyReader) Read(p []byte) (int, error) {
	n, err := k.r.Read(p)
	if i := bytes.IndexByte(p[:n], detachKey); i >= 0 {
		return i, connect.ErrDetach
	}
	return n, err
}

// typingTerminal hands every key of tty to the reader it returns, and its size, now
// and at each change, to the channel. The key for detaching ends the reader. restore
// gives tty back as it was. A tty that is no terminal is read as it is.
func typingTerminal(ctx context.Context, tty *os.File) (in io.Reader, sizes <-chan wire.Size, restore func(), err error) {
	fd := int(tty.Fd())
	old, err := unix.IoctlGetTermios(fd, unix.TIOCGETA)
	if err != nil {
		return tty, nil, func() {}, nil // not a terminal
	}
	raw := *old
	raw.Iflag &^= unix.IGNBRK | unix.BRKINT | unix.PARMRK | unix.ISTRIP | unix.INLCR | unix.IGNCR | unix.ICRNL | unix.IXON
	raw.Oflag &^= unix.OPOST
	raw.Lflag &^= unix.ECHO | unix.ECHONL | unix.ICANON | unix.ISIG | unix.IEXTEN
	raw.Cflag &^= unix.CSIZE | unix.PARENB
	raw.Cflag |= unix.CS8
	raw.Cc[unix.VMIN], raw.Cc[unix.VTIME] = 1, 0
	if err := unix.IoctlSetTermios(fd, unix.TIOCSETA, &raw); err != nil {
		return nil, nil, nil, fmt.Errorf("prepare the terminal: %w", err)
	}

	ctx, cancel := context.WithCancel(ctx)
	changed := make(chan os.Signal, 1)
	signal.Notify(changed, syscall.SIGWINCH)
	out := make(chan wire.Size)
	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			if ws, err := unix.IoctlGetWinsize(fd, unix.TIOCGWINSZ); err == nil && ws.Col > 0 && ws.Row > 0 {
				select {
				case out <- wire.Size{Width: ws.Col, Height: ws.Row}:
				case <-ctx.Done():
					return
				}
			}
			select {
			case <-changed:
			case <-ctx.Done():
				return
			}
		}
	}()
	return keyReader{tty}, out, func() {
		signal.Stop(changed)
		cancel()
		<-done
		// There is no better state to leave the terminal in when this fails.
		_ = unix.IoctlSetTermios(fd, unix.TIOCSETA, old)
	}, nil
}
