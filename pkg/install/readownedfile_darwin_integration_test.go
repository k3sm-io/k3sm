//go:build integration && darwin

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

package install

import (
	"errors"
	"net"
	"os"
	"path/filepath"
	"testing"
)

// TestReadOwnedRegularFileRefusesASocket is the unix socket case of
// TestReadOwnedRegularFileOnDisk: a socket is refused as non-regular, not left
// as an error a caller may retry. open() of a socket fails (ENXIO or
// EOPNOTSUPP) before any fstat, so the refusal must come from the errno the
// kernel really returns, and only a real socket shows which one that is. macOS
// makes a socket file only by binding a socket, so this is in the integration
// tier.
func TestReadOwnedRegularFileRefusesASocket(t *testing.T) {
	// macOS caps a socket path near 104 bytes, past which t.TempDir runs, so
	// this one sits under a short /tmp directory.
	dir, err := os.MkdirTemp("/tmp", "k3sm")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	sock := filepath.Join(dir, "s")
	l, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.Close() })
	_, _, err = readOwnedRegularFile(sock, 256)
	if !errors.Is(err, ErrNotRegularFile) || errors.Is(err, ErrFileTooLarge) {
		t.Errorf("readOwnedRegularFile(socket) = %v, want ErrNotRegularFile and not ErrFileTooLarge", err)
	}
	t.Logf("socket open error: %v", err)
}
