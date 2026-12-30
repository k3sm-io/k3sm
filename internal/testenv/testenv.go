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

// Package testenv helps unit tests run where the environment is tighter than a
// developer's shell, such as in a k3sm pod: a long temp directory, and file
// reads the pod's sandbox profile refuses. Only tests import it.
package testenv

import (
	"errors"
	"os"
	"path/filepath"
	"syscall"
	"testing"
)

// maxSocketPath is the longest unix socket path darwin takes: sun_path is 104
// bytes, terminating NUL included.
const maxSocketPath = 103

// SocketDir returns a fresh directory, removed when t ends, whose path is short
// enough to bind a unix socket at longest, the longest relative path the test
// binds below it. t.TempDir() is often too long, because it carries the test's
// name.
//
// Where the temp directory itself is too long, SocketDir makes it the working
// directory for the rest of t and returns the new directory's name alone. The
// kernel measures the path it is given, not the one it resolves to. Every
// directory a test takes stays valid, since they all share that working
// directory. t must not be parallel, and must not depend on its working
// directory afterwards.
func SocketDir(t testing.TB, longest string) string {
	t.Helper()
	dir, err := os.MkdirTemp("", "k3s")
	if err != nil {
		t.Fatalf("make a socket directory: %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	if len(filepath.Join(dir, longest)) <= maxSocketPath {
		return dir
	}
	name := filepath.Base(dir)
	if p := filepath.Join(name, longest); len(p) > maxSocketPath {
		t.Fatalf("socket path %s is %d bytes even as a relative path, over the limit of %d", p, len(p), maxSocketPath)
	}
	t.Chdir(filepath.Dir(dir))
	return name
}

// SkipIfLstatDenied skips t when the sandbox refuses lstat of path. A pod's
// profile denies the node's data root, so a test that resolves the default one
// cannot be judged there. Only EPERM skips: an absent path, or one closed by
// its file mode (EACCES), does not.
func SkipIfLstatDenied(t testing.TB, path string) {
	t.Helper()
	if _, err := os.Lstat(path); errors.Is(err, syscall.EPERM) {
		t.Skipf("the sandbox (a pod's profile) denies lstat of %s: %v", path, err)
	}
}

// SkipIfAncestorDenied skips t when the sandbox refuses to open dir or one of
// the directories above it. A pod's profile denies reading the directories
// above the pod's own, and code that opens a path one component at a time from
// / opens each of them. Only EPERM skips.
func SkipIfAncestorDenied(t testing.TB, dir string) {
	t.Helper()
	for d := filepath.Clean(dir); ; d = filepath.Dir(d) {
		f, err := os.Open(d)
		if errors.Is(err, syscall.EPERM) {
			t.Skipf("the sandbox (a pod's profile) denies opening %s, an ancestor directory the code under test opens: %v", d, err)
		}
		if err == nil {
			_ = f.Close()
		}
		if d == filepath.Dir(d) {
			return
		}
	}
}
