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
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"k3sm.io/k3sm/internal/boundedread"
	"k3sm.io/k3sm/pkg/install"
	"k3sm.io/k3sm/pkg/status"
)

// makeSparseOversized creates a file one byte over the status read cap as a
// sparse file: the reader refuses on the fstat size, so no bytes need exist.
func makeSparseOversized(t *testing.T, path string) {
	t.Helper()
	f, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.Truncate(statusFSReadMax + 1); err != nil {
		f.Close()
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
}

// TestStatusFSRefusesAFIFOALinkAndAnOversizedFile pins that `k3sm status`,
// which may run as root, reads the files it finds in service-user-writable
// trees through the bounded reader: a FIFO planted there must not hang it, a
// symlink must not redirect it, and a huge file must not make it allocate
// without limit. Each is refused with boundedread.ErrRefused, within a bound.
func TestStatusFSRefusesAFIFOALinkAndAnOversizedFile(t *testing.T) {
	cases := []struct {
		name string
		make func(t *testing.T, dir string) string
	}{
		{"a FIFO", func(t *testing.T, dir string) string {
			p := filepath.Join(dir, "fifo")
			if err := unix.Mkfifo(p, 0o600); err != nil {
				t.Fatal(err)
			}
			return p
		}},
		{"a link", func(t *testing.T, dir string) string {
			target := filepath.Join(dir, "target")
			if err := os.WriteFile(target, []byte("{}"), 0o600); err != nil {
				t.Fatal(err)
			}
			p := filepath.Join(dir, "link")
			if err := os.Symlink(target, p); err != nil {
				t.Fatal(err)
			}
			return p
		}},
		{"an oversized file", func(t *testing.T, dir string) string {
			p := filepath.Join(dir, "big")
			makeSparseOversized(t, p)
			return p
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			path := tc.make(t, t.TempDir())
			done := make(chan error, 1)
			go func() {
				_, err := osStatusFS{}.ReadFile(path)
				done <- err
			}()
			select {
			case err := <-done:
				if !errors.Is(err, boundedread.ErrRefused) {
					t.Fatalf("osStatusFS.ReadFile(%s) err = %v, want boundedread.ErrRefused", path, err)
				}
			case <-time.After(10 * time.Second):
				// The blocked goroutine is left behind on purpose; the
				// test binary exits with it.
				t.Fatalf("osStatusFS.ReadFile(%s) did not return: it blocked", path)
			}
		})
	}
}

// TestStatusFSReadFileFollowingLink pins the admin-kubeconfig reader: a link to
// a regular file is read, a link to a FIFO is refused without blocking, and an
// oversized target is refused.
func TestStatusFSReadFileFollowingLink(t *testing.T) {
	link := func(t *testing.T, dir string, target string) string {
		p := filepath.Join(dir, "link")
		if err := os.Symlink(target, p); err != nil {
			t.Fatal(err)
		}
		return p
	}
	cases := []struct {
		name string
		make func(t *testing.T, dir string) string
		want []byte // nil means refused
	}{
		{"a link to a regular file", func(t *testing.T, dir string) string {
			target := filepath.Join(dir, "target")
			if err := os.WriteFile(target, []byte("{}"), 0o600); err != nil {
				t.Fatal(err)
			}
			return link(t, dir, target)
		}, []byte("{}")},
		{"a link to a FIFO", func(t *testing.T, dir string) string {
			target := filepath.Join(dir, "fifo")
			if err := unix.Mkfifo(target, 0o600); err != nil {
				t.Fatal(err)
			}
			return link(t, dir, target)
		}, nil},
		{"a link to an oversized file", func(t *testing.T, dir string) string {
			target := filepath.Join(dir, "big")
			makeSparseOversized(t, target)
			return link(t, dir, target)
		}, nil},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			path := tc.make(t, t.TempDir())
			type res struct {
				b   []byte
				err error
			}
			done := make(chan res, 1)
			go func() {
				b, err := osStatusFS{}.ReadFileFollowingLink(path)
				done <- res{b, err}
			}()
			select {
			case r := <-done:
				if tc.want == nil {
					if !errors.Is(r.err, boundedread.ErrRefused) {
						t.Fatalf("ReadFileFollowingLink(%s) err = %v, want boundedread.ErrRefused", path, r.err)
					}
					return
				}
				if r.err != nil || string(r.b) != string(tc.want) {
					t.Fatalf("ReadFileFollowingLink(%s) = %q, %v; want %q", path, r.b, r.err, tc.want)
				}
			case <-time.After(10 * time.Second):
				t.Fatalf("ReadFileFollowingLink(%s) did not return: it blocked", path)
			}
		})
	}
}

// TestStatusCollectorFSFollowsTheAdminKubeconfigLink pins the wiring: the FS
// the status commands hand the collector exposes ReadFileFollowingLink, which
// pkg/status/servingcert.go finds by an optional-interface assertion. A wrapper
// that hid the method would silently turn a linked admin kubeconfig into a
// "not readable" mismatch.
func TestStatusCollectorFSFollowsTheAdminKubeconfigLink(t *testing.T) {
	type linkFollower interface {
		ReadFileFollowingLink(path string) ([]byte, error)
	}
	// Construction dials nothing; it only resolves paths and reads local files.
	// Point HOME and KUBECONFIG at a temp dir so clientcmd's default loading
	// rules never see the host's ~/.kube/config or $KUBECONFIG.
	t.Setenv("HOME", t.TempDir())
	t.Setenv("KUBECONFIG", filepath.Join(t.TempDir(), "no-such-kubeconfig"))
	t.Setenv("K3SM_WORK_DIR", "")
	type reader interface {
		ReadFile(path string) ([]byte, error)
	}
	big := filepath.Join(t.TempDir(), "big")
	makeSparseOversized(t, big)
	bigLink := filepath.Join(t.TempDir(), "biglink")
	if err := os.Symlink(big, bigLink); err != nil {
		t.Fatal(err)
	}
	small := filepath.Join(t.TempDir(), "small")
	if err := os.WriteFile(small, []byte("small-bytes"), 0o600); err != nil {
		t.Fatal(err)
	}
	smallLink := filepath.Join(t.TempDir(), "smalllink")
	if err := os.Symlink(small, smallLink); err != nil {
		t.Fatal(err)
	}
	for name, fs := range map[string]any{
		"newStatusCollector":  newStatusCollector().FS,
		"newDaemonsCollector": newDaemonsCollector().FS,
	} {
		lf, ok := fs.(linkFollower)
		if !ok {
			t.Errorf("%s FS is %T, which does not implement ReadFileFollowingLink", name, fs)
		} else if _, err := lf.ReadFileFollowingLink(bigLink); !errors.Is(err, boundedread.ErrRefused) {
			t.Errorf("%s FS.ReadFileFollowingLink(oversized) err = %v, want boundedread.ErrRefused", name, err)
		}
		if ok {
			if b, err := lf.ReadFileFollowingLink(smallLink); err != nil || string(b) != "small-bytes" {
				t.Errorf("%s FS.ReadFileFollowingLink(small link) = %q, %v; want the target bytes and no error", name, b, err)
			}
		}
		r, ok := fs.(reader)
		if !ok {
			t.Errorf("%s FS is %T, which does not implement ReadFile", name, fs)
		} else if _, err := r.ReadFile(big); !errors.Is(err, boundedread.ErrRefused) {
			t.Errorf("%s FS.ReadFile(oversized) err = %v, want boundedread.ErrRefused", name, err)
		}
		if ok {
			if _, err := r.ReadFile(smallLink); !errors.Is(err, boundedread.ErrRefused) {
				t.Errorf("%s FS.ReadFile(small link) err = %v, want boundedread.ErrRefused", name, err)
			}
		}
	}
}

// refusedShapes plants each non-regular file a service user could leave at a
// path status reads: a link to a file the reader must not disclose, a FIFO
// whose open or read would block, and a link to an endless device.
var refusedShapes = []struct {
	name  string
	plant func(t *testing.T, path string)
}{
	{"a link", func(t *testing.T, path string) {
		target := filepath.Join(t.TempDir(), "target")
		if err := os.WriteFile(target, []byte("{}\nsecret\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(target, path); err != nil {
			t.Fatal(err)
		}
	}},
	{"a FIFO", func(t *testing.T, path string) {
		if err := unix.Mkfifo(path, 0o600); err != nil {
			t.Fatal(err)
		}
	}},
	{"a link to an endless device", func(t *testing.T, path string) {
		if err := os.Symlink("/dev/zero", path); err != nil {
			t.Fatal(err)
		}
	}},
}

// within runs read in a goroutine and fails the test if it does not return, so
// a reader that blocks on a FIFO fails instead of hanging the package.
func within(t *testing.T, read func()) {
	t.Helper()
	done := make(chan struct{})
	go func() {
		defer close(done)
		read()
	}()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("the read did not return: it blocked")
	}
}

// TestReadTailRefusesAPlantedLog pins that both log views, the report's quoted
// line and `k3sm status logs`, refuse a non-regular file at a log path: the log
// directory belongs to the service user and the reader may be root.
func TestReadTailRefusesAPlantedLog(t *testing.T) {
	for _, shape := range refusedShapes {
		t.Run(shape.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "server.log")
			shape.plant(t, path)
			for name, read := range map[string]func(string, int) ([]string, error){
				"readTail":            readTail,
				"osStatusFS.ReadTail": osStatusFS{}.ReadTail,
			} {
				var lines []string
				var err error
				within(t, func() { lines, err = read(path, 5) })
				if !errors.Is(err, boundedread.ErrRefused) || lines != nil {
					t.Errorf("%s = %q, %v; want no lines and boundedread.ErrRefused", name, lines, err)
				}
			}
		})
	}
}

// TestReadTailOfAHugeLogReadsOnlyItsTail: a sparse multi-gigabyte log costs one
// logTailBudget read.
func TestReadTailOfAHugeLogReadsOnlyItsTail(t *testing.T) {
	path := filepath.Join(t.TempDir(), "server.log")
	f, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.WriteAt([]byte("\nfirst\nlast\n"), 8<<30); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	var lines []string
	within(t, func() { lines, err = readTail(path, 2) })
	if err != nil || len(lines) != 2 || lines[0] != "first" || lines[1] != "last" {
		t.Fatalf("readTail = %d lines, %v; want first, last", len(lines), err)
	}
}

// TestServiceWritableRecordReadsRefuse covers the records status and the
// network and update commands read outside the collector's FS seam. Each planted
// shape stands where a VALID record would be, so a reader that followed the
// link would return it.
func TestServiceWritableRecordReadsRefuse(t *testing.T) {
	now := time.Date(2026, 9, 9, 12, 0, 0, 0, time.UTC)
	marshal := func(v any) []byte {
		b, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	endpoints := marshal(status.EndpointsRecord{Hosts: []string{"192.0.2.50"}, Port: 6444})
	checked := marshal(status.UpdateRecord{CheckedAt: now})
	applied := marshal(install.NetworkApplied{Serial: "s", LAN: install.LANOn})

	readers := []struct {
		name  string
		path  func(root string) string
		valid []byte
		// got reports whether the reader returned the record.
		got func(root string) bool
	}{
		{"endpoints record", func(root string) string { return status.EndpointsPath(filepath.Join(root, "status")) }, endpoints,
			func(root string) bool { return statusEndpoints(filepath.Join(root, "status")) != nil }},
		{"update record, next check", func(root string) string { return status.UpdatePath(filepath.Join(root, "server")) }, checked,
			func(root string) bool { return updateCheckDue(filepath.Join(root, "server"), now, time.Hour) != 0 }},
		{"update record, recorder", func(root string) string { return status.UpdatePath(filepath.Join(root, "server")) }, checked,
			func(root string) bool { return !readUpdateRecord(filepath.Join(root, "server")).CheckedAt.IsZero() }},
		{"network applied report, status", func(root string) string { return filepath.Join(root, "applied.json") }, applied,
			func(root string) bool {
				b, err := readNetworkApplied(filepath.Join(root, "applied.json"))
				return err == nil && len(b) > 0
			}},
		{"network applied report, network lan", func(root string) string { return filepath.Join(root, "applied.json") }, applied,
			func(root string) bool {
				b, err := readApplied(install.NewDarwinSystem(), filepath.Join(root, "applied.json"))
				return err == nil && len(b) > 0
			}},
	}
	shapes := []struct {
		name  string
		plant func(t *testing.T, path string, valid []byte)
		want  bool
	}{
		{"a regular file is read", func(t *testing.T, path string, valid []byte) {
			if err := os.WriteFile(path, valid, 0o600); err != nil {
				t.Fatal(err)
			}
		}, true},
		{"a link to a valid record", func(t *testing.T, path string, valid []byte) {
			target := filepath.Join(t.TempDir(), "elsewhere.json")
			if err := os.WriteFile(target, valid, 0o600); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(target, path); err != nil {
				t.Fatal(err)
			}
		}, false},
		{"a FIFO", func(t *testing.T, path string, _ []byte) {
			if err := unix.Mkfifo(path, 0o600); err != nil {
				t.Fatal(err)
			}
		}, false},
		{"a valid record padded past the bound", func(t *testing.T, path string, valid []byte) {
			// Trailing JSON whitespace: only the size can refuse it.
			if err := os.WriteFile(path, append(append([]byte{}, valid...), bytes.Repeat([]byte(" "), statusFSReadMax)...), 0o600); err != nil {
				t.Fatal(err)
			}
		}, false},
	}
	for _, r := range readers {
		for _, s := range shapes {
			t.Run(r.name+"/"+s.name, func(t *testing.T) {
				root := t.TempDir()
				path := r.path(root)
				if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
					t.Fatal(err)
				}
				s.plant(t, path, r.valid)
				var got bool
				within(t, func() { got = r.got(root) })
				if got != s.want {
					t.Errorf("record read = %v, want %v", got, s.want)
				}
			})
		}
	}
}
