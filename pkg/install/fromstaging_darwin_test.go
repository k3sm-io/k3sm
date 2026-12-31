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
	"context"
	"debug/buildinfo"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// TestDarwinStagingFSOnDisk pins the real seam's no-follow behaviour in a
// scratch directory: lstat describes a symlink, the walk does not descend
// through one, the token read refuses a symlink and a fifo, and unlink
// removes a link rather than its target.
func TestDarwinStagingFSOnDisk(t *testing.T) {
	t.Parallel()
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	outside := filepath.Join(dir, "outside")
	if err := os.MkdirAll(filepath.Join(outside, "deep"), 0o755); err != nil {
		t.Fatal(err)
	}
	stage := filepath.Join(dir, "stage")
	if err := os.Mkdir(stage, 0o700); err != nil {
		t.Fatal(err)
	}
	token := filepath.Join(stage, "join-token")
	if err := os.WriteFile(token, []byte("tok\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(stage, "link")
	if err := os.Symlink(outside, link); err != nil {
		t.Fatal(err)
	}
	fifo := filepath.Join(stage, "fifo")
	if err := unix.Mkfifo(fifo, 0o600); err != nil {
		t.Fatal(err)
	}
	sfs := NewDarwinStagingFS()

	e, err := sfs.Lstat(link)
	if err != nil || e.Mode&fs.ModeSymlink == 0 {
		t.Errorf("Lstat(link) = %+v, %v, want a symlink described", e, err)
	}
	if e, err := sfs.Lstat(stage); err != nil || e.UID != uint32(os.Getuid()) || e.Mode.Perm() != 0o700 || e.Dev == 0 {
		t.Errorf("Lstat(stage) = %+v, %v", e, err)
	}

	entries, err := sfs.WalkNoFollow(stage)
	if err != nil {
		t.Fatalf("WalkNoFollow: %v", err)
	}
	var paths []string
	for _, e := range entries {
		paths = append(paths, e.Path)
	}
	slices.Sort(paths)
	if want := []string{fifo, token, link}; !slices.Equal(paths, want) {
		t.Errorf("WalkNoFollow = %v, want %v (and nothing through the link)", paths, want)
	}

	raw, te, err := sfs.ReadTokenFile(token)
	if err != nil || string(raw) != "tok\n" || te.Nlink != 1 || te.Mode.Perm() != 0o600 {
		t.Errorf("ReadTokenFile(regular) = %q, %+v, %v", raw, te, err)
	}
	for _, p := range []string{link, fifo} {
		if _, _, err := sfs.ReadTokenFile(p); !errors.Is(err, ErrNotRegularFile) {
			t.Errorf("ReadTokenFile(%s) = %v, want ErrNotRegularFile", filepath.Base(p), err)
		}
	}

	if err := sfs.RemoveFile(link); err != nil {
		t.Fatalf("RemoveFile(link): %v", err)
	}
	if _, err := os.Stat(outside); err != nil {
		t.Errorf("RemoveFile followed the link: %v", err)
	}
	if err := sfs.RemoveFile(link); err != nil {
		t.Errorf("RemoveFile of an absent path = %v, want nil", err)
	}

	if _, err := sfs.BinaryVersion(filepath.Join(dir, "missing")); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("BinaryVersion(missing) = %v, want fs.ErrNotExist", err)
	}
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	// The test binary is not a k3sm (running it with arguments would run the
	// tests again), so only the build-information fallback is exercised.
	if v, err := readBinaryVersion(self, nil, buildinfo.ReadFile); err != nil || v == "" {
		t.Errorf("BinaryVersion(test binary) = %q, %v, want a version string", v, err)
	}
	if ok, err := sfs.MachO(self); err != nil || !ok {
		t.Errorf("MachO(test binary) = %v, %v, want true", ok, err)
	}
	if ok, err := sfs.MachO(token); err != nil || ok {
		t.Errorf("MachO(text file) = %v, %v, want false", ok, err)
	}
	if _, err := sfs.MachO(link); err == nil {
		t.Errorf("MachO followed a symlink")
	}
	short := filepath.Join(dir, "short")
	if err := os.WriteFile(short, []byte{0xcf}, 0o600); err != nil {
		t.Fatal(err)
	}
	if ok, err := sfs.MachO(short); err != nil || ok {
		t.Errorf("MachO(one byte) = %v, %v, want false", ok, err)
	}
}

// TestDiscardStagedTokenOnDisk runs the best-effort unlink against the real
// seam in a scratch staging root: a regular file inside a direct child goes,
// unread; a symlink in its place is left alone, and so is its target.
func TestDiscardStagedTokenOnDisk(t *testing.T) {
	t.Parallel()
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	root := filepath.Join(dir, "k3sm.staging")
	stage := filepath.Join(root, "0.4.0.AbCdEfGh")
	if err := os.MkdirAll(stage, 0o700); err != nil {
		t.Fatal(err)
	}
	token := filepath.Join(stage, "join-token")
	if err := os.WriteFile(token, []byte("tok"), 0o600); err != nil {
		t.Fatal(err)
	}
	DiscardStagedToken(NewDarwinStagingFS(), root, token)
	if _, err := os.Lstat(token); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("the token survived: %v", err)
	}
	target := filepath.Join(dir, "target")
	if err := os.WriteFile(target, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, token); err != nil {
		t.Fatal(err)
	}
	DiscardStagedToken(NewDarwinStagingFS(), root, token)
	if _, err := os.Lstat(token); err != nil {
		t.Errorf("a symlink at the token path was removed: %v", err)
	}
	if _, err := os.Stat(target); err != nil {
		t.Errorf("the symlink's target was touched: %v", err)
	}
}

// TestMachOMagic pins the magic numbers.
func TestMachOMagic(t *testing.T) {
	t.Parallel()
	for _, m := range [][4]byte{{0xcf, 0xfa, 0xed, 0xfe}, {0xfe, 0xed, 0xfa, 0xcf}, {0xce, 0xfa, 0xed, 0xfe}, {0xca, 0xfe, 0xba, 0xbe}, {0xca, 0xfe, 0xba, 0xbf}} {
		if !isMachOMagic(m) {
			t.Errorf("isMachOMagic(% x) = false", m)
		}
	}
	for _, m := range [][4]byte{{'#', '!', '/', 'b'}, {'<', '?', 'x', 'm'}, {0, 0, 0, 0}} {
		if isMachOMagic(m) {
			t.Errorf("isMachOMagic(% x) = true", m)
		}
	}
}

// TestCodesignTeamIDMissing pins the absent-file contract without running
// codesign on anything.
func TestCodesignTeamIDMissing(t *testing.T) {
	t.Parallel()
	if _, err := (CodesignTeamID{}).TeamID(context.Background(), filepath.Join(t.TempDir(), "missing")); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("TeamID(missing) = %v, want fs.ErrNotExist", err)
	}
}

// TestDarwinBinaryVersionRunsTheBinary proves BinaryVersion asks the binary:
// a script answering `version --short` has no Go build information at all, so
// its answer can only have come from running it, with the minimal environment
// (no HOME, no inherited variables).
func TestDarwinBinaryVersionRunsTheBinary(t *testing.T) {
	t.Setenv("K3SM_LEAK_CHECK", "inherited")
	dir := t.TempDir()
	bin := filepath.Join(dir, "k3sm")
	script := "#!/bin/sh\n[ \"$1 $2\" = \"version --short\" ] || exit 2\n[ -z \"$K3SM_LEAK_CHECK$HOME\" ] || exit 3\necho 0.1.8-rc.0\n"
	if err := os.WriteFile(bin, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	got, err := binaryVersionOwnedBy(bin, uint32(os.Getuid()))
	if err != nil || got != "0.1.8-rc.0" {
		t.Fatalf("BinaryVersion = %q, %v; want the binary's own answer", got, err)
	}
	if _, err := (DarwinStagingFS{}).BinaryVersion(filepath.Join(dir, "absent")); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("BinaryVersion of an absent binary = %v, want fs.ErrNotExist", err)
	}
}

// TestDarwinBinaryVersionRefusesUnsafeBinary pins the checks made before the
// installed binary is run as root: a symlink, a file of another owner and a
// group-writable file are refused without being executed.
func TestDarwinBinaryVersionRefusesUnsafeBinary(t *testing.T) {
	dir := t.TempDir()
	marker := filepath.Join(dir, "ran")
	script := "#!/bin/sh\ntouch " + marker + "\necho 0.1.8-rc.0\n"
	bin := filepath.Join(dir, "k3sm")
	if err := os.WriteFile(bin, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "link")
	if err := os.Symlink(bin, link); err != nil {
		t.Fatal(err)
	}
	uid := uint32(os.Getuid())
	if _, err := binaryVersionOwnedBy(link, uid); err == nil {
		t.Error("a symlink was run")
	}
	if _, err := binaryVersionOwnedBy(bin, uid+1); err == nil {
		t.Error("a file of another owner was run")
	}
	if _, err := (DarwinStagingFS{}).BinaryVersion(bin); err == nil && os.Getuid() != 0 {
		t.Error("a non-root-owned file was run by BinaryVersion")
	}
	gw := filepath.Join(dir, "gw")
	if err := os.WriteFile(gw, []byte(script), 0o775); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(gw, 0o775); err != nil {
		t.Fatal(err)
	}
	if _, err := binaryVersionOwnedBy(gw, uid); err == nil {
		t.Error("a group-writable file was run")
	}
	if _, err := os.Stat(marker); err == nil {
		t.Error("an unsafe binary was executed")
	}
}

// TestDarwinBinaryVersionKillsForkedChildren proves a binary that forks a
// sleeper does not leave it running once the version run is over.
func TestDarwinBinaryVersionKillsForkedChildren(t *testing.T) {
	dir := t.TempDir()
	pidFile := filepath.Join(dir, "pid")
	bin := filepath.Join(dir, "k3sm")
	script := "#!/bin/sh\nsleep 60 >/dev/null 2>&1 </dev/null &\necho $! > " + pidFile + "\necho 0.1.8-rc.0\n"
	if err := os.WriteFile(bin, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	if got, err := binaryVersionOwnedBy(bin, uint32(os.Getuid())); err != nil || got != "0.1.8-rc.0" {
		t.Fatalf("BinaryVersion = %q, %v", got, err)
	}
	raw, err := os.ReadFile(pidFile)
	if err != nil {
		t.Fatal(err)
	}
	pid, err := strconv.Atoi(strings.TrimSpace(string(raw)))
	if err != nil {
		t.Fatal(err)
	}
	if err := syscall.Kill(pid, 0); errors.Is(err, syscall.EPERM) {
		t.Skipf("the sandbox (a pod's profile) refuses signals to a grandchild, so neither the kill nor its effect can be observed (pid %d): %v", pid, err)
	}
	for deadline := time.Now().Add(3 * time.Second); time.Now().Before(deadline); time.Sleep(50 * time.Millisecond) {
		if err := syscall.Kill(pid, 0); errors.Is(err, syscall.ESRCH) {
			return
		}
	}
	_ = syscall.Kill(pid, syscall.SIGKILL)
	t.Errorf("the forked sleeper %d outlived the version run", pid)
}
