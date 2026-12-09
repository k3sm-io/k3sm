//go:build darwin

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
	"bytes"
	"errors"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"golang.org/x/sys/unix"

	"k3sm.io/runtimed/pkg/shadowset"
)

// TestCloneOrCopyRegularCrossVolumeSSVToData exercises the real SSV -> Data
// cross-volume path that broke `sudo k3sm install` on macOS 26 Tahoe (B1965):
// /bin/bash sits on the Signed System Volume (/) while t.TempDir() sits on the
// Data volume (/System/Volumes/Data), so unix.Clonefile returns kernel EXDEV
// and cloneOrCopyRegular falls back to an exclusive byte copy that preserves
// every byte, produces a regular executable file, and satisfies both
// verifyAppleSigned (before re-signing) and AdHocSign + VerifyShadowCopy.
func TestCloneOrCopyRegularCrossVolumeSSVToData(t *testing.T) {
	const src = "/bin/bash"
	want, err := os.ReadFile(src)
	if err != nil {
		t.Fatalf("read %s: %v", src, err)
	}
	dir := t.TempDir()
	dst := filepath.Join(dir, "bash")

	var srcSt, dirSt unix.Stat_t
	if err := unix.Stat(src, &srcSt); err != nil {
		t.Fatalf("stat %s: %v", src, err)
	}
	if err := unix.Stat(dir, &dirSt); err != nil {
		t.Fatalf("stat %s: %v", dir, err)
	}

	orig := cloneFile
	var cloneErr error
	var cloneCalled bool
	cloneFile = func(s, d string) error {
		cloneCalled = true
		cloneErr = orig(s, d)
		return cloneErr
	}
	t.Cleanup(func() { cloneFile = orig })

	if err := cloneOrCopyRegular(src, dst, 0o755); err != nil {
		t.Fatalf("cloneOrCopyRegular(%s, %s): %v", src, dst, err)
	}
	if !cloneCalled {
		t.Fatal("cloneFile seam was not called")
	}
	if srcSt.Dev != dirSt.Dev && !errors.Is(cloneErr, unix.EXDEV) {
		t.Fatalf("cross-volume clonefile (%d -> %d) err = %v, want EXDEV", srcSt.Dev, dirSt.Dev, cloneErr)
	}

	fi, err := os.Lstat(dst)
	if err != nil {
		t.Fatalf("lstat %s: %v", dst, err)
	}
	if !fi.Mode().IsRegular() {
		t.Fatalf("dst mode = %s, want regular file", fi.Mode())
	}
	if fi.Mode().Perm() != 0o755 {
		t.Errorf("dst perm = %#o, want 0755", fi.Mode().Perm())
	}
	if err := unix.Access(dst, unix.X_OK); err != nil {
		t.Errorf("dst is not executable: %v", err)
	}
	got, err := os.ReadFile(dst)
	if err != nil {
		t.Fatalf("read %s: %v", dst, err)
	}
	if !bytes.Equal(got, want) {
		t.Fatalf("dst size = %d, want byte-identical copy of %s (%d bytes)", len(got), src, len(want))
	}
	if err := verifyAppleSigned(dst); err != nil {
		t.Fatalf("verifyAppleSigned before re-sign: %v", err)
	}
	sys := darwinSystem{}
	if err := sys.AdHocSign(dst); err != nil {
		t.Fatalf("AdHocSign: %v", err)
	}
	size, err := sys.VerifyShadowCopy(dst)
	if err != nil {
		t.Fatalf("VerifyShadowCopy: %v", err)
	}
	if size <= 0 {
		t.Errorf("VerifyShadowCopy size = %d, want > 0", size)
	}
}

// TestCloneOrCopyRegularFallbackOnUnsupported verifies both same-volume cloning
// and byte-copy fallback when cloneFile returns EXDEV, ENOTSUP, or
// errors.ErrUnsupported, including following symlinks on src.
func TestCloneOrCopyRegularFallbackOnUnsupported(t *testing.T) {
	payload := []byte("#!/bin/sh\necho shadow-fallback-ok\n")
	for _, tc := range []struct {
		name       string
		injectErr  error
		symlinkSrc bool
		mode       fs.FileMode
	}{
		{name: "same-volume clonefile succeeds", injectErr: nil, mode: 0o755},
		{name: "injected EXDEV falls back to byte copy", injectErr: unix.EXDEV, mode: 0o755},
		{name: "injected EXDEV follows symlinked src", injectErr: unix.EXDEV, symlinkSrc: true, mode: 0o700},
		{name: "injected ENOTSUP falls back to byte copy", injectErr: unix.ENOTSUP, mode: 0o755},
		{name: "injected ErrUnsupported falls back to byte copy", injectErr: errors.ErrUnsupported, mode: 0o640},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			realSrc := filepath.Join(dir, "real-src")
			if err := os.WriteFile(realSrc, payload, 0o755); err != nil {
				t.Fatal(err)
			}
			src := realSrc
			if tc.symlinkSrc {
				src = filepath.Join(dir, "link-src")
				if err := os.Symlink(realSrc, src); err != nil {
					t.Fatal(err)
				}
			}
			dst := filepath.Join(dir, "dst")

			if tc.injectErr != nil {
				orig := cloneFile
				cloneFile = func(_, _ string) error { return tc.injectErr }
				t.Cleanup(func() { cloneFile = orig })
			}

			if err := cloneOrCopyRegular(src, dst, tc.mode); err != nil {
				t.Fatalf("cloneOrCopyRegular: %v", err)
			}
			fi, err := os.Lstat(dst)
			if err != nil {
				t.Fatalf("lstat dst: %v", err)
			}
			if !fi.Mode().IsRegular() {
				t.Fatalf("dst mode = %s, want regular file", fi.Mode())
			}
			if tc.injectErr != nil && fi.Mode().Perm() != tc.mode {
				t.Errorf("dst perm = %#o, want %#o", fi.Mode().Perm(), tc.mode)
			}
			got, err := os.ReadFile(dst)
			if err != nil {
				t.Fatalf("read dst: %v", err)
			}
			if !bytes.Equal(got, payload) {
				t.Errorf("dst bytes = %q, want %q", got, payload)
			}
		})
	}
}

// TestCloneOrCopyRegularFailsClosed verifies that cloneFile errors other than
// EXDEV/ENOTSUP/ErrUnsupported (such as EACCES or EEXIST) fail closed without
// falling back or leaving a file at dst, and that non-regular sources are
// refused before cloneFile runs.
func TestCloneOrCopyRegularFailsClosed(t *testing.T) {
	t.Run("injected EACCES fails closed with no leftover dst", func(t *testing.T) {
		dir := t.TempDir()
		src := filepath.Join(dir, "src")
		dst := filepath.Join(dir, "dst")
		if err := os.WriteFile(src, []byte("secret"), 0o755); err != nil {
			t.Fatal(err)
		}
		orig := cloneFile
		cloneFile = func(_, _ string) error { return unix.EACCES }
		t.Cleanup(func() { cloneFile = orig })

		err := cloneOrCopyRegular(src, dst, 0o755)
		if !errors.Is(err, unix.EACCES) {
			t.Fatalf("cloneOrCopyRegular err = %v, want unix.EACCES", err)
		}
		if _, statErr := os.Lstat(dst); !errors.Is(statErr, fs.ErrNotExist) {
			t.Fatalf("lstat dst after EACCES = %v, want ErrNotExist", statErr)
		}
	})

	t.Run("non-regular directory source is refused before cloneFile", func(t *testing.T) {
		dir := t.TempDir()
		srcDir := filepath.Join(dir, "srcdir")
		if err := os.Mkdir(srcDir, 0o755); err != nil {
			t.Fatal(err)
		}
		dst := filepath.Join(dir, "dst")
		orig := cloneFile
		called := false
		cloneFile = func(_, _ string) error {
			called = true
			return nil
		}
		t.Cleanup(func() { cloneFile = orig })

		err := cloneOrCopyRegular(srcDir, dst, 0o755)
		if !errors.Is(err, ErrNotRegularFile) {
			t.Fatalf("cloneOrCopyRegular(dir) err = %v, want ErrNotRegularFile", err)
		}
		if called {
			t.Error("cloneFile was called for a directory source")
		}
		if _, statErr := os.Lstat(dst); !errors.Is(statErr, fs.ErrNotExist) {
			t.Fatalf("lstat dst = %v, want ErrNotExist", statErr)
		}
	})
}

// TestCloneOrCopyRegularRefusesPlantedSymlinkAtDst verifies that the EXDEV
// O_EXCL fallback refuses a planted symlink at dst (both pointing at an
// existing file and dangling) without writing through the symlink or touching
// its target.
func TestCloneOrCopyRegularRefusesPlantedSymlinkAtDst(t *testing.T) {
	orig := cloneFile
	cloneFile = func(_, _ string) error { return unix.EXDEV }
	t.Cleanup(func() { cloneFile = orig })

	t.Run("symlink to existing victim", func(t *testing.T) {
		dir := t.TempDir()
		src := filepath.Join(dir, "src")
		if err := os.WriteFile(src, []byte("attacker-chosen-overwrite"), 0o755); err != nil {
			t.Fatal(err)
		}
		victim := filepath.Join(dir, "victim")
		const wantVictim = "untouched-victim\n"
		if err := os.WriteFile(victim, []byte(wantVictim), 0o600); err != nil {
			t.Fatal(err)
		}
		dst := filepath.Join(dir, "dst")
		if err := os.Symlink(victim, dst); err != nil {
			t.Fatal(err)
		}

		err := cloneOrCopyRegular(src, dst, 0o755)
		if !errors.Is(err, fs.ErrExist) {
			t.Fatalf("cloneOrCopyRegular over planted symlink = %v, want fs.ErrExist", err)
		}
		got, readErr := os.ReadFile(victim)
		if readErr != nil {
			t.Fatalf("read victim: %v", readErr)
		}
		if string(got) != wantVictim {
			t.Fatalf("victim bytes = %q, want %q", got, wantVictim)
		}
		fi, statErr := os.Lstat(dst)
		if statErr != nil || fi.Mode()&fs.ModeSymlink == 0 {
			t.Fatalf("planted symlink at dst changed: fi=%v err=%v", fi, statErr)
		}
	})

	t.Run("dangling symlink", func(t *testing.T) {
		dir := t.TempDir()
		src := filepath.Join(dir, "src")
		if err := os.WriteFile(src, []byte("payload"), 0o755); err != nil {
			t.Fatal(err)
		}
		missingTarget := filepath.Join(dir, "missing-target")
		dst := filepath.Join(dir, "dst")
		if err := os.Symlink(missingTarget, dst); err != nil {
			t.Fatal(err)
		}

		err := cloneOrCopyRegular(src, dst, 0o755)
		if !errors.Is(err, fs.ErrExist) {
			t.Fatalf("cloneOrCopyRegular over dangling symlink = %v, want fs.ErrExist", err)
		}
		if _, statErr := os.Lstat(missingTarget); !errors.Is(statErr, fs.ErrNotExist) {
			t.Fatalf("dangling symlink target was created: %v", statErr)
		}
	})
}

// findToolchainDeveloperDir returns a Developer directory on this host that
// carries Toolchains/XcodeDefault.xctoolchain/usr/bin/install_name_tool, or ""
// when none is installed.
func findToolchainDeveloperDir() string {
	candidates := []string{
		filepath.Dir(filepath.Dir(shadowset.XcodeDeveloperBin)),
	}
	if out, err := exec.Command("/usr/bin/xcode-select", "-p").Output(); err == nil {
		if p := strings.TrimSpace(string(out)); p != "" {
			candidates = append(candidates, p)
		}
	}
	candidates = append(candidates, "/Library/Developer/CommandLineTools")
	for _, dev := range candidates {
		tool := filepath.Join(dev, "Toolchains", "XcodeDefault.xctoolchain", "usr", "bin", "install_name_tool")
		if fi, err := os.Stat(tool); err == nil && fi.Mode().IsRegular() {
			return dev
		}
	}
	return ""
}

// TestStageInstallNameTool exercises stageInstallNameTool both on the default
// clonefile path and under injected EXDEV (cross-volume byte-copy fallback),
// verifying that the staged install_name_tool and its @rpath dylibs have 0700
// permissions, pass verifyAppleSigned after chmod 0700, and execute cleanly to
// rewrite a Mach-O LC_RPATH.
func TestStageInstallNameTool(t *testing.T) {
	dev := findToolchainDeveloperDir()
	if dev == "" {
		t.Skip("SKIP: no Developer dir with XcodeDefault.xctoolchain install_name_tool on this host")
	}

	for _, tc := range []struct {
		name      string
		injectEXD bool
	}{
		{name: "default clonefile", injectEXD: false},
		{name: "injected EXDEV byte-copy fallback", injectEXD: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var calls int
			if tc.injectEXD {
				orig := cloneFile
				cloneFile = func(_, _ string) error {
					calls++
					return unix.EXDEV
				}
				t.Cleanup(func() { cloneFile = orig })
			}

			parent := t.TempDir()
			tool, cleanup, err := stageInstallNameTool(parent, dev)
			if err != nil {
				t.Fatalf("stageInstallNameTool: %v", err)
			}
			stageRoot := filepath.Dir(filepath.Dir(tool))
			defer func() {
				cleanup()
				if _, statErr := os.Lstat(stageRoot); !errors.Is(statErr, fs.ErrNotExist) {
					t.Errorf("cleanup left %s: %v", stageRoot, statErr)
				}
			}()

			if tc.injectEXD && calls == 0 {
				t.Fatal("expected cloneFile to be called under injected EXDEV")
			}

			fi, err := os.Lstat(tool)
			if err != nil {
				t.Fatalf("lstat staged tool: %v", err)
			}
			if !fi.Mode().IsRegular() || fi.Mode().Perm() != 0o700 {
				t.Fatalf("staged tool mode = %s (perm %#o), want regular 0700", fi.Mode(), fi.Mode().Perm())
			}
			if err := verifyAppleSigned(tool); err != nil {
				t.Fatalf("verifyAppleSigned(tool): %v", err)
			}

			libs, err := rpathImports(tool)
			if err != nil {
				t.Fatalf("rpathImports(tool): %v", err)
			}
			for _, name := range libs {
				libPath := filepath.Join(stageRoot, "lib", name)
				lfi, lerr := os.Lstat(libPath)
				if lerr != nil {
					t.Fatalf("lstat staged lib %s: %v", name, lerr)
				}
				if !lfi.Mode().IsRegular() || lfi.Mode().Perm() != 0o700 {
					t.Errorf("staged lib %s mode = %s (perm %#o), want regular 0700", name, lfi.Mode(), lfi.Mode().Perm())
				}
				if err := verifyAppleSigned(libPath); err != nil {
					t.Errorf("verifyAppleSigned(%s): %v", name, err)
				}
			}

			// Execute the staged 0700 install_name_tool (loading its staged
			// @rpath dylibs) under a minimal environment to rewrite a Mach-O.
			probe := filepath.Join(t.TempDir(), "probe")
			if err := cloneOrCopyRegular(tool, probe, 0o755); err != nil {
				t.Fatalf("prepare probe Mach-O: %v", err)
			}
			const wantRpath = "/Library/k3sm"
			rpaths, err := machoRpaths(probe)
			if err != nil {
				t.Fatalf("machoRpaths(probe): %v", err)
			}
			args := []string{"-add_rpath", wantRpath, probe}
			if len(rpaths) > 0 && len(rpaths[0]) > 0 {
				args = []string{"-rpath", rpaths[0][0], wantRpath, probe}
			}
			cmd := exec.Command(tool, args...)
			cmd.Env = []string{"PATH=/usr/bin:/bin"}
			if out, err := cmd.CombinedOutput(); err != nil {
				t.Fatalf("run staged install_name_tool %v: %v: %s", args, err, out)
			}
			after, err := machoRpaths(probe)
			if err != nil {
				t.Fatalf("machoRpaths(probe after edit): %v", err)
			}
			for i, slice := range after {
				if !slices.Contains(slice, wantRpath) {
					t.Errorf("slice %d rpaths = %v, want %q", i, slice, wantRpath)
				}
			}
		})
	}
}
