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
	"errors"
	"io/fs"
	"net"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"golang.org/x/sys/unix"
)

// The launcher-link half of the production darwin System, exercised against a
// REAL filesystem — unprivileged, in a per-case t.TempDir(). Everything these
// two functions decide is a filesystem judgement (what is at the path, what the
// parent's mode says), so a fake would be asserting the test's own model rather
// than the behaviour; and none of it needs privilege.
//
// Deliberately NOT parallel: several cases read os.Geteuid()-conditional
// branches and manipulate directory modes, and t.TempDir() cleanup of a mode-
// stripped directory is easier to reason about serially.
//
// One branch this table cannot reach on a live filesystem: the uid-0 half of the
// directory-trust check ("owned by uid N, not root"). It is gated on
// os.Geteuid()==0 precisely because an unprivileged run cannot chown a temp dir
// to root. That arm — and the wording of every refusal, which an operator has to
// act on — is asserted against the pure linkDirVerdict in
// TestEnsureSymlinkNamesTheRemedyForAnUntrustedLinkDir instead; what this table
// still owns is that the real Lstat-driven wrapper reaches those verdicts from
// an actual directory.

func TestEnsureSymlink(t *testing.T) {
	sys := darwinSystem{}

	for _, tc := range []struct {
		name string
		// setup prepares the case's temp root and returns the link path to ask
		// for and the target it must end up pointing at.
		setup func(t *testing.T, root string) (link, target string)
		// wantErr, when non-empty, is a substring the error must contain.
		wantErr string
	}{
		{
			name: "absent parent is created 0755",
			setup: func(t *testing.T, root string) (string, string) {
				return filepath.Join(root, "bin", "k3sm"), filepath.Join(root, "Library", "k3sm")
			},
		},
		{
			name: "absent link is created pointing at the target",
			setup: func(t *testing.T, root string) (string, string) {
				mkdir(t, filepath.Join(root, "bin"), 0o755)
				return filepath.Join(root, "bin", "k3sm"), filepath.Join(root, "Library", "k3sm")
			},
		},
		{
			name: "already-correct link is a no-op",
			setup: func(t *testing.T, root string) (string, string) {
				mkdir(t, filepath.Join(root, "bin"), 0o755)
				link, target := filepath.Join(root, "bin", "k3sm"), filepath.Join(root, "Library", "k3sm")
				if err := os.Symlink(target, link); err != nil {
					t.Fatal(err)
				}
				return link, target
			},
		},
		{
			name: "stale link pointing elsewhere is replaced",
			setup: func(t *testing.T, root string) (string, string) {
				mkdir(t, filepath.Join(root, "bin"), 0o755)
				link := filepath.Join(root, "bin", "k3sm")
				writeFile(t, filepath.Join(root, "other"))
				if err := os.Symlink(filepath.Join(root, "other"), link); err != nil {
					t.Fatal(err)
				}
				return link, filepath.Join(root, "Library", "k3sm")
			},
		},
		{
			name: "dangling link is replaced",
			setup: func(t *testing.T, root string) (string, string) {
				mkdir(t, filepath.Join(root, "bin"), 0o755)
				link := filepath.Join(root, "bin", "k3sm")
				if err := os.Symlink(filepath.Join(root, "gone"), link); err != nil {
					t.Fatal(err)
				}
				return link, filepath.Join(root, "Library", "k3sm")
			},
		},
		{
			name: "a regular file at the link path is never replaced",
			setup: func(t *testing.T, root string) (string, string) {
				mkdir(t, filepath.Join(root, "bin"), 0o755)
				link := filepath.Join(root, "bin", "k3sm")
				writeFile(t, link)
				return link, filepath.Join(root, "Library", "k3sm")
			},
			wantErr: "refusing to replace non-symlink",
		},
		{
			name: "a directory at the link path is never replaced",
			setup: func(t *testing.T, root string) (string, string) {
				mkdir(t, filepath.Join(root, "bin"), 0o755)
				link := filepath.Join(root, "bin", "k3sm")
				mkdir(t, link, 0o755)
				return link, filepath.Join(root, "Library", "k3sm")
			},
			wantErr: "refusing to replace non-symlink",
		},
		{
			name: "a group-writable link dir is refused",
			setup: func(t *testing.T, root string) (string, string) {
				mkdir(t, filepath.Join(root, "bin"), 0o775)
				return filepath.Join(root, "bin", "k3sm"), filepath.Join(root, "Library", "k3sm")
			},
			wantErr: "refusing to link the k3sm launcher into",
		},
		{
			name: "a world-writable link dir is refused",
			setup: func(t *testing.T, root string) (string, string) {
				mkdir(t, filepath.Join(root, "bin"), 0o757)
				return filepath.Join(root, "bin", "k3sm"), filepath.Join(root, "Library", "k3sm")
			},
			wantErr: "refusing to link the k3sm launcher into",
		},
		{
			name: "a link dir that is itself a symlink to a dir is refused",
			setup: func(t *testing.T, root string) (string, string) {
				mkdir(t, filepath.Join(root, "real"), 0o755)
				if err := os.Symlink(filepath.Join(root, "real"), filepath.Join(root, "bin")); err != nil {
					t.Fatal(err)
				}
				return filepath.Join(root, "bin", "k3sm"), filepath.Join(root, "Library", "k3sm")
			},
			wantErr: "refusing to link the k3sm launcher into",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			link, target := tc.setup(t, root)
			err := sys.EnsureSymlink(target, link)
			if tc.wantErr != "" {
				if err == nil {
					t.Fatalf("EnsureSymlink(%q, %q) = nil, want an error containing %q", target, link, tc.wantErr)
				}
				if !strings.Contains(err.Error(), tc.wantErr) {
					t.Fatalf("error = %v, want it to contain %q", err, tc.wantErr)
				}
				// A refusal must leave no temp link behind.
				assertNoTemps(t, filepath.Dir(link))
				return
			}
			if err != nil {
				t.Fatalf("EnsureSymlink(%q, %q): %v", target, link, err)
			}
			got, err := os.Readlink(link)
			if err != nil {
				t.Fatalf("readlink %s: %v", link, err)
			}
			if got != target {
				t.Errorf("link points at %q, want %q", got, target)
			}
			// The parent must be a directory at 0755 (created here or pre-made),
			// and when we are actually root it must be root-owned — the property
			// the trust check will assert on the NEXT install.
			parent := filepath.Dir(link)
			fi, err := os.Lstat(parent)
			if err != nil {
				t.Fatalf("lstat %s: %v", parent, err)
			}
			if !fi.IsDir() {
				t.Fatalf("%s is not a directory", parent)
			}
			if perm := fi.Mode().Perm(); perm&linkDirMaxMode != 0 {
				t.Errorf("link dir mode = %04o, want no group/other write", perm)
			}
			if os.Geteuid() == 0 {
				if err := checkLinkDirTrustVia(defaultLinkDirEnv(), parent, parent); err != nil {
					t.Errorf("link dir must satisfy the trust check after creation: %v", err)
				}
			}
			assertNoTemps(t, parent)
			// Idempotent: asking again for the same link is a no-op success.
			if err := sys.EnsureSymlink(target, link); err != nil {
				t.Errorf("second EnsureSymlink must be a no-op success, got %v", err)
			}
		})
	}
}

// TestLauncherSymlinkReadableUnderRestrictiveUmask pins the launcher link's mode: a symlink takes
// the process umask, so an install run under umask 077 used to leave the
// launcher link lrwx------ and the login user could not resolve `k3sm`. The
// already-correct early return kept such a link as it was. Both the fresh link
// and a pre-existing correct one made under 077 must come out with 0755 on the
// link itself.
//
// Not parallel: the umask is process-wide.
func TestLauncherSymlinkReadableUnderRestrictiveUmask(t *testing.T) {
	old := unix.Umask(0o077)
	defer unix.Umask(old)

	sys := darwinSystem{}
	for _, tc := range []struct {
		name     string
		existing bool
	}{
		{name: "no link yet"},
		{name: "already-correct link made under 077", existing: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			mkdir(t, filepath.Join(root, "bin"), 0o755)
			link, target := filepath.Join(root, "bin", "k3sm"), filepath.Join(root, "Library", "k3sm")
			if tc.existing {
				if err := os.Symlink(target, link); err != nil {
					t.Fatal(err)
				}
				fi, err := os.Lstat(link)
				if err != nil {
					t.Fatal(err)
				}
				if perm := fi.Mode().Perm(); perm != 0o700 {
					t.Fatalf("precondition: link made under umask 077 has mode %04o, want 0700", perm)
				}
			}
			if err := sys.EnsureSymlink(target, link); err != nil {
				t.Fatalf("EnsureSymlink(%q, %q): %v", target, link, err)
			}
			fi, err := os.Lstat(link)
			if err != nil {
				t.Fatalf("lstat %s: %v", link, err)
			}
			if perm := fi.Mode().Perm(); perm != 0o755 {
				t.Errorf("launcher link mode = %04o, want 0755", perm)
			}
		})
	}
}

// TestEnsureDataRoot exercises the data-root row of the ownership table
// against a REAL temp directory, unprivileged. The owner is the test process's
// own uid and gid (chowning to root needs privilege these tests never take), so
// what it pins is the MODE the root row names and the repair of a drifted one.
// It must NEVER call darwinSystem.EnsureServiceUser: that runs dscl against the
// live directory service, which is exactly the privileged operation this file's
// package comment says these tests avoid.
func TestEnsureDataRoot(t *testing.T) {
	root := t.TempDir()
	dir := filepath.Join(root, "data-root")
	uid, gid := os.Getuid(), os.Getgid()

	if err := ensureDataRootOwnedBy(dir, uid, gid); err != nil {
		t.Fatalf("ensureDataRootOwnedBy(%q): %v", dir, err)
	}
	fi, err := os.Stat(dir)
	if err != nil {
		t.Fatalf("stat %s: %v", dir, err)
	}
	if !fi.IsDir() {
		t.Fatalf("%s is not a directory", dir)
	}
	if perm := fi.Mode().Perm(); perm != StateRootMode {
		t.Errorf("mode = %04o, want %04o", perm, StateRootMode)
	}
	// A root an older build left at 0750 is repaired to the table's mode.
	if err := os.Chmod(dir, 0o750); err != nil {
		t.Fatalf("chmod: %v", err)
	}
	if err := ensureDataRootOwnedBy(dir, uid, gid); err != nil {
		t.Errorf("second ensureDataRootOwnedBy must succeed, got %v", err)
	}
	if fi, err := os.Stat(dir); err != nil || fi.Mode().Perm() != StateRootMode {
		t.Errorf("a drifted root was not repaired to %04o: %v %v", StateRootMode, fi.Mode(), err)
	}
}

// TestLogDirIsNotWorldReadableOnDisk is the on-disk half of
// TestLogDirIsNotWorldReadable (install_test.go, which pins the constants): it
// runs the real ensureLogDir against a real directory, unprivileged, in a
// t.TempDir().
//
// It uses the test process's own uid for BOTH owners and its own gid for the
// group: chowning to _k3sm, to root, or to group admin needs privilege this
// file's package comment says these tests never take, and what is under test is
// the MODE and the repair of an existing tree, not whether this process may
// hand a file to another user.
func TestLogDirIsNotWorldReadableOnDisk(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "k3sm")
	// The state an earlier build leaves behind: a 0755 directory whose logs
	// were created by launchd at the spawning job's umask.
	mkdir(t, dir, 0o755)
	server := filepath.Join(dir, filepath.Base(ServerLogPath()))
	if err := os.WriteFile(server, []byte("an existing line\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	// A file in the directory that is NOT one of the daemon logs. k3sm
	// does not own it and must not touch it.
	stranger := filepath.Join(dir, "someone-elses.log")
	if err := os.WriteFile(stranger, []byte("not ours\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	own := logOwnership{serviceUID: os.Getuid(), rootUID: os.Getuid(), gid: os.Getgid()}
	if err := ensureLogDir(dir, own); err != nil {
		t.Fatalf("ensureLogDir: %v", err)
	}

	assertMode(t, dir, LogDirMode)
	for _, f := range logFiles(dir, own) {
		assertMode(t, f.path, LogFileMode)
		fi, err := os.Stat(f.path)
		if err != nil {
			t.Fatalf("stat %s: %v", f.path, err)
		}
		if st, ok := fi.Sys().(*syscall.Stat_t); ok {
			if int(st.Uid) != f.uid {
				t.Errorf("%s owner uid = %d, want %d", f.path, st.Uid, f.uid)
			}
			if int(st.Gid) != own.gid {
				t.Errorf("%s owner gid = %d, want %d", f.path, st.Gid, own.gid)
			}
		}
	}

	// O_CREATE without O_TRUNC: repairing an install must not throw away the
	// log lines that are the reason someone is repairing it.
	if content, err := os.ReadFile(server); err != nil || string(content) != "an existing line\n" {
		t.Errorf("server.log content = %q (err %v), want it preserved", content, err)
	}
	assertMode(t, stranger, 0o644)

	// Idempotent: asking again for an already-correct tree is a no-op success.
	if err := ensureLogDir(dir, own); err != nil {
		t.Errorf("second ensureLogDir must be a no-op success, got %v", err)
	}
	assertMode(t, dir, LogDirMode)
}

func TestRemoveSymlink(t *testing.T) {
	sys := darwinSystem{}

	for _, tc := range []struct {
		name string
		// setup returns the link path to ask about and the target to judge it
		// against.
		setup       func(t *testing.T, root string) (link, target string)
		wantRemoved bool
		wantErr     string
		// wantGone asserts the path is absent afterwards; otherwise it must
		// still be there, untouched.
		wantGone bool
	}{
		{
			name: "a link pointing at our target is removed",
			setup: func(t *testing.T, root string) (string, string) {
				target := filepath.Join(root, "Library", "k3sm")
				link := filepath.Join(root, "k3sm")
				if err := os.Symlink(target, link); err != nil {
					t.Fatal(err)
				}
				return link, target
			},
			wantRemoved: true,
			wantGone:    true,
		},
		{
			name: "a link pointing somewhere else is kept",
			setup: func(t *testing.T, root string) (string, string) {
				link := filepath.Join(root, "k3sm")
				if err := os.Symlink(filepath.Join(root, "somebody-else"), link); err != nil {
					t.Fatal(err)
				}
				return link, filepath.Join(root, "Library", "k3sm")
			},
		},
		{
			name: "a regular file is never removed",
			setup: func(t *testing.T, root string) (string, string) {
				link := filepath.Join(root, "k3sm")
				writeFile(t, link)
				return link, filepath.Join(root, "Library", "k3sm")
			},
		},
		{
			name: "an absent link is a quiet no-op",
			setup: func(t *testing.T, root string) (string, string) {
				return filepath.Join(root, "k3sm"), filepath.Join(root, "Library", "k3sm")
			},
			wantGone: true,
		},
		{
			name: "a relative link path is refused",
			setup: func(t *testing.T, root string) (string, string) {
				return "usr/local/bin/k3sm", filepath.Join(root, "Library", "k3sm")
			},
			wantErr: "non-absolute",
			// Nothing was ever created at a relative path.
			wantGone: true,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			link, target := tc.setup(t, root)
			removed, err := sys.RemoveSymlink(link, target)
			if tc.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
					t.Fatalf("RemoveSymlink(%q, %q) error = %v, want it to contain %q", link, target, err, tc.wantErr)
				}
			} else if err != nil {
				t.Fatalf("RemoveSymlink(%q, %q): %v", link, target, err)
			}
			if removed != tc.wantRemoved {
				t.Errorf("removed = %v, want %v", removed, tc.wantRemoved)
			}
			_, statErr := os.Lstat(link)
			if tc.wantGone && statErr == nil {
				t.Errorf("%s must be gone", link)
			}
			if !tc.wantGone && statErr != nil {
				t.Errorf("%s must be left in place, got %v", link, statErr)
			}
		})
	}
}

// mkdir creates dir with an explicit mode. MkdirAll applies the process umask, so
// the mode is re-applied with Chmod — the group-writable cases depend on the bits
// actually landing.
func mkdir(t *testing.T, dir string, mode os.FileMode) {
	t.Helper()
	if err := os.MkdirAll(dir, mode); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, mode); err != nil {
		t.Fatal(err)
	}
}

func writeFile(t *testing.T, path string) {
	t.Helper()
	if err := os.WriteFile(path, []byte("not a symlink\n"), 0o644); err != nil {
		t.Fatal(err)
	}
}

// assertNoTemps proves the atomic-replacement temp link never survives a run —
// a leaked `k3sm.k3sm-tmp-<pid>` in /usr/local/bin would be litter in a directory
// k3sm was trusted with.
func assertNoTemps(t *testing.T, dir string) {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		return // the case never created the directory
	}
	for _, e := range entries {
		if strings.Contains(e.Name(), ".k3sm-tmp-") {
			t.Errorf("leaked temp link %s in %s", e.Name(), dir)
		}
	}
}

// stagingSystem is the System seam with the three methods stageJoinToken drives
// backed by the REAL filesystem, at the test process's own identity.
//
// The rest of the seam comes from the package's fake, which is never reached
// here: staging reads a file, judges its mode, and writes a copy, and all three
// of those are filesystem judgements a fake could only assert its own model of.
// The owner is this process because chowning to _k3sm needs privilege these
// tests never take, and what is under test is the mode, the repair and the
// temp-and-rename rather than whether this process may give a file away.
type stagingSystem struct {
	*fakeSystem
	uid, gid int
}

func (s stagingSystem) ReadFile(path string) ([]byte, error) { return os.ReadFile(path) }

func (s stagingSystem) ReadRegularFileWithMode(path string) ([]byte, fs.FileMode, error) {
	return readRegularFileWithMode(path)
}

func (s stagingSystem) WriteServiceUserFile(path string, contents []byte, _ uint32, mode, dirMode fs.FileMode) error {
	return writeServiceUserFile(path, contents, s.uid, s.gid, mode, dirMode)
}

// TestWriteServiceUserFileOnDisk is the on-disk half of the staged-token write.
//
// The fake records what the installer ASKED for; only this proves the darwin
// implementation does it. Everything it checks is a property a credential
// depends on: the directory and the file end up at the modes the caller named,
// a tree an earlier build left open is repaired rather than trusted, the
// temp-and-rename leaves nothing behind, and a parent that cannot be created is
// an error rather than a half-written token.
//
// Unprivileged, in a per-case t.TempDir(), with the process's own uid and gid —
// see stagingSystem for why the owner is not _k3sm.
func TestWriteServiceUserFileOnDisk(t *testing.T) {
	uid, gid := os.Getuid(), os.Getgid()
	const token = "K10abc123::node:s3cr3t\n"

	assertOwner := func(t *testing.T, path string) {
		t.Helper()
		fi, err := os.Stat(path)
		if err != nil {
			t.Fatalf("stat %s: %v", path, err)
		}
		st, ok := fi.Sys().(*syscall.Stat_t)
		if !ok {
			return
		}
		if int(st.Uid) != uid || int(st.Gid) != gid {
			t.Errorf("%s owner = %d:%d, want %d:%d", path, st.Uid, st.Gid, uid, gid)
		}
	}
	// noTempLeft asserts the directory holds exactly the names given. The
	// temp-and-rename creates a .k3sm-* file in the SAME directory (a rename
	// cannot cross a filesystem), so a leaked temp is a second copy of a
	// credential sitting beside the one that was wanted.
	noTempLeft := func(t *testing.T, dir string, want ...string) {
		t.Helper()
		entries, err := os.ReadDir(dir)
		if err != nil {
			t.Fatalf("read %s: %v", dir, err)
		}
		var got []string
		for _, e := range entries {
			got = append(got, e.Name())
		}
		if strings.Join(got, ",") != strings.Join(want, ",") {
			t.Errorf("%s holds %v, want exactly %v (a leaked temp file is a second copy of the token)", dir, got, want)
		}
	}

	t.Run("a fresh tree gets the directory and the file at the modes asked for", func(t *testing.T) {
		root := t.TempDir()
		dir := filepath.Join(root, agentWorkSubdir)
		path := filepath.Join(dir, agentTokenName)

		if err := writeServiceUserFile(path, []byte(token), uid, gid, AgentTokenFileMode, AgentTokenDirMode); err != nil {
			t.Fatalf("writeServiceUserFile: %v", err)
		}
		assertMode(t, dir, AgentTokenDirMode)
		assertMode(t, path, AgentTokenFileMode)
		assertOwner(t, dir)
		assertOwner(t, path)
		content, err := os.ReadFile(path)
		if err != nil || string(content) != token {
			t.Errorf("content = %q (err %v), want the token", content, err)
		}
		noTempLeft(t, dir, agentTokenName)
	})

	t.Run("an open tree from an earlier build is repaired, not trusted", func(t *testing.T) {
		root := t.TempDir()
		dir := filepath.Join(root, agentWorkSubdir)
		path := filepath.Join(dir, agentTokenName)
		// What a hand-run mkdir, or a build that wrote the token with the
		// prevailing umask, leaves behind: a directory every account can enter
		// and a credential every account can read.
		mkdir(t, dir, 0o755)
		if err := os.WriteFile(path, []byte("K10stale::node:old\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(path, 0o644); err != nil {
			t.Fatal(err)
		}

		if err := writeServiceUserFile(path, []byte(token), uid, gid, AgentTokenFileMode, AgentTokenDirMode); err != nil {
			t.Fatalf("writeServiceUserFile: %v", err)
		}
		assertMode(t, dir, AgentTokenDirMode)
		assertMode(t, path, AgentTokenFileMode)
		content, err := os.ReadFile(path)
		if err != nil || string(content) != token {
			t.Errorf("content = %q (err %v), want the new token to have replaced the stale one", content, err)
		}
		noTempLeft(t, dir, agentTokenName)
	})

	t.Run("a parent that cannot be created is an error and changes nothing", func(t *testing.T) {
		root := t.TempDir()
		// A regular file exactly where the directory has to go. MkdirAll cannot
		// proceed, and the one thing that must not happen is a partial write or
		// a mangled file in its place.
		blocker := filepath.Join(root, agentWorkSubdir)
		const notADir = "someone else's file\n"
		if err := os.WriteFile(blocker, []byte(notADir), 0o600); err != nil {
			t.Fatal(err)
		}
		path := filepath.Join(blocker, agentTokenName)

		if err := writeServiceUserFile(path, []byte(token), uid, gid, AgentTokenFileMode, AgentTokenDirMode); err == nil {
			t.Fatal("writeServiceUserFile succeeded with a regular file where the directory belongs")
		}
		content, err := os.ReadFile(blocker)
		if err != nil || string(content) != notADir {
			t.Errorf("the blocking file is now %q (err %v), want it untouched", content, err)
		}
		assertMode(t, blocker, 0o600)
	})

	t.Run("staging never modifies the operator's own file", func(t *testing.T) {
		root := t.TempDir()
		src := filepath.Join(root, "operator-token")
		if err := os.WriteFile(src, []byte(token), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(src, 0o600); err != nil {
			t.Fatal(err)
		}
		cfg := Config{DataRoot: filepath.Join(root, "data"), TokenFile: src}.withDefaults()
		sys := stagingSystem{fakeSystem: &fakeSystem{}, uid: uid, gid: gid}

		// Read the way Install reads it — once, at the preflight — and stage those
		// bytes: the two halves are separate functions now, and this is the pair.
		tokenText, _, err := operatorJoinToken(sys, cfg)
		if err != nil {
			t.Fatalf("operatorJoinToken: %v", err)
		}
		if err := stageJoinToken(sys, cfg, uint32(uid), tokenText); err != nil {
			t.Fatalf("stageJoinToken: %v", err)
		}
		staged, err := os.ReadFile(cfg.agentTokenPath())
		if err != nil || strings.TrimSpace(string(staged)) != strings.TrimSpace(token) {
			t.Fatalf("staged copy = %q (err %v), want the token", staged, err)
		}
		assertMode(t, cfg.agentTokenPath(), AgentTokenFileMode)
		// The operator's file is theirs: same bytes, same mode, still there. The
		// installer reads it and nothing else — deleting it is the operator's
		// decision, after the node is Ready.
		content, err := os.ReadFile(src)
		if err != nil || string(content) != token {
			t.Errorf("the operator's file = %q (err %v), want it untouched", content, err)
		}
		assertMode(t, src, 0o600)
	})

	t.Run("staging refuses an operator file anyone can read", func(t *testing.T) {
		root := t.TempDir()
		src := filepath.Join(root, "operator-token")
		if err := os.WriteFile(src, []byte(token), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(src, 0o644); err != nil {
			t.Fatal(err)
		}
		cfg := Config{DataRoot: filepath.Join(root, "data"), TokenFile: src}.withDefaults()
		sys := stagingSystem{fakeSystem: &fakeSystem{}, uid: uid, gid: gid}

		// The mode refusal belongs to the ONE reader of the operator's file, which
		// runs at the preflight before anything is written; staging never sees the
		// bytes of a file that was refused there.
		_, _, err := operatorJoinToken(sys, cfg)
		if err == nil {
			t.Fatal("operatorJoinToken accepted a world-readable join token file")
		}
		if !strings.Contains(err.Error(), "chmod -- 600 ") {
			t.Errorf("error %q does not name the remedy", err)
		}
		if strings.Contains(err.Error(), strings.TrimSpace(token)) {
			t.Errorf("the refusal echoed the token: %q", err)
		}
		if _, statErr := os.Stat(cfg.agentTokenPath()); statErr == nil {
			t.Error("a refused token was staged anyway")
		}
	})

	t.Run("operatorJoinToken refuses a symlinked token file rather than following it", func(t *testing.T) {
		// Reproduces the 2026-09-23 A1 audit finding: a separate FileMode-then-
		// ReadFile pair (the shape before this test existed) is two path-based
		// syscalls with no descriptor binding them together, so --token-file
		// pointed at a symlink got its MODE judged against the link (0600, if the
		// link itself is tightly permissioned) while its BYTES were read from
		// whatever the link resolved to. ReadRegularFileWithMode closes that by
		// getting both from one open, O_NOFOLLOW descriptor — this test proves the
		// symlink itself is refused outright, never resolved at all.
		root := t.TempDir()
		real := filepath.Join(root, "real-secret")
		if err := os.WriteFile(real, []byte("not a join token, just a file root can read"), 0o600); err != nil {
			t.Fatal(err)
		}
		link := filepath.Join(root, "operator-token")
		if err := os.Symlink(real, link); err != nil {
			t.Fatal(err)
		}
		cfg := Config{DataRoot: filepath.Join(root, "data"), TokenFile: link}.withDefaults()
		sys := stagingSystem{fakeSystem: &fakeSystem{}, uid: uid, gid: gid}

		_, _, err := operatorJoinToken(sys, cfg)
		if err == nil {
			t.Fatal("operatorJoinToken followed a symlink instead of refusing it")
		}
		if !errors.Is(err, ErrNotRegularFile) {
			t.Errorf("error = %v, want it to satisfy ErrNotRegularFile", err)
		}
		if strings.Contains(err.Error(), "not a join token, just a file root can read") {
			t.Errorf("the refusal echoed the symlink target's content: %q", err)
		}
	})
}

// TestWriteLaunchDaemonMode pins the plist writer's MODE half against a real
// filesystem: the mode asked for is the mode on disk, and a REWRITE tightens an
// existing wider mode rather than inheriting it.
//
// The rewrite case is the one that matters. os.WriteFile applies its mode only
// when it creates the file, so without the explicit chmod every Mac installed by
// an earlier build would have kept its 0644 server plist through the install
// that was supposed to tighten it, with nothing to show for the change.
//
// Ownership (root:wheel) is the one-line method above and is not exercised here:
// chowning a file to root needs privilege these tests never take.
func TestWriteLaunchDaemonMode(t *testing.T) {
	uid, gid := os.Getuid(), os.Getgid()

	t.Run("a fresh plist is written at the mode asked for", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "daemons", ServerLabel+".plist")
		if err := writeLaunchDaemon(path, []byte("<plist/>"), ServerPlistMode, uid, gid); err != nil {
			t.Fatalf("writeLaunchDaemon: %v", err)
		}
		assertMode(t, path, ServerPlistMode)
	})

	t.Run("a rewrite over a world-readable plist tightens it", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), ServerLabel+".plist")
		// The file an earlier build left: the admin token on the argv, 0644.
		if err := os.WriteFile(path, []byte("<plist>--token k3sm-old</plist>"), PlistMode); err != nil {
			t.Fatalf("seed the legacy plist: %v", err)
		}
		if err := writeLaunchDaemon(path, []byte("<plist/>"), ServerPlistMode, uid, gid); err != nil {
			t.Fatalf("writeLaunchDaemon: %v", err)
		}
		assertMode(t, path, ServerPlistMode)
		got, err := os.ReadFile(path)
		if err != nil || string(got) != "<plist/>" {
			t.Errorf("content = %q (err %v), want the rewritten plist", got, err)
		}
	})

	// refuseSymlinkAt fails its Lstat on a path that does not exist yet; the
	// writer tolerates exactly that (fs.ErrNotExist) and nothing else, so a
	// first install into an existing directory still writes the plist.
	t.Run("a missing plist in an existing dir passes the symlink guard", func(t *testing.T) {
		dir := t.TempDir()
		path := filepath.Join(dir, ServerLabel+".plist")
		if _, err := os.Lstat(path); !errors.Is(err, fs.ErrNotExist) {
			t.Fatalf("precondition: %s exists (err %v)", path, err)
		}
		if err := writeLaunchDaemon(path, []byte("<plist/>"), ServerPlistMode, uid, gid); err != nil {
			t.Fatalf("writeLaunchDaemon: %v", err)
		}
		assertRegularFile(t, path, "<plist/>")
		assertMode(t, path, ServerPlistMode)
	})

	t.Run("every other daemon keeps the conventional mode", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), NetdLabel+".plist")
		if err := writeLaunchDaemon(path, []byte("<plist/>"), plistMode(NetdLabel), uid, gid); err != nil {
			t.Fatalf("writeLaunchDaemon: %v", err)
		}
		assertMode(t, path, PlistMode)
	})
}

// TestReadRegularFileOnDisk exercises the no-follow read against a REAL
// filesystem, because the one thing it has to do cannot be observed through a
// fake: whether the kernel refuses the open. A fake asserts the test's own model
// of O_NOFOLLOW; only a real symlink proves the flag is on the open call.
//
// Unprivileged and serial, like every other on-disk table here.
func TestReadRegularFileOnDisk(t *testing.T) {
	t.Run("a regular file reads back verbatim", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "node.key")
		if err := os.WriteFile(path, []byte("the key bytes"), 0o600); err != nil {
			t.Fatalf("seed: %v", err)
		}
		got, err := readRegularFile(path)
		if err != nil {
			t.Fatalf("readRegularFile: %v", err)
		}
		if string(got) != "the key bytes" {
			t.Errorf("read %q, want %q", got, "the key bytes")
		}
	})

	t.Run("a symlink is refused and its target never read", func(t *testing.T) {
		dir := t.TempDir()
		target := filepath.Join(dir, "somebody-elses-secret")
		if err := os.WriteFile(target, []byte("not this node's key"), 0o600); err != nil {
			t.Fatalf("seed: %v", err)
		}
		path := filepath.Join(dir, "node.key")
		if err := os.Symlink(target, path); err != nil {
			t.Fatalf("symlink: %v", err)
		}
		got, err := readRegularFile(path)
		if err == nil {
			t.Fatalf("readRegularFile followed the symlink and returned %q", got)
		}
		if !errors.Is(err, ErrNotRegularFile) {
			t.Errorf("error %v does not match ErrNotRegularFile (callers tell this apart from absence)", err)
		}
		if strings.Contains(string(got), "not this node's key") {
			t.Errorf("the target's bytes were returned: %q", got)
		}
	})

	t.Run("a directory is refused", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "node.key")
		if err := os.Mkdir(path, 0o700); err != nil {
			t.Fatalf("seed: %v", err)
		}
		if _, err := readRegularFile(path); !errors.Is(err, ErrNotRegularFile) {
			t.Errorf("readRegularFile on a directory = %v, want ErrNotRegularFile", err)
		}
	})

	t.Run("a missing file keeps the fs.ErrNotExist posture", func(t *testing.T) {
		_, err := readRegularFile(filepath.Join(t.TempDir(), "node.key"))
		if !errors.Is(err, fs.ErrNotExist) {
			t.Errorf("readRegularFile on a missing path = %v, want an fs.ErrNotExist (absence is a posture, not a failure)", err)
		}
	})
}

// TestEnsureOwnedDirRefusesASymlink exercises ensureServiceOwnedDir and
// ensureRootOwnedDir against a REAL filesystem: os.MkdirAll no-ops against a
// path that already exists — including one that exists as a symlink — so the
// only thing standing between a planted symlink and a root-run Chown/Chmod
// following it to wherever it points is the Lstat guard added in each
// function. A fake asserting "MkdirAll was called, then Chown, then Chmod"
// would pass whether or not that guard existed; only a real symlink proves it.
//
// Unprivileged and serial, like every other on-disk table here: both functions
// chown to the CURRENT process's own uid/gid (a permitted no-op chown), which
// is enough to exercise the guard without needing root.
func TestEnsureOwnedDirRefusesASymlink(t *testing.T) {
	uid := os.Getuid()

	t.Run("ensureServiceOwnedDir", func(t *testing.T) {
		root := t.TempDir()
		elsewhere := filepath.Join(root, "elsewhere")
		mkdir(t, elsewhere, 0o755)
		dir := filepath.Join(root, "service-dir")
		if err := os.Symlink(elsewhere, dir); err != nil {
			t.Fatal(err)
		}

		err := ensureServiceOwnedDir(dir, uint32(uid), "test dir")
		if err == nil {
			t.Fatal("ensureServiceOwnedDir followed a symlink instead of refusing it")
		}
		if !errors.Is(err, errSymlinkRefused) {
			t.Errorf("error %q is not the symlink refusal", err)
		}
		assertMode(t, elsewhere, 0o755) // untouched: the target was never chowned/chmodded
	})

	// ensureRootOwnedDir is driven through ensureDirOwnedBy, the one body it is
	// spelled in, with the test process's own identity: chowning to root fails
	// EPERM unprivileged, which would refuse the symlink with or without the
	// guard and leave the target untouched for the wrong reason.
	t.Run("ensureRootOwnedDir", func(t *testing.T) {
		root := t.TempDir()
		elsewhere := filepath.Join(root, "elsewhere")
		mkdir(t, elsewhere, 0o755)
		dir := filepath.Join(root, "root-dir")
		if err := os.Symlink(elsewhere, dir); err != nil {
			t.Fatal(err)
		}

		err := ensureDirOwnedBy(dir, os.Getuid(), os.Getgid(), 0o700)
		if err == nil {
			t.Fatal("ensureRootOwnedDir followed a symlink instead of refusing it")
		}
		if !errors.Is(err, errSymlinkRefused) {
			t.Errorf("error %q is not the symlink refusal", err)
		}
		assertMode(t, elsewhere, 0o755)
	})
}

// TestEnsureDirOwnedRefusesSwappedSymlink drives ensureDirOwnedBy against a real
// filesystem, including a symlink swapped in after MkdirAll (the afterDirCreate
// hook) — the window a check-then-chmod-by-path leaves open — and one swapped in
// after the open (the afterDirOpen hook), which must not redirect the fchmod:
// it lands on the opened directory, now renamed away. Every case owns to the
// test process's own uid/gid, a permitted no-op chown, so a refusal is the
// guard's and never an EPERM; every case must leave the decoy's mode as it was.
func TestEnsureDirOwnedRefusesSwappedSymlink(t *testing.T) {
	const decoyMode = 0o755
	setHook := func(t *testing.T, hook *func(string), f func(string)) {
		prev := *hook
		*hook = f
		t.Cleanup(func() { *hook = prev })
	}
	swapForSymlink := func(t *testing.T, dir, decoy, movedTo string) func(string) {
		return func(string) {
			var err error
			if movedTo == "" {
				err = os.Remove(dir)
			} else {
				err = os.Rename(dir, movedTo)
			}
			if err != nil {
				t.Error(err)
			}
			if err := os.Symlink(decoy, dir); err != nil {
				t.Error(err)
			}
		}
	}
	cases := []struct {
		name string
		mode fs.FileMode
		// setup prepares the tree under root, may install hooks, and returns the
		// path to ensure and the directory that must end up with mode (empty
		// when the call must be refused).
		setup       func(t *testing.T, root, decoy string) (dir, applied string)
		wantErr     bool
		wantSymlink bool
	}{
		{name: "fresh dir is created with the mode", mode: 0o710,
			setup: func(t *testing.T, root, _ string) (string, string) {
				dir := filepath.Join(root, "fresh")
				return dir, dir
			}},
		{name: "existing dir with a wrong mode is repaired", mode: 0o710,
			setup: func(t *testing.T, root, _ string) (string, string) {
				dir := filepath.Join(root, "existing")
				mkdir(t, dir, 0o777)
				return dir, dir
			}},
		{name: "setgid bit lands on the directory", mode: fs.ModeSetgid | 0o2750,
			setup: func(t *testing.T, root, _ string) (string, string) {
				dir := filepath.Join(root, "setgid")
				mkdir(t, dir, 0o700)
				return dir, dir
			}},
		{name: "final component a symlink to another dir", mode: 0o710, wantErr: true, wantSymlink: true,
			setup: func(t *testing.T, root, decoy string) (string, string) {
				dir := filepath.Join(root, "link")
				if err := os.Symlink(decoy, dir); err != nil {
					t.Fatal(err)
				}
				return dir, ""
			}},
		{name: "symlink swapped in after MkdirAll", mode: 0o710, wantErr: true, wantSymlink: true,
			setup: func(t *testing.T, root, decoy string) (string, string) {
				dir := filepath.Join(root, "swapped")
				setHook(t, &afterDirCreate, swapForSymlink(t, dir, decoy, ""))
				return dir, ""
			}},
		{name: "symlink swapped in after the open", mode: 0o710,
			setup: func(t *testing.T, root, decoy string) (string, string) {
				dir := filepath.Join(root, "opened")
				moved := filepath.Join(root, "opened-moved")
				mkdir(t, dir, 0o777)
				setHook(t, &afterDirOpen, swapForSymlink(t, dir, decoy, moved))
				return dir, moved
			}},
		{name: "regular file at the path", mode: 0o710, wantErr: true,
			setup: func(t *testing.T, root, _ string) (string, string) {
				path := filepath.Join(root, "file")
				if err := os.WriteFile(path, nil, 0o644); err != nil {
					t.Fatal(err)
				}
				return path, ""
			}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			decoy := filepath.Join(root, "decoy")
			mkdir(t, decoy, decoyMode)
			dir, applied := tc.setup(t, root, decoy)

			err := ensureDirOwnedBy(dir, os.Getuid(), os.Getgid(), tc.mode)
			assertMode(t, decoy, decoyMode)
			if tc.wantErr {
				if err == nil {
					t.Fatalf("ensureDirOwnedBy(%s) succeeded, want a refusal", dir)
				}
				if !strings.Contains(err.Error(), dir) {
					t.Errorf("error %q does not name %s", err, dir)
				}
				if tc.wantSymlink && !errors.Is(err, errSymlinkRefused) {
					t.Errorf("error %q is not the symlink refusal", err)
				}
				return
			}
			if err != nil {
				t.Fatalf("ensureDirOwnedBy(%s): %v", dir, err)
			}
			fi, err := os.Lstat(applied)
			if err != nil {
				t.Fatal(err)
			}
			if !fi.IsDir() {
				t.Fatalf("%s is %v, want a directory", applied, fi.Mode())
			}
			const bits = fs.ModePerm | fs.ModeSetuid | fs.ModeSetgid | fs.ModeSticky
			if got := fi.Mode() & bits; got != tc.mode&bits {
				t.Errorf("%s mode = %v, want %v", applied, got, tc.mode&bits)
			}
		})
	}
}

// TestEnsureHelpersRefuseASymlink is TestEnsureOwnedDirRefusesASymlink for the
// sibling ensure-then-chown-by-path helpers: each case plants a symlink where
// the helper expects a directory (or, for the log file, a regular file) and
// asserts the refusal AND that the link's target kept its mode. Every helper
// takes the owner explicitly and is called with the test process's own
// identity, so without its guard each one succeeds by following the link: the
// nil-error check and the mode check both fail, not just the message.
func TestEnsureHelpersRefuseASymlink(t *testing.T) {
	uid, gid := os.Getuid(), os.Getgid()

	for _, tc := range []struct {
		name string
		// run plants its link under root, pointing at elsewhere (a 0755 dir),
		// and calls the helper.
		run func(t *testing.T, root, elsewhere string) error
		// victim is the path under elsewhere whose mode must survive, and its
		// mode as planted.
		victim     string
		victimMode os.FileMode
		// untouched, when set, runs after the refusal and asserts that no
		// privileged operation reached elsewhere (nothing written into it).
		untouched func(t *testing.T, elsewhere string)
	}{
		{
			name: "data root",
			run: func(t *testing.T, root, elsewhere string) error {
				dir := filepath.Join(root, "data-root")
				symlinkT(t, elsewhere, dir)
				return ensureDataRootOwnedBy(dir, uid, gid)
			},
			victimMode: 0o755,
		},
		{
			name: "log dir",
			run: func(t *testing.T, root, elsewhere string) error {
				dir := filepath.Join(root, "k3sm")
				symlinkT(t, elsewhere, dir)
				return ensureLogDir(dir, logOwnership{serviceUID: uid, rootUID: uid, gid: gid})
			},
			victimMode: 0o755,
		},
		{
			name: "log file",
			run: func(t *testing.T, root, elsewhere string) error {
				dir := filepath.Join(root, "k3sm")
				mkdir(t, dir, LogDirMode)
				victim := filepath.Join(elsewhere, "victim")
				if err := os.WriteFile(victim, []byte("not a log\n"), 0o644); err != nil {
					t.Fatal(err)
				}
				symlinkT(t, victim, filepath.Join(dir, filepath.Base(ServerLogPath())))
				return ensureLogDir(dir, logOwnership{serviceUID: uid, rootUID: uid, gid: gid})
			},
			victim:     "victim",
			victimMode: 0o644,
		},
		{
			name: "container log dir",
			run: func(t *testing.T, root, elsewhere string) error {
				dir := filepath.Join(root, "containers")
				symlinkT(t, elsewhere, dir)
				return ensureContainerLogDir(dir, uid, gid)
			},
			victimMode: 0o755,
		},
		{
			name: "service-user file parent",
			run: func(t *testing.T, root, elsewhere string) error {
				dir := filepath.Join(root, "creds")
				symlinkT(t, elsewhere, dir)
				return writeServiceUserFile(filepath.Join(dir, "token"), []byte("secret\n"), uid, gid, 0o600, 0o700)
			},
			victimMode: 0o755,
		},
		{
			// The install dir is refused before ditto and before any chown, so
			// the binary never lands in the link's target.
			name: "root-owned copy install dir",
			run: func(t *testing.T, root, elsewhere string) error {
				src := plantFile(t, filepath.Join(root, "k3sm-build"), "binary\n", 0o755)
				dir := filepath.Join(root, "bin")
				symlinkT(t, elsewhere, dir)
				return copyToRootOwned(src, filepath.Join(dir, "k3sm"), uid, gid)
			},
			victimMode: 0o755,
			untouched:  assertEmptyDir,
		},
		{
			// ditto replaces a pre-planted symlink with a regular file, so the
			// only reachable plant at dst is one swapped in after the copy; the
			// sabotage hook does exactly that, and the refusal must fire before
			// the by-path chown/chmod could follow it to the victim.
			name: "root-owned copy installed binary",
			run: func(t *testing.T, root, elsewhere string) error {
				src := plantFile(t, filepath.Join(root, "k3sm-build"), "binary\n", 0o755)
				dir := filepath.Join(root, "bin")
				mkdir(t, dir, 0o755)
				victim := plantFile(t, filepath.Join(elsewhere, "victim"), "not a binary\n", 0o644)
				dst := filepath.Join(dir, "k3sm")
				sabotageAt(t, dst, victim)
				return copyToRootOwned(src, dst, uid, gid)
			},
			victim:     "victim",
			victimMode: 0o644,
			untouched: func(t *testing.T, elsewhere string) {
				assertContent(t, filepath.Join(elsewhere, "victim"), "not a binary\n")
			},
		},
		{
			name: "launch daemon plist",
			run: func(t *testing.T, root, elsewhere string) error {
				dir := filepath.Join(root, "LaunchDaemons")
				mkdir(t, dir, 0o755)
				victim := plantFile(t, filepath.Join(elsewhere, "victim"), "not a plist\n", 0o644)
				plist := filepath.Join(dir, ServerLabel+".plist")
				symlinkT(t, victim, plist)
				return writeLaunchDaemon(plist, []byte("<plist/>"), ServerPlistMode, uid, gid)
			},
			victim:     "victim",
			victimMode: 0o644,
			untouched: func(t *testing.T, elsewhere string) {
				assertContent(t, filepath.Join(elsewhere, "victim"), "not a plist\n")
			},
		},
		{
			// A DANGLING link is still a link: the guard refuses it rather than
			// let os.WriteFile create the file at the link's target.
			name: "launch daemon plist dangling link",
			run: func(t *testing.T, root, elsewhere string) error {
				dir := filepath.Join(root, "LaunchDaemons")
				mkdir(t, dir, 0o755)
				plist := filepath.Join(dir, ServerLabel+".plist")
				symlinkT(t, filepath.Join(elsewhere, "created-through-the-link"), plist)
				return writeLaunchDaemon(plist, []byte("<plist/>"), ServerPlistMode, uid, gid)
			},
			victimMode: 0o755,
			untouched:  assertEmptyDir,
		},
		{
			name: "user kubeconfig dir",
			run: func(t *testing.T, root, elsewhere string) error {
				home := filepath.Join(root, "home")
				mkdir(t, home, 0o755)
				symlinkT(t, elsewhere, filepath.Join(home, ".kube"))
				return writeUserKubeconfig(home, uid, gid, adminContextName, []byte(adminKube))
			},
			victimMode: 0o755,
			untouched:  assertEmptyDir,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			elsewhere := filepath.Join(root, "elsewhere")
			mkdir(t, elsewhere, 0o755)

			err := tc.run(t, root, elsewhere)
			if err == nil {
				t.Fatal("followed a symlink instead of refusing it")
			}
			if !errors.Is(err, errSymlinkRefused) {
				t.Errorf("error %q is not the symlink refusal", err)
			}
			assertMode(t, filepath.Join(elsewhere, tc.victim), tc.victimMode)
			if tc.untouched != nil {
				tc.untouched(t, elsewhere)
			}
		})
	}
}

// TestOwnedWritesUseTheOpenDescriptor pins this contract: the writers that hand a
// freshly written credential to a lower-privileged principal must bind its
// owner and mode to the OPEN temp descriptor, never re-resolve the file by name
// inside a directory that principal can write, and must never publish an entry
// that is no longer the file they wrote.
//
// ownershipByPathSite fires where a by-path call once ran (just before the
// rename with the temp name, and after the rename with the published kubeconfig)
// and swaps that name for a symlink to a victim file OUTSIDE the writable
// directory. A same-directory victim would prove nothing: the principal already
// owns everything in there. Two things are asserted on every row:
//
//   - the victim keeps its mode, owner and content, so nothing privileged
//     followed the link;
//   - the destination is a regular file with the content this row expects,
//     never the planted symlink. A swapped temp name must make the write FAIL
//     with errTempSwapped and leave the previous destination in place, because
//     rename(2) would otherwise publish the symlink entry itself.
//
// Unprivileged: the owner handed over is the test process's own uid with a
// supplementary group different from the victim's, a chown the kernel permits
// without privilege and one that makes a followed chown observable.
func TestOwnedWritesUseTheOpenDescriptor(t *testing.T) {
	uid := os.Getuid()
	const oldToken = "K10old::node:old\n"

	for _, tc := range []struct {
		name string
		// run arms the sabotage hook, runs the writer under root (handing the
		// result to uid:gid) and asserts on the destination.
		run func(t *testing.T, root string, gid int, victim string)
	}{
		{
			name: "service-user file: temp name swapped before the rename",
			run: func(t *testing.T, root string, gid int, victim string) {
				dir := filepath.Join(root, "creds")
				mkdir(t, dir, 0o700)
				path := plantFile(t, filepath.Join(dir, "token"), oldToken, 0o600)
				sabotageMatching(t, func(name string) bool {
					return filepath.Dir(name) == dir && strings.HasPrefix(filepath.Base(name), ".k3sm-")
				}, victim)

				err := writeServiceUserFile(path, []byte("secret\n"), uid, gid, 0o600, 0o700)
				if !errors.Is(err, errTempSwapped) {
					t.Errorf("write = %v, want the swapped-temp refusal", err)
				}
				assertRegularFile(t, path, oldToken)
			},
		},
		{
			name: "user kubeconfig: temp name swapped before the rename",
			run: func(t *testing.T, root string, gid int, victim string) {
				home := filepath.Join(root, "home")
				kubeDir := filepath.Join(home, ".kube")
				mkdirAllT(t, kubeDir)
				path := plantFile(t, filepath.Join(kubeDir, "config"), existingKube, 0o600)
				sabotageMatching(t, func(name string) bool {
					return filepath.Dir(name) == kubeDir && strings.HasPrefix(filepath.Base(name), ".k3sm-kubeconfig-")
				}, victim)

				err := writeUserKubeconfig(home, uid, gid, adminContextName, []byte(adminKube))
				if !errors.Is(err, errTempSwapped) {
					t.Errorf("write = %v, want the swapped-temp refusal", err)
				}
				assertRegularFile(t, path, existingKube)
			},
		},
		{
			// The by-path chown this row guards ran AFTER the rename, on the
			// published name. Once published, the file is the target user's to
			// replace; what must hold is that the writer published a regular
			// file with the merged content (asserted at the moment of
			// publication, before the swap) and then acted on nothing by name.
			name: "user kubeconfig: published config swapped after the rename",
			run: func(t *testing.T, root string, gid int, victim string) {
				home := filepath.Join(root, "home")
				mkdir(t, home, 0o755)
				path := filepath.Join(home, ".kube", "config")
				want, err := mergeAdminKubeconfig(nil, []byte(adminKube), adminContextName)
				if err != nil {
					t.Fatal(err)
				}
				published := false
				sabotageMatching(t, func(name string) bool {
					if name != path {
						return false
					}
					published = true
					assertRegularFile(t, path, string(want))
					assertMode(t, path, 0o600)
					return true
				}, victim)

				if err := writeUserKubeconfig(home, uid, gid, adminContextName, []byte(adminKube)); err != nil {
					t.Fatalf("write: %v", err)
				}
				if !published {
					t.Error("the published config was never inspected")
				}
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			outside := filepath.Join(root, "outside")
			mkdir(t, outside, 0o755)
			const victimBody = "someone else's file\n"
			victim := plantFile(t, filepath.Join(outside, "victim"), victimBody, 0o644)
			before := statOwner(t, victim)
			gid := otherGroup(t, before.gid)

			tc.run(t, root, gid, victim)

			assertMode(t, victim, 0o644)
			if after := statOwner(t, victim); after != before {
				t.Errorf("victim %s owner changed %d:%d -> %d:%d: a by-path chown followed the swapped-in symlink",
					victim, before.uid, before.gid, after.uid, after.gid)
			}
			assertContent(t, victim, victimBody)
		})
	}
}

// assertRegularFile asserts path is a regular file (Lstat, so a symlink is seen
// as itself) holding exactly want.
func assertRegularFile(t *testing.T, path, want string) {
	t.Helper()
	fi, err := os.Lstat(path)
	if err != nil {
		t.Fatalf("lstat %s: %v", path, err)
	}
	if !fi.Mode().IsRegular() {
		t.Fatalf("%s is %v, want a regular file: a swapped entry was published", path, fi.Mode().Type())
	}
	assertContent(t, path, want)
}

// sabotageAt arms ownershipByPathSite for the rest of the test: when it fires
// for name, name is removed and replanted as a symlink to victim.
func sabotageAt(t *testing.T, name, victim string) {
	t.Helper()
	sabotageMatching(t, func(n string) bool { return n == name }, victim)
}

func sabotageMatching(t *testing.T, match func(string) bool, victim string) {
	t.Helper()
	orig := ownershipByPathSite
	fired := false
	ownershipByPathSite = func(name string) {
		if !match(name) {
			return
		}
		fired = true
		if err := os.Remove(name); err != nil {
			t.Errorf("sabotage: remove %s: %v", name, err)
			return
		}
		if err := os.Symlink(victim, name); err != nil {
			t.Errorf("sabotage: symlink %s -> %s: %v", name, victim, err)
		}
	}
	t.Cleanup(func() {
		ownershipByPathSite = orig
		if !fired {
			t.Error("sabotage hook never fired: the gate exercised nothing")
		}
	})
}

type fileOwner struct{ uid, gid uint32 }

func statOwner(t *testing.T, path string) fileOwner {
	t.Helper()
	fi, err := os.Lstat(path)
	if err != nil {
		t.Fatal(err)
	}
	st := fi.Sys().(*syscall.Stat_t)
	return fileOwner{uid: st.Uid, gid: st.Gid}
}

// otherGroup returns a group the test process belongs to that is not not, so a
// chown to it is permitted unprivileged and visible on the victim.
func otherGroup(t *testing.T, not uint32) int {
	t.Helper()
	groups, err := os.Getgroups()
	if err != nil {
		t.Fatal(err)
	}
	for _, g := range append([]int{os.Getgid()}, groups...) {
		if uint32(g) != not {
			return g
		}
	}
	t.Skip("the test process belongs to no group other than the victim's; a followed chown would be invisible")
	return 0
}

func plantFile(t *testing.T, path, body string, mode os.FileMode) string {
	t.Helper()
	if err := os.WriteFile(path, []byte(body), mode); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, mode); err != nil {
		t.Fatal(err)
	}
	return path
}

func assertContent(t *testing.T, path, want string) {
	t.Helper()
	got, err := os.ReadFile(path)
	if err != nil || string(got) != want {
		t.Errorf("%s = %q (err %v), want %q untouched", path, got, err, want)
	}
}

func assertEmptyDir(t *testing.T, dir string) {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 0 {
		t.Errorf("%s holds %d entries after a refusal, want none", dir, len(entries))
	}
}

func symlinkT(t *testing.T, target, link string) {
	t.Helper()
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
}

// TestAdoptTreeWalksByDescriptorAndNeverFollowsASymlink exercises the REAL
// adoption walk against a REAL filesystem, unprivileged.
//
// It is the half a fake cannot assert. The fake in install_test.go
// models the policy — which entries are adopted, in which order — but it has no
// descriptors, so the property this walk exists for (the object acted on is the
// object that was classified, even though a pod running as the service user can
// rename and re-link underneath it) is only observable here.
//
// Privilege is avoided the way ensureContainerLogDir's tests avoid it: adoptTree
// takes the uid it takes FROM and the uid it gives TO explicitly, so this test
// hands the tree from the test process to the test process. Every syscall on the
// path — openat, fstatat, fchown, fchownat — runs exactly as it does at install
// time; only the numbers are the caller's own.
//
// The symlink property is asserted by COUNT rather than by ownership, because a
// chown to one's own uid is invisible: the link points at a directory holding a
// file that WOULD be adopted if the walk followed it, so a walk that followed
// reports one more adoption than a walk that did not.
func TestAdoptTreeWalksByDescriptorAndNeverFollowsASymlink(t *testing.T) {
	me, myGroup := os.Getuid(), os.Getgid()

	t.Run("a pod tree is adopted parent-first and a planted symlink is stepped over", func(t *testing.T) {
		base := t.TempDir()
		root := filepath.Join(base, "pods")
		// What a walk that followed the link would reach: a directory outside
		// the tree, holding a file that satisfies every adoption rule.
		outside := filepath.Join(base, "outside")
		mkdirAllT(t, filepath.Join(outside, "container"))
		writeFileT(t, filepath.Join(outside, "container", "0.log"), "not yours")

		podDir := filepath.Join(root, "default_web-0_9f1c")
		mkdirAllT(t, filepath.Join(podDir, "web"))
		writeFileT(t, filepath.Join(podDir, "web", "0.log"), "hello")
		// Plantable by any process running as the service user, which every
		// native pod is, for the whole of an install.
		if err := os.Symlink(outside, filepath.Join(podDir, "escape")); err != nil {
			t.Fatalf("plant the symlink: %v", err)
		}
		// Debris at the root: neither is the <ns>_<pod>_<uid> shape.
		writeFileT(t, filepath.Join(root, "rotation.state"), "x")
		mkdirAllT(t, filepath.Join(root, "not-a-pod-dir", "deep"))

		rep, err := adoptTree(root, me, me, myGroup, podLogWalkMaxDepth, AdoptPodDirs)
		if err != nil {
			t.Fatalf("adoptTree: %v", err)
		}
		// The pod dir, its container dir and the log file. Not the escape link,
		// not anything through it, not the debris at the root.
		if rep.Adopted != 3 {
			t.Errorf("adopted %d entries, want 3 (the pod dir, its container dir, its log file); skipped = %v", rep.Adopted, rep.Skipped)
		}
		for _, want := range []string{
			filepath.Join(podDir, "escape"),
			filepath.Join(root, "rotation.state"),
			filepath.Join(root, "not-a-pod-dir"),
		} {
			if !skipReported(rep, want) {
				t.Errorf("%s was not reported to the operator; skipped = %v", want, rep.Skipped)
			}
		}
		// The link is still a link, pointing where it did: the walk neither
		// followed it nor replaced it.
		if got, err := os.Readlink(filepath.Join(podDir, "escape")); err != nil || got != outside {
			t.Errorf("the escape link is now %q (err %v), want %q untouched", got, err, outside)
		}
		// And nothing inside the tree was removed — this step is not a deleter.
		if _, err := os.Stat(filepath.Join(podDir, "web", "0.log")); err != nil {
			t.Errorf("the log file is gone: %v", err)
		}
	})

	t.Run("a symlink at the root of the tree is refused by O_NOFOLLOW rather than followed", func(t *testing.T) {
		base := t.TempDir()
		real := filepath.Join(base, "real")
		mkdirAllT(t, filepath.Join(real, "default_web-0_9f1c"))
		root := filepath.Join(base, "pods")
		if err := os.Symlink(real, root); err != nil {
			t.Fatalf("link the root: %v", err)
		}
		if _, err := adoptTree(root, me, me, myGroup, podLogWalkMaxDepth, AdoptPodDirs); err == nil {
			t.Fatal("adoptTree walked a tree whose root is a symlink")
		}
	})

	t.Run("the link directory hands over the links themselves and nothing they point at", func(t *testing.T) {
		base := t.TempDir()
		dir := filepath.Join(base, "containers")
		mkdirAllT(t, dir)
		target := filepath.Join(base, "pods", "default_web-0_9f1c", "web")
		mkdirAllT(t, target)
		writeFileT(t, filepath.Join(target, "0.log"), "hello")
		if err := os.Symlink(filepath.Join(target, "0.log"), filepath.Join(dir, "web-0_default_web-abc123.log")); err != nil {
			t.Fatalf("link: %v", err)
		}
		// A directory has no business here and is not a log link.
		mkdirAllT(t, filepath.Join(dir, "stray"))

		rep, err := adoptTree(dir, me, me, myGroup, 1, AdoptLogLinks)
		if err != nil {
			t.Fatalf("adoptTree: %v", err)
		}
		if rep.Adopted != 1 {
			t.Errorf("adopted %d entries, want 1 (the link itself); skipped = %v", rep.Adopted, rep.Skipped)
		}
		if !skipReported(rep, filepath.Join(dir, "stray")) {
			t.Errorf("the stray directory was not reported; skipped = %v", rep.Skipped)
		}
		// The link still resolves, and its target still exists: an lchown moves
		// the link, and nothing here ever touched the file it names.
		if _, err := os.Stat(filepath.Join(target, "0.log")); err != nil {
			t.Errorf("the link's target is gone: %v", err)
		}
	})

	t.Run("an absent tree keeps the missing-entry contract", func(t *testing.T) {
		_, err := adoptTree(filepath.Join(t.TempDir(), "nope"), me, me, myGroup, podLogWalkMaxDepth, AdoptPodDirs)
		if !errors.Is(err, fs.ErrNotExist) {
			t.Errorf("adoptTree on a missing tree = %v, want an fs.ErrNotExist", err)
		}
	})

	t.Run("the depth bound stops a tree deeper than k3sm walks", func(t *testing.T) {
		base := t.TempDir()
		root := filepath.Join(base, "pods")
		deep := filepath.Join(root, "default_web-0_9f1c")
		for i := 0; i < 6; i++ {
			deep = filepath.Join(deep, "d")
		}
		mkdirAllT(t, deep)
		writeFileT(t, filepath.Join(deep, "0.log"), "hello")

		rep, err := adoptTree(root, me, me, myGroup, 3, AdoptPodDirs)
		if err != nil {
			t.Fatalf("adoptTree: %v", err)
		}
		// The pod dir and two levels below it, and then a report instead of a
		// descent.
		if rep.Adopted != 3 {
			t.Errorf("adopted %d entries, want 3 under a depth bound of 3; skipped = %v", rep.Adopted, rep.Skipped)
		}
		if len(rep.Skipped) != 1 || !strings.Contains(rep.Skipped[0].Reason, "deeper than") {
			t.Errorf("skipped = %v, want one entry reported as too deep", rep.Skipped)
		}
	})
}

// skipReported reports whether path is one of the entries the walk told the
// operator about.
func skipReported(rep TreeAdoption, path string) bool {
	for _, s := range rep.Skipped {
		if s.Path == path {
			return true
		}
	}
	return false
}

// mkdirAllT and writeFileT are the two-line fixtures these cases build trees
// from; they fail the test rather than returning an error, because a fixture
// that cannot be laid down is not a result.
func mkdirAllT(t *testing.T, dir string) {
	t.Helper()
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatalf("mkdir %s: %v", dir, err)
	}
}

func writeFileT(t *testing.T, path, contents string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(contents), 0o600); err != nil {
		t.Fatalf("write %s: %v", path, err)
	}
}

// The staged-install-root primitives, exercised against a REAL filesystem —
// unprivileged, in a per-case t.TempDir(). Both are single syscalls whose whole
// value is what the kernel does, so a fake would be asserting the test's own
// model: renamex_np's RENAME_SWAP either exchanges two directories in one step
// or it does not, and flock either refuses the second holder or it does not.
//
// t.TempDir() sits on the Data volume, which is where /Library is firmlinked
// to, so the same-filesystem posture the swap depends on is the real one.

// TestSwapInstallRootOnDisk pins both publish branches and the exchange itself.
func TestSwapInstallRootOnDisk(t *testing.T) {
	sys := darwinSystem{}

	t.Run("a destination that exists is EXCHANGED, in one step", func(t *testing.T) {
		root := t.TempDir()
		live, staging := filepath.Join(root, "k3sm"), filepath.Join(root, "k3sm.swap")
		mustTree(t, live, map[string]string{"k3sm": "old binary", "bin/kine": "old kine"})
		mustTree(t, staging, map[string]string{"k3sm": "new binary", "bin/kine": "new kine", "k3sm-vmhost": "new helper"})

		previous, err := sys.SwapInstallRoot(staging, live)
		if err != nil {
			t.Fatalf("SwapInstallRoot: %v", err)
		}
		if !previous {
			t.Error("previous = false over an existing install root, want true")
		}
		// The new tree is live under the SAME name the plists exec...
		if got := mustRead(t, filepath.Join(live, "k3sm")); got != "new binary" {
			t.Errorf("the live binary is %q, want the staged one", got)
		}
		if got := mustRead(t, filepath.Join(live, "k3sm-vmhost")); got != "new helper" {
			t.Errorf("the live helper is %q, want the staged one", got)
		}
		// ...and the previous tree is intact at the staging path, which is what
		// makes the rollback possible until the reap.
		if got := mustRead(t, filepath.Join(staging, "k3sm")); got != "old binary" {
			t.Errorf("the previous binary is %q, want it preserved at the staging path", got)
		}
		if _, err := os.Lstat(filepath.Join(staging, "k3sm-vmhost")); !errors.Is(err, fs.ErrNotExist) {
			t.Error("the previous tree gained a file from the new one: this was a merge, not a swap")
		}

		// One more swap puts both back — the revert.
		if _, err := sys.SwapInstallRoot(staging, live); err != nil {
			t.Fatalf("reverse SwapInstallRoot: %v", err)
		}
		if got := mustRead(t, filepath.Join(live, "k3sm")); got != "old binary" {
			t.Errorf("after the reverse swap the live binary is %q, want the original", got)
		}
	})

	t.Run("an absent destination is a first install and takes a plain rename", func(t *testing.T) {
		root := t.TempDir()
		live, staging := filepath.Join(root, "k3sm"), filepath.Join(root, "k3sm.swap")
		mustTree(t, staging, map[string]string{"k3sm": "new binary"})

		previous, err := sys.SwapInstallRoot(staging, live)
		if err != nil {
			t.Fatalf("SwapInstallRoot: %v", err)
		}
		if previous {
			t.Error("previous = true with no install root on the Mac, want false")
		}
		if got := mustRead(t, filepath.Join(live, "k3sm")); got != "new binary" {
			t.Errorf("the live binary is %q, want the staged one", got)
		}
		// Nothing is left at the staging path, so there is nothing to reap.
		if _, err := os.Lstat(staging); !errors.Is(err, fs.ErrNotExist) {
			t.Errorf("the staging path survived a plain-rename publish: %v", err)
		}
	})

	t.Run("a missing staged tree fails and leaves the live one alone", func(t *testing.T) {
		root := t.TempDir()
		live, staging := filepath.Join(root, "k3sm"), filepath.Join(root, "k3sm.swap")
		mustTree(t, live, map[string]string{"k3sm": "old binary"})

		if _, err := sys.SwapInstallRoot(staging, live); err == nil {
			t.Fatal("SwapInstallRoot succeeded with nothing staged")
		}
		if got := mustRead(t, filepath.Join(live, "k3sm")); got != "old binary" {
			t.Errorf("a failed publish changed the live tree: %q", got)
		}
	})
}

// TestLockInstallOnDisk pins the real mutual exclusion: the second acquirer is
// refused immediately (never queued), and the release lets it through.
func TestLockInstallOnDisk(t *testing.T) {
	sys := darwinSystem{}
	path := filepath.Join(t.TempDir(), "k3sm.lock")

	unlock, err := sys.LockInstall(path)
	if err != nil {
		t.Fatalf("LockInstall: %v", err)
	}
	if _, err := sys.LockInstall(path); !errors.Is(err, ErrInstallInProgress) {
		t.Fatalf("the second acquisition = %v, want ErrInstallInProgress", err)
	}
	if err := unlock(); err != nil {
		t.Fatalf("unlock: %v", err)
	}
	second, err := sys.LockInstall(path)
	if err != nil {
		t.Fatalf("LockInstall after the release: %v", err)
	}
	if err := second(); err != nil {
		t.Fatalf("second unlock: %v", err)
	}
	// The lock file itself stays: it IS the lock's name, and removing it would
	// race the next acquirer onto a different inode.
	if _, err := os.Lstat(path); err != nil {
		t.Errorf("the lock file did not survive the release: %v", err)
	}
}

// TestInstallSpaceOnDisk pins the two stat families: the free space is a real
// number, a source directory contributes its whole tree, and an absent source
// contributes nothing rather than failing.
func TestInstallSpaceOnDisk(t *testing.T) {
	sys := darwinSystem{}
	root := t.TempDir()
	mustTree(t, filepath.Join(root, "cp-payload"), map[string]string{"kine": strings.Repeat("x", 4096), "kubectl": strings.Repeat("y", 2048)})
	binary := filepath.Join(root, "k3sm")
	if err := os.WriteFile(binary, []byte(strings.Repeat("z", 1024)), 0o644); err != nil {
		t.Fatalf("seed the binary: %v", err)
	}

	free, need, err := sys.InstallSpace(root, []string{binary, filepath.Join(root, "cp-payload"), filepath.Join(root, "not-built-yet")})
	if err != nil {
		t.Fatalf("InstallSpace: %v", err)
	}
	if free == 0 {
		t.Error("free = 0 on a writable temp dir")
	}
	if want := uint64(4096 + 2048 + 1024); need != want {
		t.Errorf("need = %d, want %d (the binary + the whole payload tree + nothing for the absent source)", need, want)
	}
}

// mustTree writes a tree of relative path -> content under root.
func mustTree(t *testing.T, root string, files map[string]string) {
	t.Helper()
	if err := os.MkdirAll(root, 0o755); err != nil {
		t.Fatalf("create %s: %v", root, err)
	}
	for rel, content := range files {
		path := filepath.Join(root, rel)
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatalf("create %s: %v", filepath.Dir(path), err)
		}
		if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
			t.Fatalf("write %s: %v", path, err)
		}
	}
}

// mustRead reads a file the test has just asserted should be there.
func mustRead(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	return string(b)
}

// TestEnsureRunDirAppliesTheRunRow is the on-disk half of the gate's (k): the
// real EnsureRunDir, against a real temp directory, leaves exactly the mode and
// group the ownership table's run row names. The owner is the test process's
// own uid, which is a member of staff, so no privilege is needed.
func TestEnsureRunDirAppliesTheRunRow(t *testing.T) {
	row, _ := OwnershipOf(StateRun)
	dir := filepath.Join(t.TempDir(), "run")
	if err := (darwinSystem{}).EnsureRunDir(dir, uint32(os.Getuid())); err != nil {
		t.Fatalf("EnsureRunDir: %v", err)
	}
	fi, err := os.Stat(dir)
	if err != nil {
		t.Fatalf("stat: %v", err)
	}
	if fi.Mode().Perm() != row.Mode {
		t.Errorf("mode = %04o, want the run row's %04o", fi.Mode().Perm(), row.Mode)
	}
	if st, ok := fi.Sys().(*syscall.Stat_t); ok && int(st.Gid) != row.GID {
		t.Errorf("gid = %d, want the run row's %d", st.Gid, row.GID)
	}
}

// TestReadOwnedRegularFileOnDisk is the on-disk half of the admin-token carry's
// read: the owner and mode come from the descriptor read, a symlink, a fifo
// and a unix socket are refused as non-regular (the fifo without parking the
// open), and a file past the limit is refused.
func TestReadOwnedRegularFileOnDisk(t *testing.T) {
	dir := t.TempDir()
	tok := filepath.Join(dir, "token")
	if err := os.WriteFile(tok, []byte("k3sm-tok\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Run("a regular file reports its owner and mode", func(t *testing.T) {
		b, e, err := readOwnedRegularFile(tok, 256)
		if err != nil {
			t.Fatalf("readOwnedRegularFile = %v", err)
		}
		if string(b) != "k3sm-tok\n" || e.UID != os.Getuid() || e.Mode != 0o600 || e.Kind != EntryRegular {
			t.Errorf("read %q as %+v, want the content, uid %d, mode 0600, regular", b, e, os.Getuid())
		}
	})
	t.Run("a symlink is refused", func(t *testing.T) {
		link := filepath.Join(dir, "link")
		if err := os.Symlink(tok, link); err != nil {
			t.Fatal(err)
		}
		if _, _, err := readOwnedRegularFile(link, 256); !errors.Is(err, ErrNotRegularFile) || errors.Is(err, ErrFileTooLarge) {
			t.Errorf("readOwnedRegularFile(symlink) = %v, want ErrNotRegularFile and not ErrFileTooLarge", err)
		}
	})
	t.Run("a fifo is refused without blocking", func(t *testing.T) {
		fifo := filepath.Join(dir, "fifo")
		if err := syscall.Mkfifo(fifo, 0o600); err != nil {
			t.Fatal(err)
		}
		if _, _, err := readOwnedRegularFile(fifo, 256); !errors.Is(err, ErrNotRegularFile) || errors.Is(err, ErrFileTooLarge) {
			t.Errorf("readOwnedRegularFile(fifo) = %v, want ErrNotRegularFile and not ErrFileTooLarge", err)
		}
	})
	t.Run("a unix socket is refused, not left as a retryable error", func(t *testing.T) {
		// open() of a socket fails (ENXIO or EOPNOTSUPP) before any fstat,
		// so the refusal must come from the open error. macOS caps a socket
		// path near 104 bytes, past which t.TempDir runs, so this one sits
		// under a short /tmp directory.
		sdir, err := os.MkdirTemp("/tmp", "k3sm")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.RemoveAll(sdir) })
		sock := filepath.Join(sdir, "s")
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
	})
	t.Run("a file past the limit is refused", func(t *testing.T) {
		// The read-past-limit path (a file that grows between fstat and
		// read) cannot be reached without racing a writer; the stat-size
		// refusal is the deterministic one.
		_, _, err := readOwnedRegularFile(tok, 4)
		if !errors.Is(err, ErrFileTooLarge) || errors.Is(err, ErrNotRegularFile) {
			t.Errorf("readOwnedRegularFile(oversize) = %v, want ErrFileTooLarge and not ErrNotRegularFile", err)
		}
	})
	t.Run("a missing file keeps the not-exist contract", func(t *testing.T) {
		if _, _, err := readOwnedRegularFile(filepath.Join(dir, "absent"), 256); !errors.Is(err, fs.ErrNotExist) {
			t.Errorf("readOwnedRegularFile(absent) = %v, want fs.ErrNotExist", err)
		}
	})
}

// TestEnsureFileOwnedBy exercises EnsureOwnedFile's body against a real
// filesystem, with the test process's own uid and gid (a permitted no-op
// chown): only a real symlink, directory and fifo prove the lstat, O_NOFOLLOW
// and fstat refusals, and that a refusal leaves the entry as it was.
func TestEnsureFileOwnedBy(t *testing.T) {
	uid, gid := os.Getuid(), os.Getgid()

	t.Run("an absent file is created at the mode", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "runtimed.lock")
		if err := ensureFileOwnedBy(path, uid, gid, 0o600); err != nil {
			t.Fatalf("ensureFileOwnedBy: %v", err)
		}
		assertMode(t, path, 0o600)
	})

	t.Run("an existing file keeps its content and is repaired to the mode", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "runtimed.lock")
		if err := os.WriteFile(path, []byte("123\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(path, 0o644); err != nil {
			t.Fatal(err)
		}
		if err := ensureFileOwnedBy(path, uid, gid, 0o600); err != nil {
			t.Fatalf("ensureFileOwnedBy: %v", err)
		}
		assertMode(t, path, 0o600)
		if b, err := os.ReadFile(path); err != nil || string(b) != "123\n" {
			t.Errorf("content = %q, %v; want it untouched", b, err)
		}
	})

	t.Run("a symlink is refused and its target left alone", func(t *testing.T) {
		root := t.TempDir()
		target := filepath.Join(root, "elsewhere")
		if err := os.WriteFile(target, nil, 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(target, 0o644); err != nil {
			t.Fatal(err)
		}
		path := filepath.Join(root, "runtimed.lock")
		if err := os.Symlink(target, path); err != nil {
			t.Fatal(err)
		}
		err := ensureFileOwnedBy(path, uid, gid, 0o600)
		if !errors.Is(err, ErrNotRegularFile) || !errors.Is(err, errSymlinkRefused) {
			t.Fatalf("ensureFileOwnedBy = %v, want the symlink refusal", err)
		}
		assertMode(t, target, 0o644)
		if fi, err := os.Lstat(path); err != nil || fi.Mode()&fs.ModeSymlink == 0 {
			t.Errorf("the symlink was not left in place: %v, %v", fi, err)
		}
	})

	t.Run("a dangling symlink is refused and nothing is created", func(t *testing.T) {
		root := t.TempDir()
		target := filepath.Join(root, "absent")
		path := filepath.Join(root, "runtimed.lock")
		if err := os.Symlink(target, path); err != nil {
			t.Fatal(err)
		}
		if err := ensureFileOwnedBy(path, uid, gid, 0o600); !errors.Is(err, ErrNotRegularFile) {
			t.Fatalf("ensureFileOwnedBy = %v, want ErrNotRegularFile", err)
		}
		if _, err := os.Lstat(target); !errors.Is(err, fs.ErrNotExist) {
			t.Errorf("the symlink's target was created: %v", err)
		}
	})

	t.Run("a directory is refused and left alone", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "runtimed.lock")
		mkdir(t, path, 0o755)
		if err := ensureFileOwnedBy(path, uid, gid, 0o600); !errors.Is(err, ErrNotRegularFile) {
			t.Fatalf("ensureFileOwnedBy = %v, want ErrNotRegularFile", err)
		}
		assertMode(t, path, 0o755)
	})

	t.Run("a hard link to another file is refused and neither name changes", func(t *testing.T) {
		root := t.TempDir()
		other := filepath.Join(root, "elsewhere")
		if err := os.WriteFile(other, []byte("secret\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(other, 0o644); err != nil {
			t.Fatal(err)
		}
		path := filepath.Join(root, "runtimed.lock")
		if err := os.Link(other, path); err != nil {
			t.Fatal(err)
		}
		before, err := os.Stat(other)
		if err != nil {
			t.Fatal(err)
		}
		err = ensureFileOwnedBy(path, uid, gid, 0o600)
		if !errors.Is(err, ErrNotRegularFile) || !errors.Is(err, errHardlinkRefused) {
			t.Fatalf("ensureFileOwnedBy = %v, want the hard link refusal", err)
		}
		for _, name := range []string{other, path} {
			fi, err := os.Lstat(name)
			if err != nil {
				t.Fatal(err)
			}
			st, bst := fi.Sys().(*syscall.Stat_t), before.Sys().(*syscall.Stat_t)
			if fi.Mode() != before.Mode() || st.Uid != bst.Uid || st.Gid != bst.Gid {
				t.Errorf("%s = %v %d:%d, want it untouched at %v %d:%d", name, fi.Mode(), st.Uid, st.Gid, before.Mode(), bst.Uid, bst.Gid)
			}
			if b, err := os.ReadFile(name); err != nil || string(b) != "secret\n" {
				t.Errorf("%s content = %q, %v; want it untouched", name, b, err)
			}
		}
	})

	t.Run("a fifo is refused without blocking", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "runtimed.lock")
		if err := syscall.Mkfifo(path, 0o644); err != nil {
			t.Fatal(err)
		}
		if err := ensureFileOwnedBy(path, uid, gid, 0o600); !errors.Is(err, ErrNotRegularFile) {
			t.Fatalf("ensureFileOwnedBy = %v, want ErrNotRegularFile", err)
		}
	})
}

// TestEnsureFileOwnedByRefusesHardlinkWithRemedy pins that the hard link refusal
// names the file to remove and that removing it is safe.
func TestEnsureFileOwnedByRefusesHardlinkWithRemedy(t *testing.T) {
	root := t.TempDir()
	other := filepath.Join(root, "elsewhere")
	if err := os.WriteFile(other, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(root, "runtimed.lock")
	if err := os.Link(other, path); err != nil {
		t.Fatal(err)
	}
	err := ensureFileOwnedBy(path, os.Getuid(), os.Getgid(), 0o600)
	if !errors.Is(err, errHardlinkRefused) || !errors.Is(err, ErrNotRegularFile) {
		t.Fatalf("ensureFileOwnedBy = %v, want the hard link refusal", err)
	}
	for _, want := range []string{"sudo rm -- " + shellQuote(path), "safe to remove", "no state"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error %q does not contain %q", err, want)
		}
	}
}

// TestEnsureFileOwnedByViaSeams proves the ownership is applied through the
// opened descriptor with the requested owner, and that an entry swapped to a
// symlink between the lstat and the open is refused.
func TestEnsureFileOwnedByViaSeams(t *testing.T) {
	t.Run("fchown is issued on the opened fd with a different owner", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "runtimed.lock")
		var openedFD, gotFD, gotUID, gotGID int
		calls := 0
		ops := fileOps{
			open: func(p string, m int, perm uint32) (int, error) {
				fd, err := unix.Open(p, m, perm)
				openedFD = fd
				return fd, err
			},
			fchown: func(fd, uid, gid int) error {
				calls++
				gotFD, gotUID, gotGID = fd, uid, gid
				return nil
			},
		}
		wantUID, wantGID := os.Getuid()+1, os.Getgid()+1
		if err := ensureFileOwnedByVia(ops, path, wantUID, wantGID, 0o600); err != nil {
			t.Fatalf("ensureFileOwnedByVia: %v", err)
		}
		if calls != 1 || gotFD != openedFD || gotUID != wantUID || gotGID != wantGID {
			t.Errorf("fchown calls=%d fd=%d owner=%d:%d, want 1 call on fd %d as %d:%d", calls, gotFD, gotUID, gotGID, openedFD, wantUID, wantGID)
		}
		assertMode(t, path, 0o600)
	})

	t.Run("a symlink swapped in after the lstat is refused", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "runtimed.lock")
		ops := fileOps{
			open: func(p string, m int, perm uint32) (int, error) {
				if m&unix.O_NOFOLLOW == 0 {
					t.Errorf("open flags %#x lack O_NOFOLLOW", m)
				}
				return -1, unix.ELOOP
			},
			fchown: func(fd, uid, gid int) error {
				t.Error("fchown was called after a refused open")
				return nil
			},
		}
		err := ensureFileOwnedByVia(ops, path, os.Getuid(), os.Getgid(), 0o600)
		if !errors.Is(err, ErrNotRegularFile) || !errors.Is(err, errSymlinkRefused) {
			t.Fatalf("ensureFileOwnedByVia = %v, want the symlink refusal", err)
		}
	})
}

// TestEnsureFileOwnedRefusalsNeverChown proves every refusal leaves the owner
// alone: the open carries O_NOFOLLOW, so a symlink swapped in after the lstat
// fails the open, and a hard link is refused on its link count. A fchown on
// either would hand another file to the service user.
func TestEnsureFileOwnedRefusalsNeverChown(t *testing.T) {
	failChown := func(t *testing.T) func(fd, uid, gid int) error {
		return func(fd, uid, gid int) error {
			t.Errorf("fchown(%d, %d, %d) was called on a refused entry", fd, uid, gid)
			return nil
		}
	}

	t.Run("the open carries O_NOFOLLOW so a swapped-in symlink is refused", func(t *testing.T) {
		dir := t.TempDir()
		path := filepath.Join(dir, "runtimed.lock")
		target := filepath.Join(dir, "target")
		if err := os.WriteFile(target, []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, nil, 0o600); err != nil {
			t.Fatal(err)
		}
		ops := fileOps{
			open: func(p string, m int, perm uint32) (int, error) {
				// The swap lands between the lstat and the open.
				if err := os.Remove(p); err != nil {
					t.Fatal(err)
				}
				if err := os.Symlink(target, p); err != nil {
					t.Fatal(err)
				}
				if m&unix.O_NOFOLLOW == 0 {
					t.Errorf("open flags %#x lack O_NOFOLLOW", m)
				}
				return unix.Open(p, m, perm)
			},
			fchown: failChown(t),
		}
		err := ensureFileOwnedByVia(ops, path, os.Getuid()+1, os.Getgid()+1, 0o600)
		if !errors.Is(err, ErrNotRegularFile) || !errors.Is(err, errSymlinkRefused) {
			t.Fatalf("ensureFileOwnedByVia = %v, want the symlink refusal", err)
		}
	})

	t.Run("a hard link is refused before any fchown", func(t *testing.T) {
		dir := t.TempDir()
		other := filepath.Join(dir, "other")
		path := filepath.Join(dir, "runtimed.lock")
		if err := os.WriteFile(other, []byte("keep"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Link(other, path); err != nil {
			t.Fatal(err)
		}
		ops := fileOps{open: unix.Open, fchown: failChown(t)}
		err := ensureFileOwnedByVia(ops, path, os.Getuid()+1, os.Getgid()+1, 0o644)
		if !errors.Is(err, ErrNotRegularFile) || !errors.Is(err, errHardlinkRefused) {
			t.Fatalf("ensureFileOwnedByVia = %v, want the hard-link refusal", err)
		}
	})
}

// TestEnsureFileOwnedRefusesNonRegular pins the two checks that keep a root
// fchown off anything but a regular file. A fifo or a directory swapped in
// between the lstat and the open opens read-only without error, so the fstat is
// what refuses it: the only guard for a fifo, whose link count is 1, and the one
// that names a directory correctly. The lstat refuses one already there before
// any open, which the fstat alone would hide if only the error were asserted.
func TestEnsureFileOwnedRefusesNonRegular(t *testing.T) {
	failChown := func(t *testing.T) func(fd, uid, gid int) error {
		return func(fd, uid, gid int) error {
			t.Errorf("fchown(%d, %d, %d) was called on a non-regular entry", fd, uid, gid)
			return nil
		}
	}

	swaps := []struct {
		name  string
		plant func(t *testing.T, path string)
		mode  fs.FileMode
		kind  fs.FileMode
	}{
		{
			name: "a fifo swapped in after the lstat",
			plant: func(t *testing.T, path string) {
				if err := syscall.Mkfifo(path, 0o644); err != nil {
					t.Fatal(err)
				}
				if err := os.Chmod(path, 0o644); err != nil {
					t.Fatal(err)
				}
			},
			mode: 0o644,
			kind: fs.ModeNamedPipe,
		},
		{
			name:  "a directory swapped in after the lstat",
			plant: func(t *testing.T, path string) { mkdir(t, path, 0o755) },
			mode:  0o755,
			kind:  fs.ModeDir,
		},
	}
	for _, tc := range swaps {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "runtimed.lock")
			if err := os.WriteFile(path, nil, 0o600); err != nil {
				t.Fatal(err)
			}
			swapped := false
			ops := fileOps{
				open: func(p string, m int, perm uint32) (int, error) {
					// Without O_NONBLOCK a fifo with no writer blocks this open
					// forever, so its absence fails here and opens nothing.
					if m&unix.O_NONBLOCK == 0 {
						t.Errorf("open flags %#x lack O_NONBLOCK", m)
						return -1, unix.EINVAL
					}
					if err := os.Remove(p); err != nil {
						t.Fatal(err)
					}
					tc.plant(t, p)
					swapped = true
					return unix.Open(p, m, perm)
				},
				fchown: failChown(t),
			}
			err := ensureFileOwnedByVia(ops, path, os.Getuid()+1, os.Getgid()+1, 0o600)
			if !swapped {
				t.Fatal("the open seam never ran, so nothing was swapped in")
			}
			if !errors.Is(err, ErrNotRegularFile) {
				t.Errorf("ensureFileOwnedByVia = %v, want ErrNotRegularFile", err)
			}
			// A directory has a link count above 1 on APFS, so without the type
			// check it is still refused, as a hard link with a wrong remedy.
			if errors.Is(err, errHardlinkRefused) {
				t.Errorf("ensureFileOwnedByVia = %v, want the type refusal, not the link count one", err)
			}
			fi, err := os.Lstat(path)
			if err != nil {
				t.Fatal(err)
			}
			if fi.Mode().Type() != tc.kind {
				t.Errorf("entry is now %v, want it left as %v", fi.Mode().Type(), tc.kind)
			}
			assertMode(t, path, tc.mode)
		})
	}

	t.Run("a fifo already there is refused before any open", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "runtimed.lock")
		if err := syscall.Mkfifo(path, 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(path, 0o644); err != nil {
			t.Fatal(err)
		}
		ops := fileOps{
			open: func(p string, m int, perm uint32) (int, error) {
				t.Errorf("open(%s) was called on an entry the lstat should refuse", p)
				return -1, unix.EACCES
			},
			fchown: failChown(t),
		}
		err := ensureFileOwnedByVia(ops, path, os.Getuid()+1, os.Getgid()+1, 0o600)
		if !errors.Is(err, ErrNotRegularFile) {
			t.Errorf("ensureFileOwnedByVia = %v, want ErrNotRegularFile", err)
		}
		fi, err := os.Lstat(path)
		if err != nil {
			t.Fatal(err)
		}
		if fi.Mode().Type() != fs.ModeNamedPipe {
			t.Errorf("entry is now %v, want the fifo left in place", fi.Mode().Type())
		}
		assertMode(t, path, 0o644)
	})
}

// TestLockDirectoryRemedy pins that a directory standing in for the lock file is
// refused as a non-regular entry, left as it was, with a remedy that works on a
// directory: `sudo rm` fails on one.
func TestLockDirectoryRemedy(t *testing.T) {
	path := filepath.Join(t.TempDir(), "runtimed.lock")
	if err := os.Mkdir(path, 0o755); err != nil {
		t.Fatal(err)
	}
	err := ensureFileOwnedBy(path, os.Getuid(), os.Getgid(), 0o600)
	if !errors.Is(err, ErrNotRegularFile) || errors.Is(err, errHardlinkRefused) {
		t.Fatalf("ensureFileOwnedBy = %v, want ErrNotRegularFile and not the hard link refusal", err)
	}
	for _, want := range []string{"directory", "sudo rmdir -- " + shellQuote(path), "sudo rm -rf -- " + shellQuote(path), "no state"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error %q does not contain %q", err, want)
		}
	}
	if strings.Contains(err.Error(), "sudo rm -- "+shellQuote(path)) {
		t.Errorf("error %q offers `sudo rm`, which fails on a directory", err)
	}
	if fi, statErr := os.Lstat(path); statErr != nil || !fi.IsDir() {
		t.Errorf("entry = %v, %v; want the directory left in place", fi, statErr)
	}
}
