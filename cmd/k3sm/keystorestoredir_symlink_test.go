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
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"syscall"
	"testing"

	"k3sm.io/k3sm/pkg/install"
	"k3sm.io/k3sm/pkg/keystore"
)

// repairCommand is a chown, chmod or chflags named in a remedy, with what
// follows it and the text before it.
var repairCommand = regexp.MustCompile(`\b(chown|chmod|chflags)\b`)

// symlinkGuard is the test ! -L <path> && a command may follow instead of
// taking -h.
var symlinkGuard = regexp.MustCompile(`test ! -L \S+ && (sudo )?$`)

// symlinkUnsafeRepairs returns every chown, chmod or chflags text names
// that would follow a symlink: one whose first argument is not -h and that
// is not preceded by test ! -L <path> &&.
func symlinkUnsafeRepairs(text string) []string {
	var bad []string
	for _, m := range repairCommand.FindAllStringIndex(text, -1) {
		rest := strings.Fields(text[m[1]:])
		if len(rest) > 0 && strings.TrimRight(rest[0], ",;)") == "-h" {
			continue
		}
		if symlinkGuard.MatchString(text[:m[0]]) {
			continue
		}
		end := min(len(text), m[1]+40)
		bad = append(bad, text[m[0]:end])
	}
	return bad
}

// unguardedRepair reports whether text names a chown, chmod or chflags
// that is not behind, in this order, the server's stop, the check that no
// process of the service user is left, and the checks that the path is a
// directory and no symlink.
func unguardedRepair(text string) bool {
	m := repairCommand.FindStringIndex(text)
	if m == nil {
		return false
	}
	before := text[:m[0]]
	for _, guard := range []string{"sudo k3sm stop && ", "! pgrep -u ", " && sudo test -d ", " && sudo test ! -L ", " && sudo "} {
		i := strings.Index(before, guard)
		if i < 0 {
			return true
		}
		before = before[i+len(guard):]
	}
	return false
}

// TestStoreDirRepairIsSymlinkSafe: every root repair command a store
// directory remedy can name (storeDirRefusedRepair of a directory,
// storeDirAccessRepair over every denial shape) takes -h or is guarded by
// test ! -L, since the service user can plant a symlink at the store
// directory and a root chown, chmod or chflags that followed it would
// change whatever it points at; and each comes after the stop of the server
// and the checks that the path is a directory (unguardedRepair). A denial
// that found anything but a directory names none.
func TestStoreDirRepairIsSymlinkSafe(t *testing.T) {
	const uid, gid = 270, 270
	refused := storeDirRefusedRepair(errors.New("refused"), keystore.Config{Dir: "/var/lib/k3sm/server/keystore", UID: uid, GID: gid})
	texts := []string{refused}
	for _, cause := range []keystore.DenialCause{keystore.DeniedParent, keystore.DeniedForeign, keystore.DeniedOwn} {
		for bits := range 1 << 6 {
			for _, owner := range []uint32{0, uid, 501} {
				for _, mode := range []fs.FileMode{0, 0o700} {
					d := keystore.DirDenial{
						Cause:       cause,
						Path:        "/var/lib/k3sm/server/keystore",
						Unreachable: bits&1 != 0,
						Immutable:   bits&2 != 0,
						ACL:         bits&4 != 0,
						ACLUnknown:  bits&8 != 0,
						Known:       bits&16 != 0,
						NotDir:      bits&32 != 0,
						Owner:       owner,
						Mode:        mode,
					}
					text := storeDirAccessRepair(d, uid, gid)
					if d.NotDir && repairCommand.MatchString(text) {
						t.Errorf("the remedy for something other than a directory names a repair: %s", text)
					}
					texts = append(texts, text)
				}
			}
		}
	}
	commands := 0
	for _, text := range texts {
		commands += len(repairCommand.FindAllString(text, -1))
		if bad := symlinkUnsafeRepairs(text); len(bad) > 0 {
			t.Errorf("a remedy names a root repair that follows a symlink, %q, in: %s", bad, text)
		}
		if unguardedRepair(text) {
			t.Errorf("a remedy names a root repair before the server is stopped and the path checked: %s", text)
		}
	}
	if commands == 0 {
		t.Fatal("no remedy named a repair command: the parse found nothing to check")
	}
	if bad := symlinkUnsafeRepairs("chown 270:270 /p, then test ! -L /p && chmod 700 /p, then chmod -h -N /p"); len(bad) != 1 || !strings.HasPrefix(bad[0], "chown 270") {
		t.Fatalf("the parse itself: %q, want the one unguarded chown", bad)
	}
	if !unguardedRepair("sudo k3sm stop && ! pgrep -u 270 && sudo chown -h 270:270 /p") {
		t.Fatal("the parse itself: a chown with no test -d before it passes as guarded")
	}
}

// TestStoreDirRemedyForNonDirectory: whatever but a directory is at the
// store directory's path, a file, a hard link to another file, a symlink or
// a FIFO, the server's and doctor's remedy is to remove that one name with
// the server stopped, and names no chown, chmod or chflags: a hard link is
// the file it names, so -h would not keep root from handing that file to the
// service user. A directory's remedy is the other shape, its changes behind
// the stop and the checks. A socket has no row: the store refuses whatever
// Lstat says is no directory, before any open, so it takes the FIFO's path,
// and making one would open a real socket in a unit test.
func TestStoreDirRemedyForNonDirectory(t *testing.T) {
	for _, tt := range []struct {
		name  string
		plant func(t *testing.T, dir string) error
		isDir bool
	}{
		{name: "a regular file", plant: func(_ *testing.T, dir string) error {
			return os.WriteFile(dir, []byte("x"), 0o600)
		}},
		{name: "a hard link", plant: func(t *testing.T, dir string) error {
			other := filepath.Join(filepath.Dir(dir), "other")
			if err := os.WriteFile(other, []byte("x"), 0o600); err != nil {
				return err
			}
			return os.Link(other, dir)
		}},
		{name: "a symlink to a directory", plant: func(t *testing.T, dir string) error {
			return os.Symlink(t.TempDir(), dir)
		}},
		{name: "a FIFO", plant: func(_ *testing.T, dir string) error {
			return syscall.Mkfifo(dir, 0o600)
		}},
		{name: "a directory of a wider mode", isDir: true, plant: func(_ *testing.T, dir string) error {
			if err := os.Mkdir(dir, 0o700); err != nil {
				return err
			}
			return os.Chmod(dir, 0o755)
		}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			f, _ := installedWiringFixture(t, false)
			storeCfg := f.deps.layout(f.deps.workDir)
			storeCfg.UID, storeCfg.GID = uint32(os.Getuid()), uint32(os.Getgid())
			if err := tt.plant(t, storeCfg.Dir); err != nil {
				t.Fatal(err)
			}
			store := keystore.New(storeCfg)
			for who, step := range map[string]error{
				"the server": serverStoreDir(store, storeCfg)(t.Context()),
				"doctor":     doctorStoreDir(store, storeCfg)(t.Context()),
			} {
				if step == nil {
					t.Fatalf("%s accepts it", who)
				}
				text := step.Error()
				stop, remove := strings.Index(text, "sudo k3sm stop && ! pgrep -u "), strings.Index(text, "sudo rm "+install.ShellQuote(storeCfg.Dir)+"`")
				if tt.isDir {
					if !repairCommand.MatchString(text) || unguardedRepair(text) || remove >= 0 || !strings.Contains(text, "sudo rmdir "+install.ShellQuote(storeCfg.Dir)+"`") {
						t.Errorf("%s: %s; want guarded changes, or rmdir, of the directory", who, text)
					}
					continue
				}
				if repairCommand.MatchString(text) || strings.Contains(text, storeDirRepair) {
					t.Errorf("%s names an owner, mode or flag change of something that is not a directory: %s", who, text)
				}
				if stop < 0 || remove < stop {
					t.Errorf("%s: %s; want sudo rm of the one path, after the server's stop", who, text)
				}
			}
		})
	}
}

// TestStoreDirRemedyCommands pins the commands of each store directory
// remedy as literals: every path is one quoted shell word, the check that no
// process of the service user is left stays between the stop and the first
// change, and the start of the node is a command of its own, so a check that
// stops the first never leaves the node with no way back. Each remedy also
// says that the stop is the whole node's and how to end what the check
// finds.
func TestStoreDirRemedyCommands(t *testing.T) {
	const uid, gid = 270, 270
	const guard = "sudo k3sm stop && ! pgrep -u 270 && "
	recovery := []string{
		"sudo k3sm start",
		"ps -f -u 270",
		"sudo launchctl bootout user/270; sudo pkill -u 270",
	}
	for _, tt := range []struct {
		name    string
		dir     string
		quoted  string
		parentQ string // dir's parent, quoted
		asideQ  string // the name beside dir, quoted
	}{
		{"a plain path", "/var/lib/k3sm/server/keystore", `'/var/lib/k3sm/server/keystore'`, `'/var/lib/k3sm/server'`, `'/var/lib/k3sm/server/keystore.aside'`},
		{"a path with a space", "/Volumes/k3sm data/server/keystore", `'/Volumes/k3sm data/server/keystore'`, `'/Volumes/k3sm data/server'`, `'/Volumes/k3sm data/server/keystore.aside'`},
		{"a path with a single quote", "/Volumes/it's/server/keystore", `'/Volumes/it'\''s/server/keystore'`, `'/Volumes/it'\''s/server'`, `'/Volumes/it'\''s/server/keystore.aside'`},
	} {
		t.Run(tt.name, func(t *testing.T) {
			cfg := keystore.Config{Dir: tt.dir, UID: uid, GID: gid}
			checked := func(q string) string { return guard + "sudo test -d " + q + " && sudo test ! -L " + q + " && " }
			rmdir := guard + "sudo rmdir " + tt.quoted
			inspect := strings.TrimSuffix(guard, " && ")
			aside := guard + "sudo test ! -e " + tt.asideQ + " && sudo test ! -L " + tt.asideQ + " && sudo mv -n " + tt.quoted + " " + tt.asideQ
			all := "sudo chmod -h -N " + tt.quoted + " && sudo chown -h 270:270 " + tt.quoted + " && sudo chmod -h 700 " + tt.quoted
			for _, r := range []struct {
				name string
				text string
				want []string // the commands before the recovery's
			}{
				{"a refused directory", storeDirRefusedRepair(errors.New("refused"), cfg), []string{checked(tt.quoted) + all, rmdir}},
				{"not a directory", storeDirRemoveOnly(tt.dir, uid), []string{guard + "sudo rm " + tt.quoted}},
				{
					"an immutable directory of root's",
					storeDirAccessRepair(keystore.DirDenial{Cause: keystore.DeniedOwn, Path: tt.dir, Known: true, Immutable: true, Mode: 0o700}, uid, gid),
					[]string{checked(tt.quoted) + "sudo chflags -h nouchg,noschg " + tt.quoted + " && sudo chown -h 270:270 " + tt.quoted, rmdir},
				},
				{
					"nothing explains the denial",
					storeDirAccessRepair(keystore.DirDenial{Cause: keystore.DeniedOwn, Path: tt.dir, Known: true, Owner: uid, Mode: 0o700}, uid, gid),
					[]string{checked(tt.quoted) + all, rmdir},
				},
				{
					"a parent of a narrower mode",
					storeDirAccessRepair(keystore.DirDenial{Cause: keystore.DeniedParent, Path: filepath.Dir(tt.dir), Known: true, Owner: uid}, uid, gid),
					[]string{checked(tt.parentQ) + "sudo chmod -h 700 " + tt.parentQ},
				},
				{
					"an unreachable parent",
					storeDirAccessRepair(keystore.DirDenial{Cause: keystore.DeniedParent, Path: tt.dir, Unreachable: true}, uid, gid),
					[]string{checked(tt.parentQ) + "sudo chown -h root:wheel " + tt.parentQ + " && sudo chmod -h 755 " + tt.parentQ},
				},
				// Only the operator can judge these two, so the stop and the
				// check stand alone, before the move aside, and nothing deletes.
				{
					"a third uid's directory",
					storeDirAccessRepair(keystore.DirDenial{Cause: keystore.DeniedForeign, Path: tt.dir, Known: true, Owner: 501}, uid, gid),
					[]string{inspect, aside},
				},
				{
					"an unknown owner",
					storeDirAccessRepair(keystore.DirDenial{Cause: keystore.DeniedOwn, Path: tt.dir}, uid, gid),
					[]string{inspect, aside},
				},
			} {
				// The commands are what stands between backquotes.
				var got []string
				for i, part := range strings.Split(r.text, "`") {
					if i%2 == 1 {
						got = append(got, part)
					}
				}
				if want := append(r.want, recovery...); !slices.Equal(got, want) {
					t.Errorf("%s names the commands %q, want %q", r.name, got, want)
				}
				for _, want := range []string{"k3sm stop stops the whole node", "brings the node back at any point", "If (1) prints process IDs", "then run (1) again"} {
					if !strings.Contains(r.text, want) {
						t.Errorf("%s does not say %q: %s", r.name, want, r.text)
					}
				}
			}
		})
	}
}
