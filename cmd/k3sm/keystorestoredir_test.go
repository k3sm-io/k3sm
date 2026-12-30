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
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"k3sm.io/k3sm/pkg/install"
	"k3sm.io/k3sm/pkg/keystore"
	"k3sm.io/k3sm/pkg/keystore/socket"
)

// passingChecks is the supervisor's start checks over cfg, with the
// sandbox self-check and the server count faked to pass, as on a
// single-server node whose sandbox check works, and the uid pair the
// evaluator compares faked below the login range, which the test user is
// in; the store underneath judges by the test user's uid.
func passingChecks(cfg socket.SupervisorConfig) socket.Preconditions {
	return socket.Preconditions{
		EUID: func() int { return 277 }, ServiceUID: 277,
		IgnoresOwnership: cfg.IgnoresOwnership, EndPass: cfg.EndPass,
		CheckInstall: cfg.CheckInstall, MaintenanceMarked: cfg.MaintenanceMarked,
		StoreDir: cfg.StoreDir, OpenLogs: cfg.OpenLogs,
		SandboxCheck: func() error { return nil },
		ServerCount:  func(context.Context) (int, error) { return 1, nil },
		StartScopes:  cfg.StartScopes,
	}
}

// TestKeystoreServerCreatesStoreDir: on a fresh install, with no store
// directory and no root put, the server's start checks create the store
// directory as a first put would, every check then passes, and the user
// scope serves a login user's list.
func TestKeystoreServerCreatesStoreDir(t *testing.T) {
	f, peer := installedWiringFixture(t, false)
	dir := f.deps.layout(f.deps.workDir).Dir
	if _, err := os.Lstat(dir); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("the fresh install has a store directory: %v", err)
	}
	cfg, closeAll, err := keystoreSocketConfig(f.deps)
	if err != nil {
		t.Fatal(err)
	}
	defer closeAll()
	if cfg.StoreDir == nil {
		t.Fatal("the server's config runs no store-directory step")
	}
	if _, err := os.Lstat(dir); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("the build created the store directory before the start checks ran: %v", err)
	}
	if reason, detail := passingChecks(cfg).Check(t.Context()); reason != "" {
		t.Fatalf("the start checks on a fresh install: %q %q, want every check to pass", reason, detail)
	}
	fi, err := os.Lstat(dir)
	if err != nil {
		t.Fatalf("the start checks created no store directory: %v", err)
	}
	if st := fi.Sys().(*syscall.Stat_t); !fi.IsDir() || fi.Mode().Perm() != 0o700 || st.Uid != uint32(os.Getuid()) {
		t.Fatalf("the store directory: dir %v mode %04o uid %d; want the service user's 0700 directory", fi.IsDir(), fi.Mode().Perm(), st.Uid)
	}
	// The scope serves: a login user's list is answered, empty. (Its first
	// put needs the master, which only a root put mints.)
	c := dialHandler(t, cfg.Handler, peer)
	var l socket.ListReply
	c.reply(t, c.call(t, map[string]any{"op": socket.OpList}, nil), &l)
	if len(l.Entries) != 0 {
		t.Fatalf("list on a fresh install: %+v, want none", l.Entries)
	}
}

// TestKeystoreStoreDirRefusedNotRepaired: an existing store directory the
// store's open refuses (a wider mode, another owner) keeps the user scope
// off with OffStoreDir and the open's text, naming the repair, on every
// pass, and the directory is left as it was.
func TestKeystoreStoreDirRefusedNotRepaired(t *testing.T) {
	for _, tt := range []struct {
		name string
		mode os.FileMode
		uid  func(me uint32) uint32 // the service uid the store judges by
		want string
	}{
		{"a wider mode", 0o755, func(me uint32) uint32 { return me }, "grants more than 0700"},
		{"another owner", 0o700, func(me uint32) uint32 { return me + 1 }, "owned by uid"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			f, _ := installedWiringFixture(t, false)
			me := uint32(os.Getuid())
			svc := tt.uid(me)
			f.deps.serviceIDs = func() (uint32, uint32, error) { return svc, uint32(os.Getgid()), nil }
			dir := f.deps.layout(f.deps.workDir).Dir
			if err := os.Mkdir(dir, tt.mode); err != nil {
				t.Fatal(err)
			}
			if err := os.Chmod(dir, tt.mode); err != nil {
				t.Fatal(err)
			}
			cfg, closeAll, err := keystoreSocketConfig(f.deps)
			if err != nil {
				t.Fatal(err)
			}
			defer closeAll()
			p := passingChecks(cfg)
			p.CheckInstall = func(context.Context) error { return nil } // another service uid owns no installed log here
			for pass := range 2 {
				reason, detail := p.Check(t.Context())
				if reason != socket.OffStoreDir || !strings.Contains(detail, tt.want) || !strings.Contains(detail, storeDirRepair) {
					t.Fatalf("pass %d: %q %q, want OffStoreDir with the open's %q and the repair", pass, reason, detail, tt.want)
				}
			}
			fi, err := os.Lstat(dir)
			if err != nil {
				t.Fatal(err)
			}
			if fi.Mode().Perm() != tt.mode || fi.Sys().(*syscall.Stat_t).Uid != me {
				t.Fatalf("the refused directory is now mode %04o uid %d; want it left at %04o uid %d", fi.Mode().Perm(), fi.Sys().(*syscall.Stat_t).Uid, tt.mode, me)
			}
			// Doctor judges it the same, read-only.
			c := f.deps.layout(f.deps.workDir)
			c.UID, c.GID = svc, uint32(os.Getgid())
			if err := doctorStoreDir(keystore.New(c), c)(t.Context()); err == nil || !strings.Contains(err.Error(), tt.want) || !strings.Contains(err.Error(), storeDirRepair) {
				t.Fatalf("doctor's step = %v, want the same refusal and repair", err)
			}
		})
	}
}

// TestKeystoreWorkerCreatesNoStoreDir: an installed agent builds no
// listener and creates no store directory, even with the work dir there.
func TestKeystoreWorkerCreatesNoStoreDir(t *testing.T) {
	f, _ := installedWiringFixture(t, false)
	f.deps.nodeRole = func() (install.Role, bool) { return install.RoleAgent, true }
	ks, err := newKeystoreSocket(f.deps)
	if ks != nil || err != nil {
		t.Fatalf("an agent built %v, %v; want nothing", ks, err)
	}
	runKeystoreSocket(t.Context(), ks)()
	if _, err := os.Lstat(f.deps.layout(f.deps.workDir).Dir); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("a worker created the store directory: %v", err)
	}
}

// TestDoctorStoreDirRow: doctor's user-scope probe (the row of a release
// that serves the socket) on a fresh install, before
// the server has started, is off for the store directory and says the
// server creates it at start; once the server's step has created it the
// same checks pass. Doctor's own step creates nothing.
func TestDoctorStoreDirRow(t *testing.T) {
	f, _ := installedWiringFixture(t, false)
	me, myGID := uint32(os.Getuid()), uint32(os.Getgid())
	storeCfg := f.deps.layout(f.deps.workDir)
	storeCfg.UID, storeCfg.GID = me, myGID
	store := keystore.New(storeCfg)
	row := func() checkResult {
		e := healthyDoctorEnv()
		e.keystoreUserScope = userScopeChecks(func(p *socket.Preconditions) { p.StoreDir = doctorStoreDir(store, storeCfg) })
		return probeKeystoreUserScope(e)
	}
	r := row()
	if r.status != statusWarn || !strings.HasPrefix(r.detail, "keystore user scope: off ("+string(socket.OffStoreDir)+")") ||
		!strings.Contains(r.detail, "the server creates the store directory at start") {
		t.Fatalf("before the server's start: %+v, want WARN off for the store directory, saying the server creates it at start", r)
	}
	if r.remedy != "" || strings.Contains(r.detail, "sudo k3sm install") {
		t.Fatalf("before the server's start the row names %q / %q; install does not create the store directory", r.remedy, r.detail)
	}
	if _, err := os.Lstat(storeCfg.Dir); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("doctor's step created the store directory: %v", err)
	}
	if err := serverStoreDir(store, storeCfg)(t.Context()); err != nil {
		t.Fatalf("the server's step: %v", err)
	}
	if r := row(); r.status != statusPass {
		t.Fatalf("after the server's start: %+v, want PASS", r)
	}
	if _, err := os.Lstat(filepath.Join(storeCfg.Dir, ".lock")); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("doctor's step took the store lock: %v", err)
	}
}

// TestStoreDirRaceTextIsTransient: the server's store-directory step words
// a directory it cannot open, as one a root put has made and not yet
// handed over (root's, the floor owner's, and not the service user's), as
// the one-pass race it may be (retried, no repair) on the first
// consecutive denied pass only; from the second it names the repair, and a
// pass that is not denied resets the count. The storeDirRepair remedy is for
// a refusal on what the directory is. A service-owned directory that denies
// the open is never the race: a root put hands it over at 0700, which the
// service user can open.
func TestStoreDirRaceTextIsTransient(t *testing.T) {
	f, _ := installedWiringFixture(t, false)
	storeCfg := f.deps.layout(f.deps.workDir)
	// The directory is the test user's, the floor owner here (root in
	// production), and the service uid is another: a root put's directory.
	storeCfg.FloorUID, storeCfg.FloorGID = os.Getuid(), os.Getgid()
	storeCfg.UID, storeCfg.GID = uint32(os.Getuid())+1, uint32(os.Getgid())
	store := keystore.New(storeCfg)
	if err := os.Mkdir(storeCfg.Dir, 0); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(storeCfg.Dir, 0o700) })
	step := serverStoreDir(store, storeCfg)
	access := "if this persists, it is not the race"
	race := func(pass string) {
		t.Helper()
		err := step(t.Context())
		if err == nil || !strings.Contains(err.Error(), storeDirRaceText) || strings.Contains(err.Error(), access) || strings.Contains(err.Error(), storeDirRepair) {
			t.Fatalf("%s: %v, want %q and no repair", pass, err, storeDirRaceText)
		}
	}
	persists := func(pass string) {
		t.Helper()
		err := step(t.Context())
		if err == nil || !strings.Contains(err.Error(), access) || strings.Contains(err.Error(), storeDirRaceText) {
			t.Fatalf("%s: %v, want %q and not the race text", pass, err, access)
		}
	}
	race("the first pass that cannot open the directory")
	if !strings.Contains(storeDirRaceText, "a root keys put may be creating it; retried") {
		t.Fatalf("the race text %q does not say it is transient", storeDirRaceText)
	}
	persists("the second consecutive pass")
	persists("the third consecutive pass")
	if err := os.Chmod(storeCfg.Dir, 0o700); err != nil {
		t.Fatal(err)
	}
	// Opened now, and refused on its owner: a pass that is not denied.
	if err := step(t.Context()); err == nil || !strings.Contains(err.Error(), storeDirRepair) || strings.Contains(err.Error(), storeDirRaceText) {
		t.Fatalf("a root-owned 0700 directory: %v, want the repair and not the race text", err)
	}
	if err := os.Chmod(storeCfg.Dir, 0); err != nil {
		t.Fatal(err)
	}
	race("the first denied pass after one that was not denied")
	persists("the second denied pass after one that was not denied")

	t.Run("a service-owned directory is never the race", func(t *testing.T) {
		f, _ := installedWiringFixture(t, false)
		storeCfg := f.deps.layout(f.deps.workDir)
		storeCfg.UID, storeCfg.GID = uint32(os.Getuid()), uint32(os.Getgid())
		if err := os.Mkdir(storeCfg.Dir, 0); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(storeCfg.Dir, 0o700) })
		step := serverStoreDir(keystore.New(storeCfg), storeCfg)
		// The directory is the service user's at mode 0: the repair is the
		// chmod, not a chown it does not need, from the first pass.
		for pass := 1; pass <= 2; pass++ {
			err := step(t.Context())
			if err == nil || strings.Contains(err.Error(), storeDirRaceText) || !strings.Contains(err.Error(), access) || !strings.Contains(err.Error(), "chmod -h 700 "+install.ShellQuote(storeCfg.Dir)) || strings.Contains(err.Error(), "chown") {
				t.Fatalf("pass %d: %v, want chmod -h 700, no chown, and not the race", pass, err)
			}
		}
		if err := os.Chmod(storeCfg.Dir, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := step(t.Context()); err != nil {
			t.Fatalf("a pass that clears: %v", err)
		}
		if err := os.Chmod(storeCfg.Dir, 0o755); err != nil {
			t.Fatal(err)
		}
		err := step(t.Context())
		if err == nil || !strings.Contains(err.Error(), storeDirRepair) || strings.Contains(err.Error(), storeDirRaceText) {
			t.Fatalf("a wider mode: %v, want the repair and not the race text", err)
		}
	})
}

// TestStoreDirForeignOwnerIsInspected: a store directory the server and
// doctor can open, but whose owner is neither root nor the service user, is
// to be inspected and moved aside, never handed to the service user, whatever
// its mode; one of root's still names the repair. Neither step changes it.
func TestStoreDirForeignOwnerIsInspected(t *testing.T) {
	me := os.Getuid()
	for _, tt := range []struct {
		name     string
		floorUID int // root's uid to the store
		mode     os.FileMode
		foreign  bool
	}{
		{"a third uid's", me + 2, 0o700, true},
		{"a third uid's of a wider mode", me + 2, 0o755, true},
		{"root's", me, 0o700, false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			f, _ := installedWiringFixture(t, false)
			storeCfg := f.deps.layout(f.deps.workDir)
			storeCfg.FloorUID = tt.floorUID
			storeCfg.UID, storeCfg.GID = uint32(me)+1, uint32(os.Getgid())
			if err := os.Mkdir(storeCfg.Dir, tt.mode); err != nil {
				t.Fatal(err)
			}
			if err := os.Chmod(storeCfg.Dir, tt.mode); err != nil {
				t.Fatal(err)
			}
			store := keystore.New(storeCfg)
			for who, err := range map[string]error{
				"the server": serverStoreDir(store, storeCfg)(t.Context()),
				"doctor":     doctorStoreDir(store, storeCfg)(t.Context()),
			} {
				if err == nil {
					t.Fatalf("%s accepts it", who)
				}
				text := err.Error()
				from, to := install.ShellQuote(storeCfg.Dir), install.ShellQuote(storeCfg.Dir+".aside")
				if !tt.foreign {
					if !strings.Contains(text, storeDirRepair) || !repairCommand.MatchString(text) {
						t.Errorf("%s: %s; want the repair", who, text)
					}
					continue
				}
				if strings.Contains(text, "remove it") || strings.Contains(text, "sudo rm") {
					t.Errorf("%s says to delete a directory that may be the only copy: %s", who, text)
				}
				if repairCommand.MatchString(text) || strings.Contains(text, storeDirRepair) {
					t.Errorf("%s hands a directory nothing has checked to the service user: %s", who, text)
				}
				for _, want := range []string{
					fmt.Sprintf("owned by uid %d, neither root nor the service user, so nothing in it has been checked: as root, inspect it, then move it aside", me),
					fmt.Sprintf("`sudo k3sm stop && ! pgrep -u %d`", me+1),
					"inspect " + from + ", then move it aside, which deletes nothing",
					fmt.Sprintf("`sudo k3sm stop && ! pgrep -u %d && sudo test ! -e %s && sudo test ! -L %s && sudo mv -n %s %s`", me+1, to, to, from, to),
					"`sudo k3sm start`",
				} {
					if !strings.Contains(text, want) {
						t.Errorf("%s: %s; want %q", who, text, want)
					}
				}
			}
			fi, err := os.Lstat(storeCfg.Dir)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := os.Lstat(storeCfg.Dir + ".aside"); !errors.Is(err, os.ErrNotExist) {
				t.Errorf("a step made the name the remedy moves to: %v", err)
			}
			if fi.Mode().Perm() != tt.mode {
				t.Errorf("the directory is now mode %04o, want it left at %04o", fi.Mode().Perm(), tt.mode)
			}
		})
	}
}

// TestDoctorStoreDirDenied: a store directory doctor cannot open (EACCES)
// names a doctor run as root, whoever owns it, and no repair: doctor run as
// a login user is always denied the service user's 0700 directory, which is
// not wrong.
func TestDoctorStoreDirDenied(t *testing.T) {
	me := os.Getuid()
	for _, tt := range []struct {
		name          string
		uid, floorUID int // the service user's uid and root's, to the store
	}{
		{"the service user's", me, me + 1},
		{"root's", me + 1, me},
		{"a third uid's", me + 1, me + 2},
	} {
		t.Run(tt.name, func(t *testing.T) {
			f, _ := installedWiringFixture(t, false)
			storeCfg := f.deps.layout(f.deps.workDir)
			storeCfg.FloorUID = tt.floorUID
			storeCfg.UID, storeCfg.GID = uint32(tt.uid), uint32(os.Getgid())
			if err := os.Mkdir(storeCfg.Dir, 0); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = os.Chmod(storeCfg.Dir, 0o700) })
			err := doctorStoreDir(keystore.New(storeCfg), storeCfg)(t.Context())
			if !errors.Is(err, syscall.EACCES) || !strings.Contains(err.Error(), "sudo k3sm doctor: the store directory is the service user's") {
				t.Fatalf("doctor's step = %v, want the denial naming sudo k3sm doctor", err)
			}
			for _, not := range []string{storeDirRepair, storeDirRaceText, "k3sm stop", "the server creates the store directory"} {
				if strings.Contains(err.Error(), not) {
					t.Errorf("doctor's step says %q of a directory it could not read: %v", not, err)
				}
			}
			if repairCommand.MatchString(err.Error()) {
				t.Errorf("doctor's step names a repair of a directory it could not read: %v", err)
			}
		})
	}
}

// TestStoreDirUnknownOwnerRemedy: a denied store directory whose owner
// could not be read (its Lstat failed, Known unset) names no chown, chmod
// or chflags of a path that may not be there, and is never the race text.
func TestStoreDirUnknownOwnerRemedy(t *testing.T) {
	d := keystore.DirDenial{Cause: keystore.DeniedOwn, Path: "/var/lib/k3sm/server/keystore"}
	text := storeDirAccessRepair(d, 270, 270)
	if repairCommand.MatchString(text) || strings.Contains(text, storeDirRaceText) || !strings.Contains(text, "could not be examined") {
		t.Fatalf("an unknown owner's remedy %q, want no repair command and not the race", text)
	}
}

// TestKeystoreListenerOffWhileMergePending: with a restore staged (the
// floor moved aside as keystore-floor.json.pre-restore in the data root)
// the server's start checks keep the user scope off, naming keys floor
// merge, and create no store directory; once the merge has renamed the
// file every check passes.
func TestKeystoreListenerOffWhileMergePending(t *testing.T) {
	f, _ := installedWiringFixture(t, false)
	aside := filepath.Join(f.dataRoot, "keystore-floor.json.pre-restore")
	if err := os.WriteFile(aside, []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, closeAll, err := keystoreSocketConfig(f.deps)
	if err != nil {
		t.Fatal(err)
	}
	defer closeAll()
	if reason, detail := passingChecks(cfg).Check(t.Context()); reason == "" || !strings.Contains(detail, "keys floor merge") {
		t.Fatalf("the start checks with a restore staged: %q %q, want off naming keys floor merge", reason, detail)
	}
	if _, err := os.Lstat(f.deps.layout(f.deps.workDir).Dir); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("the server made a store directory with a restore staged: %v", err)
	}
	if err := os.Rename(aside, aside+".merged"); err != nil {
		t.Fatal(err)
	}
	if reason, detail := passingChecks(cfg).Check(t.Context()); reason != "" {
		t.Fatalf("the start checks after the merge: %q %q, want every check to pass", reason, detail)
	}
}
