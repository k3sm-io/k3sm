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
	"fmt"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"strings"
	"testing"

	"k3sm.io/k3sm/pkg/install"
	"k3sm.io/k3sm/pkg/keystore"
)

// TestACLRepairLeavesASymlinksTarget: chmod -h -N, the ACL step of every
// store directory repair, run on a symlink takes the link's own ACL away and
// leaves its target's, so a symlink put at the store directory after the
// remedy's checks gives root nothing else to change. Without -h it would be
// the target's.
func TestACLRepairLeavesASymlinksTarget(t *testing.T) {
	dir := t.TempDir()
	target, link := filepath.Join(dir, "target"), filepath.Join(dir, "link")
	if err := os.WriteFile(target, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	chmod := func(args ...string) {
		t.Helper()
		if out, err := exec.Command("/bin/chmod", args...).CombinedOutput(); err != nil {
			t.Fatalf("chmod %q: %v: %s", args, err, out)
		}
	}
	hasACL := func(p string) bool {
		t.Helper()
		out, err := exec.Command("/bin/ls", "-lde", p).CombinedOutput()
		if err != nil {
			t.Fatalf("ls -lde %s: %v: %s", p, err, out)
		}
		return strings.Contains(string(out), "everyone allow read")
	}
	chmod("+a", "everyone allow read", target)
	chmod("-h", "+a", "everyone allow read", link)
	if !hasACL(target) || !hasACL(link) {
		t.Fatal("the setup set no ACL on the target or the link")
	}
	chmod("-h", "-N", link)
	if hasACL(link) || !hasACL(target) {
		t.Fatalf("after chmod -h -N on the link: the link has an ACL %v, its target %v; want only the target's left", hasACL(link), hasACL(target))
	}
}

// TestStoreDirDenialNamesItsCause: a store directory the server cannot
// open names the repair for what denies it, read without opening it. A
// service-user-owned 0700 directory with a deny ACE is never the race (a
// root put hands over at 0700, which the service user can open) and names
// chmod -h -N from the first pass; a parent that denies the walk is
// never the race and names the parent; a third uid's directory is never the
// race and is to be inspected and moved aside, never chowned.
func TestStoreDirDenialNamesItsCause(t *testing.T) {
	t.Run("a deny ACE names chmod -N", func(t *testing.T) {
		f, _ := installedWiringFixture(t, false)
		storeCfg := f.deps.layout(f.deps.workDir)
		storeCfg.UID, storeCfg.GID = uint32(os.Getuid()), uint32(os.Getgid())
		if err := os.Mkdir(storeCfg.Dir, 0o700); err != nil {
			t.Fatal(err)
		}
		me, err := user.Current()
		if err != nil {
			t.Fatal(err)
		}
		if out, err := exec.Command("/bin/chmod", "+a", me.Username+" deny list,search,read", storeCfg.Dir).CombinedOutput(); err != nil {
			t.Fatalf("chmod +a: %v: %s", err, out)
		}
		t.Cleanup(func() { _ = exec.Command("/bin/chmod", "-N", storeCfg.Dir).Run() })
		step := serverStoreDir(keystore.New(storeCfg), storeCfg)
		for pass := 1; pass <= 2; pass++ {
			err := step(t.Context())
			if err == nil || !strings.Contains(err.Error(), "chmod -h -N "+install.ShellQuote(storeCfg.Dir)) || strings.Contains(err.Error(), storeDirRaceText) {
				t.Fatalf("pass %d: %v, want chmod -h -N %s and not the race", pass, err, storeCfg.Dir)
			}
			if strings.Contains(err.Error(), "chown") || strings.Contains(err.Error(), "chflags") {
				t.Fatalf("pass %d: %v names a repair the directory does not need", pass, err)
			}
		}
	})
	t.Run("an unsearchable parent is never the race", func(t *testing.T) {
		f, _ := installedWiringFixture(t, false)
		storeCfg := f.deps.layout(f.deps.workDir)
		storeCfg.UID, storeCfg.GID = uint32(os.Getuid()), uint32(os.Getgid())
		parent := filepath.Dir(storeCfg.Dir)
		if err := os.Chmod(parent, 0); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(parent, 0o700) })
		step := serverStoreDir(keystore.New(storeCfg), storeCfg)
		for pass := 1; pass <= 2; pass++ {
			err := step(t.Context())
			if err == nil || strings.Contains(err.Error(), storeDirRaceText) || !strings.Contains(err.Error(), parent+" denies the service user") || !strings.Contains(err.Error(), "chmod -h 700 "+install.ShellQuote(parent)) {
				t.Fatalf("pass %d: %v, want the parent %s named and not the race", pass, err, parent)
			}
		}
	})
	t.Run("a third uid's directory is inspected, never chowned", func(t *testing.T) {
		f, _ := installedWiringFixture(t, false)
		storeCfg := f.deps.layout(f.deps.workDir)
		// The store's service uid is another uid than the test user, which
		// owns the directory: to the store, a third uid.
		storeCfg.UID, storeCfg.GID = uint32(os.Getuid())+1, uint32(os.Getgid())
		// Nor the floor owner, root in production: a third uid's, not a
		// root put's.
		storeCfg.FloorUID = os.Getuid() + 2
		if err := os.Mkdir(storeCfg.Dir, 0); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(storeCfg.Dir, 0o700) })
		step := serverStoreDir(keystore.New(storeCfg), storeCfg)
		want := fmt.Sprintf("owned by uid %d, neither root nor the service user, so nothing in it has been checked: as root, inspect it, then move it aside", os.Getuid())
		for pass := 1; pass <= 2; pass++ {
			err := step(t.Context())
			if err == nil || strings.Contains(err.Error(), storeDirRaceText) || !strings.Contains(err.Error(), want) || strings.Contains(err.Error(), "chown") || strings.Contains(err.Error(), "chmod") {
				t.Fatalf("pass %d: %v, want %q, no chown or chmod, and not the race", pass, err, want)
			}
		}
	})
}
