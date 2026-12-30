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
	"io/fs"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"k3sm.io/k3sm/pkg/install"
)

// This file runs the restore and undo recipes of docs/user/keys.md as they
// are written: the blocks are read from the guide, only their absolute paths
// are pointed at a temp directory, and /bin/sh runs them with sudo and every
// command that needs root, a node or a real process list replaced by a shell
// function.

// recipePrelude replaces what the recipes run. sudo runs its arguments, and
// only commands the recipes are known to use, so nothing else in the guide
// is ever run by a test; the owner options of install and find need root, so
// install copies and find answers that its one path matches. pgrep prints a
// process ID and matches when the test says one is left. rm, mv, mkdir,
// rmdir and test are the system's own.
const recipePrelude = `
sudo() {
	case "$1" in
	test|mv|rm|mkdir|rmdir|ditto|install|find|k3sm) "$@" ;;
	*) echo "the recipe runs sudo $1, which this test does not know" >&2; exit 97 ;;
	esac
}
k3sm() { [ "$1" = stop ]; }
pgrep() { [ -n "$RECIPE_PGREP" ] && echo "$RECIPE_PGREP"; }
ditto() { cp -R "$1" "$2"; }
install() { [ "$1 $2 $3 $4 $5 $6" = "-o root -g wheel -m 0644" ] && cp "$7" "$8"; }
find() { echo "$1"; }
B=saved
`

// recipeTree is a data root, a backup and root's home in a temp directory,
// where the recipes' paths point.
type recipeTree struct {
	top    string
	blocks [][]string
}

// newRecipeTree is a data root with a live keystore and floor and a backup of
// older ones, each file holding which copy it is, so a test can tell where
// each one went.
func newRecipeTree(t *testing.T) *recipeTree {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("..", "..", "docs", "user", "keys.md"))
	if err != nil {
		t.Fatal(err)
	}
	r := &recipeTree{top: t.TempDir(), blocks: recipeBlocks(string(raw))}
	for name, copyOf := range map[string]string{
		"data/keystore-floor.json":                             "live",
		"data/server/keystore/entry":                           "live",
		"backup/saved/keystore/entry":                          "saved",
		"home/keystore-floor-backup/saved/keystore-floor.json": "saved",
	} {
		p := r.path(name)
		if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(copyOf), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return r
}

// path is name in the tree.
func (r *recipeTree) path(name string) string {
	return filepath.Join(r.top, filepath.FromSlash(name))
}

// rename moves from to to, both in the data root, as the merge does.
func (r *recipeTree) rename(t *testing.T, from, to string) {
	t.Helper()
	if err := os.Rename(r.path("data/"+from), r.path("data/"+to)); err != nil {
		t.Fatal(err)
	}
}

// restore, restoreBack, undo and undoBack are the guide's four blocks.
func (r *recipeTree) restore(t *testing.T) []string {
	return blockWith(t, r.blocks, "sudo ditto /path/to/backup/$B/keystore /var/lib/k3sm/pre-restore.d/restored")
}

func (r *recipeTree) restoreBack(t *testing.T) []string {
	return blockWith(t, r.blocks, "sudo rmdir /var/lib/k3sm/pre-restore.d")
}

func (r *recipeTree) undo(t *testing.T) []string {
	return blockWith(t, r.blocks, "sudo mv -n /var/lib/k3sm/keystore-floor.json /var/lib/k3sm/keystore-floor.json.undo")
}

func (r *recipeTree) undoBack(t *testing.T) []string {
	return blockWith(t, r.blocks, "sudo test ! -e /var/lib/k3sm/pre-restore.d/keystore && ")
}

// run runs lines in one shell, as a pasted block, and reports whether they
// ran to the end. pgrep is what pgrep prints: "" for no process left. Any
// other end than the steps' own exit 1 fails the test.
func (r *recipeTree) run(t *testing.T, pgrep string, lines ...string) bool {
	t.Helper()
	script := strings.NewReplacer(
		"/var/lib/k3sm", install.ShellQuote(r.path("data")),
		"/var/root", install.ShellQuote(r.path("home")),
		"/path/to/backup", install.ShellQuote(r.path("backup")),
	).Replace(strings.Join(lines, "\n"))
	// The temp directory's own name aside, no absolute path is left.
	rest := strings.ReplaceAll(script, install.ShellQuote(r.path("data")), "")
	rest = strings.ReplaceAll(rest, install.ShellQuote(r.path("home")), "")
	rest = strings.ReplaceAll(rest, install.ShellQuote(r.path("backup")), "")
	for _, f := range strings.Fields(rest) {
		if strings.HasPrefix(f, "/") && !strings.HasPrefix(f, "/keystore") && !strings.HasPrefix(f, "/pre-restore.d") &&
			!strings.HasPrefix(f, "/server/") && !strings.HasPrefix(f, "/$B") {
			t.Fatalf("the recipe names %s, which is not in the temp directory: %s", f, script)
		}
	}
	cmd := exec.Command("/bin/sh", "-c", recipePrelude+script+"\nexit 0\n")
	cmd.Dir = r.top
	cmd.Env = []string{"PATH=/usr/bin:/bin", "RECIPE_PGREP=" + pgrep}
	out, err := cmd.CombinedOutput()
	if err == nil {
		return true
	}
	if cmd.ProcessState == nil || cmd.ProcessState.ExitCode() != 1 {
		t.Fatalf("the recipe ended with %v: %s", err, out)
	}
	return false
}

// data is everything in the data root: each file's content, each symlink's
// target, and "dir" for a directory.
func (r *recipeTree) data(t *testing.T) map[string]string {
	t.Helper()
	top := r.path("data")
	got := map[string]string{}
	err := filepath.WalkDir(top, func(p string, d fs.DirEntry, err error) error {
		if err != nil || p == top {
			return err
		}
		rel, err := filepath.Rel(top, p)
		if err != nil {
			return err
		}
		switch {
		case d.IsDir():
			got[rel] = "dir"
		case d.Type() == fs.ModeSymlink:
			target, err := os.Readlink(p)
			if err != nil {
				return err
			}
			got[rel] = "link to " + target
		default:
			b, err := os.ReadFile(p)
			if err != nil {
				return err
			}
			got[rel] = string(b)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return got
}

// lineIndex is the index of the first line of lines that starts with prefix.
func lineIndex(t *testing.T, lines []string, prefix string) int {
	t.Helper()
	i := slices.IndexFunc(lines, func(l string) bool { return strings.HasPrefix(l, prefix) })
	if i < 0 {
		t.Fatalf("no recipe line starts with %q", prefix)
	}
	return i
}

// restoredForUndo is where an undo can start: the restore's steps done, then
// the first merge, which moved the restored copy into place. mergedName is
// the name the merge left the moved-aside floor under. It returns the tree
// and the undo and its way back, with that name in the lines the guide says
// to change.
func restoredForUndo(t *testing.T, mergedName string) (r *recipeTree, undo, back []string) {
	t.Helper()
	const pre = "keystore-floor.json.pre-restore"
	r = newRecipeTree(t)
	if !r.run(t, "", r.restore(t)...) {
		t.Fatal("the restore's steps stopped")
	}
	r.rename(t, "pre-restore.d/restored", "server/keystore")
	undo, back = slices.Clone(r.undo(t)), slices.Clone(r.undoBack(t))
	if mergedName == pre {
		return r, undo, back
	}
	r.rename(t, pre, mergedName)
	for _, prefix := range []string{
		"sudo test -f /var/lib/k3sm/" + pre,
		"sudo mv -n /var/lib/k3sm/" + pre + " /var/lib/k3sm/keystore-floor.json ",
	} {
		i := lineIndex(t, undo, prefix)
		undo[i] = strings.ReplaceAll(undo[i], pre, mergedName)
	}
	i := lineIndex(t, back, "sudo test ! -e /var/lib/k3sm/"+pre)
	back[i] = strings.ReplaceAll(back[i], pre, mergedName)
	return r, undo, back
}

// undoStarts are the names the first merge can have left the moved-aside
// floor under: its own once it is done, and the first one when only that
// rename is missing (exit 5).
var undoStarts = map[string]string{
	"after a finished merge":              "keystore-floor.json.merged-1",
	"after a merge that renamed no floor": "keystore-floor.json.pre-restore",
}

// TestRestoreWayBackRefusesAFinishedUndo runs the restore's way back
// (docs/user/keys.md) where an undo, not a restore, is part way: with every
// move of the undo done, and after each earlier one. With every move done the
// same names are in place as after a restore that stopped before its merge,
// and pre-restore.d/restored is the only copy of the keystore being brought
// back, so the way back must stop and change nothing. After a restore that did
// stop before its merge it must still run to the end and put the live copies
// back, or the check would only have broken it.
func TestRestoreWayBackRefusesAFinishedUndo(t *testing.T) {
	for name, merged := range undoStarts {
		t.Run(name, func(t *testing.T) {
			_, undo, _ := restoredForUndo(t, merged)
			mark := lineIndex(t, undo, "sudo mv ")
			for done := mark; done <= len(undo); done++ {
				what := "with every move done"
				if done < len(undo) {
					what = fmt.Sprintf("stopped before line %d", done+1)
				}
				t.Run(what, func(t *testing.T) {
					r, undo, _ := restoredForUndo(t, merged)
					if !r.run(t, "", undo[:done]...) {
						t.Fatalf("the undo's steps stopped: %q", undo[:done])
					}
					before := r.data(t)
					if done == len(undo) {
						// The state the check is for: what a stopped restore
						// leaves, but the staged copy is the live one.
						if before["pre-restore.d/restored/entry"] != "live" || before["keystore-floor.json"] != "live" ||
							before["keystore-floor.json.pre-restore"] != "saved" || before["server/keystore"] != "" {
							t.Fatalf("a finished undo left %v, want the live copy staged and nothing at server/keystore", before)
						}
					}
					if r.run(t, "", r.restoreBack(t)...) {
						t.Error("the restore's way back ran to the end on an undo")
					}
					if after := r.data(t); !maps.Equal(before, after) {
						t.Errorf("the restore's way back changed an undo's files:\nbefore %v\nafter  %v", before, after)
					}
				})
			}
		})
	}
	t.Run("a restore stopped before its merge goes back", func(t *testing.T) {
		r := newRecipeTree(t)
		before := r.data(t)
		if !r.run(t, "", r.restore(t)...) {
			t.Fatal("the restore's steps stopped")
		}
		if staged := r.data(t); staged["pre-restore.d/restored/entry"] != "saved" || staged["pre-restore.d/keystore/entry"] != "live" {
			t.Fatalf("the restore's steps left %v, want the saved copy staged beside the live one", staged)
		}
		if !r.run(t, "", r.restoreBack(t)...) {
			t.Fatal("the way back refused a restore stopped before its merge")
		}
		if after := r.data(t); !maps.Equal(before, after) {
			t.Fatalf("the way back left %v, want %v", after, before)
		}
	})
}

// TestRestoreWayBackAfterEachFailure: whichever line of the restore after its
// first move fails, the way back, less the lines the guide says to skip for
// that failure, puts the live keystore and floor back; a copy ditto made only
// part of does not stop it.
func TestRestoreWayBackAfterEachFailure(t *testing.T) {
	const (
		backKeystore = "sudo test ! -e /var/lib/k3sm/server/keystore && "
		backDir      = "sudo rmdir "
	)
	for _, tt := range []struct {
		name    string
		failed  string   // the line of the restore that failed
		skip    []string // the lines of the way back the guide says to skip
		partial bool     // ditto left part of a copy
	}{
		{name: "mkdir", failed: "sudo mkdir ", skip: []string{backKeystore, backDir}},
		{name: "the keystore's mv", failed: "sudo mv /var/lib/k3sm/server/keystore ", skip: []string{backKeystore}},
		{name: "ditto, before it copied anything", failed: "sudo ditto "},
		{name: "ditto, part way", failed: "sudo ditto ", partial: true},
		{name: "install", failed: "sudo install "},
	} {
		t.Run(tt.name, func(t *testing.T) {
			r := newRecipeTree(t)
			before := r.data(t)
			restore := r.restore(t)
			if !r.run(t, "", restore[:lineIndex(t, restore, tt.failed)]...) {
				t.Fatal("the restore stopped before the line that fails")
			}
			if tt.partial {
				if err := os.MkdirAll(r.path("data/pre-restore.d/restored/half"), 0o700); err != nil {
					t.Fatal(err)
				}
			}
			back := slices.Clone(r.restoreBack(t))
			for _, prefix := range tt.skip {
				i := lineIndex(t, back, prefix)
				back = slices.Delete(back, i, i+1)
			}
			if !r.run(t, "", back...) {
				t.Fatalf("the way back stopped, leaving %v", r.data(t))
			}
			if after := r.data(t); !maps.Equal(before, after) {
				t.Fatalf("the way back left %v, want %v", after, before)
			}
		})
	}
}

// TestUndoWayBackAfterEachMove: after each move of the undo, its own way
// back, from the line that undoes that move on, puts every file back where
// the undo found it, and the undo then runs from its first line again. Only
// the undo's mark is left, which keeps the restore's way back refused.
func TestUndoWayBackAfterEachMove(t *testing.T) {
	const moves = 5
	for name, merged := range undoStarts {
		for done := 1; done <= moves; done++ {
			t.Run(fmt.Sprintf("%s, move %d", name, done), func(t *testing.T) {
				r, undo, back := restoredForUndo(t, merged)
				want := r.data(t)
				want["pre-restore.d/undo"] = "dir"
				first := lineIndex(t, undo, "sudo mv ")
				if len(undo) != first+moves || len(back) != 1+moves {
					t.Fatalf("the undo has %d moves and its way back %d lines, want %d and %d", len(undo)-first, len(back), moves, 1+moves)
				}
				if !r.run(t, "", undo[:first+done]...) {
					t.Fatal("the undo's steps stopped")
				}
				// The pgrep line, then the lines from the one that undoes
				// the last move.
				if !r.run(t, "", append([]string{back[0]}, back[1+moves-done:]...)...) {
					t.Fatalf("the undo's way back stopped, leaving %v", r.data(t))
				}
				if got := r.data(t); !maps.Equal(got, want) {
					t.Fatalf("the undo's way back left %v, want %v", got, want)
				}
				if !r.run(t, "", undo...) {
					t.Fatal("the undo does not start again after its way back")
				}
			})
		}
	}
}

// TestRecipesStopOnAProcessOrALink: with a process of the service user left,
// each block stops at its check and moves nothing; and with a link at
// server/keystore, which that user could have made, neither way back moves
// the keystore through it.
func TestRecipesStopOnAProcessOrALink(t *testing.T) {
	const merged = "keystore-floor.json.merged-1"
	stops := func(t *testing.T, r *recipeTree, pgrep string, lines []string) {
		t.Helper()
		before := r.data(t)
		if r.run(t, pgrep, lines...) {
			t.Error("the steps ran to the end")
		}
		if after := r.data(t); !maps.Equal(before, after) {
			t.Errorf("the steps changed files:\nbefore %v\nafter  %v", before, after)
		}
	}
	t.Run("the restore, a process left", func(t *testing.T) {
		r := newRecipeTree(t)
		stops(t, r, "4242", r.restore(t))
	})
	t.Run("the undo, a process left", func(t *testing.T) {
		r, undo, _ := restoredForUndo(t, merged)
		stops(t, r, "4242", undo)
	})
	for _, tt := range []struct {
		name  string
		pgrep string
		link  bool
	}{
		{name: "a process left", pgrep: "4242"},
		{name: "a link at server/keystore", link: true},
	} {
		plant := func(t *testing.T, r *recipeTree) {
			t.Helper()
			if !tt.link {
				return
			}
			if err := os.Symlink(t.TempDir(), r.path("data/server/keystore")); err != nil {
				t.Fatal(err)
			}
		}
		t.Run("the restore's way back, "+tt.name, func(t *testing.T) {
			r := newRecipeTree(t)
			if !r.run(t, "", r.restore(t)...) {
				t.Fatal("the restore's steps stopped")
			}
			plant(t, r)
			stops(t, r, tt.pgrep, r.restoreBack(t))
		})
		t.Run("the undo's way back, "+tt.name, func(t *testing.T) {
			r, undo, back := restoredForUndo(t, merged)
			if !r.run(t, "", undo...) {
				t.Fatal("the undo's steps stopped")
			}
			plant(t, r)
			stops(t, r, tt.pgrep, back)
		})
	}
}
