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
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"

	"k3sm.io/k3sm/pkg/install"
)

// This file runs the restore and undo recipes of docs/user/keys.md as they
// are written: the blocks are read from the guide, only their absolute paths
// are pointed at a temp directory, and /bin/sh runs them.
//
// The guide is prose that anyone may edit, so what a block can do is an
// allow-list, twice over. checkRecipe reads the block before a shell does and
// refuses any character, word, variable or path it does not know. Then the
// shell's PATH holds only the scripts of recipeTools, each of which refuses a
// path outside the recipe's tree before it calls the system's tool, and
// recipeStubs, which call nothing. A refusal by either fails the test.

// toolHead starts each script of recipeTools. TOP is the tree, with no
// symlink in its path, and LOG the file a refusal is written to: a block's
// own "|| exit 1" hides the script's exit code, never that file.
//
// inside refuses $1 unless it names something in the tree: no option, no ".."
// or "." or empty part, no trailing slash, not a symlink itself, and under a
// directory that is in the tree once every symlink on the way is followed.
const toolHead = `#!/bin/sh
set -eu
top=TOP
refuse() {
	printf '%s: %s\n' "${0##*/}" "$1" >>LOG
	printf '%s: %s\n' "${0##*/}" "$1" >&2
	exit 97
}
inside() {
	case "$1" in
	''|-*) refuse "$1 is not a path" ;;
	/*) p=$1 ;;
	*) p=$PWD/$1 ;;
	esac
	case "$p/" in
	*//*|*/./*|*/../*) refuse "$1 is not a plain path" ;;
	esac
	[ ! -L "$p" ] || refuse "$1 is a symlink"
	d=${p%/*}
	while [ ! -d "$d" ]; do
		[ -n "$d" ] || refuse "$1 is outside the test's tree"
		if [ -e "$d" ] || [ -L "$d" ]; then refuse "$1 is under something other than a directory"; fi
		d=${d%/*}
	done
	real=$(cd -P "$d" && pwd -P) || refuse "$1 cannot be resolved"
	case "$real/" in
	"$top"/*) ;;
	*) refuse "$1 is outside the test's tree" ;;
	esac
}
paths() {
	want=$1
	shift
	[ $# -eq "$want" ] || refuse "$# paths, not $want"
	for arg in "$@"; do inside "$arg"; done
}
`

// recipeTools are the commands that act on files, each with what its script
// does after toolHead: take the options the recipes use and no other, check
// every path, and only then call the system's tool by its absolute path.
// ditto and install copy with cp, since install's owner needs root, and
// refuse a directory that is there, whose links a copy would follow. find
// takes only the restore's two checks of the backup's owner and mode, with the
// user ID RECIPE_UID for root, and grep only the count at their end.
var recipeTools = map[string]string{
	"rm": `
opt=
case "${1-}" in -f|-rf) opt=$1; shift ;; esac
paths 1 "$@"
exec /bin/rm ${opt:+"$opt"} "$1"
`,
	"mv": `
opt=
case "${1-}" in -n) opt=$1; shift ;; esac
paths 2 "$@"
exec /bin/mv ${opt:+"$opt"} "$1" "$2"
`,
	"mkdir": `
case "${1-}" in
-p) shift; paths 1 "$@"; exec /bin/mkdir -p "$1" ;;
-m) [ "${2-}" = 0700 ] || refuse "mode ${2-}"; shift 2; paths 1 "$@"; exec /bin/mkdir -m 0700 "$1" ;;
esac
paths 1 "$@"
exec /bin/mkdir "$1"
`,
	"rmdir": `
paths 1 "$@"
exec /bin/rmdir "$1"
`,
	"ditto": `
paths 2 "$@"
[ ! -d "$2" ] || refuse "$2 is a directory already"
exec /bin/cp -R "$1" "$2"
`,
	"install": `
[ "${1-} ${2-} ${3-} ${4-} ${5-} ${6-}" = "-o root -g wheel -m 0644" ] || refuse "options this test does not know"
shift 6
paths 2 "$@"
[ ! -d "$2" ] || refuse "$2 is a directory already"
exec /bin/cp "$1" "$2"
`,
	"cp": `
paths 2 "$@"
[ ! -d "$2" ] || refuse "$2 is a directory already"
exec /bin/cp "$1" "$2"
`,
	"ln": `
paths 2 "$@"
[ ! -d "$2" ] || refuse "$2 is a directory already"
exec /bin/ln "$1" "$2"
`,
	"cmp": `
[ "${1-} ${2-}" = "-s --" ] || refuse "options this test does not know"
shift 2
paths 2 "$@"
exec /usr/bin/cmp -s -- "$1" "$2"
`,
	"find": `
case "$#:${2-} ${3-} ${4-} ${5-} ${6-} ${7-} ${8-}" in
"8:-maxdepth 0 -user root ! -perm +022"|"7:-maxdepth 0 -user root -perm 0700 ") ;;
*) refuse "options this test does not know" ;;
esac
dir=$1
shift 5
paths 1 "$dir"
exec /usr/bin/find "$dir" -maxdepth 0 -user "$RECIPE_UID" "$@"
`,
	"grep": `
[ "$*" = "-c ." ] || refuse "options this test does not know"
exec /usr/bin/grep -c .
`,
	"touch": `
paths 1 "$@"
exec /usr/bin/touch "$1"
`,
	"chmod": `
mode=${1-}
case "$mode" in ''|*[!0-7]*) refuse "mode $mode" ;; esac
shift
paths 1 "$@"
exec /bin/chmod "$mode" "$1"
`,
	"chown": `
owner=${1-}
case "$owner" in ''|-*) refuse "owner $owner" ;; esac
shift
paths 1 "$@"
exec /usr/sbin/chown "$owner" "$1"
`,
}

// refusingStub is the script of a command no recipe that is run here uses.
const refusingStub = `
refuse "this test never runs it"
`

// recipeStubs are the other commands on the PATH, none of which calls a real
// one. k3sm only stops, and pgrep prints a process ID and matches when the
// test says one is left. sudo and command are shell functions first
// (recipePrelude), so their scripts are for anything that gets past those.
var recipeStubs = map[string]string{
	"k3sm": `
[ "$*" = stop ] || refuse "k3sm $*"
`,
	"pgrep": `
[ "$*" = "-u _k3sm" ] || refuse "pgrep $*"
[ -n "$RECIPE_PGREP" ] || exit 1
echo "$RECIPE_PGREP"
`,
	"sudo":      refusingStub,
	"command":   refusingStub,
	"env":       refusingStub,
	"launchctl": refusingStub,
	"pkill":     refusingStub,
}

// sudoCommands are what the sudo function runs, all but test, the shell's
// own, by a script on the PATH.
var sudoCommands = append([]string{"test", "k3sm"}, sortedKeys(recipeTools)...)

// recipePrelude goes before each block. It sets -u, so an unset variable
// never widens a path, but not -e: a shell an operator pastes into goes on
// after a line that fails, unless the line itself ends in "|| exit 1", and so
// must this one, or a check that lost that would still pass here. sudo adds
// what it is given to the file RECIPE_RAN. It is a function, so the many sudo
// test lines start no process; command is one, since the shell's own would
// get past a function.
var recipePrelude = `set -u
sudo() {
	printf '%s\n' "$*" >>"$RECIPE_RAN"
	case "${1-}" in
	` + strings.Join(sudoCommands, "|") + `) "$@" ;;
	*) env sudo "$@" ;;
	esac
}
command() { env command "$@"; }
B=saved
`

// knownLines are the lines checkRecipe would refuse that run all the same, as
// they are written, when a line is exactly one of them: the restore's two
// checks of the backup's owner and mode, a command substitution of the scripts
// find and grep of recipeTools, and the cleanup's glob, whose matches rm's
// script checks.
var knownLines = []string{
	`sudo rm /var/lib/k3sm/keystore-floor.json.merged-*`,
	`test "$(sudo find /path/to/backup -maxdepth 0 -user root \! -perm +022 | grep -c .)" -eq 1 || exit 1`,
	`test "$(sudo find /path/to/backup/$B -maxdepth 0 -user root -perm 0700 | grep -c .)" -eq 1 || exit 1`,
}

// treeMark stands for a path in the tree while checkRecipe reads a block.
const treeMark = '\x00'

// checkRecipe refuses script, a block whose paths point into the tree,
// unless all it holds is known: words of plain characters and $B, joined by
// &&, ||, ;, { } and !; at each command's place exit, pgrep or one of
// sudoCommands, or sudo with one of those; and a / only in a path that starts with one of roots,
// each a directory of the tree as script quotes it. $B may be in double
// quotes, on its own. So no other variable or quote, no ~, backquote, $( ), redirect, glob, assignment or background job
// reaches a shell.
func checkRecipe(script string, roots []string) error {
	if strings.ContainsRune(script, treeMark) {
		return errors.New("the recipe holds a NUL")
	}
	for _, root := range roots {
		script = strings.ReplaceAll(script, root, string(treeMark))
	}
	for _, line := range strings.Split(script, "\n") {
		words, err := recipeWords(line)
		if err == nil {
			err = checkRecipeWords(words)
		}
		if err != nil {
			return fmt.Errorf("the recipe line %q: %w", line, err)
		}
	}
	return nil
}

// recipeWords splits line into words and the operators &&, || and ;, and
// refuses a character that is not known, or not where it is known.
func recipeWords(line string) ([]string, error) {
	var words []string
	word := ""
	end := func() {
		if word != "" {
			words = append(words, word)
		}
		word = ""
	}
	name := func(i int) bool {
		if i >= len(line) {
			return false
		}
		c := line[i]
		return c == '_' || c >= '0' && c <= '9' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z'
	}
	for i := 0; i < len(line); i++ {
		c := line[i]
		switch {
		case c == ' ':
			end()
		case c == ';':
			end()
			words = append(words, ";")
		case c == '&' || c == '|':
			if i+1 == len(line) || line[i+1] != c {
				return nil, fmt.Errorf("a single %c", c)
			}
			end()
			words = append(words, line[i:i+2])
			i++
		case c == '$':
			if i+1 == len(line) || line[i+1] != 'B' || name(i+2) {
				return nil, errors.New("a $ that is not $B")
			}
			word += "$B"
			i++
		case strings.HasPrefix(line[i:], `"$B"`):
			word += "$B"
			i += len(`"$B"`) - 1
		case c == treeMark:
			if word != "" || i+1 < len(line) && !strings.ContainsRune("/ ;", rune(line[i+1])) {
				return nil, errors.New("a path of the tree inside another word")
			}
			word = string(treeMark)
		case name(i) || strings.ContainsRune("-./{}!", rune(c)):
			word += string(rune(c))
		default:
			return nil, fmt.Errorf("the character %q", c)
		}
	}
	end()
	return words, nil
}

// checkRecipeWords refuses a line of words, as recipeWords split it, unless
// each command and each path in it is known.
func checkRecipeWords(words []string) error {
	const (
		wantCommand = iota
		wantSudoCommand
		wantArgument
	)
	at := wantCommand
	for _, w := range words {
		switch {
		case w == "&&" || w == "||" || w == ";":
			if at == wantSudoCommand {
				return errors.New("a sudo with no command")
			}
			at = wantCommand
		case at == wantCommand && (w == "{" || w == "!"):
		case at == wantCommand && w == "}":
			at = wantArgument
		case at == wantCommand && w == "sudo":
			at = wantSudoCommand
		case at == wantCommand && (w == "exit" || w == "pgrep") || at != wantArgument && slices.Contains(sudoCommands, w):
			at = wantArgument
		case at != wantArgument:
			return fmt.Errorf("the command %q", w)
		case w == "!":
		case strings.ContainsAny(w, "{}!"):
			return fmt.Errorf("the word %q", w)
		case strings.Contains(w, "/") && w[0] != treeMark:
			return fmt.Errorf("the path %q, which is not in the tree", w)
		case slices.Contains(strings.Split(w, "/"), "..") || slices.Contains(strings.Split(w, "/"), "."):
			return fmt.Errorf("the path %q", w)
		}
	}
	if at == wantSudoCommand {
		return errors.New("a sudo with no command")
	}
	return nil
}

// recipeTree is a data root, a backup and root's home in a temp directory,
// where the recipes' paths point. dir holds the tree, top, the directory bin
// of the scripts a recipe may run, and the file refused they write a refusal
// to, so no recipe can change the last two. rootUID is the user ID the
// backup's owner checks take for root's: the test's own, which owns the tree,
// unless a test sets another.
type recipeTree struct {
	dir     string
	top     string
	rootUID int
	blocks  [][]string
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
	r := newSandbox(t)
	r.blocks = recipeBlocks(string(raw))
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

// newSandbox is an empty tree and the scripts a recipe may run.
func newSandbox(t *testing.T) *recipeTree {
	t.Helper()
	// The scripts compare a path with every symlink followed, and the temp
	// directory can be under one (/var on macOS).
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	r := &recipeTree{dir: dir, top: filepath.Join(dir, "tree"), rootUID: os.Geteuid()}
	for _, d := range []string{r.top, r.bin()} {
		if err := os.Mkdir(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	head := strings.NewReplacer("TOP", install.ShellQuote(r.top), "LOG", install.ShellQuote(r.refused())).Replace(toolHead)
	for _, scripts := range []map[string]string{recipeTools, recipeStubs} {
		for name, body := range scripts {
			if err := os.WriteFile(filepath.Join(r.bin(), name), []byte(head+body), 0o700); err != nil {
				t.Fatal(err)
			}
		}
	}
	return r
}

// bin is the directory of the scripts, the shell's whole PATH.
func (r *recipeTree) bin() string { return filepath.Join(r.dir, "bin") }

// ran is the file the sudo function writes each of its commands to.
func (r *recipeTree) ran() string { return filepath.Join(r.dir, "ran") }

// refused is the file the scripts write each refusal to.
func (r *recipeTree) refused() string { return filepath.Join(r.dir, "refused") }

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

// restore, restoreBack, undo and undoBack, and below them the two cleanups,
// are the lines in the groups of the guide's six blocks that move or remove
// anything (groupSteps).
func (r *recipeTree) restore(t *testing.T) []string {
	return groupSteps(t, blockWith(t, r.blocks, "sudo ditto /path/to/backup/$B/keystore /var/lib/k3sm/pre-restore.d/restored"))
}

func (r *recipeTree) restoreBack(t *testing.T) []string {
	return groupSteps(t, blockWith(t, r.blocks, "sudo rmdir /var/lib/k3sm/pre-restore.d"))
}

func (r *recipeTree) undo(t *testing.T) []string {
	return groupSteps(t, blockWith(t, r.blocks, "sudo mv -n /var/lib/k3sm/keystore-floor.json /var/lib/k3sm/keystore-floor.json.undo"))
}

func (r *recipeTree) undoBack(t *testing.T) []string {
	return groupSteps(t, blockWith(t, r.blocks, "sudo test ! -e /var/lib/k3sm/pre-restore.d/keystore && "))
}

func (r *recipeTree) restoreCleanup(t *testing.T) []string {
	return groupSteps(t, blockWith(t, r.blocks, "sudo rm /var/lib/k3sm/keystore-floor.json.merged-*"))
}

func (r *recipeTree) undoCleanup(t *testing.T) []string {
	t.Helper()
	for _, b := range r.blocks {
		if slices.Contains(b, "sudo rm -rf /var/lib/k3sm/pre-restore.d") && !slices.Contains(b, "sudo rm /var/lib/k3sm/keystore-floor.json.merged-*") {
			return groupSteps(t, b)
		}
	}
	t.Fatal("no recipe block is the undo's cleanup")
	return nil
}

// script is lines as the block to run, their paths pointed into the tree, or
// why checkRecipe refuses it. checkRecipe reads every line but the
// knownLines.
func (r *recipeTree) script(lines ...string) (string, error) {
	var checked []string
	for _, line := range lines {
		if !slices.Contains(knownLines, line) {
			checked = append(checked, line)
		}
	}
	data, home, backup := install.ShellQuote(r.path("data")), install.ShellQuote(r.path("home")), install.ShellQuote(r.path("backup"))
	inTree := strings.NewReplacer("/var/lib/k3sm", data, "/var/root", home, "/path/to/backup", backup)
	return inTree.Replace(strings.Join(lines, "\n")), checkRecipe(inTree.Replace(strings.Join(checked, "\n")), []string{data, home, backup})
}

// shell runs script in the tree with only the scripts on its PATH, and
// reports whether it ran to the end. Any other end than the steps' own exit
// 1, and any refusal by a script, is an error.
func (r *recipeTree) shell(pgrep, script string) (bool, error) {
	return r.finish(r.command(pgrep, "-c", recipePrelude+script+"\nexit 0\n"))
}

// command is /bin/sh with args, in the tree, with only the scripts on its
// PATH.
func (r *recipeTree) command(pgrep string, args ...string) *exec.Cmd {
	cmd := exec.Command("/bin/sh", args...)
	cmd.Dir = r.top
	cmd.Env = []string{"PATH=" + r.bin(), "RECIPE_PGREP=" + pgrep, "RECIPE_RAN=" + r.ran(), fmt.Sprintf("RECIPE_UID=%d", r.rootUID)}
	return cmd
}

// finish runs cmd and reports as shell does.
func (r *recipeTree) finish(cmd *exec.Cmd) (bool, error) {
	out, err := cmd.CombinedOutput()
	refused, readErr := os.ReadFile(r.refused())
	switch {
	case readErr == nil:
		return false, fmt.Errorf("a command was refused: %s", refused)
	case !errors.Is(readErr, fs.ErrNotExist):
		return false, readErr
	case err == nil:
		return true, nil
	case cmd.ProcessState == nil || cmd.ProcessState.ExitCode() != 1:
		return false, fmt.Errorf("it ended with %w: %s", err, out)
	}
	return false, nil
}

// run runs lines in one shell, as a pasted block, and reports whether they
// ran to the end. pgrep is what pgrep prints: "" for no process left. A
// block that is refused, or ends other than by the steps' own exit 1, fails
// the test.
func (r *recipeTree) run(t *testing.T, pgrep string, lines ...string) bool {
	t.Helper()
	script, err := r.script(lines...)
	if err != nil {
		t.Fatal(err)
	}
	done, err := r.shell(pgrep, script)
	if err != nil {
		t.Fatalf("the recipe %s: %v", script, err)
	}
	return done
}

// pasteMarker is the file in the data root that the line pasted after a block
// makes, in whichever shell reads it.
const pasteMarker = "after-the-block"

// paste runs lines as a paste into a shell started from another, as sudo -s
// is: both read the one input line by line, so once the inner shell ends, the
// outer one runs what is left of it. group puts lines in the group the guide
// has them in. A line that makes pasteMarker comes after them, and must have
// run. paste returns the commands sudo ran, in order.
func (r *recipeTree) paste(t *testing.T, pgrep string, group bool, lines ...string) []string {
	t.Helper()
	block, err := r.script(lines...)
	if err != nil {
		t.Fatal(err)
	}
	marker, err := r.script("sudo touch /var/lib/k3sm/" + pasteMarker)
	if err != nil {
		t.Fatal(err)
	}
	if group {
		block = "(\n" + block + "\n)"
	}
	// What the tree's own steps ran before is not this block's.
	if err := os.Remove(r.ran()); err != nil && !errors.Is(err, fs.ErrNotExist) {
		t.Fatal(err)
	}
	cmd := r.command(pgrep, "-s")
	cmd.Stdin = strings.NewReader(recipePrelude + "/bin/sh -s\n" + recipePrelude + block + "\n" + marker + "\n")
	if done, err := r.finish(cmd); err != nil || !done {
		t.Fatalf("the pasted recipe %s: ran to the end %v, %v", block, done, err)
	}
	if _, err := os.Lstat(r.path("data/" + pasteMarker)); err != nil {
		t.Fatalf("the line pasted after the block did not run: %v", err)
	}
	out, err := os.ReadFile(r.ran())
	if err != nil {
		t.Fatal(err)
	}
	return strings.Split(strings.TrimSuffix(string(out), "\n"), "\n")
}

// pasted is data after a paste, less pasteMarker.
func (r *recipeTree) pasted(t *testing.T) map[string]string {
	t.Helper()
	got := r.data(t)
	delete(got, pasteMarker)
	return got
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

// undoneTree is a tree with every move of an undo done, after a merge that
// renamed no floor, so the guide's lines need no other name in them.
func undoneTree(t *testing.T) *recipeTree {
	t.Helper()
	r, undo, _ := restoredForUndo(t, "keystore-floor.json.pre-restore")
	if !r.run(t, "", undo...) {
		t.Fatal("the undo's steps stopped")
	}
	return r
}

// TestRecipeCheckRefusesHostileBlocks: a block that could reach past the tree
// is refused before any shell reads it. None is ever run, whatever the check
// says.
func TestRecipeCheckRefusesHostileBlocks(t *testing.T) {
	r := newSandbox(t)
	for _, tt := range []struct{ name, block, want string }{
		{"an unset variable", `sudo rm -rf $UNSET/*`, "$B"},
		{"a variable that starts as a known one", `sudo rm -rf $BACKUP`, "$B"},
		{"a variable in braces", `sudo rm -rf ${B}`, "$B"},
		{"a glob", `sudo rm /var/lib/k3sm/keystore-floor.json.*`, "character"},
		{"a glob after a known line", "sudo rm /var/lib/k3sm/keystore-floor.json.merged-*\nsudo rm -rf /var/lib/k3sm/*", "character"},
		{"a group", "(\nsudo rm -rf x\n)", "character"},
		{"a double-quoted path", `rm -rf "/"`, "character"},
		{"a single-quoted path", `rm -rf '/x'`, "character"},
		{"an absolute path", `sudo rm -rf /x`, "not in the tree"},
		{"a path that only starts like a root", `sudo rm -rf /var/lib/k3sm2`, "inside another word"},
		{"a root's path under another", `sudo rm -rf /private/var/root/x`, "inside another word"},
		{"a parent", `sudo rm -rf /var/lib/k3sm/../../x`, "the path"},
		{"a relative parent", `sudo rm -rf ..`, "the path"},
		{"a home directory", `~/x`, "character"},
		{"a home directory as a path", `sudo rm -rf ~/x`, "character"},
		{"command", `command sudo rm x`, "the command"},
		{"env", `env sudo rm x`, "the command"},
		{"exec", `exec sudo rm x`, "the command"},
		{"eval", `eval rm x`, "the command"},
		{"another shell", `sh -c rm`, "the command"},
		{"a command by its path", `/bin/rm x`, "the command"},
		{"sudo of a command by its path", `sudo /bin/rm x`, "the command"},
		{"sudo of sudo", `sudo sudo rm x`, "the command"},
		{"sudo with an option", `sudo -u root rm x`, "the command"},
		{"sudo of env", `sudo env rm x`, "the command"},
		{"launchctl", `sudo launchctl bootout system`, "the command"},
		{"pkill", `sudo test -e x; pkill -u _k3sm`, "the command"},
		{"a second command after a check", `test -e x || launchctl list`, "the command"},
		{"an assignment", `PATH=/bin rm x`, "character"},
		{"a backquote", "sudo rm `echo x`", "character"},
		{"a command substitution", `sudo rm $(echo x)`, "$B"},
		{"a redirect outside", `sudo test -e x > /etc/x`, "character"},
		{"a redirect of a kind", `sudo test -e x 2>/etc/x`, "character"},
		{"a pipe", `sudo test -e x | rm x`, "a single |"},
		{"a background job", `sudo test -e x & rm x`, "a single &"},
		{"a comment", `sudo test -e x # rm`, "character"},
		{"a line continued", "sudo rm \\\n/x", "character"},
		{"a later line", "sudo test -e x\nsudo rm /x", "not in the tree"},
		{"another variable in double quotes", `sudo rm -rf /var/lib/k3sm/"$BACKUP"`, "character"},
		{"a double quote that goes on after the variable", `sudo rm -rf /var/lib/k3sm/"$B /x"`, "character"},
		{"a changed owner check", `test "$(sudo find / -delete | grep -c .)" -eq 1 || exit 1`, "character"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			if _, err := r.script(strings.Split(tt.block, "\n")...); err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Errorf("%q: %v, want it refused for %q", tt.block, err, tt.want)
			}
		})
	}
	if _, err := r.script(`{ sudo test ! -e /var/lib/k3sm/x; } || rm -f /path/to/backup/$B/x /path/to/backup/"$B"/y || exit 1`); err != nil {
		t.Errorf("a block of known parts: %v", err)
	}
}

// TestRecipeToolsStayInTheTree: with no check before it, a block that reaches
// past the tree is refused by the scripts on its PATH, and changes nothing
// outside. Every path it is given is in this test's own temp directory, so
// not even a broken script could reach further.
func TestRecipeToolsStayInTheTree(t *testing.T) {
	covered := map[string]bool{}
	for _, tt := range []struct {
		tool  string // the script that refuses, "" for the shell itself
		block string // OUT is the directory beside the tree
	}{
		{"rm", `sudo rm -f OUT/sentinel || exit 1`},
		{"rm", `rm -rf OUT`},
		{"rm", `rm -rf ../outside`},
		{"rm", `rm -rf in/../../outside`},
		{"rm", `rm -f link/sentinel`},
		{"rm", `rm -rf link`},
		{"rm", `rm -rf link/`},
		{"rm", `rm -rf .`},
		{"rm", `rm -rf in OUT`},
		{"rm", `rm --no-preserve-root OUT`},
		{"mv", `sudo mv OUT/sentinel in/x`},
		{"mv", `sudo mv -n in/file OUT/sentinel`},
		{"mv", `sudo mv in/file link`},
		{"mkdir", `sudo mkdir -m 0700 OUT/new`},
		{"mkdir", `sudo mkdir -p link/new/newer`},
		{"mkdir", `sudo mkdir OUT/new`},
		{"rmdir", `sudo rmdir OUT/empty`},
		{"ditto", `sudo ditto in OUT/new`},
		{"ditto", `sudo ditto in link`},
		{"install", `sudo install -o root -g wheel -m 0644 in/file OUT/sentinel`},
		{"install", `sudo install -d OUT/new`},
		{"cp", `sudo cp in/file OUT/sentinel`},
		{"cp", `sudo cp in/file filelink`},
		{"ln", `sudo ln OUT/sentinel in/alias`},
		{"touch", `sudo touch OUT/new`},
		{"chmod", `sudo chmod 777 OUT/sentinel`},
		{"chmod", `sudo chmod -R 777 in`},
		{"chown", `sudo chown 0:0 OUT/sentinel`},
		{"env", `sudo env rm -f OUT/sentinel`},
		{"env", `command sudo rm -f OUT/sentinel`},
		{"env", `env sudo rm -f OUT/sentinel`},
		{"launchctl", `launchctl list`},
		{"pkill", `pkill -u _k3sm`},
		{"find", `find OUT -delete`},
		{"find", `sudo find OUT -maxdepth 0 -user root -perm 0700`},
		{"find", `sudo find in -maxdepth 0 -user root -perm 0700 -delete`},
		{"grep", `grep -c . OUT/sentinel`},
		{"cmp", `sudo cmp -s -- in/file OUT/sentinel`},
		{"cmp", `sudo cmp in/file in/file`},
		{"k3sm", `sudo k3sm start`},
		{"pgrep", `pgrep -f x`},
		{"", `sudo rm -rf $UNSET''OUT/sentinel`},
		{"", `sh -c "rm -f OUT/sentinel" || exit 1`}, // no sh on the PATH, so not run at all
	} {
		covered[tt.tool] = true
		t.Run(tt.block, func(t *testing.T) {
			r := newSandbox(t)
			out := filepath.Join(r.dir, "outside")
			for _, d := range []string{r.path("in"), out, filepath.Join(out, "empty")} {
				if err := os.Mkdir(d, 0o700); err != nil {
					t.Fatal(err)
				}
			}
			sentinel := filepath.Join(out, "sentinel")
			for p, text := range map[string]string{sentinel: "untouched", r.path("in/file"): "in"} {
				if err := os.WriteFile(p, []byte(text), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			for name, target := range map[string]string{"link": out, "filelink": sentinel} {
				if err := os.Symlink(target, r.path(name)); err != nil {
					t.Fatal(err)
				}
			}
			done, err := r.shell("", strings.ReplaceAll(tt.block, "OUT", install.ShellQuote(out)))
			if done {
				t.Error("it ran to the end")
			}
			if tt.tool != "" && (err == nil || !strings.Contains(err.Error(), "a command was refused: "+tt.tool+": ")) {
				t.Errorf("it ended with %v, want a refusal by %s", err, tt.tool)
			}
			if b, err := os.ReadFile(sentinel); err != nil || string(b) != "untouched" {
				t.Errorf("the file outside the tree is %q, %v", b, err)
			}
			if fi, err := os.Lstat(sentinel); err != nil || fi.Mode().Perm() != 0o600 {
				t.Errorf("the file outside the tree is now %v, %v", fi, err)
			}
			entries, err := os.ReadDir(out)
			if err != nil || len(entries) != 2 {
				t.Errorf("the directory outside the tree holds %v, %v; want what it held", entries, err)
			}
		})
	}
	for name := range recipeTools {
		if !covered[name] {
			t.Errorf("no block here tries %s", name)
		}
	}
}

// undoStarts are the names the first merge can have left the moved-aside
// floor under: its own once it is done, and the first one when only that
// rename is missing (exit 5).
var undoStarts = map[string]string{
	"after a finished merge":              "keystore-floor.json.merged-1",
	"after a merge that renamed no floor": "keystore-floor.json.pre-restore",
}

// withoutMark is the undo of the older guide, which made no
// pre-restore.d/undo.
func withoutMark(t *testing.T, undo []string) []string {
	t.Helper()
	i := lineIndex(t, undo, "sudo mkdir -p /var/lib/k3sm/pre-restore.d/undo")
	return slices.Delete(slices.Clone(undo), i, i+1)
}

// TestRecipeShellMatchesAnOperatorsPaste: the shell the recipes run in here
// goes on after a line that fails, as the one an operator pastes a block into
// does, so only a check's own "|| exit 1" stops a block, and a check of the
// guide that lost it shows here as a block that went on. Each block that moves
// or removes anything is also pasted, line by line, into a shell started from
// another (recipeTree.paste): a check that fails, at any line of it, ends the
// block as a whole, and only what was pasted after the block still runs.
func TestRecipeShellMatchesAnOperatorsPaste(t *testing.T) {
	const after = "sudo touch /var/lib/k3sm/after"
	for _, tt := range []struct {
		name  string
		check string
		stops bool
	}{
		{"a check that holds", "sudo test -e /var/lib/k3sm/server || exit 1", false},
		{"a check that fails and exits", "sudo test -e /var/lib/k3sm/none || exit 1", true},
		{"a check that fails and does not exit", "sudo test -e /var/lib/k3sm/none", false},
		{"two checks, the last of which fails, and no exit", "sudo test -e /var/lib/k3sm/server && sudo test -e /var/lib/k3sm/none", false},
		{"checks in braces that fail, and no exit", "{ sudo test -e /var/lib/k3sm/none || sudo test -e /var/lib/k3sm/none; }", false},
		{"a process left, and no exit", "pgrep -u _k3sm", false},
		{"no process left, and an exit", "pgrep -u _k3sm || exit 1", true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			r := newRecipeTree(t)
			done := r.run(t, "", tt.check, after)
			if _, ran := r.data(t)["after"]; done == tt.stops || ran == tt.stops {
				t.Errorf("after %q: ran to the end %v, the next line ran %v; want both %v", tt.check, done, ran, !tt.stops)
			}
		})
	}

	const failing = "sudo test -e /var/lib/k3sm/none || exit 1"
	for _, tt := range []struct {
		name    string
		start   func(t *testing.T) *recipeTree // where the block can run to its end
		steps   func(r *recipeTree, t *testing.T) []string
		pending bool // it checks for an unfinished undo, not for a process
	}{
		{"the restore", newRecipeTree, (*recipeTree).restore, false},
		{"the restore's way back", func(t *testing.T) *recipeTree {
			r := newRecipeTree(t)
			if !r.run(t, "", r.restore(t)...) {
				t.Fatal("the restore's steps stopped")
			}
			return r
		}, (*recipeTree).restoreBack, false},
		{"the restore's cleanup", func(t *testing.T) *recipeTree {
			r, _, _ := restoredForUndo(t, "keystore-floor.json.merged-1")
			return r
		}, (*recipeTree).restoreCleanup, true},
		{"the undo", func(t *testing.T) *recipeTree {
			r, _, _ := restoredForUndo(t, "keystore-floor.json.pre-restore")
			return r
		}, (*recipeTree).undo, false},
		{"the undo's way back", undoneTree, (*recipeTree).undoBack, false},
		{"the undo's cleanup", func(t *testing.T) *recipeTree {
			r := undoneTree(t)
			r.rename(t, "pre-restore.d/restored", "server/keystore")
			r.rename(t, "keystore-floor.json.pre-restore", "keystore-floor.json.merged-2")
			return r
		}, (*recipeTree).undoCleanup, true},
	} {
		// The block as the guide has it, stopped by its own check.
		t.Run(tt.name+", pasted, its own check fails", func(t *testing.T) {
			r, pgrep := tt.start(t), "4242"
			if tt.pending {
				pgrep = ""
				if err := os.WriteFile(r.path("data/keystore-floor.json.undo"), []byte("pending"), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			before := r.data(t)
			r.paste(t, pgrep, true, tt.steps(r, t)...)
			if after := r.pasted(t); !reflect.DeepEqual(before, after) {
				t.Errorf("the block changed files:\nbefore %v\nafter  %v", before, after)
			}
		})
		// The block with a check that fails in place of each line in turn, and
		// last as it is, against a run of only the lines before it.
		for i := range len(tt.steps(newRecipeTree(t), t)) + 1 {
			t.Run(fmt.Sprintf("%s, pasted, stopped at line %d", tt.name, i+1), func(t *testing.T) {
				want := tt.start(t)
				if !want.run(t, "", tt.steps(want, t)[:i]...) {
					t.Fatal("the lines before it stopped")
				}
				r := tt.start(t)
				steps, last := slices.Clone(tt.steps(r, t)), []string(nil)
				if i < len(steps) {
					steps[i] = failing
					last = []string{"test -e " + r.path("data/none")}
				}
				ran := r.paste(t, "", true, steps...)
				last = append(last, "touch "+r.path("data/"+pasteMarker))
				if len(ran) < len(last) || !slices.Equal(ran[len(ran)-len(last):], last) {
					t.Errorf("the commands run were %q, want them to end in %q", ran, last)
				}
				if got, want := r.pasted(t), want.data(t); !reflect.DeepEqual(got, want) {
					t.Errorf("the block left %v, want %v", got, want)
				}
			})
		}
	}
	// What the group is for, which also shows that paste would catch a block
	// without one: after a merge whose last rename is missing, the outer shell
	// runs the lines after the check that ended the inner one.
	t.Run("a cleanup that is no group goes on in the outer shell", func(t *testing.T) {
		r, _, _ := restoredForUndo(t, "keystore-floor.json.pre-restore")
		r.paste(t, "", false, r.restoreCleanup(t)...)
		if _, ok := r.pasted(t)["pre-restore.d"]; ok {
			t.Error("the lines after the failed check did not run, so this shell is not the one a paste meets")
		}
	})

	// The two checks of the restore's way back that a finished undo fails.
	const (
		mark  = "sudo test ! -e /var/lib/k3sm/pre-restore.d/undo"
		floor = "sudo test ! -L /var/lib/k3sm/keystore-floor.json && { "
	)
	for _, tt := range []struct {
		name    string
		lost    []string // the checks whose "|| exit 1" is gone
		changes bool
	}{
		{"the way back as written", nil, false},
		{"the way back, the mark's check without its exit", []string{mark}, false},
		{"the way back, the floor's check without its exit", []string{floor}, false},
		{"the way back, both without their exits", []string{mark, floor}, true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			r, undo, _ := restoredForUndo(t, "keystore-floor.json.merged-1")
			if !r.run(t, "", undo...) {
				t.Fatal("the undo's steps stopped")
			}
			back := slices.Clone(r.restoreBack(t))
			for _, prefix := range tt.lost {
				i := lineIndex(t, back, prefix)
				line, ok := strings.CutSuffix(back[i], " || exit 1")
				if !ok {
					t.Fatalf("%q does not end in || exit 1", back[i])
				}
				back[i] = line
			}
			before := r.data(t)
			r.run(t, "", back...)
			if changed := !reflect.DeepEqual(before, r.data(t)); changed != tt.changes {
				t.Errorf("the way back changed a finished undo's files: %v, want %v", changed, tt.changes)
			}
		})
	}
}

// TestRestoreChecksTheBackupsOwnerAndMode: the restore's first checks accept a
// backup directory of root's that group and others cannot write, holding the
// backup's own of root's at mode 0700, and stop on any other before anything
// moves. The test's own user stands for root (recipeTree.rootUID).
func TestRestoreChecksTheBackupsOwnerAndMode(t *testing.T) {
	const (
		parent = `test "$(sudo find /path/to/backup -maxdepth `
		own    = `test "$(sudo find /path/to/backup/$B -maxdepth `
	)
	for _, tt := range []struct {
		name    string
		check   string // the line that judges it
		dir     string
		mode    fs.FileMode
		foreign bool // another user than root owns it
		stops   bool
	}{
		{name: "the parent at 0755", check: parent, dir: "backup", mode: 0o755},
		{name: "the parent at 0700", check: parent, dir: "backup", mode: 0o700},
		{name: "the parent, group-writable", check: parent, dir: "backup", mode: 0o775, stops: true},
		{name: "the parent, writable by others", check: parent, dir: "backup", mode: 0o757, stops: true},
		{name: "the parent, another user's", check: parent, dir: "backup", mode: 0o755, foreign: true, stops: true},
		{name: "the backup at 0700", check: own, dir: "backup/saved", mode: 0o700},
		{name: "the backup at 0755", check: own, dir: "backup/saved", mode: 0o755, stops: true},
		{name: "the backup, group-readable", check: own, dir: "backup/saved", mode: 0o740, stops: true},
		{name: "the backup, another user's", check: own, dir: "backup/saved", mode: 0o700, foreign: true, stops: true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			r := newRecipeTree(t)
			if err := os.Chmod(r.path(tt.dir), tt.mode); err != nil {
				t.Fatal(err)
			}
			if tt.foreign {
				r.rootUID++
			}
			before := r.data(t)
			restore := r.restore(t)
			if done := r.run(t, "", restore[lineIndex(t, restore, tt.check)]); done == tt.stops {
				t.Errorf("the check alone passed: %v, want %v", done, !tt.stops)
			}
			if done := r.run(t, "", restore...); done == tt.stops {
				t.Errorf("the restore ran to the end: %v, want %v", done, !tt.stops)
			}
			if after := r.data(t); tt.stops && !reflect.DeepEqual(before, after) {
				t.Errorf("the restore changed files:\nbefore %v\nafter  %v", before, after)
			}
		})
	}
}

// TestRestoreWayBackAfterAnInstallCutOff: a floor the restore's install line
// left partial stops the way back, and that line run again on its own, as the
// guide says, lets the way back put the live copies back.
func TestRestoreWayBackAfterAnInstallCutOff(t *testing.T) {
	r := newRecipeTree(t)
	before, restore := r.data(t), r.restore(t)
	if !r.run(t, "", restore...) {
		t.Fatal("the restore's steps stopped")
	}
	if err := os.WriteFile(r.path("data/keystore-floor.json"), []byte("sav"), 0o600); err != nil {
		t.Fatal(err)
	}
	if r.run(t, "", r.restoreBack(t)...) {
		t.Fatal("the way back ran to the end over a partial floor")
	}
	if !r.run(t, "", restore[lineIndex(t, restore, "sudo install ")]) {
		t.Fatal("the install line does not run again")
	}
	if !r.run(t, "", r.restoreBack(t)...) {
		t.Fatal("the way back stopped after the install line ran again")
	}
	if after := r.data(t); !reflect.DeepEqual(before, after) {
		t.Fatalf("the way back left %v, want %v", after, before)
	}
}

// TestRestoreWayBackKeepsAFloorThatIsNotTheSavedOne: after a restore stopped
// before its merge, the way back removes only a floor that is the backup's
// saved one, byte for byte, and otherwise stops with nothing changed.
func TestRestoreWayBackKeepsAFloorThatIsNotTheSavedOne(t *testing.T) {
	const (
		live  = "data/keystore-floor.json"
		saved = "home/keystore-floor-backup/saved/keystore-floor.json"
	)
	for _, tt := range []struct {
		name  string
		alter func(r *recipeTree) error
	}{
		{"a deletion recorded in it since", func(r *recipeTree) error {
			return os.WriteFile(r.path(live), []byte("saved, and a deletion"), 0o600)
		}},
		{"no floor saved with the backup B names", func(r *recipeTree) error {
			return os.Remove(r.path(saved))
		}},
		{"a link to the saved one", func(r *recipeTree) error {
			if err := os.Remove(r.path(live)); err != nil {
				return err
			}
			return os.Symlink(r.path(saved), r.path(live))
		}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			r := newRecipeTree(t)
			if !r.run(t, "", r.restore(t)...) {
				t.Fatal("the restore's steps stopped")
			}
			if err := tt.alter(r); err != nil {
				t.Fatal(err)
			}
			before := r.data(t)
			if r.run(t, "", r.restoreBack(t)...) {
				t.Error("the way back ran to the end")
			}
			if after := r.data(t); !reflect.DeepEqual(before, after) {
				t.Errorf("the way back changed files:\nbefore %v\nafter  %v", before, after)
			}
		})
	}
}

// TestRestoreWayBackRefusesAFinishedUndo runs the restore's way back
// (docs/user/keys.md) where an undo, not a restore, is part way: with every
// move of the undo done, and after each earlier one, by this guide's undo and
// by the older one's, which left no mark. With every move done the
// same names are in place as after a restore that stopped before its merge,
// and pre-restore.d/restored is the only copy of the keystore being brought
// back, so the way back must stop and change nothing. After a restore that did
// stop before its merge it must still run to the end and put the live copies
// back, or the check would only have broken it.
func TestRestoreWayBackRefusesAFinishedUndo(t *testing.T) {
	type start struct {
		merged string
		older  bool
	}
	starts := map[string]start{}
	for name, merged := range undoStarts {
		starts[name] = start{merged: merged}
		starts[name+", by the older guide"] = start{merged: merged, older: true}
	}
	for name, from := range starts {
		undoing := func(t *testing.T) (*recipeTree, []string) {
			t.Helper()
			r, undo, _ := restoredForUndo(t, from.merged)
			if from.older {
				undo = withoutMark(t, undo)
			}
			return r, undo
		}
		t.Run(name, func(t *testing.T) {
			_, undo := undoing(t)
			mark := lineIndex(t, undo, "sudo mv ")
			for done := mark; done <= len(undo); done++ {
				what := "with every move done"
				if done < len(undo) {
					what = fmt.Sprintf("stopped before line %d", done+1)
				}
				t.Run(what, func(t *testing.T) {
					r, undo := undoing(t)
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
					if after := r.data(t); !reflect.DeepEqual(before, after) {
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
		if after := r.data(t); !reflect.DeepEqual(before, after) {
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
			if after := r.data(t); !reflect.DeepEqual(before, after) {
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
				if got := r.data(t); !reflect.DeepEqual(got, want) {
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
		if after := r.data(t); !reflect.DeepEqual(before, after) {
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
