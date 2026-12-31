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

package acceptance

import (
	"fmt"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"
)

// Every repo's hack/ci.sh guards its Go stages on `go list ./...`. The
// original guard tested only whether the OUTPUT was empty:
//
//	if [ -n "$(CGO_ENABLED=$CGO go list ./... 2>/dev/null)" ]; then ... fi
//
// which cannot distinguish the case it was written for — a repo with no Go
// packages yet — from `go list` FAILING (broken go.mod, unresolvable dependency,
// bad GOWORK, absent toolchain). In the failure case the 2>/dev/null swallowed
// the reason, vet/build/test were skipped, and the script still printed
// "OK: <repo> ci green": a fail-open gate, the fail-open class.
//
// The fix keys on go list's EXIT STATUS instead, which splits three outcomes the
// old guard collapsed into two. All three are pinned below, because the obvious
// over-correction — capturing `2>&1` so the reason is not lost — folds go list's
// "matched no packages" WARNING into the captured value and makes a genuinely
// package-less module look populated, trading the fail-open for a false positive:
//
//	exit != 0                  -> hard error, with go list's stderr shown
//	exit 0, empty stdout       -> the legitimate quiet skip
//	exit 0, non-empty stdout   -> run gofmt/vet/build/test
//
// Every case runs the real, shipped hack/ci.sh of every repo it can reach — never
// a re-implementation of the guard, which would prove nothing about what ships.
//
// Mechanics: the repo's own hack/ci.sh is invoked with its $0 inside a throwaway
// sandbox (ci.sh does `cd "$(dirname "$0")/.."`, which does not resolve symlinks,
// so a hack/ of symlinks back into the real repo lands the script in the sandbox
// with its real helpers). The sandbox holds only the fixture, so the guard is
// reached and the stages it guards have nothing real to do. GOWORK=off keeps the
// sandbox module from being rejected for sitting outside the Go workspace, which
// would confound the verdicts. No real repo is read for anything but its scripts,
// and none is written to.

// ciGuardRepos are the repos whose hack/ci.sh carry this guard, by the last
// element of their module path, which is also a sibling's directory name. Only
// this module is guaranteed present; the siblings are checked
// opportunistically, since they are independent git repos checked out next to
// k3sm in the workspace and in a lane, but need not be.
var ciGuardRepos = []string{"k3sm", "apis", "runtimed", "darwin-net"}

const (
	// skipLine is the substring every repo's legitimate no-Go-packages branch prints.
	skipLine = "no Go packages yet — skipping vet/build/test"
	// failLine is the substring the fixed guard prints when go list exits non-zero.
	failLine = "go list ./... failed"
)

// moduleName is the last element of the module path root's go.mod declares.
func moduleName(t *testing.T, root string) string {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(root, "go.mod"))
	if err != nil {
		t.Fatalf("read this module's go.mod: %v", err)
	}
	for line := range strings.Lines(string(raw)) {
		if f := strings.Fields(line); len(f) >= 2 && f[0] == "module" {
			return path.Base(f[1])
		}
	}
	t.Fatalf("%s/go.mod declares no module", root)
	return ""
}

// ciScripts resolves the reachable hack/ci.sh paths, keyed by repo name. This
// module's own is required, and is known by its module path, so the checkout may
// have any directory name; a missing sibling is skipped rather than fatal.
func ciScripts(t *testing.T) map[string]string {
	t.Helper()
	root := repoRoot(t)          // .../<workspace-or-lane>/<checkout>
	parent := filepath.Dir(root) // the workspace or lane directory
	self := moduleName(t, root)
	found := map[string]string{}
	for _, name := range ciGuardRepos {
		dir := root
		if name != self {
			dir = filepath.Join(parent, name)
		}
		p := filepath.Join(dir, "hack", "ci.sh")
		if _, err := os.Stat(p); err == nil {
			found[name] = p
		}
	}
	if _, ok := found[self]; !ok {
		t.Fatalf("ciScripts: this repo's own hack/ci.sh not found under %s", root)
	}
	return found
}

// sandboxCI builds a throwaway repo whose hack/ entries symlink to the real
// repo's, writes the fixture files into it, runs the sandbox hack/ci.sh, and
// returns the combined output plus whether the script exited zero. An empty
// goMod writes no go.mod at all.
func sandboxCI(t *testing.T, realScript, goMod string, extra map[string]string) (out string, ok bool) {
	t.Helper()
	return sandboxCIEnv(t, realScript, goMod, extra, append(os.Environ(), "GOWORK=off", "GOFLAGS="))
}

// sandboxCIEnv is sandboxCI with the script's environment given in full: env
// REPLACES the inherited one rather than extending it, so a caller controls
// exactly which PATH, GOPATH and toolchain the script sees. args are passed to the
// script; a fixture path in them is relative to the sandbox root, the script's cwd.
func sandboxCIEnv(t *testing.T, realScript, goMod string, extra map[string]string, env []string, args ...string) (out string, ok bool) {
	t.Helper()
	realHack := filepath.Dir(realScript)

	sandbox := t.TempDir()
	hack := filepath.Join(sandbox, "hack")
	if err := os.Mkdir(hack, 0o755); err != nil {
		t.Fatalf("mkdir sandbox hack: %v", err)
	}
	entries, err := os.ReadDir(realHack)
	if err != nil {
		t.Fatalf("read %s: %v", realHack, err)
	}
	for _, e := range entries {
		// A fixture file for hack/<name> replaces the real entry. It is never
		// symlinked first: writing the fixture through the link would overwrite
		// the real repo's file.
		if _, own := extra["hack/"+e.Name()]; own {
			continue
		}
		if err := os.Symlink(filepath.Join(realHack, e.Name()), filepath.Join(hack, e.Name())); err != nil {
			t.Fatalf("symlink %s: %v", e.Name(), err)
		}
	}
	files := map[string]string{}
	for rel, b := range extra {
		files[rel] = b
	}
	if goMod != "" {
		files["go.mod"] = goMod
	}
	for rel, b := range files {
		full := filepath.Join(sandbox, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatalf("mkdir for %s: %v", rel, err)
		}
		if err := os.WriteFile(full, []byte(b), 0o644); err != nil {
			t.Fatalf("write %s: %v", rel, err)
		}
	}

	// The script must be invoked by its SANDBOX path — ci.sh derives its repo root
	// from $0, and dirname does not resolve the symlink.
	cmd := exec.Command("/usr/bin/env", append([]string{"bash", filepath.Join(hack, "ci.sh")}, args...)...)
	cmd.Dir = sandbox
	cmd.Env = env
	done := make(chan struct{})
	var raw []byte
	var runErr error
	go func() {
		raw, runErr = cmd.CombinedOutput()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(3 * time.Minute):
		t.Fatalf("sandbox run of %s did not finish within 3m", realScript)
	}
	return string(raw), runErr == nil
}

const (
	// goModOK is a valid module. With no .go files beside it, `go list ./...`
	// exits 0 with EMPTY stdout and a "matched no packages" warning on stderr.
	goModOK = "module k3sm.io/ci-guard-selftest\n\ngo 1.25\n"
	// goModBroken carries an unparseable directive, so `go list` cannot even read
	// the module and exits non-zero.
	goModBroken = "module k3sm.io/ci-guard-selftest\n\ngo 1.25\n\nthis is not a valid go.mod directive\n"
)

// licensed renders a gofmt-clean Go file carrying the repo's Apache header. The
// header must be present verbatim: hack/verify-boilerplate.sh runs BEFORE the
// guard, so a header-less fixture would be rejected first and the guard would
// never be reached — quietly making the test vacuous.
func licensed(t *testing.T, realScript, body string) string {
	t.Helper()
	hdr, err := os.ReadFile(filepath.Join(filepath.Dir(realScript), "boilerplate", "boilerplate.go.txt"))
	if err != nil {
		t.Fatalf("read boilerplate header: %v", err)
	}
	return strings.TrimRight(string(hdr), "\n") + "\n\n" + body
}

// TestCIGuardFailsWhenGoListErrors is the regression: a hack/ci.sh whose
// `go list ./...` cannot enumerate the module must exit NON-ZERO and say why. It
// must NOT take the no-Go-packages branch — doing so is what let the old guard
// report green over a Go gate that never ran.
func TestCIGuardFailsWhenGoListErrors(t *testing.T) {
	cases := []struct {
		name    string
		goMod   string
		extra   func(t *testing.T, script string) map[string]string
		wantErr string // a fragment of go list's own stderr that must be surfaced
	}{
		{
			// The module cannot be parsed. `go mod tidy` fails on this too, so the
			// OLD script also went red here — but incidentally, three stages later,
			// with vet/build/test silently skipped and the true reason discarded.
			name:    "go.mod parse error",
			goMod:   goModBroken,
			wantErr: "unknown directive",
		},
		{
			// No module at all — `go list ./...` exits 1. Distinct from the
			// package-less module below, which exits 0 and is a legitimate skip.
			name:    "no go.mod at all",
			goMod:   "",
			wantErr: "does not contain main module",
		},
		{
			// The module parses; `go list` then fails LOADING PACKAGES. `go mod
			// tidy` is untroubled by it, so this is the fixture that pins the
			// headline of that defect: under the old guard all four scripts printed
			// "OK: <repo> ci green" and exited ZERO, having run no Go stage at all.
			name:  "conflicting package names in one directory",
			goMod: goModOK,
			extra: func(t *testing.T, script string) map[string]string {
				return map[string]string{
					"zzconflict/a.go": licensed(t, script, "package alpha\n"),
					"zzconflict/b.go": licensed(t, script, "package beta\n"),
				}
			},
			wantErr: "found packages alpha",
		},
	}

	for name, script := range ciScripts(t) {
		for _, tc := range cases {
			t.Run(name+"/"+tc.name, func(t *testing.T) {
				var extra map[string]string
				if tc.extra != nil {
					extra = tc.extra(t, script)
				}
				out, ok := sandboxCI(t, script, tc.goMod, extra)
				if ok {
					t.Errorf("%s exited ZERO though `go list` failed — the fail-open is back:\n%s", script, out)
				}
				if !strings.Contains(out, failLine) {
					t.Errorf("%s did not report the go list failure (want %q):\n%s", script, failLine, out)
				}
				if strings.Contains(out, skipLine) {
					t.Errorf("%s took the no-Go-packages branch on a FAILING go list:\n%s", script, out)
				}
				// The captured stderr must reach the operator: "failed" with the
				// reason swallowed is the same dead end as the old 2>/dev/null.
				if !strings.Contains(out, tc.wantErr) {
					t.Errorf("%s did not surface go list's stderr (want %q):\n%s", script, tc.wantErr, out)
				}
			})
		}
	}
}

// TestCIGuardSkipsWhenNoGoPackages pins the case the guard was written for, and
// the one an over-correction breaks: a module that genuinely has no Go packages
// (`go list` exits ZERO with empty stdout, plus a "matched no packages" warning
// on STDERR — apis was such a repo early on) must still take the quiet skip. A
// guard that captured stderr into the same value would see that warning, judge
// the module populated, and run the Go stages over nothing.
//
// Only the guard's branch is asserted, not the script's exit status: the stages
// AFTER the guard (go mod tidy's no-diff check, k3sm's genproto replace check,
// the apis buf stages) legitimately fail against an empty sandbox and are not
// what this test is about.
func TestCIGuardSkipsWhenNoGoPackages(t *testing.T) {
	for name, script := range ciScripts(t) {
		t.Run(name, func(t *testing.T) {
			out, _ := sandboxCI(t, script, goModOK, nil)
			if !strings.Contains(out, skipLine) {
				t.Errorf("%s did not take the no-Go-packages skip (want %q):\n%s", script, skipLine, out)
			}
			if strings.Contains(out, failLine) {
				t.Errorf("%s reported a go list failure for a clean package-less module:\n%s", script, out)
			}
		})
	}
}

// TestCIGuardRunsWhenPackagesExist pins the third outcome: a healthy module must
// actually REACH gofmt/vet/build/test. Without it the whole guard could be made
// to "pass" the two tests above by failing or skipping unconditionally.
//
// Exit status is again not asserted, for the same reason as the skip test — the
// repo-specific stages after the Go block do not apply to a sandbox module.
func TestCIGuardRunsWhenPackagesExist(t *testing.T) {
	for name, script := range ciScripts(t) {
		t.Run(name, func(t *testing.T) {
			extra := map[string]string{
				"zzpkg/zz.go": licensed(t, script, "package zzpkg\n\n// Answer is here only so the package is non-empty.\nfunc Answer() int { return 42 }\n"),
			}
			out, _ := sandboxCI(t, script, goModOK, extra)
			for _, stage := range []string{"] go vet", "] go build", "] go test"} {
				if !strings.Contains(out, stage) {
					t.Errorf("%s did not reach the %q stage for a healthy module:\n%s", script, stage, out)
				}
			}
			if strings.Contains(out, skipLine) {
				t.Errorf("%s skipped the Go stages for a module that HAS packages:\n%s", script, out)
			}
			if strings.Contains(out, failLine) {
				t.Errorf("%s reported a go list failure for a healthy module:\n%s", script, out)
			}
		})
	}
}

// TestCIGuardPackagesModeFallsBackToFull pins the --packages mode in the place a
// lone clone or a fresh sandbox puts it: a module with no git history. A list that
// names none of the gate's packages may skip vet and test only when the diff
// against the base holds nothing but docs, and with no repository the base cannot
// resolve, so the gate must answer full. A missing list must answer full too. A
// crash in the reader (a tool it shells out to, an unset variable under set -u)
// would exit non-zero instead of printing the plan.
//
// The script inherits this process's PATH, so the reader's tools (git, od, tr,
// iconv, tail, wc) are the host's. GIT_CEILING_DIRECTORIES stops git from finding a
// repository above the temporary directory. Only gates that carry the shared
// reader are run.
func TestCIGuardPackagesModeFallsBackToFull(t *testing.T) {
	cases := []struct {
		name       string
		list       string // the --packages file's content; empty writes no file
		wantReason string
	}{
		{name: "empty list without git", list: "k3sm-affected/v1\n@end\n", wantReason: "diff base does not resolve; full gate"},
		{name: "missing list", wantReason: "does not exist; full gate"},
	}
	env := append(os.Environ(), "GOWORK=off", "GOFLAGS=", "GIT_CEILING_DIRECTORIES="+os.TempDir())
	for name, script := range ciScripts(t) {
		b, err := os.ReadFile(script)
		if err != nil {
			t.Fatalf("read %s: %v", script, err)
		}
		if !strings.Contains(string(b), "hack/lib/affected-mode.sh") {
			continue
		}
		for _, tc := range cases {
			t.Run(name+"/"+tc.name, func(t *testing.T) {
				extra := map[string]string{
					"zzpkg/zz.go": licensed(t, script, "package zzpkg\n"),
				}
				if tc.list != "" {
					extra["affected.txt"] = tc.list
				}
				out, ok := sandboxCIEnv(t, script, goModOK, extra, env, "--packages", "affected.txt", "--dry-run")
				if !ok {
					t.Fatalf("%s --packages --dry-run exited non-zero in a module without git:\n%s", script, out)
				}
				for _, want := range []string{"mode: full\n", tc.wantReason, "vet: ./...\n", "test: ./...\n"} {
					if !strings.Contains(out, want) {
						t.Errorf("%s did not plan the full gate (want %q):\n%s", script, want, out)
					}
				}
			})
		}
	}
}

// flagged puts a Go file under the build tag of the development flag id.
func flagged(id, body string) string {
	return "//go:build k3sm_flag_" + id + "\n\n" + body
}

// TestCIGuardRequiresFlagOnPass holds hack/ci.sh to its flag-on pass: vet, build and
// go test -race over every package with the tag of every flag in hack/flags.declared,
// in every mode of the gate. No default build compiles a file under a flag's tag, so
// without the pass such a file breaks unseen.
//
// The text cases give flagOnProblems copies of ci.sh with one edit each. The planted
// cases run the shipped ci.sh in the sandbox module, over a flag of its own.
func TestCIGuardRequiresFlagOnPass(t *testing.T) {
	root := repoRoot(t)
	script := filepath.Join(root, "hack", "ci.sh")
	read := func(rel string) string {
		b, err := os.ReadFile(filepath.Join(root, "hack", rel))
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	ci := read("ci.sh")

	t.Run("text/shipped script and flag list", func(t *testing.T) {
		if got := flagOnProblems(t, ci, read("flags.declared")); len(got) > 0 {
			t.Errorf("hack/ci.sh:\n%s", strings.Join(got, "\n"))
		}
	})

	const (
		def  = "flag_on_pass() {\n"
		call = "\n\tflag_on_pass\n"
	)
	for _, tc := range []struct {
		name     string
		old, new string // the edit; both empty for none
		want     string // in a problem; empty for no problem
	}{
		{name: "stage present and required"},
		{"call removed", call, "\n", "calls flag_on_pass 0 times"},
		{"function removed", def, "another_pass() {\n", "defines no flag_on_pass"},
		{"call only in the full gate", call, "\n\t[ \"$mode\" != full ] || flag_on_pass\n", "calls flag_on_pass 0 times"},
		{"call may fail", call, "\n\tflag_on_pass || true\n", "calls flag_on_pass 0 times"},
		{"call inside an if", call, "\n\tif [ \"$mode\" = full ]; then\n\tflag_on_pass\n\tfi\n", "inside another block"},
		{"call after a continued condition", call, "\n\t[ \"$mode\" = full ] &&\n\tflag_on_pass\n", "continues the line before it"},
		{"call with errexit off", call, "\n\tset +e\n\tflag_on_pass\n\tset -e\n", "under set +e"},
		{"skipped for a package list", def, def + "\t[ \"$mode\" = full ] || return 0\n", "mode packages, tier full: runs no go vet"},
		{"skipped in the fast tier", def, def + "\t[ \"$test_tier\" = full ] || return 0\n", "mode full, tier fast: runs no go vet"},
		{"vet failure ignored", `go vet -tags "$tags" ./...`, `go vet -tags "$tags" ./... || true`, "a failing go vet does not red it"},
		{"build removed", `CGO_ENABLED=$CGO go build -tags "$tags" ./...`, ":", "runs no go build"},
		{"test removed", `run_go_tests -tags "$tags" ./...`, ":", "runs no go test"},
		{"test without the race detector", "go test -race -count=1 -timeout", "go test -count=1 -timeout", "go test runs without -race"},
		{"test narrowed to the affected packages", `run_go_tests -tags "$tags" ./...`, `run_go_tests -tags "$tags" "${test_set[@]}"`, "go test does not take ./..."},
		{"a declared flag not covered", "for id in $ids; do", "for id in alpha; do", "go vet does not cover the flag beta"},
		{"tags that select nothing accepted", `[ "$on" = "$off" ]`, "false", "tags that select nothing do not red it"},
		{"unreadable flag list accepted", `ids="$(cat hack/flags.declared)" ||`, `ids="$(cat hack/flags.declared 2>/dev/null || true)" ||`, "a missing hack/flags.declared does not red it"},
		{"silent without flags", `echo "==> [k3sm] flag-on pass: no flags"`, ":", "does not say so when no flag is declared"},
	} {
		t.Run("text/"+tc.name, func(t *testing.T) {
			text := ci
			if tc.old != "" {
				if n := strings.Count(ci, tc.old); n != 1 {
					t.Fatalf("hack/ci.sh holds %q %d times, want 1; update this case", tc.old, n)
				}
				text = strings.Replace(ci, tc.old, tc.new, 1)
			}
			got := strings.Join(flagOnProblems(t, text, "alpha\nbeta\n"), "\n")
			if tc.want == "" && got != "" {
				t.Errorf("problems with a complete stage:\n%s", got)
			}
			if !strings.Contains(got, tc.want) {
				t.Errorf("problems = %q, want one with %q", got, tc.want)
			}
		})
	}

	const (
		vet, test = "] flag-on pass: go vet", "] flag-on pass: go test -race"
		// ci.sh prints this header next, whether or not the host has the tool.
		next = "] staticcheck"
	)
	for _, tc := range []struct {
		name     string
		registry string
		planted  string // the body of the flagged test's function
		want     []string
		not      []string
	}{
		{"flagged test passes", "selftest\n", "", []string{vet, test, next}, nil},
		{"flagged test does not compile", "selftest\n", "\tmissingOnPurpose()\n", []string{vet, "undefined: missingOnPurpose"}, []string{test, next}},
		{"flagged test fails", "selftest\n", "\tt.Fatal(\"planted failure\")\n", []string{test, "planted failure"}, []string{next}},
		{"no flags", "", "", []string{"] flag-on pass: no flags", next}, []string{vet}},
	} {
		t.Run("planted/"+tc.name, func(t *testing.T) {
			out, ok := sandboxCI(t, script, goModOK, map[string]string{
				"zzpkg/zz.go": licensed(t, script, "package zzpkg\n"),
				// The test stage reds a run with no test in it.
				"zzpkg/zz_test.go":         licensed(t, script, "package zzpkg\n\nimport \"testing\"\n\nfunc TestPlain(t *testing.T) {}\n"),
				"zzpkg/zz_flagged_test.go": flagged("selftest", licensed(t, script, "package zzpkg\n\nimport \"testing\"\n\nfunc TestFlagged(t *testing.T) {\n"+tc.planted+"}\n")),
				"hack/flags.declared":      tc.registry,
				// The real entries name tests that this module lacks.
				"hack/test-sleeps.allow": "# count: 0\n",
			})
			for _, w := range tc.want {
				if !strings.Contains(out, w) {
					t.Errorf("output lacks %q:\n%s", w, out)
				}
			}
			for _, n := range tc.not {
				if strings.Contains(out, n) {
					t.Errorf("output holds %q:\n%s", n, out)
				}
			}
			// Later stages may red in the sandbox, so a zero exit is only ever wrong.
			if ok && tc.planted != "" {
				t.Errorf("the gate is green over a broken flagged test:\n%s", out)
			}
		})
	}
}

// flagOnProblems returns what is wrong with the flag-on pass of ci, the text of a
// hack/ci.sh, for a flag list. It checks where the pass is called, and runs the pass
// itself with a go command that only records its arguments.
func flagOnProblems(t *testing.T, ci, registry string) []string {
	t.Helper()
	var problems []string
	add := func(p string) { problems = append(problems, p) }
	if p := flagOnCallProblem(ci); p != "" {
		add(p)
	}
	pass := flagOnHarness
	for _, name := range []string{"run_go_tests", "flag_on_files", "flag_on_pass"} {
		body, ok := shellFunc(ci, name)
		if !ok {
			add("defines no " + name)
			return problems
		}
		pass += body
	}
	pass += "flag_on_pass\n"

	const noFlags = "flag-on pass: no flags"
	ids := strings.Fields(registry)
	for _, mode := range []string{"full", "packages"} {
		for _, tier := range []string{"full", "fast"} {
			at := "mode " + mode + ", tier " + tier + ": "
			out, cmds, ok := runFlagOnPass(t, pass, &registry, "GUARD_MODE="+mode, "GUARD_TIER="+tier)
			if !ok {
				add(at + "red with every command green: " + out)
			}
			if len(ids) == 0 {
				if !strings.Contains(out, noFlags) {
					add(at + "does not say so when no flag is declared")
				}
				continue
			}
			for _, verb := range []string{"vet", "build", "test"} {
				// go build -o builds the test stage's helper, not the module.
				i := slices.IndexFunc(cmds, func(c string) bool {
					return strings.HasPrefix(c, verb+" ") && !strings.HasPrefix(c, "build -o ")
				})
				if i < 0 {
					add(at + "runs no go " + verb)
					continue
				}
				args := strings.Fields(cmds[i])
				var tags []string
				if j := slices.Index(args, "-tags"); j >= 0 && j+1 < len(args) {
					tags = strings.Split(args[j+1], ",")
				}
				for _, id := range ids {
					if !slices.Contains(tags, "k3sm_flag_"+id) {
						add(at + "go " + verb + " does not cover the flag " + id)
					}
				}
				if args[len(args)-1] != "./..." {
					add(at + "go " + verb + " does not take ./...")
				}
				if verb == "test" && !slices.Contains(args, "-race") {
					add(at + "go test runs without -race")
				}
			}
		}
	}

	one, none := "alpha\n", ""
	for _, verb := range []string{"vet", "build", "test"} {
		if _, _, ok := runFlagOnPass(t, pass, &one, "GUARD_FAIL="+verb); ok {
			add("a failing go " + verb + " does not red it")
		}
	}
	if _, _, ok := runFlagOnPass(t, pass, &one, "GUARD_LISTS=same"); ok {
		add("tags that select nothing do not red it")
	}
	if _, _, ok := runFlagOnPass(t, pass, nil); ok {
		add("a missing hack/flags.declared does not red it")
	}
	if out, _, ok := runFlagOnPass(t, pass, &none); !ok || !strings.Contains(out, noFlags) {
		add("does not say so when no flag is declared")
	}
	return problems
}

// flagOnHarness goes before the functions taken from ci.sh. It sets the variables
// they read, with a package list that names one package unless the mode is full, and
// a go command that logs its arguments to go.log. That command writes a stand-in for
// the test stage's helper, and fails for the one verb GUARD_FAIL names.
const flagOnHarness = `set -euo pipefail
CGO=1 ci_tmp=$PWD mode=$GUARD_MODE test_tier=$GUARD_TIER dry_run=0 pkg_file_set=1
edited_pkgs=() vet_set=(./affected) test_set=(./affected)
if [ "$mode" = full ]; then pkg_file_set=0 vet_set=(./...) test_set=(./...); fi
go() {
	printf '%s\n' "$*" >>go.log
	case "$1 ${2:-}" in
	"build -o")
		printf '#!/bin/sh\nexec cat >/dev/null\n' >"$3"
		chmod 0755 "$3"
		return 0
		;;
	"list "*)
		echo plain
		case "$GUARD_LISTS $* " in "differ "*" -tags "*) echo flagged ;; esac
		return 0
		;;
	esac
	[ "$1" != "$GUARD_FAIL" ]
}
`

// runFlagOnPass runs a flagOnHarness script in a directory that holds only the flag
// list, or none for a nil registry. It returns the output, the go commands the script
// ran, and whether it exited zero.
func runFlagOnPass(t *testing.T, script string, registry *string, env ...string) (out string, cmds []string, ok bool) {
	t.Helper()
	dir := t.TempDir()
	if err := os.Mkdir(filepath.Join(dir, "hack"), 0o755); err != nil {
		t.Fatal(err)
	}
	if registry != nil {
		if err := os.WriteFile(filepath.Join(dir, "hack", "flags.declared"), []byte(*registry), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	file := filepath.Join(dir, "pass.sh")
	if err := os.WriteFile(file, []byte(script), 0o644); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("/usr/bin/env", "bash", file)
	cmd.Dir = dir
	cmd.Env = append(os.Environ(), "GUARD_MODE=packages", "GUARD_TIER=full", "GUARD_LISTS=differ", "GUARD_FAIL=")
	cmd.Env = append(cmd.Env, env...) // the last value of a name wins
	raw, runErr := cmd.CombinedOutput()
	log, err := os.ReadFile(filepath.Join(dir, "go.log"))
	if err != nil && !os.IsNotExist(err) {
		t.Fatal(err)
	}
	return string(raw), strings.Split(strings.TrimSpace(string(log)), "\n"), runErr == nil
}

// shellFunc returns the definition of a function that starts and ends in column 0.
func shellFunc(ci, name string) (string, bool) {
	_, rest, ok := strings.Cut("\n"+ci, "\n"+name+"() {\n")
	if !ok {
		return "", false
	}
	body, _, ok := strings.Cut(rest, "\n}\n")
	return name + "() {\n" + body + "\n}\n", ok
}

var (
	errexitRE    = regexp.MustCompile(`^\s*set ([+-])[a-z]*e`)
	blockOpenRE  = regexp.MustCompile(`^\t((if|for|while|until|case|select)\s|\S.*[{(]$|[{(]$)`)
	blockCloseRE = regexp.MustCompile(`^\t((fi|done|esac)\b|[})])`)
	oneLinerRE   = regexp.MustCompile(`[\s;](fi|done|esac)$`)
)

// flagOnCallProblem returns why the gate can go past the flag-on pass, or "". The call
// must be a line of its own, one tab deep in the block that runs when the module has
// Go packages, in no block inside that one, with errexit on.
func flagOnCallProblem(ci string) string {
	const goBlock = `if [ -n "$go_pkgs" ]; then`
	lines := strings.Split(ci, "\n")
	calls, at := 0, 0
	for i, l := range lines {
		if l == "\tflag_on_pass" {
			calls, at = calls+1, i
		}
	}
	if calls != 1 {
		return fmt.Sprintf("calls flag_on_pass %d times as a plain command, want 1", calls)
	}
	top, prev, depth, errexit := "", "", 0, false
	for _, l := range lines[:at] {
		if s := strings.TrimSpace(l); s == "" || strings.HasPrefix(s, "#") {
			continue
		}
		if m := errexitRE.FindStringSubmatch(l); m != nil {
			errexit = m[1] == "-"
		}
		switch {
		case !strings.HasPrefix(l, "\t"):
			top, depth = l, 0
		case blockCloseRE.MatchString(l):
			depth--
		case blockOpenRE.MatchString(l) && !oneLinerRE.MatchString(l):
			depth++
		}
		prev = l
	}
	switch {
	case top != goBlock:
		return fmt.Sprintf("calls flag_on_pass under %q, want %q", top, goBlock)
	case depth != 0:
		return "calls flag_on_pass inside another block"
	case strings.HasSuffix(prev, `\`), strings.HasSuffix(prev, "&&"), strings.HasSuffix(prev, "|"):
		return "the flag_on_pass call continues the line before it"
	case !errexit:
		return "calls flag_on_pass under set +e"
	}
	return ""
}
