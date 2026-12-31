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
	"fmt"
	"io"

	"k3sm.io/k3sm/pkg/version"
)

// verbMark says on what terms a top-level verb may run. The zero value is no
// mark at all, so an entry that forgets to state one is caught by the table's
// test rather than read as open.
type verbMark int

const (
	// verbOpen marks a verb that runs for everyone.
	verbOpen verbMark = iota + 1
	// verbGated marks a verb that has a condition to meet before it runs.
	verbGated
	// verbRemoval marks a verb that only undoes what a gated verb set up.
	verbRemoval
)

// verbFunc is the one handler shape the table holds. A non-nil error is printed
// with the verb's prefix and exits 1, whatever the code; with a nil error the
// code is the process exit code, and the handler has printed what it had to say.
type verbFunc func(args []string, stdout, stderr io.Writer) (code int, err error)

// topVerb is one top-level verb of the k3sm command.
type topVerb struct {
	name    string
	aliases []string // other spellings of the verb, such as -h for help
	mark    verbMark
	hidden  bool // the usage text does not list the verb
	run     verbFunc
	// onError, when set, runs after the handler's error was printed.
	onError func(err error, stderr io.Writer)
}

// topVerbs is every top-level verb. Sub-verbs are dispatched by the handlers.
var topVerbs = []topVerb{
	{name: "version", aliases: []string{"-v", "--version"}, mark: verbOpen, run: exitCode(runVersion)},
	{name: "help", aliases: []string{"-h", "--help"}, mark: verbOpen, hidden: true, run: exitCode(runHelp)},
	{name: "server", mark: verbOpen, run: argsError(runServer)},
	{name: "node", mark: verbOpen, run: argsError(runNode)},
	{name: "agent", mark: verbOpen, run: argsError(runAgent)},
	{name: "netd", mark: verbOpen, run: argsError(runNetd)},
	{name: "install", mark: verbOpen, run: argsError(runInstall), onError: reportStillCordoned},
	{name: "payload", mark: verbOpen, hidden: true, run: argsError(runPayload)},
	{name: "stop", mark: verbOpen, run: exitCode(runStop)},
	{name: "start", mark: verbOpen, run: exitCode(runStart)},
	{name: "restart", mark: verbOpen, run: stderrExitCode(runRestart)},
	{name: "network", mark: verbOpen, run: exitCode(runNetwork)},
	{name: "share", mark: verbOpen, run: exitCode(runShare)},
	{name: "expose", mark: verbOpen, run: exitCode(runExpose)},
	{name: netdRemoveMeshVerb, mark: verbOpen, hidden: true, run: stderrExitCode(runNetdRemoveMesh)},
	{name: "uninstall", mark: verbOpen, run: argsError(runUninstall)},
	{name: "datavol", mark: verbOpen, run: argsError(runDatavol)},
	{name: "token", mark: verbOpen, run: argsError(runToken)},
	{name: "certificate", mark: verbOpen, run: argsError(runCertificate)},
	{name: "snapshot", mark: verbOpen, run: argsError(runSnapshot)},
	// The exit code is the verdict: a refused or unreadable state is non-zero,
	// so a script can gate on it.
	{name: "secrets-encrypt", mark: verbOpen, run: exitCode(runSecretsEncrypt)},
	// keys returns its own exit code: list exits 1 on a corrupt entry, and
	// rewrap 3 when it completed an earlier rewrap instead.
	{name: "keys", mark: verbOpen, run: exitCode(runKeys)},
	{name: "interconnect", mark: verbOpen, run: argsError(runInterconnect)},
	{name: "kubectl", mark: verbOpen, run: argsError(runKubectl)},
	{name: "kubeconfig", mark: verbOpen, run: argsError(runKubeconfig)},
	// status returns its own exit code: the code IS the verdict (running,
	// stopped, degraded, not-installed, unknown), so an error that exits 1
	// would throw the answer away.
	{name: "status", mark: verbOpen, run: argsExitCode(runStatus)},
	// alerts exits with the status verdict, for the reason status does.
	{name: "alerts", mark: verbOpen, run: argsExitCode(runAlerts)},
	{name: "update", mark: verbOpen, run: argsExitCode(func(args []string) int {
		return runUpdate(context.Background(), args, newUpdateEnv())
	})},
	// doctor returns its own exit code for the same reason status does: the
	// code is the verdict (1 for a failed check, 4 for a WARN-only run), and an
	// error that exits 1 would collapse the two.
	{name: "doctor", mark: verbOpen, run: argsExitCode(runDoctor)},
	{name: "dev", mark: verbOpen, run: argsError(runDev)},
	{name: "build", mark: verbOpen, run: argsError(runBuild)},
	{name: "builder", mark: verbOpen, run: argsError(runBuilder)},
	{name: "image", mark: verbOpen, run: argsError(runImage)},
	{name: "files", mark: verbOpen, run: exitCode(runFiles)},
	{name: "model", mark: verbOpen, run: argsError(runModel)},
	{name: "registry", mark: verbOpen, run: func(args []string, stdout, stderr io.Writer) (int, error) {
		return 0, runRegistry(args, stdout, stderr)
	}},
}

// argsError adapts a handler that reports failure as an error.
func argsError(f func(args []string) error) verbFunc {
	return func(args []string, _, _ io.Writer) (int, error) { return 0, f(args) }
}

// argsExitCode adapts a handler that returns its own exit code.
func argsExitCode(f func(args []string) int) verbFunc {
	return func(args []string, _, _ io.Writer) (int, error) { return f(args), nil }
}

// exitCode adapts a handler that takes both output streams and returns its own
// exit code.
func exitCode(f func(args []string, stdout, stderr io.Writer) int) verbFunc {
	return func(args []string, stdout, stderr io.Writer) (int, error) { return f(args, stdout, stderr), nil }
}

// stderrExitCode adapts a handler that takes only stderr and returns its own
// exit code.
func stderrExitCode(f func(args []string, stderr io.Writer) int) verbFunc {
	return func(args []string, _, stderr io.Writer) (int, error) { return f(args, stderr), nil }
}

// runVersion is `k3sm version`. --short prints the release version alone, the
// machine-readable answer the installer reads off an installed binary.
func runVersion(args []string, stdout, _ io.Writer) int {
	ver := version.Get()
	if len(args) > 0 && args[0] == "--short" {
		fmt.Fprintln(stdout, ver.Version)
		return 0
	}
	fmt.Fprint(stdout, ver)
	return 0
}

// runHelp is `k3sm help`: the usage text on stdout.
func runHelp(_ []string, stdout, _ io.Writer) int {
	fmt.Fprintf(stdout, usage, version.Get().Version)
	return 0
}
