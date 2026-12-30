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
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"os"
	"strings"
	"time"

	"k3sm.io/k3sm/internal/termsafe"
	"k3sm.io/k3sm/pkg/dataroot"
	"k3sm.io/k3sm/pkg/install"
	"k3sm.io/k3sm/pkg/status"
)

// statusUsage is the canonical home of the `k3sm status` exit-code table. It is
// printed by `k3sm status --help`, and `main`'s own usage points here rather
// than restating the numbers, so there is exactly one place they are written
// down.
const statusUsage = `k3sm status — what k3sm is doing on this Mac

Usage: k3sm status [view] [flags]

Views:
  (none)      the one screen: install, daemons, apiserver, node, workloads, data root
  daemons     per-LaunchDaemon detail — state, pid, run count, last exit, plist and log paths;
              with -o json, a cheap probe that reads launchd only (no apiserver)
  cluster     control-plane detail — readyz, node, workloads by phase, datastore, runtime daemon
  logs [job]  tail the daemons' log files; job is netd, server or agent — when
              omitted, the two this Mac is installed with (netd and the node
              daemon of its role)
  top         CPU and memory by node and by pod, read from metrics-server
              (metrics.k8s.io); a node it has not sampled says "no metrics
              yet", and when the metrics API is unavailable the first line
              says why and the tables show nodes and pods without usage.
              With --watch the metrics API is read at most every 5s, whatever
              the interval. Exits 0 when it read the cluster, 6 when it could
              not

Flags:
  -o text|json|wide   output format (default text; json is the machine interface)
  --no-color          never emit colour or glyphs
  --wait              poll until the cluster is running, or --timeout elapses
  --timeout 90s       how long --wait waits
  --watch[=2s]        re-render in place until interrupted (requires a terminal);
                      with -o json and stdout not a terminal, stream the report
                      instead: one JSON frame per line, written first at once and
                      then only when the report changes (on a node or pod change,
                      and re-checked every 30s), at most 2 a second, ending after
                      about 30 minutes with a closing frame and exit 0. The
                      interval does not apply. docs/user/status-json.md has the
                      frame format
  --lines 50          how many log lines ` + "`status logs`" + ` prints per file
  --sort cpu|memory   ` + "`status top`" + `: order the pod table by cpu (the default) or
                      memory, then by the other
  -n <namespace>      ` + "`status top`" + `: only the pods of this namespace (the node
                      table stays cluster-wide)
  --limit 20          ` + "`status top`" + `: how many pod rows to print; 0 prints all
  --datavol-label io.k3sm.datavol
                      the data-volume mount job the datavol row reads its last
                      exit code from (launchctl print system/<label>);
                      give all three --datavol-* flags together or none
  --datavol-record /Library/Preferences/io.k3sm.datavol.json
                      the data-volume record the data-root check reads, as
                      ` + "`k3sm datavol status --record`" + ` does;
                      give all three --datavol-* flags together or none
  --datavol-root /var/lib/k3sm
                      the data root that record must declare; the datavol row
                      appears only when the record's mountpoint is this path;
                      give all three --datavol-* flags together or none

Exit codes (a script may branch on these; the set is ADDITIVE ONLY and a number
is never reassigned):
  0  running        the control plane is serving and every subsystem is healthy
  1  internal error a probe itself failed — this is not a verdict about k3sm
  2  usage          a bad flag or view (also: --watch with output redirected,
                    other than the -o json stream)
  3  stopped        installed, and the control plane is not serving — cleanly
                    stopped or crash-looping; the summary says which
  4  degraded       serving, with at least one subsystem failing or warning
  5  not installed  there is no k3sm install on this Mac
  6  unknown        the state could not be determined — usually because this
                    account cannot read the daemons' files; re-run with sudo
  7  auth refused   --watch -o json stream only: the apiserver refused this
                    credential (an auth-refused frame says so); running the
                    stream again with the same credential will be refused again
`

// Timing defaults. The poll interval is fixed rather than flag-driven: --wait
// exists to be run in a script after a restart, and one more knob there buys
// nothing an operator wants.
const (
	waitPollInterval     = 2 * time.Second
	defaultWatchInterval = 2 * time.Second
	defaultWaitTimeout   = 90 * time.Second
	defaultLogLines      = 50
)

// clearScreen homes the cursor and erases the display between watch frames.
const clearScreen = "\x1b[H\x1b[2J"

// Process exit codes that are NOT verdicts. Every other code comes from
// status.Verdict.ExitCode.
const (
	exitInternalError = 1
	exitUsage         = 2
)

// statusOptions is the parsed command line.
type statusOptions struct {
	view    string
	target  string
	format  string
	noColor bool
	wait    bool
	timeout time.Duration
	watch   time.Duration
	lines   int
	// datavolLabel, datavolRecord and datavolRoot scope the datavol row and
	// the data-root check. Empty means the installed value, so an ordinary
	// invocation reports on this Mac's own data volume; the acceptance gate
	// points them at a scratch job and volume.
	datavolLabel  string
	datavolRecord string
	datavolRoot   string
	// topSort, topNamespace and topLimit shape `status top` and are refused
	// with any other view.
	topSort      string
	topNamespace string
	topLimit     int
}

// topOptions is the `status top` part of the command line.
func (o statusOptions) topOptions() status.TopOptions {
	return status.TopOptions{Sort: status.TopSort(o.topSort), Namespace: o.topNamespace, Limit: o.topLimit}
}

// topOnlyFlags are the flags only `status top` reads, by name, with the
// spelling an error message quotes.
var topOnlyFlags = []struct{ name, spelled string }{{"sort", "--sort"}, {"n", "-n"}, {"limit", "--limit"}}

// checkDatavolScope refuses a partial --datavol-* set. The row's PRESENCE is
// decided by the record and root, and its VERDICT by the label, so scoping only
// some of them mixes two data volumes in one row: a scratch label read against
// the real record reports "not loaded" about a healthy production volume.
func (o statusOptions) checkDatavolScope() error {
	given := map[string]bool{
		"--datavol-label":  o.datavolLabel != "",
		"--datavol-record": o.datavolRecord != "",
		"--datavol-root":   o.datavolRoot != "",
	}
	var missing []string
	for _, name := range []string{"--datavol-label", "--datavol-record", "--datavol-root"} {
		if !given[name] {
			missing = append(missing, name)
		}
	}
	if len(missing) == 0 || len(missing) == len(given) {
		return nil
	}
	return fmt.Errorf("the --datavol-* flags go together: missing %s", strings.Join(missing, ", "))
}

// scopeDatavol applies the --datavol-* overrides to a collector's paths. An
// empty value leaves the installed default in place, which is what a caller
// that never parsed a command line (doctor) gets.
func (o statusOptions) scopeDatavol(c status.Collector) status.Collector {
	if o.datavolLabel != "" {
		c.Paths.DatavolLabel = o.datavolLabel
	}
	if o.datavolRecord != "" {
		c.Paths.DatavolRecord = o.datavolRecord
	}
	if o.datavolRoot != "" {
		c.Paths.DataRoot = o.datavolRoot
	}
	return c
}

// watchFlag accepts both `--watch` (the default interval) and `--watch=5s`.
//
// It is a bool-shaped flag on purpose: Go's flag package only lets a bare
// `--flag` stand alone when the flag reports IsBoolFlag, and the alternative —
// a plain duration flag — would make `--watch` swallow the next argument. The
// cost is that the SPACE form `--watch 5s` does not set the interval; it leaves
// "5s" as a positional, which is then rejected as an unknown view rather than
// silently ignored.
type watchFlag struct{ d time.Duration }

// String renders the configured interval, or the empty string when watch is off.
func (w *watchFlag) String() string {
	if w == nil || w.d == 0 {
		return ""
	}
	return w.d.String()
}

// Set parses the interval. The empty and "true" values are what the flag package
// hands a bool-shaped flag given bare.
func (w *watchFlag) Set(v string) error {
	if v == "" || v == "true" {
		w.d = defaultWatchInterval
		return nil
	}
	d, err := time.ParseDuration(v)
	if err != nil {
		return fmt.Errorf("invalid --watch interval %q (try --watch=2s)", v)
	}
	if d <= 0 {
		return fmt.Errorf("--watch interval must be positive, got %s", d)
	}
	w.d = d
	return nil
}

// IsBoolFlag lets `--watch` stand alone. See watchFlag's own comment.
func (w *watchFlag) IsBoolFlag() bool { return true }

// statusViews are the accepted first positional arguments.
var statusViews = map[string]bool{"daemons": true, "cluster": true, "logs": true, "top": true}

// statusLogTargets are the accepted `status logs` arguments. All three are
// accepted on any Mac: naming a log this node does not have is a question with
// an answer ("there is no such file here"), and refusing the argument on a
// worker would make `k3sm status logs server` a usage error instead.
var statusLogTargets = map[string]bool{"netd": true, "server": true, "agent": true}

// defaultLogTargets is what `k3sm status logs` tails when no job is named: netd
// plus the node daemon of the role this Mac is installed as. A control plane
// has no agent.log and a worker has no server.log, so a fixed pair would print
// an error about a file that was never meant to exist.
func defaultLogTargets(role install.Role) []string {
	if role == install.RoleAgent {
		return []string{"netd", "agent"}
	}
	return []string{"netd", "server"}
}

// parseStatusArgs parses the command line into options.
//
// Positionals are collected from BOTH ends of the flag parse — the leading run
// before any flag, and whatever fs.Parse stopped at — so `k3sm status daemons -o
// json` and `k3sm status -o json daemons` both work. Go's flag package stops at
// the first non-flag argument, and a status verb that only accepted one of those
// two orders would be a papercut on every use.
func parseStatusArgs(args []string, errOut io.Writer) (statusOptions, error) {
	o := statusOptions{format: "text", timeout: defaultWaitTimeout, lines: defaultLogLines,
		topSort: string(status.TopSortCPU), topLimit: status.DefaultTopLimit}
	fs := flag.NewFlagSet("status", flag.ContinueOnError)
	fs.SetOutput(errOut)
	// The flag package calls Usage on --help as well as on a bad flag. Help
	// is printed by runStatus to stdout, so Usage is silent and a bad flag
	// prints the usage below instead.
	fs.Usage = func() {}

	var watch watchFlag
	fs.StringVar(&o.format, "o", o.format, "output format: text, json or wide")
	fs.BoolVar(&o.noColor, "no-color", false, "never emit colour or glyphs")
	fs.BoolVar(&o.wait, "wait", false, "poll until the cluster is running")
	fs.DurationVar(&o.timeout, "timeout", o.timeout, "how long --wait waits")
	fs.IntVar(&o.lines, "lines", o.lines, "log lines per file for `status logs`")
	fs.Var(&watch, "watch", "re-render in place every interval")
	fs.StringVar(&o.topSort, "sort", o.topSort, "status top: order the pod table by cpu or memory")
	fs.StringVar(&o.topNamespace, "n", "", "status top: only the pods of this namespace")
	fs.IntVar(&o.topLimit, "limit", o.topLimit, "status top: pod rows to print, 0 for all")
	// The --datavol-* defaults are empty and mean "the installed value" (see
	// scopeDatavol); statusUsage prints the values they resolve to.
	fs.StringVar(&o.datavolLabel, "datavol-label", "", "the data-volume mount job the datavol row reports on (default "+install.DatavolLabel+")")
	fs.StringVar(&o.datavolRecord, "datavol-record", "", "the data-volume record the data-root check reads (default "+dataroot.DefaultRecordPath+")")
	fs.StringVar(&o.datavolRoot, "datavol-root", "", "the data root the data-volume record must declare (default "+install.DefaultDataRoot+")")

	var positional []string
	for len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		positional = append(positional, args[0])
		args = args[1:]
	}
	if err := fs.Parse(args); err != nil {
		// --help on a real view (or on none) is a request, answered with exit
		// 0 by runStatus; the app probes `status top --help` that way to learn
		// the view exists. --help on an unknown view stays a usage error.
		if errors.Is(err, flag.ErrHelp) {
			if len(positional) > 0 && !statusViews[positional[0]] {
				fmt.Fprint(errOut, statusUsage)
				return o, fmt.Errorf("unknown view %q — expected daemons, cluster, logs or top", positional[0])
			}
			return o, err
		}
		fmt.Fprint(errOut, statusUsage)
		return o, err
	}
	positional = append(positional, fs.Args()...)
	set := map[string]bool{}
	fs.Visit(func(f *flag.Flag) { set[f.Name] = true })
	o.watch = watch.d

	if len(positional) > 0 {
		if !statusViews[positional[0]] {
			return o, fmt.Errorf("unknown view %q — expected daemons, cluster, logs or top", positional[0])
		}
		o.view = positional[0]
		positional = positional[1:]
	}
	if len(positional) > 0 {
		if o.view != "logs" {
			return o, fmt.Errorf("unexpected argument %q", positional[0])
		}
		if !statusLogTargets[positional[0]] {
			return o, fmt.Errorf("unknown log %q — expected netd, server or agent", positional[0])
		}
		o.target = positional[0]
		positional = positional[1:]
	}
	if len(positional) > 0 {
		return o, fmt.Errorf("unexpected argument %q", positional[0])
	}
	switch o.format {
	case "text", "json", "wide":
	default:
		return o, fmt.Errorf("unknown -o format %q — expected text, json or wide", o.format)
	}
	if o.lines <= 0 {
		return o, fmt.Errorf("--lines must be positive, got %d", o.lines)
	}
	if err := o.checkDatavolScope(); err != nil {
		return o, err
	}
	if err := o.checkTop(set); err != nil {
		return o, err
	}
	if o.view != "top" {
		o.topSort, o.topLimit = "", 0
	}
	return o, nil
}

// checkTop validates the `status top` flags, and refuses them with any other
// view, where they would be silently ignored.
func (o statusOptions) checkTop(set map[string]bool) error {
	if o.view != "top" {
		for _, f := range topOnlyFlags {
			if set[f.name] {
				return fmt.Errorf("%s applies to `status top` only", f.spelled)
			}
		}
		return nil
	}
	switch status.TopSort(o.topSort) {
	case status.TopSortCPU, status.TopSortMemory:
	default:
		return fmt.Errorf("unknown --sort %q — expected cpu or memory", o.topSort)
	}
	if o.topLimit < 0 {
		return fmt.Errorf("--limit must be 0 (all) or positive, got %d", o.topLimit)
	}
	if o.format == "wide" {
		return errors.New("`status top` prints text or json, not wide")
	}
	if o.wait {
		return errors.New("--wait does not apply to `status top`; use --watch")
	}
	return nil
}

// statusRunner is the command with every side effect injected: where output
// goes, how a report is collected, whether a human is watching, how time passes,
// and how a log file is read. runStatus builds the production one; the tests
// build fakes and drive the same code.
type statusRunner struct {
	out     io.Writer
	errOut  io.Writer
	collect func(context.Context) status.Report
	// probe is the cheap launchd-only collector behind `status daemons -o
	// json`. It is a separate seam from collect because it must never build
	// the apiserver client the full report needs.
	probe     func() status.DaemonsReport
	stdoutTTY bool
	stderrTTY bool
	color     bool
	// sleep waits for d and reports whether waiting may continue. False means
	// the deadline passed or the context was cancelled — the one signal both the
	// --wait timeout and the --watch stop condition are expressed in.
	sleep    func(context.Context, time.Duration) bool
	readLog  func(path string, lines int) ([]string, error)
	logPaths map[string]string
	// logTargets is the default `status logs` job list for the role this Mac is
	// installed as. An empty list means the control-plane default, so a runner
	// assembled without one still tails something rather than nothing.
	logTargets []string
	// top reads one frame of `status top`. The production one keeps its
	// metrics sample between --watch frames (status.TopCollector).
	top func(context.Context, status.TopOptions) status.TopReport
	// stream is the NDJSON mode of --watch -o json on a stdout that is not a
	// terminal. Nil refuses that mode like any other redirected --watch.
	stream *statusStream
	// appPresent reports whether k3sm.app is installed. When it reports
	// false, the human output ends with appHint; the JSON never carries it.
	// Nil prints no hint.
	appPresent func() bool
}

// appHint is the fixed line the human status output ends with when k3sm.app
// is not in /Applications.
const appHint = "Hint: k3sm.app is not installed in /Applications. The app shows k3sm in the menu bar and can update or uninstall it.\n"

// run executes a parsed command and returns the process exit code.
func (r statusRunner) run(ctx context.Context, o statusOptions) int {
	if o.view == "logs" {
		return r.runLogs(o)
	}
	switch {
	case o.watch > 0:
		return r.runWatch(ctx, o)
	case o.wait:
		return r.runWait(ctx, o)
	default:
		_, emit := r.snapshot(ctx, o)
		return emit()
	}
}

// snapshot collects one answer for the requested view and returns its verdict
// and the function that writes it. `status daemons -o json` is answered by the
// launchd-only probe and its own shape, `status top` by the top collector
// (snapshotTop), and every other view and format by the full report.
func (r statusRunner) snapshot(ctx context.Context, o statusOptions) (status.Verdict, func() int) {
	if o.view == "daemons" && o.format == "json" {
		if r.probe == nil {
			return status.VerdictUnknown, func() int {
				fmt.Fprintln(r.errOut, "k3sm status: the daemons probe is not wired")
				return exitInternalError
			}
		}
		rep := r.probe()
		return rep.Verdict, func() int { return r.emitJSON(rep, rep.Verdict) }
	}
	if o.view == "top" {
		return r.snapshotTop(ctx, o)
	}
	rep := r.collect(ctx)
	return rep.Verdict, func() int { return r.emit(rep, o) }
}

// snapshotTop reads one `status top` frame. Its exit code is not a cluster
// verdict: 0 when the nodes and pods were read (with or without metrics), the
// unknown code when they could not be.
func (r statusRunner) snapshotTop(ctx context.Context, o statusOptions) (status.Verdict, func() int) {
	if r.top == nil {
		return status.VerdictUnknown, func() int {
			fmt.Fprintln(r.errOut, "k3sm status: the top view is not wired")
			return exitInternalError
		}
	}
	rep := r.top(ctx, o.topOptions())
	verdict := status.VerdictRunning
	if rep.ClusterError != "" {
		verdict = status.VerdictUnknown
	}
	return verdict, func() int {
		if o.format == "json" {
			return r.emitJSON(rep, verdict)
		}
		if _, err := io.WriteString(r.out, status.RenderTop(rep, status.Style{Color: r.color})); err != nil {
			fmt.Fprintln(r.errOut, "k3sm status: write report:", err)
			return exitInternalError
		}
		return verdict.ExitCode()
	}
}

// emitJSON writes one JSON document and returns the verdict's exit code. The
// document goes to stdout whatever the verdict, so a caller that branches on
// the exit code still has the answer to read.
func (r statusRunner) emitJSON(v any, verdict status.Verdict) int {
	encoded, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		fmt.Fprintln(r.errOut, "k3sm status: encode report:", err)
		return exitInternalError
	}
	if _, err := fmt.Fprintln(r.out, string(encoded)); err != nil {
		fmt.Fprintln(r.errOut, "k3sm status: write report:", err)
		return exitInternalError
	}
	return verdict.ExitCode()
}

// emit writes one report in the requested format and returns its exit code.
func (r statusRunner) emit(rep status.Report, o statusOptions) int {
	if o.format == "json" {
		return r.emitJSON(rep, rep.Verdict)
	}
	text := r.render(rep, o)
	if r.appPresent != nil && !r.appPresent() {
		text += appHint
	}
	if _, err := io.WriteString(r.out, text); err != nil {
		fmt.Fprintln(r.errOut, "k3sm status: write report:", err)
		return exitInternalError
	}
	return rep.Verdict.ExitCode()
}

// render picks the screen for the requested view.
func (r statusRunner) render(rep status.Report, o statusOptions) string {
	style := status.Style{Color: r.color, Glyphs: r.color, Wide: o.format == "wide"}
	switch o.view {
	case "daemons":
		return status.RenderDaemons(rep, style)
	case "cluster":
		return status.RenderCluster(rep, style)
	default:
		return status.Render(rep, style)
	}
}

// runWait polls until the cluster reports running or the deadline passes, then
// prints the LAST report it collected and exits with that report's code. The
// progress dots go to stderr and only for a human — a script capturing stdout
// gets the report and nothing else.
func (r statusRunner) runWait(ctx context.Context, o statusOptions) int {
	dots := false
	for {
		verdict, emit := r.snapshot(ctx, o)
		if verdict == status.VerdictRunning {
			r.endDots(dots)
			return emit()
		}
		if r.stderrTTY {
			fmt.Fprint(r.errOut, ".")
			dots = true
		}
		if !r.sleep(ctx, waitPollInterval) {
			r.endDots(dots)
			return emit()
		}
	}
}

// endDots closes the progress line so the report does not start mid-line.
func (r statusRunner) endDots(dots bool) {
	if dots {
		fmt.Fprintln(r.errOut)
	}
}

// runWatch re-renders in place until the context ends. On a redirected stdout
// it streams the full report as NDJSON when asked for JSON (runStream), and
// REFUSES otherwise: the escape sequences that make watching work would be
// written into whatever file or pipe is on the other end, which is never what
// the caller meant.
func (r statusRunner) runWatch(ctx context.Context, o statusOptions) int {
	if !r.stdoutTTY {
		if o.format == "json" && o.view == "" && r.stream != nil {
			return r.runStream(ctx)
		}
		fmt.Fprintln(r.errOut, "k3sm status: --watch needs a terminal (stdout is not one) — drop --watch, use --wait for a script, or `k3sm status --watch -o json` for a stream of reports")
		return exitUsage
	}
	code := exitInternalError
	for {
		if _, err := io.WriteString(r.out, clearScreen); err != nil {
			fmt.Fprintln(r.errOut, "k3sm status: write report:", err)
			return exitInternalError
		}
		_, emit := r.snapshot(ctx, o)
		code = emit()
		if !r.sleep(ctx, o.watch) {
			return code
		}
	}
}

// runLogs tails the daemons' log files, redacted and stripped (shownLogLine). It is the one view whose
// output is not a report, so it carries the file headers on stderr: a caller
// redirecting stdout gets log lines and nothing else.
func (r statusRunner) runLogs(o statusOptions) int {
	names := r.logTargets
	if len(names) == 0 {
		names = defaultLogTargets(install.RoleServer)
	}
	// A job the caller NAMED is a job they expect to exist, so a missing file is
	// an error. A job on the default list is not: this Mac carries one node
	// daemon, and a log the other role would have written is simply not there.
	explicit := o.target != ""
	if explicit {
		names = []string{o.target}
	}
	code := 0
	for _, name := range names {
		path := r.logPaths[name]
		lines, err := r.readLog(path, o.lines)
		if err != nil {
			if !explicit && errors.Is(err, fs.ErrNotExist) {
				continue
			}
			if errors.Is(err, fs.ErrPermission) {
				fmt.Fprintf(r.errOut, "k3sm status logs: %s is not readable as this user — run: sudo k3sm status logs %s\n", path, name)
				code = status.VerdictUnknown.ExitCode()
				continue
			}
			fmt.Fprintf(r.errOut, "k3sm status logs: read %s: %v\n", path, err)
			if code == 0 {
				code = exitInternalError
			}
			continue
		}
		if len(names) > 1 {
			fmt.Fprintf(r.errOut, "==> %s <==\n", path)
		}
		for _, line := range lines {
			if _, werr := fmt.Fprintln(r.out, shownLogLine(line)); werr != nil {
				fmt.Fprintln(r.errOut, "k3sm status logs: write:", werr)
				return exitInternalError
			}
		}
	}
	return code
}

// shownLogLine is one log line as the logs view prints it. The logs carry text
// from the cluster and the service user can write them, so control and invisible
// characters are stripped (termsafe.Strip). A tab, which indents a Go stack
// trace, becomes spaces first. Redact runs last: a character hidden inside a
// token would otherwise keep the token from matching.
func shownLogLine(line string) string {
	return status.Redact(termsafe.Strip(strings.ReplaceAll(line, "\t", "    ")))
}

// statusArgsExit answers a command line parseStatusArgs refused: --help
// prints the usage to stdout and exits 0, anything else is a usage error.
func statusArgsExit(err error, out, errOut io.Writer) int {
	if errors.Is(err, flag.ErrHelp) {
		fmt.Fprint(out, statusUsage)
		return 0
	}
	fmt.Fprintln(errOut, "k3sm status:", err)
	return exitUsage
}

// runStatus is the `k3sm status` entry point. It returns the process exit code
// and prints its own errors, because the exit code IS the verdict here — the
// generic "print the error and exit 1" wrapper the other verbs use would
// collapse stopped, degraded and not-installed into one number.
func runStatus(args []string) int {
	if len(args) > 0 && (args[0] == "-h" || args[0] == "--help" || args[0] == "help") {
		fmt.Print(statusUsage)
		return 0
	}
	o, err := parseStatusArgs(args, os.Stderr)
	if err != nil {
		return statusArgsExit(err, os.Stdout, os.Stderr)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if o.wait {
		ctx, cancel = context.WithTimeout(context.Background(), o.timeout)
		defer cancel()
	}
	return newStatusRunner(o).run(ctx, o)
}
