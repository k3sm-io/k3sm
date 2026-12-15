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
	"math"
	"os"
	"text/tabwriter"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/rest"

	"k3sm.io/runtimed/pkg/files"

	"k3sm.io/k3sm/pkg/executor"
	"k3sm.io/k3sm/pkg/install"
	"k3sm.io/k3sm/pkg/provider/podlogs"
)

const filesUsage = `Usage: k3sm files <usage|orphans|reclaim> [flags]   (beta)

Run with sudo. Usage and orphans only read. Reclaim previews removals
unless you supply --yes. There is no undo.

  usage     the data root split by class (pod-root, images, storage, logs,
            vm, other) with logical sizes and entry counts
  orphans   pod directories whose pod the cluster no longer has and that are
            older than --grace, with their age, size and whether their image
            reference record is still there
  reclaim   preview eligible directories or ask runtimed to remove them with --yes

Sizes are logical: a cloned or hard-linked file is counted in full each time,
so the totals can exceed the space the volume uses.

Flags:
`

// Defaults for the files verbs.
const (
	// filesDefaultGrace is how old an unlisted pod directory must be before
	// orphans reports it.
	filesDefaultGrace = time.Hour
	// filesListPageSize is the pod listing's page size.
	filesListPageSize = 500
	// filesMaxListPages bounds the pages one listing follows.
	filesMaxListPages = 10000
	// filesAPITimeout bounds each request of the pod listing.
	filesAPITimeout = 30 * time.Second
	// filesRecentUse is how recently a pod directory must have changed for
	// an empty pod listing beside it to be refused.
	filesRecentUse = 24 * time.Hour
)

// errFilesNeedRoot is a files scan asked for by an account that cannot read
// the data root.
var errFilesNeedRoot = errors.New("the data root is readable only by root and the k3sm service user")

// filesOptions is one parsed files verb.
type filesOptions struct {
	verb       string
	dataRoot   string
	logsDir    string
	output     string
	grace      time.Duration
	maxEntries int64
	maxTime    time.Duration
	kubeconfig string
	yes        bool
	maxCount   int
	maxBytes   int64
}

// filesEnv is what the files verbs touch, as seams so the verbs are tested
// without root, a data root or a cluster.
type filesEnv struct {
	remove   func(context.Context, files.PodRoot) error
	geteuid  func() int
	scan     func(root string, opts files.Options) (files.Report, error)
	listPods func(ctx context.Context, kubeconfig string) (map[string]bool, error)
	now      func() time.Time
}

// realFilesEnv is the production wiring.
func realFilesEnv() filesEnv {
	return filesEnv{
		remove:   reclaimPodRoot,
		geteuid:  os.Geteuid,
		scan:     files.Scan,
		listPods: listClusterPodUIDs,
		now:      time.Now,
	}
}

// defaultFilesOptions is the options a verb starts from, and what doctor uses.
func defaultFilesOptions() filesOptions {
	return filesOptions{
		dataRoot:   install.DefaultDataRoot,
		logsDir:    podlogs.DefaultPodLogsDir,
		grace:      filesDefaultGrace,
		maxEntries: files.DefaultMaxEntries,
		maxTime:    files.DefaultMaxDuration,
	}
}

// runFiles is `k3sm files`.
func runFiles(args []string, stdout, stderr io.Writer) int {
	return runFilesWith(context.Background(), args, stdout, stderr, realFilesEnv())
}

// runFilesWith is runFiles over an injected env.
func runFilesWith(ctx context.Context, args []string, stdout, stderr io.Writer, env filesEnv) int {
	o, err := parseFilesArgs(args, stderr)
	if err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		fmt.Fprintln(stderr, "k3sm files:", err)
		return exitUsage
	}
	if env.geteuid() != 0 {
		fmt.Fprintf(stderr, "k3sm files %s must run as root: use 'sudo k3sm files %s' (%v; nothing was read)\n", o.verb, o.verb, errFilesNeedRoot)
		return exitInternalError
	}
	switch o.verb {
	case "reclaim":
		return runReclaim(ctx, env, o, stdout, stderr)
	case "usage":
		rep, err := env.scan(o.dataRoot, o.scanOptions(true))
		if err != nil {
			fmt.Fprintln(stderr, "k3sm files usage:", err)
			return exitInternalError
		}
		err = writeFilesUsage(stdout, rep, o.output)
		if err != nil {
			fmt.Fprintln(stderr, "k3sm files usage:", err)
			return exitInternalError
		}
		return 0
	default:
		rep, err := findOrphans(ctx, env, o)
		if err != nil {
			fmt.Fprintln(stderr, "k3sm files orphans:", err)
			return exitInternalError
		}
		if err := writeFilesOrphans(stdout, rep, o.output); err != nil {
			fmt.Fprintln(stderr, "k3sm files orphans:", err)
			return exitInternalError
		}
		if rep.PodRootsNotExamined != "" {
			// No count is an answer here, so the exit code says so too.
			fmt.Fprintf(stderr, "k3sm files orphans: pod roots not examined: %s\n", rep.PodRootsNotExamined)
			return exitInternalError
		}
		return 0
	}
}

// parseFilesArgs parses `k3sm files <verb> [flags]`.
func parseFilesArgs(args []string, errOut io.Writer) (filesOptions, error) {
	o := defaultFilesOptions()
	fs := flag.NewFlagSet("files", flag.ContinueOnError)
	fs.SetOutput(errOut)
	fs.Usage = func() {
		fmt.Fprint(errOut, filesUsage)
		fs.PrintDefaults()
	}
	fs.StringVar(&o.dataRoot, "data-root", o.dataRoot, "the runtime's data root to scan")
	fs.StringVar(&o.logsDir, "pod-logs-dir", o.logsDir, "usage: the container-log root counted as the logs class")
	fs.StringVar(&o.output, "o", "", "json, for one document instead of the table")
	fs.StringVar(&o.output, "output", "", "alias for -o")
	fs.DurationVar(&o.grace, "grace", o.grace, "orphans and reclaim: minimum age (reclaim requires at least 1h)")
	fs.Int64Var(&o.maxEntries, "max-entries", o.maxEntries, "stop the scan after this many entries and report it as truncated")
	fs.DurationVar(&o.maxTime, "max-time", o.maxTime, "scan time limit, or total time limit for reclaim")
	fs.StringVar(&o.kubeconfig, "kubeconfig", "", "orphans: the kubeconfig to list pods with (default: the one k3sm kubectl uses)")
	if len(args) > 0 && args[0] == "reclaim" {
		fs.BoolVar(&o.yes, "yes", false, "permanently remove eligible directories through runtimed")
		fs.IntVar(&o.maxCount, "max-count", 20, "maximum directories per run")
		fs.Int64Var(&o.maxBytes, "max-bytes", 10<<30, "maximum logical bytes per run")
	}
	if len(args) == 0 {
		fs.Usage()
		return o, errors.New("missing subcommand (want: usage, orphans, reclaim)")
	}
	switch args[0] {
	case "-h", "--help", "help":
		fs.Usage()
		return o, flag.ErrHelp
	case "usage", "orphans", "reclaim":
		o.verb = args[0]
	default:
		fs.Usage()
		return o, fmt.Errorf("unknown subcommand %q (want: usage, orphans, reclaim)", args[0])
	}
	if err := fs.Parse(args[1:]); err != nil {
		return o, err
	}
	if fs.NArg() > 0 {
		return o, fmt.Errorf("unexpected argument %q", fs.Arg(0))
	}
	if o.output != "" && o.output != "json" {
		return o, fmt.Errorf("-o %q: want json", o.output)
	}
	if o.verb == "reclaim" {
		if o.dataRoot != install.DefaultDataRoot || o.kubeconfig != "" || o.grace < files.ReclaimGrace || o.maxCount <= 0 || o.maxBytes <= 0 {
			return o, errors.New("reclaim requires the installed root and cluster, at least one hour of grace and positive limits")
		}
		o.kubeconfig = executor.KubeconfigPath(executor.DefaultWorkDir)
	}
	if o.grace < 0 {
		return o, fmt.Errorf("--grace %s: must not be negative", o.grace)
	}
	if o.maxEntries <= 0 || o.maxTime <= 0 {
		return o, errors.New("--max-entries and --max-time must be positive")
	}
	return o, nil
}

// scanOptions is the scanner's bounds for o; logs adds the log tree.
func (o filesOptions) scanOptions(logs bool) files.Options {
	so := files.Options{MaxEntries: o.maxEntries, MaxDuration: o.maxTime}
	if logs {
		so.LogsDir = o.logsDir
	}
	return so
}

// filesUsageReport is `k3sm files usage -o json`.
type filesUsageReport struct {
	Root            string        `json:"root"`
	Classes         []files.Usage `json:"classes"`
	TotalBytes      int64         `json:"totalBytes"`
	PodRoots        int           `json:"podRoots"`
	Skipped         int           `json:"skipped"`
	CrossDevice     int           `json:"crossDevice"`
	Unreadable      int           `json:"unreadable"`
	Truncated       bool          `json:"truncated"`
	TruncatedReason string        `json:"truncatedReason,omitempty"`
	// PodRootsNotExamined is the scan's reason the pods root was not
	// listed; PodRoots is then not a count.
	PodRootsNotExamined string `json:"podRootsNotExamined,omitempty"`
}

// writeFilesUsage prints the class table, or its JSON.
func writeFilesUsage(out io.Writer, rep files.Report, output string) error {
	doc := filesUsageReport{
		Root:            rep.Root,
		Classes:         rep.Classes,
		PodRoots:        len(rep.PodRoots),
		Skipped:         rep.Skipped,
		CrossDevice:     rep.CrossDevice,
		Unreadable:      rep.Unreadable,
		Truncated:       rep.Truncated,
		TruncatedReason: rep.TruncatedReason,

		PodRootsNotExamined: rep.PodRootsNotExamined,
	}
	doc.Classes = make([]files.Usage, len(rep.Classes))
	for i, c := range rep.Classes {
		c.Bytes = clampBytes(c.Bytes)
		doc.Classes[i] = c
		doc.TotalBytes = addSatBytes(doc.TotalBytes, c.Bytes)
	}
	if output == "json" {
		return writeFilesJSON(out, doc)
	}
	tw := tabwriter.NewWriter(out, 0, 4, 2, ' ', 0)
	fmt.Fprintln(tw, "CLASS\tSIZE\tENTRIES")
	var entries int64
	for _, c := range doc.Classes {
		fmt.Fprintf(tw, "%s\t%s\t%d\n", c.Class, humanBytes(nonNegative(c.Bytes)), c.Entries)
		entries += c.Entries
	}
	fmt.Fprintf(tw, "total\t%s\t%d\n", humanBytes(nonNegative(doc.TotalBytes)), entries)
	if err := tw.Flush(); err != nil {
		return err
	}
	if rep.PodRootsNotExamined != "" {
		fmt.Fprintf(out, "\ndata root %s: pod roots not examined (%s)", rep.Root, rep.PodRootsNotExamined)
	} else {
		fmt.Fprintf(out, "\ndata root %s: %d pod directories", rep.Root, len(rep.PodRoots))
	}
	if rep.Skipped > 0 {
		fmt.Fprintf(out, ", %d other names under the pods root not counted as pods", rep.Skipped)
	}
	fmt.Fprintln(out)
	return writeFilesScanNotes(out, rep.Truncated, rep.TruncatedReason, rep.CrossDevice, rep.Unreadable)
}

// writeFilesScanNotes prints what makes the numbers lower bounds.
func writeFilesScanNotes(out io.Writer, truncated bool, reason string, crossDevice, unreadable int) error {
	if truncated {
		if _, err := fmt.Fprintf(out, "the scan stopped early (%s): every size is a lower bound\n", reason); err != nil {
			return err
		}
	}
	if crossDevice > 0 {
		if _, err := fmt.Fprintf(out, "%d directories on another volume were not entered\n", crossDevice); err != nil {
			return err
		}
	}
	if unreadable > 0 {
		if _, err := fmt.Fprintf(out, "%d entries could not be read\n", unreadable); err != nil {
			return err
		}
	}
	return nil
}

// orphanRow is one orphaned pod directory. It carries only the validated
// UID and numbers: nothing read from inside a pod tree is ever printed.
type orphanRow struct {
	root          files.PodRoot
	UID           string `json:"uid"`
	AgeSeconds    int64  `json:"ageSeconds"`
	Bytes         int64  `json:"bytes"`
	HasImagesJSON bool   `json:"hasImagesJSON"`
	Complete      bool   `json:"complete"`
}

// orphanReport is `k3sm files orphans`.
type orphanReport struct {
	Root            string      `json:"root"`
	GraceSeconds    int64       `json:"graceSeconds"`
	PodRoots        int         `json:"podRoots"`
	ListedPods      int         `json:"listedPods"`
	WithinGrace     int         `json:"withinGrace"`
	Orphans         []orphanRow `json:"orphans"`
	Count           int         `json:"count"`
	Bytes           int64       `json:"bytes"`
	Truncated       bool        `json:"truncated"`
	TruncatedReason string      `json:"truncatedReason,omitempty"`
	CrossDevice     int         `json:"crossDevice"`
	Unreadable      int         `json:"unreadable"`
	// PodRootsNotExamined is set, with the scan's reason, when the pods
	// root could not be listed. Count is then not an answer: nothing was
	// compared and nothing is reported.
	PodRootsNotExamined string `json:"podRootsNotExamined,omitempty"`
}

// findOrphans is the orphans decision, shared by the verb and doctor. A pod
// directory is reported when it is on disk (the scan runs first), absent
// from a complete pod listing taken after the scan, and older than the
// grace. A listing that fails or cannot be completed reports nothing, and so
// does an empty listing beside pod directories used in the last day, which
// means the listing came from the wrong cluster or a broken API server. A
// pods root the scan could not list is returned as not examined, with no
// rows.
func findOrphans(ctx context.Context, env filesEnv, o filesOptions) (orphanReport, error) {
	rep, err := env.scan(o.dataRoot, o.scanOptions(false))
	if err != nil {
		return orphanReport{}, err
	}
	out := orphanReport{
		Root:                rep.Root,
		GraceSeconds:        int64(o.grace / time.Second),
		Orphans:             []orphanRow{},
		Truncated:           rep.Truncated,
		TruncatedReason:     rep.TruncatedReason,
		CrossDevice:         rep.CrossDevice,
		Unreadable:          rep.Unreadable,
		PodRootsNotExamined: rep.PodRootsNotExamined,
	}
	if rep.PodRootsNotExamined != "" {
		return out, nil
	}
	if o.verb == "reclaim" && rep.Truncated {
		return orphanReport{}, errors.New("incomplete scan")
	}
	if err := ctx.Err(); err != nil {
		return orphanReport{}, err
	}
	live, err := env.listPods(ctx, o.kubeconfig)
	if err != nil {
		return orphanReport{}, fmt.Errorf("no complete pod listing, so no directory is reported: %w", err)
	}
	now := env.now()
	if len(live) == 0 {
		recent := 0
		for _, p := range rep.PodRoots {
			if now.Sub(p.ModTime) < filesRecentUse {
				recent++
			}
		}
		if recent > 0 {
			return orphanReport{}, fmt.Errorf("the pod listing is empty, but %d pod directories here changed in the last %s: the kubeconfig points at another cluster or the API server is broken, so no directory is reported", recent, filesRecentUse)
		}
	}
	if o.verb == "reclaim" {
		matched := false
		for _, p := range rep.PodRoots {
			if live[p.UID] {
				matched = true
				break
			}
		}
		if !matched && len(rep.PodRoots) > 0 {
			return orphanReport{}, errors.New("no local pod directory matches the installed cluster")
		}
	}
	out.PodRoots = len(rep.PodRoots)
	out.ListedPods = len(live)
	for _, p := range rep.PodRoots {
		if live[p.UID] {
			continue
		}
		age := now.Sub(p.ModTime)
		if o.verb == "reclaim" {
			if p.Changed.IsZero() || !p.Complete || p.Bytes < 0 {
				continue
			}
			age = now.Sub(p.Changed)
		}
		if age < o.grace {
			out.WithinGrace++
			continue
		}
		row := orphanRow{
			root:          p,
			UID:           p.UID,
			AgeSeconds:    max(int64(age/time.Second), 0),
			Bytes:         clampBytes(p.Bytes),
			HasImagesJSON: p.HasImagesJSON,
			Complete:      p.Complete,
		}
		out.Orphans = append(out.Orphans, row)
		out.Bytes = addSatBytes(out.Bytes, row.Bytes)
	}
	out.Count = len(out.Orphans)
	return out, nil
}

// writeFilesOrphans prints the orphan table, or its JSON.
func writeFilesOrphans(out io.Writer, rep orphanReport, output string) error {
	if output == "json" {
		return writeFilesJSON(out, rep)
	}
	if rep.PodRootsNotExamined != "" {
		fmt.Fprintf(out, "pod roots not examined in %s (%s): no orphan count, nothing was removed\n", rep.Root, rep.PodRootsNotExamined)
		return writeFilesScanNotes(out, rep.Truncated, rep.TruncatedReason, rep.CrossDevice, rep.Unreadable)
	}
	if rep.Count > 0 {
		tw := tabwriter.NewWriter(out, 0, 4, 2, ' ', 0)
		fmt.Fprintln(tw, "UID\tAGE\tSIZE\tIMAGES.JSON")
		for _, r := range rep.Orphans {
			size := humanBytes(nonNegative(r.Bytes))
			if !r.Complete {
				size = ">=" + size
			}
			fmt.Fprintf(tw, "%s\t%s\t%s\t%s\n", r.UID, (time.Duration(r.AgeSeconds) * time.Second).String(), size, yesNo(r.HasImagesJSON))
		}
		if err := tw.Flush(); err != nil {
			return err
		}
		fmt.Fprintln(out)
	}
	fmt.Fprintf(out, "%d orphaned pod directories, %s, in %s (%d pod directories on disk, %d pods listed",
		rep.Count, humanBytes(nonNegative(rep.Bytes)), rep.Root, rep.PodRoots, rep.ListedPods)
	if rep.WithinGrace > 0 {
		fmt.Fprintf(out, ", %d unlisted but younger than %s", rep.WithinGrace, time.Duration(rep.GraceSeconds)*time.Second)
	}
	fmt.Fprintln(out, "); nothing was removed")
	return writeFilesScanNotes(out, rep.Truncated, rep.TruncatedReason, rep.CrossDevice, rep.Unreadable)
}

// writeFilesJSON writes v as one indented JSON document.
func writeFilesJSON(out io.Writer, v any) error {
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	_, err = fmt.Fprintln(out, string(b))
	return err
}

// addSatBytes adds two byte counts, saturating at math.MaxInt64 instead of
// wrapping; a negative operand counts as zero, so the sum is never negative.
func addSatBytes(a, b int64) int64 {
	a, b = clampBytes(a), clampBytes(b)
	if a > math.MaxInt64-b {
		return math.MaxInt64
	}
	return a + b
}

// clampBytes keeps a byte count from going negative in any output.
func clampBytes(n int64) int64 { return max(n, 0) }

// nonNegative converts a byte count for humanBytes.
func nonNegative(n int64) uint64 {
	if n < 0 {
		return 0
	}
	return uint64(n)
}

// yesNo renders a boolean column.
func yesNo(b bool) string {
	if b {
		return "yes"
	}
	return "no"
}

// listClusterPodUIDs lists every pod in the cluster through the CLI's
// kubeconfig and returns their UIDs.
func listClusterPodUIDs(ctx context.Context, kubeconfig string) (map[string]bool, error) {
	var cfg *rest.Config
	var err error
	if kubeconfig == executor.KubeconfigPath(executor.DefaultWorkDir) {
		role, _ := installedNodeCredential()
		if role == install.RoleAgent {
			return nil, errors.New("reclaim requires an installed server")
		}
		cfg, err = filesServerConfig(rootKubeSourcesFromEnv())
	} else {
		cfg, err = cliRESTConfig("k3sm files orphans", kubeconfig)
	}
	if err != nil {
		return nil, err
	}
	cfg.Timeout = filesAPITimeout
	cs, err := kubernetes.NewForConfig(cfg)
	if err != nil {
		return nil, err
	}
	return listAllPodUIDs(ctx, cs.CoreV1().Pods(metav1.NamespaceAll).List)
}

// filesServerConfig pins the installed cluster CA. There is no fallback to
// an environment variable or a user context for a destructive operation.
func filesServerConfig(root *rootKubeSources) (*rest.Config, error) {
	if root == nil {
		return nil, errFilesNeedRoot
	}
	path := executor.KubeconfigPath(executor.DefaultWorkDir)
	f, err := root.readFile(path)
	if err != nil {
		return nil, err
	}
	c, err := root.loadWorkDir(path, f)
	if err != nil {
		return nil, err
	}
	return c.restConfig()
}

// listAllPodUIDs follows a paged pod listing to its end. The first page is
// read with resourceVersion "" (a quorum read, never a cache); later pages
// follow its continue token, so the whole listing is one snapshot. Any page
// that fails, a token that cannot be followed, or a pod without a UID makes
// the listing incomplete, and an incomplete listing is an error, never a
// partial answer.
func listAllPodUIDs(ctx context.Context, list func(context.Context, metav1.ListOptions) (*corev1.PodList, error)) (map[string]bool, error) {
	uids := map[string]bool{}
	opts := metav1.ListOptions{ResourceVersion: "", Limit: filesListPageSize}
	for page := 0; page < filesMaxListPages; page++ {
		l, err := list(ctx, opts)
		if err != nil {
			if page > 0 {
				return nil, fmt.Errorf("list pods: page %d of a paged listing failed, so the listing is incomplete: %w", page+1, err)
			}
			return nil, fmt.Errorf("list pods: %w", err)
		}
		for i := range l.Items {
			uid := string(l.Items[i].UID)
			if uid == "" {
				return nil, errors.New("list pods: a pod has no UID, so the listing cannot be trusted")
			}
			uids[uid] = true
		}
		if l.Continue == "" {
			return uids, nil
		}
		opts.Continue = l.Continue
	}
	return nil, fmt.Errorf("list pods: more than %d pages, so the listing is incomplete", filesMaxListPages)
}
