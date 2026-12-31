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

package update

import (
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/fields"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/informers"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/tools/cache"

	"k3sm.io/apis/buildversion"
	updatesv1alpha1 "k3sm.io/apis/updates/v1alpha1"
	"k3sm.io/darwin-net/pkg/netd/wire"

	"k3sm.io/k3sm/pkg/version"
)

// FieldManager is the field manager of every Node write this package makes.
const FieldManager = "k3sm-update"

// The names inside an attempt directory.
const (
	attemptPrefix = "attempt-"
	archiveName   = "release.tar.gz"
	setDirName    = "set"
)

// ownNodeResync is the own-node informer's resync period: a lost event is
// reconsidered at most this late.
const ownNodeResync = 5 * time.Minute

// readyRetry is how often Run re-checks a node that runs the requested
// release but is not yet fully up, so its Done is written soon after it is.
const readyRetry = 5 * time.Second

// A phase write lost to the apiserver (a server restarting takes its apiserver
// away for as long as the restart runs) is tried again on a capped doubling
// backoff, until the waits add up to phaseWriteBudget: 24 tries, 23 waits. Each
// try is bounded by phaseWriteTryTimeout, so one write gives up after about 11
// minutes at worst, well inside the controller's 30-minute node timeout.
const (
	phaseWriteFirstDelay = time.Second
	phaseWriteMaxDelay   = 15 * time.Second
	phaseWriteBudget     = 5 * time.Minute
	phaseWriteTryTimeout = 15 * time.Second
)

var (
	// errPhaseWriteLost is a phase write that used its whole budget.
	errPhaseWriteLost = errors.New("the phase write did not land within its retry budget")
	// errHandoverMoved stops a retry: while the write was failing the request
	// on this Node changed (an abort, a new roll, the Node deleted), so the
	// attempt it belonged to is over.
	errHandoverMoved = errors.New("the update request on this node changed")
)

// Netd is the root helper's ApplyUpdate verb (darwin-net's *wire.Client).
type Netd interface {
	ApplyUpdate(ctx context.Context, args wire.ApplyUpdateArgs, progress func(wire.UpdatePhase)) (wire.UpdateResult, error)
}

// Config configures a Watcher. New requires Node, Client, ClusterCA, Fetcher, Netd and Root; Now,
// ReleaseBase, Ready and Log are optional.
type Config struct {
	// Node is this node's name.
	Node string
	// Client reads this node's own Node and patches its phase annotation.
	Client kubernetes.Interface
	// Running is the running build's version provenance.
	Running version.Info
	// Root is the directory, under the data root and owned by the service
	// user, the attempt directories are made in (install.StateUpdates). The
	// installer creates it and the root helper repairs it; the Watcher never
	// creates it, because the data root is root-owned.
	Root string
	// Fetcher downloads the release archive.
	Fetcher Fetcher
	// Netd installs the build set.
	Netd Netd
	// ClusterCA is the cluster CA the update signer must chain to: the node
	// credential's CA on an agent, the server's own cluster CA on a server.
	// Required: without it no payload can be authorised.
	ClusterCA *x509.CertPool
	// Now is the clock the signer's validity is judged at; nil is time.Now.
	Now func() time.Time
	// ReleaseBase is the node's recorded --update-release-base, nil for
	// GitHub's index: the HostPin admits its host for the archive URL.
	ReleaseBase *url.URL
	// Ready reports whether this daemon is fully up (its pod runtime
	// answering). Done is written only once it returns true, because the
	// controller counts a node complete on Done, its kubeletVersion and a
	// Ready condition that holds. nil means always ready.
	Ready func(ctx context.Context) bool
	// Log is the logger; nil uses slog.Default.
	Log *slog.Logger
}

// Watcher applies the release the update controller asks this node for. See
// the package doc for the sequence.
type Watcher struct {
	cfg Config
	log *slog.Logger
	// tried records the handovers (tag and payload) this process started, so
	// a Downloading or Verifying phase is resumed only when an earlier process
	// left it. Sync is not called concurrently, so it needs no lock.
	tried map[string]bool
	// resync is set by Sync when it owes another look soon: the node runs the
	// requested release but Ready said no, or a phase write used its budget.
	// Run re-syncs on syncRetry until a Sync clears it, and only a Sync that
	// read the Node does, so an outage keeps it set.
	resync bool
	// syncRetry is how often Run looks again while resync is set.
	syncRetry time.Duration
	// handover is the key of the request Sync is acting on, which a phase write
	// checks before it tries again.
	handover string
	// owedFailed holds, by handover, the Failed message a write could not
	// deliver. The verdict stands, so the next Sync writes it and repeats none
	// of the steps that led to it.
	owedFailed map[string]string
	// wait sleeps between phase-write tries; a test replaces it.
	wait func(ctx context.Context, d time.Duration) error
}

// New checks cfg and returns a Watcher.
func New(cfg Config) (*Watcher, error) {
	switch {
	case cfg.Node == "":
		return nil, errors.New("update: the node name is required")
	case cfg.Client == nil:
		return nil, errors.New("update: the API client is required")
	case cfg.ClusterCA == nil:
		return nil, errors.New("update: the cluster CA is required: it is what authorises an update")
	case cfg.Fetcher == nil || cfg.Netd == nil:
		return nil, errors.New("update: the fetcher and the root helper client are required")
	case !filepath.IsAbs(cfg.Root) || filepath.Clean(cfg.Root) != cfg.Root:
		return nil, fmt.Errorf("update: the update root %q is not a clean absolute path", cfg.Root)
	}
	log := cfg.Log
	if log == nil {
		log = slog.Default()
	}
	return &Watcher{
		cfg:        cfg,
		log:        log.With("node", cfg.Node),
		tried:      map[string]bool{},
		owedFailed: map[string]string{},
		syncRetry:  readyRetry,
		wait:       waitContext,
	}, nil
}

// waitContext sleeps for d or until ctx ends.
func waitContext(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

// Run removes the attempt directories an earlier process left, then watches
// this node's own Node (a single-object informer, which the Node authorizer
// allows) and runs Sync after every change, until ctx ends.
func (w *Watcher) Run(ctx context.Context) {
	w.prune()
	f := informers.NewSharedInformerFactoryWithOptions(w.cfg.Client, ownNodeResync,
		informers.WithTweakListOptions(func(o *metav1.ListOptions) {
			o.FieldSelector = fields.OneTermEqualSelector("metadata.name", w.cfg.Node).String()
		}))
	inf := f.Core().V1().Nodes().Informer()
	changed := make(chan struct{}, 1)
	signal := func() {
		select {
		case changed <- struct{}{}:
		default:
		}
	}
	_, _ = inf.AddEventHandler(cache.ResourceEventHandlerFuncs{
		AddFunc:    func(any) { signal() },
		UpdateFunc: func(_, _ any) { signal() },
	})
	go inf.Run(ctx.Done())
	retry := time.NewTimer(w.syncRetry)
	defer retry.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-changed:
		case <-retry.C:
			retry.Reset(w.syncRetry)
			if !w.resync {
				continue
			}
		}
		if err := w.Sync(ctx); err != nil && ctx.Err() == nil {
			w.log.Warn("update: reconciling this node's update failed", "err", err)
			if errors.Is(err, errPhaseWriteLost) {
				w.resync = true
			}
		}
	}
}

// Sync reads this node's Node from the apiserver (never a cache, so a phase
// this process just wrote is seen) and acts on its update annotations:
//
//   - no update-version: nothing;
//   - the running build is the tag: once Ready says the daemon is fully up,
//     write Done unless it is already written;
//   - phase empty (a fresh handover), or Downloading/Verifying left by an
//     earlier process: run the attempt;
//   - any other phase: nothing. Installing and Restarting belong to an
//     installer the root helper may still be running, which restarts this
//     daemon; Failed and Done are the controller's to act on.
//
// A phase write that fails is retried inside Sync (writePhase), so the attempt
// carries on from the step it reached. One that uses its budget returns an
// error wrapping errPhaseWriteLost, and the next Sync picks up: a Failed verdict
// is written again, and an attempt that never reached the root helper starts
// over. An attempt that reached it is never started again, because the helper
// runs only after Installing is on the Node, and Installing is not resumed.
func (w *Watcher) Sync(ctx context.Context) error {
	err := w.sync(ctx)
	if errors.Is(err, errHandoverMoved) {
		w.log.Info("update: the update request on this node changed while a phase write was failing; dropping the attempt")
		return nil
	}
	return err
}

func (w *Watcher) sync(ctx context.Context) error {
	n, err := w.cfg.Client.CoreV1().Nodes().Get(ctx, w.cfg.Node, metav1.GetOptions{})
	if err != nil {
		return fmt.Errorf("get node %s: %w", w.cfg.Node, err)
	}
	w.resync = false
	tag := n.Annotations[updatesv1alpha1.AnnotationUpdateVersion]
	if tag == "" {
		return nil
	}
	phase, _ := ParsePhase(n.Annotations[updatesv1alpha1.AnnotationUpdatePhase])
	key := handoverKey(n.Annotations)
	w.handover = key
	if w.onTarget(tag) {
		if phase == updatesv1alpha1.UpdateNodePhaseDone {
			return nil
		}
		if w.cfg.Ready != nil && !w.cfg.Ready(ctx) {
			w.resync = true
			return nil
		}
		w.log.Info("update: this node runs the requested release", "version", tag)
		return w.writePhase(ctx, updatesv1alpha1.UpdateNodePhaseDone, "")
	}
	if msg, owed := w.owedFailed[key]; owed {
		// An empty phase is the controller handing the same request over again,
		// which earns a new attempt.
		if phase != "" && phase != updatesv1alpha1.UpdateNodePhaseFailed {
			if err := w.writePhase(ctx, updatesv1alpha1.UpdateNodePhaseFailed, msg); err != nil {
				return err
			}
			delete(w.owedFailed, key)
			return nil
		}
		delete(w.owedFailed, key)
	}
	switch phase {
	case "":
	case updatesv1alpha1.UpdateNodePhaseDownloading, updatesv1alpha1.UpdateNodePhaseVerifying:
		if w.tried[key] {
			return nil
		}
		w.log.Info("update: resuming an update an earlier daemon left unfinished", "version", tag, "phase", phase)
	default:
		return nil
	}
	w.tried[key] = true
	err = w.attempt(ctx, tag, n.Annotations)
	if errors.Is(err, errPhaseWriteLost) {
		// Without this the phase left on the Node reads as this process's own
		// attempt in progress, and every later Sync stands aside for it.
		delete(w.tried, key)
	}
	return err
}

// handoverKey identifies one handover: the tag, the payload and its signature.
func handoverKey(ann map[string]string) string {
	return ann[updatesv1alpha1.AnnotationUpdateVersion] + "\n" + ann[AnnotationUpdatePayload] + "\n" + ann[AnnotationUpdatePayloadSig]
}

// onTarget reports whether the running build is tag, by the measure the
// controller applies to the Node: the k3sm part of the kubeletVersion this
// build reports equals the one a build of tag would report.
func (w *Watcher) onTarget(tag string) bool {
	want := version.Info{KubeVersion: w.cfg.Running.KubeVersion, Version: tag}
	return w.cfg.Running.NodeVersion() == want.NodeVersion()
}

// attempt runs one update of this node to tag. The signature is checked
// before anything else, so a payload the server did not sign is never even
// downloaded. A refusal or a failure writes Failed; a stop of this daemon (ctx
// ending) writes nothing, because the restarted daemon judges the outcome.
func (w *Watcher) attempt(ctx context.Context, tag string, ann map[string]string) error {
	log := w.log.With("version", tag)
	signed, err := VerifySignedPayload(w.cfg.ClusterCA, []byte(ann[AnnotationUpdatePayload]), ann[AnnotationUpdatePayloadSig], ann[AnnotationUpdateSigner], w.now())
	if err != nil {
		return w.fail(ctx, log, err, "")
	}
	p := signed.Payload
	if p.Version != tag {
		return w.fail(ctx, log, fmt.Errorf("%w: the signed payload installs %s, the Node asks for %s", ErrRefused, p.Version, tag), "")
	}
	if err := (HostPin{Base: w.cfg.ReleaseBase}).CheckRaw(p.URL); err != nil {
		return w.fail(ctx, log, err, "")
	}
	if err := checkNotDowngrade(p, w.cfg.Running); err != nil {
		return w.fail(ctx, log, err, "")
	}
	dir, err := w.newAttemptDir()
	if err != nil {
		return w.fail(ctx, log, err, "")
	}
	log = log.With("dir", dir)

	if err := w.writePhase(ctx, updatesv1alpha1.UpdateNodePhaseDownloading, ""); err != nil {
		return err
	}
	archive := filepath.Join(dir, archiveName)
	sum, err := w.download(ctx, p.URL, archive)
	if err != nil {
		if ctx.Err() != nil {
			return nil
		}
		return w.fail(ctx, log, err, "")
	}

	// The root helper re-checks the digest on its own copy; checking it here
	// too fails a bad download without a root round trip.
	if err := w.writePhase(ctx, updatesv1alpha1.UpdateNodePhaseVerifying, ""); err != nil {
		return err
	}
	if sum != p.SHA256 {
		return w.fail(ctx, log, fmt.Errorf("%w: the archive's sha256 is %s, the signed payload says %s", ErrRefused, sum, p.SHA256), "")
	}

	if err := w.writePhase(ctx, updatesv1alpha1.UpdateNodePhaseInstalling, ""); err != nil {
		return err
	}
	log.Info("update: handing the signed payload and the archive to the root helper")
	m := newPhaseMirror(updatesv1alpha1.UpdateNodePhaseInstalling)
	res, err := w.cfg.Netd.ApplyUpdate(ctx, wire.ApplyUpdateArgs{
		ArchivePath: archive,
		Payload:     signed.Raw,
		Signature:   signed.Signature,
		SignerCert:  signed.SignerPEM,
	}, func(ph wire.UpdatePhase) {
		if next, ok := m.advance(ph); ok {
			if err := w.writePhase(ctx, next, ""); err != nil {
				log.Warn("update: writing the phase failed", "phase", next, "err", err)
			}
		}
	})
	if err != nil {
		if ctx.Err() != nil {
			log.Info("update: this daemon is stopping while the root helper installs; the restarted daemon reports the outcome")
			return nil
		}
		return w.fail(ctx, log, err, res.Log)
	}
	if next, ok := m.advance(res.Phase); ok {
		return w.writePhase(ctx, next, "")
	}
	return nil
}

// checkNotDowngrade refuses a payload whose version is below the running build,
// or has no order against it, unless the payload allows a downgrade: without
// that a node installs only what is provably not older. Only releases and cut
// candidates are ordered, so a running build of any other form, and any build
// from a modified tree, needs the permission. p is a payload ParsePayload
// accepted, so its version is a release or a candidate already.
func checkNotDowngrade(p Payload, running version.Info) error {
	if p.AllowDowngrade {
		return nil
	}
	// A version that does not parse is of an unknown class, and the class is
	// what decides, so the reason is not needed here.
	target, _ := buildversion.Parse(p.Version)
	current, _ := buildversion.Parse(running.Version)
	// The version of a modified tree may be a plain release, with the
	// modification recorded only beside it.
	current.Dirty = current.Dirty || running.Dirty
	relation := buildversion.NotComparable
	if isReleaseOrCandidate(target) && isReleaseOrCandidate(current) {
		relation = buildversion.Relate(target, current)
	}
	switch relation {
	case buildversion.Same, buildversion.Newer:
		return nil
	case buildversion.Older:
		return fmt.Errorf("%w: %s is older than the running %s and the update does not allow a downgrade", ErrRefused, p.Version, running.Version)
	default:
		return fmt.Errorf("%w: %s cannot be ordered against the running build %q and the update does not allow a downgrade", ErrRefused, p.Version, running.Version)
	}
}

// isReleaseOrCandidate reports whether v is a release or a cut release
// candidate, the only versions a managed update installs or orders.
func isReleaseOrCandidate(v buildversion.Version) bool {
	switch v.Class {
	case buildversion.ClassRelease, buildversion.ClassCandidate:
		return true
	default:
		return false
	}
}

func (w *Watcher) now() time.Time {
	if w.cfg.Now != nil {
		return w.cfg.Now()
	}
	return time.Now()
}

// phaseMirror maps the root helper's streamed phases onto the node phase,
// writing each step forward once. Verifying and Installing are already
// written by the node before the verb runs, so the node's Installing covers
// the helper's own checks. The helper sends its Installing frame only after
// every check passed, then waits for the client's acknowledgement (or a short
// bound) before it execs the staged installer, and that installer stops this
// daemon before the stream can end: so the node writes Restarting on that
// frame, while it still runs, and a watcher sees Restarting before the stop on
// every node. The progress callback runs synchronously and the client
// acknowledges Installing only after it returns, so the patch is sent before
// the installer starts unless it takes longer than the helper's bound. A later Restarting (the
// stream ending mid-install) or Done (the installer exited 0) moves nothing,
// because Done is the claim of the restarted daemon running the new build.
// Failed is reported from the verb's error, with its message.
type phaseMirror struct {
	last updatesv1alpha1.UpdateNodePhase
}

func newPhaseMirror(start updatesv1alpha1.UpdateNodePhase) *phaseMirror {
	return &phaseMirror{last: start}
}

func (m *phaseMirror) advance(ph wire.UpdatePhase) (updatesv1alpha1.UpdateNodePhase, bool) {
	switch ph {
	case wire.UpdatePhaseInstalling, wire.UpdatePhaseRestarting, wire.UpdatePhaseDone:
		if m.last == updatesv1alpha1.UpdateNodePhaseRestarting {
			return "", false
		}
		m.last = updatesv1alpha1.UpdateNodePhaseRestarting
		return m.last, true
	}
	return "", false
}

// failRecovery ends every Failed message, because the annotation is where an
// operator reads why. It does not claim the node is cordoned: the controller
// cordons before it hands over, but the attempt reads only the annotations, and
// a payload refused here may never have come from the controller.
const failRecovery = "; recover with `k3sm update abort`"

// fail writes Failed with err's message and, when the installer's log tail is
// known, its last line, then the recovery. The reason is the part that gives
// way to the annotation's bound, so a long one cannot clip the recovery off.
func (w *Watcher) fail(ctx context.Context, log *slog.Logger, err error, tail string) error {
	msg := err.Error()
	if last := lastLine(tail); last != "" {
		msg += " (installer: " + last + ")"
	}
	log.Error("update: this node's update failed", "err", err, "installer-log", tail)
	verdict := clipMessage(msg, MaxMessageBytes-len(failRecovery)) + failRecovery
	werr := w.writePhase(ctx, updatesv1alpha1.UpdateNodePhaseFailed, verdict)
	if errors.Is(werr, errPhaseWriteLost) {
		w.owedFailed[w.handover] = verdict
	}
	return werr
}

func lastLine(s string) string {
	lines := strings.Split(strings.TrimSpace(s), "\n")
	return strings.TrimSpace(lines[len(lines)-1])
}

// writePhase writes a phase and tries again while the write fails, until ctx
// ends or the budget is used. A write can land with only its response lost, so
// every further try reads the Node first (retryPhase). The attempt waits here,
// holding its place: nothing before the write runs again.
func (w *Watcher) writePhase(ctx context.Context, phase updatesv1alpha1.UpdateNodePhase, msg string) error {
	err := w.setPhase(ctx, phase, msg)
	delay := phaseWriteFirstDelay
	var waited time.Duration
	for err != nil {
		if ctx.Err() != nil || errors.Is(err, errHandoverMoved) {
			return err
		}
		if waited >= phaseWriteBudget {
			w.log.Error("update: giving up on this phase write for now; the phase on the Node is out of date", "phase", phase, "budget", phaseWriteBudget, "err", err)
			return fmt.Errorf("%w: %w", errPhaseWriteLost, err)
		}
		w.log.Warn("update: a phase write was lost; trying again", "phase", phase, "after", delay, "err", err)
		if werr := w.wait(ctx, delay); werr != nil {
			return err
		}
		waited += delay
		delay = min(delay*2, phaseWriteMaxDelay)
		err = w.retryPhase(ctx, phase, msg)
	}
	return nil
}

// retryPhase is one further try of a failed write. It stops with
// errHandoverMoved when the request on the Node is no longer the one the write
// belongs to, and succeeds without a patch when the phase is already there.
func (w *Watcher) retryPhase(ctx context.Context, phase updatesv1alpha1.UpdateNodePhase, msg string) error {
	tryCtx, cancel := context.WithTimeout(ctx, phaseWriteTryTimeout)
	defer cancel()
	n, err := w.cfg.Client.CoreV1().Nodes().Get(tryCtx, w.cfg.Node, metav1.GetOptions{})
	if apierrors.IsNotFound(err) {
		return errHandoverMoved
	}
	if err != nil {
		return fmt.Errorf("get node %s: %w", w.cfg.Node, err)
	}
	if handoverKey(n.Annotations) != w.handover {
		return errHandoverMoved
	}
	if n.Annotations[updatesv1alpha1.AnnotationUpdatePhase] == FormatPhase(phase, msg) {
		return nil
	}
	return w.setPhase(tryCtx, phase, msg)
}

// setPhase merge-patches the phase annotation on this node's own Node, and
// nothing else: the controller's own update-* annotations (the cordon and
// timing records) are never written or removed here, and the controller
// clears the update keys itself when the node finishes.
func (w *Watcher) setPhase(ctx context.Context, phase updatesv1alpha1.UpdateNodePhase, msg string) error {
	patch, err := json.Marshal(map[string]any{"metadata": map[string]any{"annotations": map[string]any{
		updatesv1alpha1.AnnotationUpdatePhase: FormatPhase(phase, msg),
	}}})
	if err != nil {
		return fmt.Errorf("encode the phase patch: %w", err)
	}
	ctx, cancel := context.WithTimeout(ctx, phaseWriteTryTimeout)
	defer cancel()
	if _, err := w.cfg.Client.CoreV1().Nodes().Patch(ctx, w.cfg.Node, types.MergePatchType, patch, metav1.PatchOptions{FieldManager: FieldManager}); err != nil {
		return fmt.Errorf("write phase %s on node %s: %w", phase, w.cfg.Node, err)
	}
	return nil
}

// download fetches rawURL into the new file at dst, at most MaxArchiveBytes and
// within DownloadTimeout, and returns the sha256 of the bytes written.
func (w *Watcher) download(ctx context.Context, rawURL, dst string) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, DownloadTimeout)
	defer cancel()
	if err := (HostPin{Base: w.cfg.ReleaseBase}).CheckRaw(rawURL); err != nil {
		return "", err
	}
	body, err := w.cfg.Fetcher.Fetch(ctx, rawURL)
	if err != nil {
		return "", err
	}
	defer body.Close()
	out, err := os.OpenFile(dst, os.O_WRONLY|os.O_CREATE|os.O_EXCL|unix.O_NOFOLLOW, 0o600)
	if err != nil {
		return "", fmt.Errorf("create %s: %w", dst, err)
	}
	h := sha256.New()
	n, err := io.Copy(io.MultiWriter(out, h), io.LimitReader(body, MaxArchiveBytes+1))
	if err == nil && n > MaxArchiveBytes {
		err = fmt.Errorf("%w: the archive is larger than %d bytes", ErrRefused, MaxArchiveBytes)
	}
	if cerr := out.Close(); err == nil && cerr != nil {
		err = cerr
	}
	if err != nil {
		return "", fmt.Errorf("download the archive: %w", err)
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// newAttemptDir prepares Root, removes every earlier attempt directory and
// makes a fresh one, mode 0700.
func (w *Watcher) newAttemptDir() (string, error) {
	if err := w.ensureRoot(); err != nil {
		return "", err
	}
	w.prune()
	dir, err := os.MkdirTemp(w.cfg.Root, attemptPrefix)
	if err != nil {
		return "", fmt.Errorf("create an update directory in %s: %w", w.cfg.Root, err)
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		return "", fmt.Errorf("chmod %s: %w", dir, err)
	}
	return dir, nil
}

// ensureRoot requires Root to be a real directory owned by this process's uid,
// and sets it to mode 0700. It never creates Root: the data root it sits in is
// root-owned, and the root helper of this same build recreates the tree at its
// next start.
func (w *Watcher) ensureRoot() error {
	root := w.cfg.Root
	fi, err := os.Lstat(root)
	if errors.Is(err, fs.ErrNotExist) {
		return fmt.Errorf("%w: the update root does not exist; `sudo k3sm restart` on this node recreates %s", ErrRefused, root)
	}
	if err != nil {
		return fmt.Errorf("inspect the update root %s: %w", root, err)
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !fi.IsDir() || !ok || int(st.Uid) != os.Getuid() {
		return fmt.Errorf("%w: the update root %s is not a directory owned by this daemon's user", ErrRefused, root)
	}
	if err := os.Chmod(root, 0o700); err != nil {
		return fmt.Errorf("chmod %s: %w", root, err)
	}
	return nil
}

// prune removes the attempt directories in Root. Only real directories with
// the attempt prefix are touched.
func (w *Watcher) prune() {
	entries, err := os.ReadDir(w.cfg.Root)
	if err != nil {
		return
	}
	for _, e := range entries {
		if !strings.HasPrefix(e.Name(), attemptPrefix) || e.Type()&fs.ModeType != fs.ModeDir {
			continue
		}
		p := filepath.Join(w.cfg.Root, e.Name())
		if err := os.RemoveAll(p); err != nil {
			w.log.Warn("update: removing an earlier update directory failed", "dir", p, "err", err)
		}
	}
}
