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

package executor

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"time"

	"golang.org/x/sys/unix"

	"k3sm.io/k3sm/internal/atomicfile"
)

// The crash-loop circuit breaker.
//
// After k3sm#336 a control-plane child that dies takes `k3sm server` down with
// it, and launchd's KeepAlive brings the daemon back. That is the k3s-faithful
// answer to a transient fault. A PERSISTENT fault — a kine that cannot open its
// database, an apiserver whose flags no longer parse — turns it into a loop with
// no throttle beyond launchd's default, no give-up, and no signal: the job reads
// as running for the ~90 s each bring-up takes, crashes, and is respawned into
// the same failure, with the only evidence a climbing spawn count in a wide
// status view (k3sm#344).
//
// The record below is the daemon's own memory of that loop. Every component
// crash appends one entry; the window and the threshold are constants (a
// runtime knob here would be a feature flag on a daemon-lifecycle decision;
// operator-flippable behavior belongs in a resource field read on reconcile,
// not in an environment switch); once the threshold is
// reached inside the window the record is TRIPPED and stays tripped until an
// operator clears it — that is the point: a loop that quietly self-resets has no
// operator in it.
//
// The trip has two tiers, and which one applies is fixed at compile time. A
// failure the daemon cannot classify counts toward CrashLoopThreshold, because
// it may be transient (a slow network, a port still in TIME_WAIT) and the
// window is what gives it room to heal. A PERMANENT failure trips the breaker
// on its first occurrence (RecordPermanent): it is deterministic under the
// daemon's own environment, so each further lap would reproduce it exactly and
// buy the operator nothing but a four-lap delay before the park. The permanent
// classes are a bring-up that fails with ErrNoGoToolchain — no `go` on the
// launchd PATH, which is the same PATH on every respawn — and a joining HA
// server whose existing server refuses its etcd member outright (a 4xx refusal of
// the request, a token that does not parse, the wrong cluster's CA). The
// classification is an errors.Is or a status code at the record site
// (cmd/k3sm), never a match on output text, and network failures are never
// permanent: the window exists for them. A permanent entry carries its Remedy so a
// parked daemon's status row can name the fix instead of pointing at this file.
//
// What "give up" means is decided by launchd, not here. The server plist's
// KeepAlive is a bare `true`, which respawns the job on ANY exit, zero included;
// there is no exit status that stops it. So a tripped daemon does not exit: it
// PARKS (cmd/k3sm parkUntilCleared) — resident, serving nothing, answering
// SIGTERM, watching for the marker to be cleared. The alternative, a plist
// change (SuccessfulExit / ThrottleInterval), was ruled out because it bounds
// only the respawn floor and cannot express "stop and wait for a human".
//
// The record lives in the control-plane work dir beside state.db, 0600, owned
// by the service user. It is therefore readable by `sudo k3sm status` and not by
// a plain-user status run, which reports that honestly; and it is forgeable by
// any pod, because every pod shares the service uid and the work dir is outside
// runtimed's protected prefixes — exactly the exposure state.db already has, so
// the breaker adds no capability a pod did not have.
const (
	// CrashLoopThreshold is how many component crashes inside CrashLoopWindow
	// trip the breaker. Five is two more than the three bring-ups an operator
	// watching `k3sm status` would already have noticed, and one fewer than the
	// ten-minute window allows at the ~90 s bring-up cadence measured on #344.
	CrashLoopThreshold = 5
	// CrashLoopWindow bounds both the trip decision (crashes older than this do
	// not count) and the reset (a bring-up that stays healthy this long clears
	// the record).
	CrashLoopWindow = 10 * time.Minute
	// LeaderLostThreshold is how many leader-lease losses inside CrashLoopWindow
	// trip the breaker. A lease loss is not a crash: on an HA server that loses
	// etcd quorum, kube-controller-manager and kube-scheduler exit on purpose
	// (upstream's OnStoppedLeading), and the daemon restarts to take part in the
	// next election. So these entries never count toward CrashLoopThreshold, and
	// they get a bound of their own only so that a lease that flaps forever
	// cannot restart the daemon forever. Twice the crash threshold, not more,
	// because the count shares the crash window and must stay reachable inside
	// it: one lap is a daemon restart, a bring-up (tens of seconds once quorum is
	// back), the upstream 15 s lease duration before a new holder can acquire,
	// and the 10 s renew deadline before it loses the lease again — roughly a
	// minute, so ten laps fit the ten-minute window while a few quorum blips do
	// not come close.
	LeaderLostThreshold = 2 * CrashLoopThreshold
	// crashLoopFile is the record's name under the work dir.
	crashLoopFile = "crashloop.json"
)

// The two ways the daemon can fail, which the record keeps apart because the
// remedy conversation differs: a component that came up and later died is a
// crash, and one that never came up at all is a bring-up failure an operator
// will look for in a different part of the log. The give-up is the same for
// both — the breaker counts them together and the park ends the same way.
//
// The third origin is not a failure: a leader-elected component that exited
// because it lost its lease. It is recorded so an operator can see it, and it
// is counted apart from the other two (LeaderLostThreshold).
const (
	// CrashOriginCrash is a component that was supervised and then exited
	// (OnComponentExit's path).
	CrashOriginCrash = "crash"
	// CrashOriginBringUp is a bring-up that never reached supervision: a
	// provision step or a component that would not start, listen, or stay up
	// (BringUpError's path).
	CrashOriginBringUp = "bring-up"
	// CrashOriginLeaderLost is a supervised kube-controller-manager or
	// kube-scheduler that exited because it lost its leader lease while the
	// rest of the control plane was alive — upstream's intended exit on an HA
	// server that lost etcd quorum, not a crash. cmd/k3sm classifies it.
	CrashOriginLeaderLost = "leader-lost"
	// CrashOriginBringUpSlow is a bring-up whose apiserver health wait ran out
	// while the host was under load or memory pressure. It is recorded so an
	// operator can see it, it never counts toward CrashLoopThreshold, and it
	// drives the bring-up backoff (BringUpBackoff) instead. Only a streak of
	// BringUpSlowStreakLimit of them parks the daemon. cmd/k3sm classifies it.
	CrashOriginBringUpSlow = "bring-up-slow"
)

// The slow bring-up backoff. A health timeout on an overloaded host is not the
// persistent fault the breaker exists for: the host usually recovers in
// minutes, and five ninety-second laps parked a daemon for hours on a host that
// was fine again long before an operator looked. So a slow lap waits before the
// next one instead of counting toward the park, doubling from the base to the
// cap. The streak lives in the record (SlowStreak, LastSlowAt), outside the
// pruned Crashes list, so it survives the daemon's own exit and launchd's
// respawn, and it is not cut short by the window.
const (
	// BringUpSlowBackoffBase is the wait after the first slow lap.
	BringUpSlowBackoffBase = 30 * time.Second
	// BringUpSlowBackoffCap bounds the doubling.
	BringUpSlowBackoffCap = 10 * time.Minute
	// BringUpSlowStreakLimit is the streak of consecutive slow laps that parks
	// the daemon after all: a host that stays overloaded for about 48 minutes of
	// backed-off laps (30 s + 1 m + 2 m + 4 m + 8 m + 10 m + 10 m, plus a
	// ninety-second health wait each) needs an operator, not another lap.
	BringUpSlowStreakLimit = 8
)

// BringUpSlowRemedy is the status row's fix for a daemon parked on the slow
// bring-up streak.
const BringUpSlowRemedy = "find what keeps the host overloaded (uptime, memory pressure, top) and free it"

// EtcdMemberRouteRemedy is the fix a joining server's permanent member-route
// refusal names (cmd/k3sm records it). The status row appends the
// clear-crashloop step itself.
const EtcdMemberRouteRemedy = "the existing server refused to add this server's etcd member: re-install this server with --server naming a server of THIS cluster, --token set to that cluster's server token, and a valid node name and --node-ip"

// EtcdMemberRouteMeshRemedy is the fix when the refusal was this server's mesh
// range (bootstrap.RefusalMeshRangeClaimed / RefusalMeshClaimRefused). Nothing was
// added to the cluster: the existing server refuses before its member add.
const EtcdMemberRouteMeshRemedy = "the existing server refused this server's mesh range, so no etcd member was added: choose a free --mesh-ip (the first address of an unused /24 in 100.64.0.0/10) and re-install this server, or remove the stale MeshPeer and its claim on the existing server (`kubectl delete meshpeer <holder>`, `kubectl -n kube-system delete lease <claim>`), then clear the crash-loop record and restart this server"

// EtcdMemberRouteUnacknowledgedRemedy is the fix when the existing server added the
// member without acknowledging this server's mesh claim: it predates claims, so it
// reserved nothing.
const EtcdMemberRouteUnacknowledgedRemedy = "the existing server did not acknowledge this server's mesh claim, so it runs a k3sm that predates server mesh ranges: upgrade every existing server first, then clear the crash-loop record and restart this server. The unstarted learner it added holds no vote; the next member request for this name removes it"

// knownRemedies is every fixed remedy string this package owns.
var knownRemedies = [...]string{
	BringUpSlowRemedy,
	KinePayloadStaleRemedy,
	NoGoToolchainRemedy,
	PayloadSignatureRemedy,
	SelfSignatureRemedy,
	StaleControlPlaneRemedy,
	NewerControlPlaneRemedy,
	EtcdStrandedLearnerRemedy,
	EtcdPeerURLDriftRemedy,
	EtcdMemberRouteRemedy,
	EtcdMemberRouteMeshRemedy,
	EtcdMemberRouteUnacknowledgedRemedy,
}

// IsKnownRemedy reports whether s is exactly one of the fixed remedy strings
// this package owns, or a remedy EtcdSupersededError.Remedy can produce
// (IsSupersededRemedy). The crash record is writable by the service uid, so a
// reader that shows a record's Remedy to an operator shows it only when this
// holds; any other text in that field is data, not a fix to print.
func IsKnownRemedy(s string) bool {
	if len(s) > maxRemedyLen {
		return false
	}
	if IsSupersededRemedy(s) {
		return true
	}
	for _, k := range knownRemedies {
		if s == k {
			return true
		}
	}
	return false
}

// Crash is one control-plane failure the breaker counted.
type Crash struct {
	At        time.Time `json:"at"`
	Component string    `json:"component"`
	// Origin is CrashOriginCrash, CrashOriginBringUp, CrashOriginLeaderLost or
	// CrashOriginBringUpSlow. It is omitempty, and an
	// empty value reads as a crash: records written before the daemon counted
	// bring-up failures hold only crashes.
	Origin string `json:"origin,omitempty"`
	// Detail is the redacted, byte-capped log tail OnComponentExit received —
	// the same bytes that reach the daemon logger, never the raw component log.
	Detail string `json:"detail,omitempty"`
	// Permanent marks a failure that cannot heal on retry under the same
	// environment; it tripped the breaker on its own (RecordPermanent).
	Permanent bool `json:"permanent,omitempty"`
	// Remedy is the operator's fix for a permanent failure: a fixed string the
	// recording site owns (NoGoToolchainRemedy), never text taken from a log.
	Remedy string `json:"remedy,omitempty"`
}

// CrashRecord is the persisted breaker state.
type CrashRecord struct {
	Crashes []Crash `json:"crashes"`
	// TrippedAt is set when the threshold was reached inside the window and
	// cleared only by ClearCrashRecord. It survives Prune on purpose.
	TrippedAt *time.Time `json:"tripped_at,omitempty"`
	// SlowStreak is the count of slow bring-ups (CrashOriginBringUpSlow) since the
	// last healthy bring-up (NoteBringUpHealthy). Other entries do not end it, so
	// slow laps interleaved with fast failures still reach the park; LastSlowAt is the newest of
	// them. Both are exempt from Prune, so the backoff they drive survives the
	// window, and both are omitempty, so a record without a streak is the shape
	// an older daemon wrote and reads.
	SlowStreak int        `json:"slow_streak,omitempty"`
	LastSlowAt *time.Time `json:"last_slow_at,omitempty"`
}

// CrashLoopPath is the record's path for a control-plane work dir.
func CrashLoopPath(workDir string) string { return filepath.Join(workDir, crashLoopFile) }

// ParseCrashRecord decodes a record from its on-disk bytes. It is exported for
// the readers that reach the file through a filesystem seam of their own — the
// installer's root-privileged System.ReadFile, which is how `k3sm install`
// checks that the server it just restarted is not parked — so those readers
// share this decoder instead of re-deriving the shape.
func ParseCrashRecord(b []byte) (CrashRecord, error) {
	var r CrashRecord
	if err := json.Unmarshal(b, &r); err != nil {
		return CrashRecord{}, err
	}
	return r, nil
}

// CrashRecordMaxBytes bounds how much of a crash-loop record any reader reads:
// the daemon's own readCrashRecordFile and the installer's root-run read of the
// same file (pkg/install), which uses this constant so the two cannot drift.
// The daemon writes at most a window's worth of entries, each carrying a
// Detail capped at exitLogTailBytes (4 KiB) before JSON escaping, which can at
// worst sextuple it (\u00XX); even a few dozen such entries, indented, stay
// well under 1 MiB. Anything larger is not a record this daemon wrote, and the
// bound keeps a file planted in the service-user-writable work dir from making
// its reader allocate without limit.
const CrashRecordMaxBytes = 1 << 20

// errCrashRecordRefused marks a record readCrashRecordFile would not read: a
// symlink, a non-regular file, or one over CrashRecordMaxBytes.
var errCrashRecordRefused = errors.New("crash-loop record refused")

// readCrashRecordFile reads the record's bytes the way dataroot.ReadMarker
// reads its marker: opened O_NOFOLLOW|O_NONBLOCK, typed and sized by fstat on
// that one descriptor, and read from it, so nothing can be swapped between the
// check and the read. O_NOFOLLOW guards only the last path component; a
// symlinked parent directory is followed, and the work dir's ownership is the
// control for it. O_NONBLOCK keeps a planted FIFO from blocking the open. A
// missing file keeps os.ReadFile's contract (errors.Is(err, fs.ErrNotExist)).
func readCrashRecordFile(path string) ([]byte, error) {
	fd, err := unix.Open(path, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if err != nil {
		if errors.Is(err, unix.ELOOP) {
			return nil, fmt.Errorf("%s is a symlink: %w", path, errCrashRecordRefused)
		}
		return nil, &fs.PathError{Op: "open", Path: path, Err: err}
	}
	f := os.NewFile(uintptr(fd), path)
	defer func() { _ = f.Close() }()
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		return nil, fmt.Errorf("stat %s: %w", path, err)
	}
	if st.Mode&unix.S_IFMT != unix.S_IFREG {
		return nil, fmt.Errorf("%s is not a regular file (mode %#o): %w", path, st.Mode&unix.S_IFMT, errCrashRecordRefused)
	}
	if st.Size > CrashRecordMaxBytes {
		return nil, fmt.Errorf("%s is %d bytes, over the %d-byte bound: %w", path, st.Size, CrashRecordMaxBytes, errCrashRecordRefused)
	}
	// Read one byte past the bound, so a file that grew after the fstat is
	// refused rather than silently truncated into a parse error.
	b, err := io.ReadAll(io.LimitReader(f, CrashRecordMaxBytes+1))
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", path, err)
	}
	if len(b) > CrashRecordMaxBytes {
		return nil, fmt.Errorf("%s grew past the %d-byte bound: %w", path, CrashRecordMaxBytes, errCrashRecordRefused)
	}
	return b, nil
}

// ReadCrashRecord loads the record at path. An absent file is an empty record,
// not an error; an unreadable, refused (a symlink, a non-regular file, or one
// over CrashRecordMaxBytes) or malformed one is returned as an error so a
// caller can decide (the daemon treats such a record as empty and logs it,
// because refusing to boot over a corrupt bookkeeping file would be a second
// way to lose the control plane).
func ReadCrashRecord(path string) (CrashRecord, error) {
	var r CrashRecord
	b, err := readCrashRecordFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		return r, nil
	}
	if err != nil {
		return r, err
	}
	r, err = ParseCrashRecord(b)
	if err != nil {
		return CrashRecord{}, fmt.Errorf("parse %s: %w", path, err)
	}
	return r, nil
}

// WriteCrashRecord persists r at path atomically with atomicfile.Replace, mode
// 0600: the details are redacted, but the file still describes a failure an
// operator has not read yet. The record's directory is writable by the service
// user, so the temp is a randomly named, exclusively created file in that
// directory (a symlink planted at any fixed temp name is never followed), and
// the rename replaces a symlink at path rather than writing through it.
func WriteCrashRecord(path string, r CrashRecord) error {
	b, err := json.MarshalIndent(r, "", "  ")
	if err != nil {
		return err
	}
	return atomicfile.Replace(path, b, 0o600)
}

// ClearCrashRecord removes the record. An absent file is success: the operator's
// intent ("nothing is tripped") already holds.
func ClearCrashRecord(path string) error {
	err := os.Remove(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	return err
}

// Prune drops crashes older than the window. A crash dated in the future (a
// clock that stepped backwards) is kept: dropping it would let a loop escape the
// count by way of a bad clock. TrippedAt is untouched.
func (r *CrashRecord) Prune(now time.Time) {
	cutoff := now.Add(-CrashLoopWindow)
	kept := r.Crashes[:0]
	for _, c := range r.Crashes {
		if !c.At.Before(cutoff) {
			kept = append(kept, c)
		}
	}
	r.Crashes = kept
}

// Record appends one failure, prunes, and trips the breaker when the window now
// holds the threshold. It reports whether THIS call tripped it. origin is
// CrashOriginCrash or CrashOriginBringUp — a required argument rather than a
// default, because the caller is the only one that knows which of the two it
// observed.
func (r *CrashRecord) Record(now time.Time, origin, component, detail string) (tripped bool) {
	return r.record(now, Crash{At: now, Origin: origin, Component: component, Detail: detail})
}

// RecordPermanent appends one PERMANENT failure and trips the breaker on it
// alone, whatever the window holds — the second tier of the trip (see the
// design comment above). remedy is the fix the status row names. It reports
// whether THIS call tripped it: false only when the breaker was already open.
func (r *CrashRecord) RecordPermanent(now time.Time, origin, component, detail, remedy string) (tripped bool) {
	return r.record(now, Crash{At: now, Origin: origin, Component: component, Detail: detail,
		Permanent: true, Remedy: remedy})
}

// RecordBringUpSlow appends one slow bring-up and extends the streak. It never
// counts toward CrashLoopThreshold; it trips the breaker only when the streak
// reaches BringUpSlowStreakLimit, and that last entry carries BringUpSlowRemedy
// so the parked row can name the fix. It reports whether THIS call tripped it.
func (r *CrashRecord) RecordBringUpSlow(now time.Time, component, detail string) (tripped bool) {
	r.SlowStreak++
	t := now
	r.LastSlowAt = &t
	c := Crash{At: now, Origin: CrashOriginBringUpSlow, Component: component, Detail: detail}
	limit := r.SlowStreak >= BringUpSlowStreakLimit
	if limit {
		c.Permanent, c.Remedy = true, BringUpSlowRemedy
	}
	r.Crashes = append(r.Crashes, c)
	r.Prune(now)
	return r.trip(now, limit)
}

// NoteBringUpHealthy ends the slow streak: a bring-up that reached healthz has
// shown the host can carry the control plane again. It is the only thing that
// ends it; recording any other entry leaves the streak as it is.
func (r *CrashRecord) NoteBringUpHealthy() {
	r.SlowStreak, r.LastSlowAt = 0, nil
}

// BringUpBackoff is how long the next bring-up must still wait at now: zero
// with no slow streak, else BringUpSlowBackoffBase doubled per slow lap after
// the first, capped at BringUpSlowBackoffCap, counted from LastSlowAt. The wait
// never exceeds that streak's backoff, so a LastSlowAt dated in the future (a
// clock that stepped backwards) cannot stretch it.
func (r CrashRecord) BringUpBackoff(now time.Time) (wait time.Duration, until time.Time) {
	if r.SlowStreak <= 0 || r.LastSlowAt == nil {
		return 0, time.Time{}
	}
	d := BringUpSlowBackoffCap
	if r.SlowStreak-1 < 32 {
		if b := BringUpSlowBackoffBase << (r.SlowStreak - 1); b < d {
			d = b
		}
	}
	until = r.LastSlowAt.Add(d)
	if !until.After(now) {
		return 0, time.Time{}
	}
	if until.Sub(now) > d {
		until = now.Add(d)
	}
	return until.Sub(now), until
}

// RecordLeaderLost appends one leader-lease loss and trips the breaker when the
// window now holds LeaderLostThreshold of them. Lease losses never count toward
// CrashLoopThreshold, and crashes never count toward this one. It reports
// whether THIS call tripped the breaker.
func (r *CrashRecord) RecordLeaderLost(now time.Time, component, detail string) (tripped bool) {
	r.Crashes = append(r.Crashes, Crash{At: now, Origin: CrashOriginLeaderLost, Component: component, Detail: detail})
	r.Prune(now)
	return r.trip(now, r.LeaderLost(now) >= LeaderLostThreshold)
}

func (r *CrashRecord) record(now time.Time, c Crash) (tripped bool) {
	r.Crashes = append(r.Crashes, c)
	r.Prune(now)
	return r.trip(now, c.Permanent || r.Recent(now) >= CrashLoopThreshold)
}

// trip opens the breaker when reached and it is not open already, and reports
// whether it did.
func (r *CrashRecord) trip(now time.Time, reached bool) bool {
	if r.TrippedAt == nil && reached {
		t := now
		r.TrippedAt = &t
		return true
	}
	return false
}

// Tripped reports whether the breaker is open — the daemon must park, not
// bring up.
func (r CrashRecord) Tripped() bool { return r.TrippedAt != nil }

// Recent counts the crashes and bring-up failures inside the window ending at
// now — the entries CrashLoopThreshold counts. Leader-lease losses are not
// failures and are counted by LeaderLost instead; slow bring-ups are bounded by
// the streak (BringUpSlowStreakLimit) instead.
func (r CrashRecord) Recent(now time.Time) int {
	return r.count(now, func(c Crash) bool {
		return c.Origin != CrashOriginLeaderLost && c.Origin != CrashOriginBringUpSlow
	})
}

// LeaderLost counts the leader-lease losses inside the window ending at now.
func (r CrashRecord) LeaderLost(now time.Time) int {
	return r.count(now, func(c Crash) bool { return c.Origin == CrashOriginLeaderLost })
}

func (r CrashRecord) count(now time.Time, match func(Crash) bool) int {
	cutoff := now.Add(-CrashLoopWindow)
	n := 0
	for _, c := range r.Crashes {
		if !c.At.Before(cutoff) && match(c) {
			n++
		}
	}
	return n
}

// Last returns the most recent crash, or false when there is none.
func (r CrashRecord) Last() (Crash, bool) {
	if len(r.Crashes) == 0 {
		return Crash{}, false
	}
	return r.Crashes[len(r.Crashes)-1], true
}
