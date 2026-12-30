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

package status

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"time"

	"k3sm.io/k3sm/internal/boundedread"
	"k3sm.io/k3sm/internal/termsafe"
	"k3sm.io/k3sm/pkg/executor"
)

// The crash-loop breaker's status face (k3sm#344). launchd's own view of the
// server job has a spawn count but no timeline, so a job that is up for the
// ~90 s each bring-up takes, crashes, and is respawned reads as `running` with a
// Runs figure only the wide view shows. The daemon's crash record IS the
// timeline: cmd/k3sm writes one entry per component crash and trips it at the
// threshold, so the row can say "restarting into the same failure" while
// launchd still says "running", and can name the remedy once the daemon has
// parked.
//
// The record is a 0600 file in the 0700 work dir. A plain-user status run
// cannot read it and says so — the same posture the datastore row has — while
// `sudo k3sm status` reads it. The row NEVER quotes the record's detail field:
// it is already redacted, but a status report is the one output an operator
// pastes into an issue, and a component name plus a count is what the decision
// needs. A parked record whose last entry is a PERMANENT bring-up failure does
// name its fix, but the record is a file the service uid can write, so its
// Remedy field is untrusted data: the row shows it only when it is exactly one
// of pkg/executor's fixed remedy strings (executor.IsKnownRemedy) and otherwise
// keeps the generic clear-the-record remedy. The renderer also strips control
// bytes from every remedy step.

// CrashLoopPosture is what the record says about the server job. Exactly one
// of the Severity-bearing states is returned; a record that is absent or empty
// inside the window is PostureQuiet, and the row is left to launchd's verdict.
type CrashLoopPosture int

const (
	// PostureQuiet: no record, or no crash inside the window — nothing to add.
	PostureQuiet CrashLoopPosture = iota
	// PostureRestarting: crashes inside the window but the breaker has not
	// tripped; launchd is respawning the daemon into a fault that may or may
	// not be persistent yet.
	PostureRestarting
	// PostureParked: the breaker tripped; the daemon is resident but serves
	// nothing until an operator clears the record.
	PostureParked
	// PostureUnreadable: the record exists (or may) but this process may not
	// read it — a plain-user run against the service-owned work dir — or it
	// does not parse, which the daemon and the installer both treat as empty.
	PostureUnreadable
	// PostureRefused: something is at the record's path that is not a record
	// the daemon wrote (a link, a non-regular file, one over the size bound),
	// or the read failed for a reason other than permission. The installer
	// fails on the same file: it may stand where a tripped record was.
	PostureRefused
)

// crashRecordRefusedDetail and crashRecordRefusedRemedy are the server row's
// fixed text for PostureRefused; the read error itself goes to the wide view.
const (
	crashRecordRefusedDetail = "crash-loop record cannot be read, so whether the server is parked is unknown"
	crashRecordRefusedRemedy = "sudo k3sm server --clear-crashloop   # removes whatever is at the record's path"
)

// CrashLoopVerdict is the row-shaped reading of a record.
type CrashLoopVerdict struct {
	Posture CrashLoopPosture
	Detail  string
	Remedy  string
	// LeaderLost is a wide-view note when the window holds leader-lease losses:
	// an HA server's scheduler or controller-manager that exited on a lost lease,
	// which restarts the daemon but is not a crash. Empty when there are none.
	LeaderLost string
	// Phase names where a slow bring-up streak stands, set only by the two
	// slow-streak readings: PhaseBackingOff while the daemon waits between slow
	// attempts, PhaseAttempting while an attempt runs on a live server. Every
	// other verdict leaves it empty, so a real crash pattern never carries it.
	Phase string
	// Until is when the next bring-up attempt may start; set only with
	// PhaseBackingOff.
	Until time.Time
}

// The slow-streak phases. The state word stays "restarting" for both; the phase
// tells a reader that the daemon is pacing itself on a loaded host rather than
// failing over and over.
const (
	PhaseBackingOff = "backing-off"
	PhaseAttempting = "attempting"
)

// restartingFloor is how many crashes inside the window make the row say so.
// One crash is a fact for the log; two is a pattern worth a WARN before the
// breaker's own threshold turns it into a FAIL.
const restartingFloor = 2

// ClassifyCrashLoop reads a record into a verdict. Pure: the caller passes the
// record (or the read error), the clock, and server, the server row's state
// (launchd's, with a running one confirmed in the process table). The record
// cannot say whether anything acts on it: a stop or kill during a slow streak
// leaves SlowStreak > 0 with no attempt behind it.
func ClassifyCrashLoop(rec executor.CrashRecord, readErr error, path string, now time.Time, server RowState) CrashLoopVerdict {
	if readErr != nil {
		if errors.Is(readErr, os.ErrPermission) {
			return CrashLoopVerdict{Posture: PostureUnreadable,
				Detail: "crash-loop record not readable by this user (run as root to read it)"}
		}
		posture := PostureUnreadable
		var pathErr *fs.PathError
		if errors.Is(readErr, boundedread.ErrRefused) || errors.As(readErr, &pathErr) {
			posture = PostureRefused
		}
		return CrashLoopVerdict{Posture: posture,
			Detail: "crash-loop record unreadable: " + errText(readErr)}
	}
	lostNote := leaderLostNote(rec, now)
	if rec.Tripped() {
		if last, _ := rec.Last(); last.Origin == executor.CrashOriginLeaderLost {
			n := rec.LeaderLost(*rec.TrippedAt)
			return CrashLoopVerdict{
				Posture: PostureParked,
				Detail: fmt.Sprintf("crash-loop breaker tripped at %s on repeated leader-lease loss: %s lost its leader lease %d times within %s while its etcd, kine and apiserver children were running (lost etcd quorum, an overloaded apiserver or datastore, or a clock jump all do this); the daemon is parked and serves nothing, which also removes it as an etcd voter",
					rec.TrippedAt.Format(time.RFC3339), shownComponent(last), n, executor.CrashLoopWindow),
				Remedy:     "find why the lease is not renewed: etcd quorum and apiserver health on every server (sudo k3sm status on each), then sudo k3sm server --clear-crashloop   # the parked daemon restarts itself",
				LeaderLost: lostNote,
			}
		}
	}
	last := lastFailure(rec)
	if rec.Tripped() {
		n := rec.Recent(*rec.TrippedAt)
		detail := fmt.Sprintf("crash-loop breaker tripped at %s: %s crashed %d times within %s; the daemon is parked and serves nothing",
			rec.TrippedAt.Format(time.RFC3339), shownComponent(last), n, executor.CrashLoopWindow)
		if neverCameUp(last) {
			detail = fmt.Sprintf("crash-loop breaker tripped at %s: the control plane never came up (last: %s), %d failures within %s; the daemon is parked and serves nothing",
				rec.TrippedAt.Format(time.RFC3339), shownComponent(last), n, executor.CrashLoopWindow)
		}
		remedy := "sudo k3sm server --clear-crashloop   # after fixing the fault named in " + path + "; the parked daemon restarts itself"
		if neverCameUp(last) && last.Permanent && last.Remedy != "" {
			detail = fmt.Sprintf("crash-loop breaker tripped at %s: the control plane never came up (last: %s) with a fault that cannot heal on retry; the daemon is parked and serves nothing",
				rec.TrippedAt.Format(time.RFC3339), shownComponent(last))
			// Only a remedy this binary owns is shown; any other text in the
			// field keeps the generic remedy above, which names the record.
			if executor.IsKnownRemedy(last.Remedy) {
				remedy = last.Remedy + "; then sudo k3sm server --clear-crashloop   # the parked daemon restarts itself"
			}
		}
		return CrashLoopVerdict{
			Posture:    PostureParked,
			Detail:     detail,
			Remedy:     remedy,
			LeaderLost: lostNote,
		}
	}
	if n := rec.Recent(now); n >= restartingFloor {
		detail := fmt.Sprintf("restarted %d times in the last %s (last crash: %s at %s); trips at %d",
			n, executor.CrashLoopWindow, shownComponent(last), last.At.Format(time.RFC3339), executor.CrashLoopThreshold)
		if neverCameUp(last) {
			detail = fmt.Sprintf("the control plane never came up (last: %s), %d failures in the last %s (latest at %s); trips at %d",
				shownComponent(last), n, executor.CrashLoopWindow, last.At.Format(time.RFC3339), executor.CrashLoopThreshold)
		}
		return CrashLoopVerdict{
			Posture:    PostureRestarting,
			Detail:     detail,
			Remedy:     "sudo tail -n 50 " + path + "   # the failures, with redacted log tails",
			LeaderLost: lostNote,
		}
	}
	if n := rec.LeaderLost(now); n >= restartingFloor {
		lost := lastLeaderLost(rec)
		return CrashLoopVerdict{
			Posture: PostureRestarting,
			Detail: fmt.Sprintf("lost the leader lease %d times in the last %s (last: %s at %s) while the control plane kept running; each loss restarts the daemon and is not a crash; trips at %d",
				n, executor.CrashLoopWindow, shownComponent(lost), lost.At.Format(time.RFC3339), executor.LeaderLostThreshold),
			Remedy:     "sudo k3sm status   # on every server: is etcd quorum or the apiserver flapping?",
			LeaderLost: lostNote,
		}
	}
	if wait, until := rec.BringUpBackoff(now); wait > 0 && restartScheduled(server) {
		return CrashLoopVerdict{
			Posture: PostureRestarting,
			Detail: fmt.Sprintf("bring-up backing off until %s: %d consecutive bring-ups timed out while the host was under pressure; parks at %d",
				until.Format(time.RFC3339), rec.SlowStreak, executor.BringUpSlowStreakLimit),
			Remedy:     "uptime; memory_pressure   # what is loading the host?",
			LeaderLost: lostNote,
			Phase:      PhaseBackingOff,
			Until:      until,
		}
	}
	if rec.SlowStreak > 0 && server == StateRunning {
		// The backoff is over and the next attempt is running (or about to): the
		// streak is still live until that attempt reaches healthz, so the row
		// keeps saying so instead of going quiet mid-attempt. Only a running
		// server has an attempt: a stop or kill mid-streak leaves the count in
		// the record with nothing behind it, which is quiet.
		return CrashLoopVerdict{
			Posture: PostureRestarting,
			Detail: fmt.Sprintf("bring-up attempt %d in progress: %d consecutive bring-ups timed out while the host was under pressure; parks at %d",
				rec.SlowStreak+1, rec.SlowStreak, executor.BringUpSlowStreakLimit),
			Remedy:     "uptime; memory_pressure   # what is loading the host?",
			LeaderLost: lostNote,
			Phase:      PhaseAttempting,
		}
	}
	return CrashLoopVerdict{Posture: PostureQuiet, LeaderLost: lostNote}
}

// restartScheduled reports whether a server in state s will make the next
// bring-up attempt by itself. The wait between slow attempts runs inside the
// daemon, and the server job is KeepAlive, so launchd respawns it whenever it is
// loaded and not running, and the new process waits out what is left. `k3sm
// stop` disables and unloads the job, which ends that: in a not-loaded or
// disabled job, or one whose state could not be read, no attempt is known to be
// coming, whatever time the record implies.
func restartScheduled(s RowState) bool {
	switch s {
	case StateRunning, StateStopped, StateFailed, StateCrashLoop:
		return true
	}
	return false
}

// lastFailure is the record's most recent crash or bring-up failure — the entry
// the crash-loop wording describes. A leader-lease loss is skipped: it is not
// a failure, and naming it as "last crash" would be the misreport the
// leader-lost origin exists to prevent.
func lastFailure(rec executor.CrashRecord) executor.Crash {
	for i := len(rec.Crashes) - 1; i >= 0; i-- {
		if rec.Crashes[i].Origin != executor.CrashOriginLeaderLost {
			return rec.Crashes[i]
		}
	}
	return executor.Crash{}
}

// lastLeaderLost is the record's most recent leader-lease loss.
func lastLeaderLost(rec executor.CrashRecord) executor.Crash {
	for i := len(rec.Crashes) - 1; i >= 0; i-- {
		if rec.Crashes[i].Origin == executor.CrashOriginLeaderLost {
			return rec.Crashes[i]
		}
	}
	return executor.Crash{}
}

// leaderLostNote is the wide-view line for the leader-lease losses in the
// window, or "" when there are none. One loss is a fact worth showing — an HA
// server that restarted on a quorum blip — without being a finding.
func leaderLostNote(rec executor.CrashRecord, now time.Time) string {
	n := rec.LeaderLost(now)
	if n == 0 {
		return ""
	}
	lost := lastLeaderLost(rec)
	return fmt.Sprintf("%d in the last %s (last: %s at %s; not a crash)",
		n, executor.CrashLoopWindow, shownComponent(lost), lost.At.Format(time.RFC3339))
}

// shownComponent is c's component as a human screen may show it
// (termsafe.Component: a name executor.IsComponentName refuses reads "unknown").
func shownComponent(c executor.Crash) string { return termsafe.Component(c.Component) }

// neverCameUp reports whether the record's last entry was a BRING-UP failure
// rather than a crash. The breaker counts two different failures now, and they
// send an operator to different places: a crash has a component log with a fatal
// line at the end of it, while a control plane that never came up often has no
// component log at all, and the reason is in the daemon's own log instead. A row
// that called the second one a crash would cost the operator that first step.
//
// An entry with no origin reads as a crash: records written before the daemon
// counted bring-up failures hold only crashes, and the row must not invent a
// distinction the file does not carry.
//
// A slow bring-up (an apiserver health wait that ran out on an overloaded host)
// is a bring-up that never came up too.
func neverCameUp(last executor.Crash) bool {
	return last.Origin == executor.CrashOriginBringUp || last.Origin == executor.CrashOriginBringUpSlow
}

// applyCrashLoop folds the verdict into the server row. A parked daemon is a
// FAIL whatever launchd says (it is running, and serving nothing); restarting
// is a WARN on a running row; unreadable is a wide-view note only, never a
// severity, because "we could not look" is not a finding. Refused is one: a
// file the daemon never writes stands where its record belongs, so a row that
// was OK becomes an unknown-state WARN, and a row that already reports a problem
// keeps it.
func applyCrashLoop(row *Row, v CrashLoopVerdict) {
	if v.LeaderLost != "" {
		row.Wide["leader-lost"] = v.LeaderLost
	}
	switch v.Posture {
	case PostureParked:
		row.State, row.Severity = StateCrashLoop, SeverityFail
		row.Detail, row.Remedy = v.Detail, v.Remedy
		row.Wide["crash-loop"] = "tripped"
	case PostureRestarting:
		if row.Severity == SeverityOK {
			row.State, row.Severity = StateCrashLoop, SeverityWarn
		}
		row.Detail = v.Detail
		if row.Remedy == "" {
			row.Remedy = v.Remedy
		}
		row.Wide["crash-loop"] = "restarting"
		if v.Phase != "" {
			row.Wide["crash-loop-phase"] = v.Phase
		}
		if v.Phase == PhaseBackingOff && !v.Until.IsZero() {
			row.Wide["crash-loop-next-attempt"] = v.Until.UTC().Format(time.RFC3339)
		}
	case PostureRefused:
		if row.Severity == SeverityOK {
			row.State, row.Severity = StateUnknown, SeverityWarn
			row.Detail, row.Remedy = crashRecordRefusedDetail, crashRecordRefusedRemedy
		}
		row.Wide["crash-loop"] = v.Detail
	case PostureUnreadable:
		row.Wide["crash-loop"] = v.Detail
	}
}
