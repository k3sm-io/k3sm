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
	"context"
	"io/fs"
	"regexp"
	"strings"
	"time"

	corev1 "k8s.io/api/core/v1"

	netv1alpha1 "k3sm.io/apis/net/v1alpha1"
	runtimev1 "k3sm.io/apis/runtime/v1"
	"k3sm.io/k3sm/pkg/dataroot"
	"k3sm.io/k3sm/pkg/datavol"
	"k3sm.io/k3sm/pkg/executor"
	"k3sm.io/k3sm/pkg/install"
	"k3sm.io/k3sm/pkg/version"
)

// Launchd reads the two LaunchDaemons' state. Print returns `launchctl print
// system/<label>` output and its exit error; PrintDisabled returns `launchctl
// print-disabled system`, which is a separate command because a disabled job
// and an idle one are indistinguishable in print output alone.
type Launchd interface {
	Print(label string) ([]byte, error)
	PrintDisabled() ([]byte, error)
}

// FS is the read-only filesystem surface the rows need: existence and mode
// (Stat), the tail of a log file (ReadTail), and the target of the
// /usr/local/bin launcher symlink (Readlink).
type FS interface {
	Stat(path string) (fs.FileInfo, error)
	ReadTail(path string, n int) ([]string, error)
	Readlink(path string) (string, error)
	// ReadFile reads a whole small file (the daemons' published summaries,
	// markers and records the rows parse, and the server plist). It exists as its
	// own method so a fake can refuse it the way a 0700 work dir refuses a
	// plain-user status run. The crash-loop record is NOT read through it: see
	// Collector.ReadCrashRecord.
	ReadFile(path string) ([]byte, error)
}

// Kube is the apiserver read surface. It is five methods rather than the usual
// one-to-three because it is ONE external system's read surface, not three
// concerns: a fake that answers RawGet must also answer Server(), or the row it
// produces cannot name what it talked to. Server and TLSPosture are pure
// accessors on the resolved client config, not calls.
type Kube interface {
	RawGet(ctx context.Context, path string) ([]byte, error)
	Nodes(ctx context.Context) ([]corev1.Node, error)
	Pods(ctx context.Context) ([]corev1.Pod, error)
	Server() string
	TLSPosture() string
}

// Liveness is the tri-state answer to "is this pid there?".
//
// It mirrors dev.Liveness deliberately rather than importing it, so the report
// does not depend on the dev-cluster package's API for a three-value enum.
// (pkg/status does import pkg/install, so this is about coupling, not import
// cost.) cmd/k3sm converts at the adapter.
//
// The three values exist because kill(pid, 0) has three answers, not two: ESRCH
// (gone), success (there, and signalable), and EPERM (there, owned by someone
// else). An unprivileged status probe of a root daemon gets EPERM, and calling
// that "dead" would report a healthy daemon as gone.
type Liveness int

const (
	// LivenessDead means the pid is not in the process table.
	LivenessDead Liveness = iota
	// LivenessRunning means the pid exists and this uid can signal it.
	LivenessRunning
	// LivenessUnknown means the pid exists but is not probeable from this uid.
	LivenessUnknown
)

// Exists reports whether a process is there at all — true for both Running and
// Unknown, because an unprobeable pid belongs to a process that demonstrably
// exists.
func (l Liveness) Exists() bool { return l != LivenessDead }

// Procs is the process-table surface: whether a recorded pid is alive, and how
// many vm hosts the control plane has spawned.
type Procs interface {
	Liveness(pid int) Liveness
	VMHosts(serverPID int) (int, error)
}

// Runtimed is the native runtime daemon's health surface. The control socket is
// owner-only, so this seam is wired ONLY for root and the service user; every
// other caller gets a nil Runtimed and an honest "needs sudo" row rather than a
// connection error dressed up as a fault.
type Runtimed interface {
	Info(ctx context.Context) (*runtimev1.GetRuntimeInfoResponse, error)
}

// RuntimeReachableUnknownUID is the ServiceUID a caller passes when the service
// user could not be looked up. It can never equal a real euid, so an unresolved
// service user fails CLOSED: the socket is not dialled.
const RuntimeReachableUnknownUID = -1

// RuntimedReachable reports whether a process running as euid may open the
// runtimed control socket, which is mode 0600 inside a 0700 directory owned by
// the service user.
//
// It is the ONE home of that decision: cmd/k3sm consults it to decide whether to
// build a Runtimed seam at all, and Collector consults it again before using
// one. Dialling anyway and reporting the connection error would be worse than
// useless — it would print "permission denied" as if the runtime were broken,
// when the only thing that happened is that a status command was run without
// sudo, which is the ordinary case.
func RuntimedReachable(euid, serviceUID int) bool {
	return euid == 0 || (serviceUID >= 0 && euid == serviceUID)
}

// Paths are the installed locations the rows check. They are passed in rather
// than read from pkg/install here so a test can describe an install anywhere.
type Paths struct {
	Binary          string
	Link            string
	LaunchDaemonDir string
	NetdLabel       string
	ServerLabel     string
	// AgentLabel is the joining worker's LaunchDaemon label, and AgentLog its
	// log file. They are reported only on a Mac whose installed role is the
	// agent — the same condition under which `k3sm install` writes that plist
	// at all — so a control plane never gets a row about a daemon it was never
	// meant to have.
	AgentLabel string
	AgentLog   string
	// AgentCredentialDir is the directory the joined worker's node credential
	// lives in (the agent work dir under the data root). It is where the report
	// answers the question a pid cannot: has this Mac actually joined.
	AgentCredentialDir string
	// DatavolLabel and DatavolLog are the data-volume mount oneshot's launchd
	// label and log file. They are reported only on a Mac that has a data
	// volume, which is the same condition under which `k3sm install` puts the
	// daemon on disk at all.
	DatavolLabel string
	DatavolLog   string
	// DatavolRecord is the data-volume record the data-root row reads its
	// declaration from. Empty means dataroot.DefaultRecordPath, the one
	// production record; `k3sm status --datavol-record` sets it so a scratch
	// volume can be reported on without touching the real one.
	DatavolRecord string
	// ServerArgsRecord is the server arguments record, which carries the path of
	// the admin kubeconfig install wrote. Empty means
	// dataroot.DefaultServerArgsRecordPath.
	ServerArgsRecord string
	DataRoot         string
	WorkDir          string
	NetdSocket       string
	NetdLog          string
	ServerLog        string
	// ShadowManifest is the shadow binary set's manifest (pkg/shadow), read by
	// the shadow-shells row.
	ShadowManifest string
}

// tokenFlags are the argv flags whose VALUE is a credential. A log line that
// echoes one is redacted flag-and-all.
var tokenFlags = regexp.MustCompile(`(--(?:token|agent-token|server-token|server-ca-hash|node-password))[= ]\S+`)

// bearerTokens is an HTTP bearer credential, in an Authorization header or
// alone ("bearer <token>").
var bearerTokens = regexp.MustCompile(`(?i)\b(bearer)\s+\S+`)

// pemBlocks is a PEM block (a key or a certificate), whole, or cut off by the
// end of the line it was quoted from.
var pemBlocks = regexp.MustCompile(`-----BEGIN [A-Z0-9 ]+-----(?s:.*?-----END [A-Z0-9 ]+-----|.*$)`)

// kubeconfigSecrets are the kubeconfig keys whose value is a credential.
var kubeconfigSecrets = regexp.MustCompile(`\b((?:client-key-data|client-certificate-data|token)\s*:)\s*\S+`)

// tokenLiterals are the credential SHAPES k3sm mints: the join token
// (`k3sm-<opaque>`) and the CA-pinned bootstrap token (`K10<sha256>::…`). They
// are matched on shape, not on where they were found, because a secret that
// reaches a log line has already escaped the argv it came from.
var tokenLiterals = regexp.MustCompile(`(?:k3sm-[A-Za-z0-9._~+/=-]{12,}|K10[0-9a-fA-F]{16,}(?:::\S+)?)`)

// urlCredentials matches the userinfo half of a URL that carries a password:
// scheme://user:secret@host. An operator argument or a component's own error
// can carry one, and a server echoes its argv into its own log and onto the
// server-args row.
//
// Only the PASSWORD is replaced. The user name and the host stay, because a line
// that no longer says which endpoint was configured has lost the thing the
// operator was reading it for. The pattern mirrors pkg/install's
// redactServerArgs, which masks the same shape on the install side.
var urlCredentials = regexp.MustCompile(`([a-zA-Z][a-zA-Z0-9+.\-]*://[^\s:/@]+):[^\s@/]*@`)

// redacted is what replaces a matched secret. It is a fixed word, never a
// prefix-preserving mask: showing the first characters of a token is showing
// part of a token.
const redacted = "<redacted>"

// Redact removes credential material from text destined for a report field.
//
// It is applied to every log line the report carries. The report never carries
// raw launchctl output at all — that is a structural exclusion, not a redaction
// — but a crash-looping server's own log can echo the flags it was started
// with, and that log tail IS quoted into the row.
func Redact(s string) string {
	s = pemBlocks.ReplaceAllString(s, redacted)
	s = tokenFlags.ReplaceAllString(s, "$1 "+redacted)
	s = bearerTokens.ReplaceAllString(s, "$1 "+redacted)
	s = kubeconfigSecrets.ReplaceAllString(s, "$1 "+redacted)
	s = urlCredentials.ReplaceAllString(s, "$1:***@")
	return tokenLiterals.ReplaceAllString(s, redacted)
}

// stripTimestamp removes a leading log timestamp token so the quoted line reads
// as the message rather than as a clock. Both shapes k3sm's daemons emit are
// handled: slog's `time=<rfc3339>` and a bare leading ISO timestamp.
func stripTimestamp(line string) string {
	line = strings.TrimSpace(line)
	if rest, ok := strings.CutPrefix(line, "time="); ok {
		if i := strings.IndexByte(rest, ' '); i >= 0 {
			return strings.TrimSpace(rest[i+1:])
		}
		return ""
	}
	if i := strings.IndexByte(line, ' '); i > 0 && isoTimestamp.MatchString(line[:i]) {
		return strings.TrimSpace(line[i+1:])
	}
	return line
}

// isoTimestamp matches a bare leading ISO-8601 timestamp token.
var isoTimestamp = regexp.MustCompile(`^\d{4}-\d{2}-\d{2}[T ]?\d{2}:\d{2}:\d{2}\S*$`)

// Collector holds the seams and the facts one report is built from. A nil Kube
// means no kubeconfig was resolvable (KubeErr says why); a nil Runtimed means
// this user may not open the runtime socket. Both are ordinary, reportable
// postures, not errors.
type Collector struct {
	Launchd    Launchd
	FS         FS
	Kube       Kube
	KubeErr    error
	KubeSource string
	Procs      Procs
	Runtimed   Runtimed
	DataRoot   dataroot.FS
	// Volumes is the diskutil read surface, and it is OPTIONAL: a nil Volumes
	// simply means one figure goes unreported.
	//
	// It exists for exactly one question -- how much a data volume that carries
	// NO quota is using. statfs(2) cannot answer it: on a quota-less APFS
	// volume the kernel reports the whole CONTAINER's block counts, so the
	// "used" it yields is the entire disk's usage and not the volume's (on a
	// test machine, 790G against a 34.8G volume). diskutil's container listing is the
	// only source of the volume's own figure, and it needs no privilege to read.
	// A volume WITH a quota is exempt: statfs reports the quota there, which is
	// the bound the reclaim ladder reads, so it stays the source.
	Volumes datavol.Volumes
	// ServerArgs parses the operator-supplied `k3sm server` arguments out of an
	// installed server plist's bytes, and it is OPTIONAL: a nil ServerArgs
	// simply leaves that row out of the report.
	//
	// It is a seam rather than a direct call to install.OperatorServerArgs
	// (which pkg/status could import; it already imports pkg/install) so that a
	// test can drive the row with a stub parse and a caller can leave the row
	// out. cmd/k3sm wires install.OperatorServerArgs here, so there is still
	// exactly one reader of that plist's argv.
	ServerArgs func(plist []byte) ([]string, error)
	// BoundedServicePorts returns the ports that a server started with args, as
	// ServerArgs returns them, keeps the Services of a bounded namespace off.
	// OPTIONAL: nil in a build without that control, which does not read it.
	BoundedServicePorts func(args []string) ([]int, error)
	// NodeResolverPresent reports whether netd's node resolver entry is in the
	// host's dynamic store. OPTIONAL: nil leaves the node-resolver row out. A
	// seam because the read is a SystemConfiguration call (cgo) that pkg/status
	// does not make itself, which also keeps the row testable without the host.
	NodeResolverPresent func() (bool, error)
	// DNS sends the dns row's query to the node resolver (NetDNS in
	// production). OPTIONAL: nil leaves the dns row out.
	DNS DNSQuerier
	// NodeArgs returns the operator arguments the installed node daemon of
	// role runs with (install.InstalledNodeArgs in production), which the dns
	// row reads --dns-vip from. OPTIONAL: nil, or an error, takes the
	// daemon's default VIP.
	NodeArgs func(role install.Role) ([]string, error)
	// CDHash reads a binary's code directory hash, for the shadow-shells row's
	// drift check. OPTIONAL: nil leaves the row out.
	CDHash func(path string) (string, error)
	// EtcdMetrics GETs the etcd member's loopback metrics URL, for the etcd row's
	// WAL fsync p99. OPTIONAL: nil is a plain HTTP GET with a short timeout, and an
	// error only leaves the p99 unknown.
	EtcdMetrics func(ctx context.Context, url string) ([]byte, error)
	// Interconnect reads the cluster's Interconnect (ReadInterconnect over
	// Kube in production): nil with no error means the cluster has none.
	// OPTIONAL: nil leaves the interconnect row and block out.
	Interconnect func(ctx context.Context) (*netv1alpha1.Interconnect, error)
	// StopMarker reads the stop marker `k3sm stop` leaves (install.ReadStopMarker
	// in production). OPTIONAL: nil, an absent marker or an unreadable one
	// leaves the report's stoppedBy field out.
	StopMarker func() (install.StopMarker, bool, error)
	// Network reads the LAN access record (install.ReadNetworkRecord in
	// production; an absent record reads as on). OPTIONAL: nil leaves the
	// report's network field out; a failed read reports off, the way the node
	// daemon serves it, marked network.recordState "unreadable".
	Network func() (install.NetworkRecord, bool, error)
	// NetworkApplied reads the node daemon's applied report for role
	// (install.NetworkAppliedPath). OPTIONAL: nil leaves network.applied out;
	// a permission error sets network.appliedReadable false. The daemons
	// probe never calls it.
	NetworkApplied func(role install.Role) ([]byte, error)
	// Budget reads the node daemon's budget record (BudgetPath in the status
	// directory in production). OPTIONAL: nil, an error or an unusable record
	// leaves the report's budget block out. The daemons probe never calls it.
	Budget func() ([]byte, error)
	// AgentJoinServer returns the control-plane host the installed agent
	// joins: ONLY the --server value of the agent LaunchDaemon's argv
	// (install.AgentJoinServer in production). OPTIONAL: nil, or an error,
	// leaves the report's joinTarget field out. It is consulted on an agent
	// only.
	AgentJoinServer func() (string, error)
	// Services compares the server's Service proxy record with the API's
	// Services and EndpointSlices (svcstatus.Comparer in production).
	// OPTIONAL: nil leaves the services row out. It is consulted on a server
	// only, and only once the record has been read.
	Services ServicesComparer
	// RegistryProbe GETs the ingest registry's loopback /v2/ endpoint, for the
	// ingest-registry row. OPTIONAL: nil is a plain HTTP GET bounded at about a
	// second.
	RegistryProbe RegistryProbe
	// ServingChain reads the certificate chain the apiserver presents in its
	// TLS handshake, with the CA the reader's kubeconfig pins. OPTIONAL: nil
	// leaves the serving-cert row unknown for an account that cannot read the
	// certificate file. It is consulted on a server only, and only then.
	ServingChain func(ctx context.Context) (PresentedChain, error)
	// UserKube builds an apiserver client from the invoking account's own
	// kubeconfig, and names the file and context it used. It is consulted on an
	// agent whose node credential this account cannot read, the ordinary
	// posture of an unprivileged run there: the apiserver, node and workloads
	// rows then read the cluster the way kubectl would, and the kubeconfig row
	// names that context. Which context is UserKubeContext's decision.
	// OPTIONAL: nil leaves those rows to the node credential.
	UserKube func() (Kube, string, error)
	// ReviewSelf asks the apiserver behind kube who its credential
	// authenticates as: one SelfSubjectReview (authentication.k8s.io/v1),
	// which every authenticated identity may create. It returns the user name
	// the apiserver resolved. The kubeconfig row calls it with the client the
	// report reads the cluster with, so a credential the apiserver refuses
	// (an Unauthorized status error) is told apart from one that was merely
	// found. OPTIONAL: nil leaves the row to report only that a client exists.
	ReviewSelf func(ctx context.Context, kube Kube) (string, error)
	// ServerAnchor proves, on a server, that the apiserver URL the report's
	// client dials is this Mac's own control plane (NodeAnchor in
	// production: the published endpoints record when this node has one, else
	// ServerAnchor). The datastore and serving-cert rows of an account that
	// cannot read the work dir vouch for what that endpoint answers only when
	// it passes. OPTIONAL: nil anchors nothing, and those rows stay unknown.
	ServerAnchor Anchor
	// DeveloperMode reads the developer-mode marker and the directories above
	// it (install.ReadDeveloperModeFacts in production), once per row. Nil
	// leaves the developer-mode row out.
	DeveloperMode func() install.DeveloperModeFacts
	// SigningTeamID reads the Team ID of a binary's signature
	// (install.CodesignTeamID in production), for the developer-mode row's
	// wide signing key. OPTIONAL: nil leaves that key out.
	SigningTeamID func(ctx context.Context, path string) (string, error)
	Paths         Paths
	EUID          int
	ServiceUID    int
	Now           func() time.Time
	// ReadCrashRecord reads the daemon's crash-loop record (cmd/k3sm wires
	// executor.ReadCrashRecord, the bounded no-follow reader). OPTIONAL: nil
	// skips the read and leaves the server row to launchd's verdict, so a
	// collector built on a fake FS never reads the host's real record.
	ReadCrashRecord func(path string) (executor.CrashRecord, error)
	Version         version.Info
	Host            string
	// Hostname is this Mac's host name, used to pick THIS node out of a
	// multi-node cluster's node list. Empty leaves the node row to its fallback.
	Hostname string

	// kubeFromUser records that Kube came from UserKube, which the kubeconfig
	// row reports. Collect sets it; a caller never does.
	kubeFromUser bool
}
