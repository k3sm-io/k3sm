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
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/signal"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"text/tabwriter"
	"time"

	"k3sm.io/k3sm/pkg/executor"
	"k3sm.io/k3sm/pkg/install"
	"k3sm.io/k3sm/pkg/keystore"
	keydeliver "k3sm.io/k3sm/pkg/keystore/deliver"
	"k3sm.io/k3sm/pkg/status"
)

// keysUsage is `k3sm keys --help`.
const keysUsage = `Usage:
  sudo k3sm keys put system/<name> [--kind opaque|ed25519] [--in FILE|-]
        create the entry at version 1; the value is read from FILE, or from
        stdin with "-" (the default), never from an argument
  sudo k3sm keys list [-o table|json]
        (alias: ls) one line per entry: name, kind, current version, created (UTC),
        fingerprint and status (ok, or corrupt with the reason); exits 1 if
        any entry is corrupt
  sudo k3sm keys show system/<name> [--version N] [--reveal [--yes]]
        print an entry's metadata; with --reveal, print only the stored
        value, byte for byte, with no newline added (to a terminal, only
        with --yes)
  sudo k3sm keys rotate system/<name> [--in FILE|- | --from-version N]
        store a new version and make it current: a value read as put reads
        it, or with --from-version a copy of version N's bytes, made inside
        k3sm so the value is never printed
  sudo k3sm keys rm system/<name> --yes
        delete the entry and every version; irreversible
  sudo k3sm keys adopt system/<name> [--yes]
        show the sealed version a crashed rotation left above the current
        one, beside the current one, and make it current: with --yes, or
        once confirmed at a terminal. For oauth it may hold the only valid
        refresh token: adopt it, never delete it
  sudo k3sm keys rewrap --key-out FILE | --key-in FILE
        re-seal every entry under a new master key. --key-out writes the new
        key k3sm mints to FILE (a new file, mode 0600, in a directory only
        root can write, never a synced or Time Machine path) before anything
        changes; keep it until rewrap reports success, then delete it. A
        rewrap that fails before sealing anything under the key deletes it.
        --key-in FILE only finishes an interrupted rewrap, with the key its
        --key-out saved: the recorded master.next.sha256, or a key some
        record already opens under; any other key is refused
  sudo k3sm keys floor merge [--keep system/<name>]... [--accept-drops] [--dry-run] [--undo]
        after a restore, before k3sm start: merge every deleted generation
        the floor you moved aside to keystore-floor.json.pre-restore in the
        data root records (the only file it reads) into the restored floor, so system-store keys revoked since the
        backup stay refused (user-scope deletions are not carried over yet). A restored entry deleted since the backup is deleted again
        (buried live); --keep, repeatable, keeps that entry's restored
        version live instead, for an entry you are restoring on purpose.
        Until it runs, put, rotate, adopt and rewrap refuse; once written, the
        file is renamed to keystore-floor.json.merged-<unix>. A merge that
        would drop a deletion since the backup to fit the floor refuses;
        --accept-drops writes it anyway, dropping the oldest deletions,
        printing each one, and exits 4. --dry-run prints the report the
        merge would make and writes and renames nothing. --undo is the
        reverse merge that undoes a restore, run after the floor moves
        docs/user/keys.md describes: it reads the record the restore's
        merge left (refusing when there is none) and reports apart the
        versions that restore retired, which --keep brings back, and the
        entries deleted since, which stay deleted (--keep of one refuses)
  sudo k3sm keys floor --rebuild
        rebuild the user-scope floor log after a restore, or when it is
        damaged or past its bounds: carry the old floor's tombstones and
        sequences forward (read with no size bound), add each user scope's
        entries, and flag the new log append-only. It refuses, changing
        nothing, when any user scope does not open. It exits 4 when it
        dropped anything, listing the counts by class
  sudo k3sm keys deliver system/<name> --namespace NS [--secret S] [--data-key K]
        declare that the server delivers the entry's current version as an
        Opaque Secret S (default: <name>) in NS, under data key K
        (default: value); the entry must exist. While secrets encryption is
        off the server refuses delivery unless it was started with
        --allow-plaintext-secrets-delivery
  sudo k3sm keys undeliver system/<name> --namespace NS [--secret S]
        withdraw the entry's delivery into NS (only into Secret S, with
        --secret). The Secret stays; delete it with kubectl, and rotate the
        entry to revoke
  sudo k3sm keys rm-scope user/<uid> --yes
        remove a user scope and every entry in it; irreversible. It refuses
        while the scope's delivery record names a delivery. Run floor
        --rebuild after it to free the scope's floor keys
  sudo k3sm keys audit --rotate [--discard-oldest]
        move the audit log aside to keystore-audit.log.1, shifting the
        older archives up to .4, and flag a new, empty log append-only. It
        refuses, changing nothing, while keystore-audit.log.4 exists: copy
        the archives off the Mac first, then pass --discard-oldest

Names are scope-qualified: system/<name>, where <name> is 1 to 253 bytes of
dot-separated labels of lowercase letters, digits and '-'. Entry names take the
system scope only; a user scope can only be removed (rm-scope) or rebuilt (floor --rebuild).

A value never comes from the command line, where every local user could read
it with ps. Pipe it in, or keep it in a file only root can read:

  sudo k3sm keys put system/api-token --in /path/to/token
  issue-token-command | sudo k3sm keys put system/api-token --in -

Every verb runs as root. Values are capped at 64 KiB.

Flags:
  --work-dir <dir>  the server work dir (default ` + executor.DefaultWorkDir + `); the
                    data root is its parent

Exit codes: 0 done; 1 refused or failed; 2 usage; 3 rewrap completed an
earlier interrupted rewrap instead (run it again with a new key);
4 the change was made (put, rotate, rm, adopt or floor merge is done), but:
a step after it failed (put, rotate or adopt: the new version is current,
and the next keys verb finishes what was left); or the floor dropped a
recorded deletion to stay within its limits, so a copy of that deleted
entry put back is accepted; or floor merge kept an entry with --keep, left one unverified,
moved a target aside, or carried over user-scope entries without a floor
check (read its report); or floor --rebuild dropped lines or keys of the
old floor (it lists the counts by class: unparseable, over-long, forged
live keys, removed-scope keys); 5 floor merge written, input not renamed:
rerun to clear the guard (it wins over 4, and the report lists any drops).
floor merge --dry-run exits as the merge itself would.
`

// Exit codes of `k3sm keys`.
const (
	keysOK       = 0
	keysRefused  = 1
	keysBadUsage = 2
	// keysResumed is rewrap's ErrRewrapResumed: it finished an earlier
	// rewrap under a key the operator did not supply, so it must run again.
	keysResumed = 3
	// keysCommitted is a change that was made, but not cleanly: a write's
	// committed error, keystore.Committed (put, rotate or adopt made its change, and a
	// step after the commit point failed); a change whose floor write
	// dropped a recorded deletion to stay within the floor's limits: a
	// committed keystore.ErrTombstoneEvicted from put, rotate, adopt or rm
	// (its tree left behind, or nothing found after a raise that pruned,
	// included), or a floor merge that reports a drop; and a floor merge
	// (or its dry run) that keeps an entry with --keep or leaves one
	// unverified; and a floor --rebuild that dropped lines or keys of the
	// old floor. list and show warn of their floor raise's eviction on
	// stderr and exit 0.
	keysCommitted = 4
	// keysNotRenamed is a floor merge that was written but whose input,
	// keystore-floor.json.pre-restore, was not renamed: the guard stays,
	// and a rerun clears it. It wins over keysCommitted; the report still
	// lists every burial dropped.
	keysNotRenamed = 5
)

// The keystore's two directories in the server work dir. pkg/keystore's
// Config documents them as <work dir>/keystore and
// <work dir>/cred/keystore-master; the cred dir comes from executor.CredDir,
// the same helper the secrets-encryption pair uses.
const (
	keystoreSubdir       = "keystore"
	keystoreMasterSubdir = "keystore-master"
)

// keysMasterSize is the master key's length, which Rewrap requires.
const keysMasterSize = 32

// keysStore is the slice of keystore.FileStore the keys verbs use: the Store
// contract, the floor raise the read verbs make at their start, and the two
// checks rewrap --key-in makes against an interrupted rewrap.
type keysStore interface {
	keystore.Store
	RaiseFloor(ctx context.Context) error
	InterruptedRewrap(ctx context.Context) (fingerprint [sha256.Size]byte, ok bool, err error)
	RecordsSealedUnder(ctx context.Context, key []byte) (bool, error)
	UserScopesExist(ctx context.Context) (bool, error)
	// AuditRoot appends the verb's one audit line, via root, once the
	// audit log exists.
	AuditRoot(ctx context.Context, op, name, result string) error
	// RebuildFloor and RemoveScope are the root maintenance verbs floor
	// --rebuild and rm-scope.
	RebuildFloor(ctx context.Context, attrs keystore.FileAttrWriter) (keystore.RebuildReport, error)
	RemoveScope(ctx context.Context, uid uint32) (keystore.RemoveScopeResult, error)
	// RotateAudit is the root maintenance verb audit --rotate.
	RotateAudit(ctx context.Context, attrs keystore.FileAttrWriter, discardOldest bool) (keystore.RotateReport, error)
	Orphan(ctx context.Context, name string) (keystore.OrphanInfo, error)
	Adopt(ctx context.Context, name string, orphan keystore.Version) (keystore.Version, error)
	MergeFloor(ctx context.Context, opts keystore.MergeOptions) (keystore.MergeReport, error)
	MergePending() error
}

// keysAudit is what a root verb's audit line is made from: the store
// the verb opened, which a verb refused before it opens none leaves nil,
// and the entry name it parsed. runKeysWith writes the line once the verb
// returns.
type keysAudit struct {
	store keysStore
	name  string
	// roots are the verb's scrubbed roots (keysVerb.roots), which the
	// warning of a line not written is scrubbed of.
	roots []string
	// op, when set, is the line's op in place of the one runKeysWith
	// derives from the verb: the floor verb's two forms set theirs.
	op string
}

// keysEnv is what the keys verbs touch, so a test can fake it.
type keysEnv struct {
	euid func() int
	// serviceIDs resolves the service user the store's files belong to.
	serviceIDs func() (uid, gid uint32, err error)
	open       func(cfg keystore.Config) keysStore
	stdin      io.Reader
	stdinTTY   func() bool
	stdoutTTY  func() bool
	// rand is where rewrap draws a new master key.
	rand io.Reader
	// keyOutStep, when set, is called after each step of writing the
	// --key-out file ("chmod", "write", "sync"); a non-nil return fails the
	// write there, as the failing call would. Production leaves it nil.
	keyOutStep func(step string) error
	// deliveryCheck judges the opened delivery declaration; deliveryChown
	// hands a new one to root:wheel. A non-root test replaces both.
	deliveryCheck keydeliver.FileCheck
	deliveryChown func(f *os.File) error
	// deliveryLockBusy is the wait between attempts at the declaration's
	// lock while another writer holds it; nil is keydeliver.DefaultLockBusy.
	// deliveryRead, when set, is called after the declaration is read and
	// before it is written back, where a test parks a writer. Production
	// leaves both nil.
	deliveryLockBusy func() <-chan time.Time
	deliveryRead     func()
	// encryptionOn reports whether the server would start the work dir's
	// apiserver with secrets encryption.
	encryptionOn func(workDir string) bool
	stdout       io.Writer
	stderr       io.Writer
	// audit collects the running verb's audit line; runKeysWith sets it.
	audit *keysAudit
	// attrs is the file-attribute writer the maintenance verbs act
	// through; nil is fileAttrSeam.
	attrs keystore.FileAttrWriter
}

func defaultKeysEnv(stdout, stderr io.Writer) keysEnv {
	return keysEnv{
		euid:       func() int { return euidSeam() },
		serviceIDs: lookupServiceIDs,
		open:       func(cfg keystore.Config) keysStore { return keystore.New(cfg) },
		stdin:      os.Stdin,
		stdinTTY:   func() bool { return status.IsTerminal(os.Stdin) },
		stdoutTTY:  func() bool { return status.IsTerminal(os.Stdout) },
		rand:       rand.Reader,
		// The declaration is read with the manifest directory's check.
		deliveryCheck: keydeliver.RootCheck,
		deliveryChown: keydeliver.ChownRoot,
		encryptionOn:  encryptionOnAt,
		stdout:        stdout,
		stderr:        stderr,
	}
}

// lookupServiceIDs resolves the installed service user's uid and gid.
func lookupServiceIDs() (uid, gid uint32, err error) {
	u, err := uidResolverSeam(install.DefaultServiceUser)
	if err != nil {
		return 0, 0, fmt.Errorf("look up the service user %s (is k3sm installed?): %w", install.DefaultServiceUser, err)
	}
	id, err := strconv.ParseUint(u.Uid, 10, 32)
	if err != nil {
		return 0, 0, fmt.Errorf("uid of %s: %w", install.DefaultServiceUser, err)
	}
	g, err := strconv.ParseUint(u.Gid, 10, 32)
	if err != nil {
		return 0, 0, fmt.Errorf("gid of %s: %w", install.DefaultServiceUser, err)
	}
	return uint32(id), uint32(g), nil
}

func runKeys(args []string, stdout, stderr io.Writer) int {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	return runKeysWith(ctx, args, defaultKeysEnv(stdout, stderr))
}

// keysVerb is one parsed verb: its flag set, its positional arguments, and
// the work dir every verb takes.
type keysVerb struct {
	name    string
	fs      *flag.FlagSet
	workDir *string
	env     keysEnv
	// badFlag is the defined flag whose value the last parse refused.
	badFlag string
	// roots are the work dir, MasterDir and DataRoot store derived from
	// --work-dir, in scrubPaths' order; failf scrubs them from every message.
	roots []string
}

// keysFlagValue wraps a defined flag's value so parse learns which flag
// refused its value, without reading the flag package's message, which
// quotes the value.
type keysFlagValue struct {
	flag.Value
	name string
	bad  *string
}

func (f keysFlagValue) Set(s string) error {
	err := f.Value.Set(s)
	if err != nil {
		*f.bad = f.name
	}
	return err
}

// IsBoolFlag keeps a wrapped bool flag usable without a value.
func (f keysFlagValue) IsBoolFlag() bool {
	b, ok := f.Value.(interface{ IsBoolFlag() bool })
	return ok && b.IsBoolFlag()
}

func newKeysVerb(name string, env keysEnv) *keysVerb {
	fs := flag.NewFlagSet("keys "+name, flag.ContinueOnError)
	// The flag package's own messages quote the argument it refused, which
	// may be a value typed in the wrong place: parse prints its own.
	fs.SetOutput(io.Discard)
	fs.Usage = func() {}
	return &keysVerb{
		name:    name,
		fs:      fs,
		workDir: fs.String("work-dir", executor.DefaultWorkDir, "the server work dir; the data root is its parent"),
		env:     env,
	}
}

// parse parses args with flags before, between or after the positional
// arguments (`show system/x --reveal`), and returns the positionals. A
// refusal is printed here, as a fixed line that names a defined flag at most
// and never echoes an argument.
func (v *keysVerb) parse(args []string) ([]string, error) {
	v.fs.VisitAll(func(f *flag.Flag) {
		if _, ok := f.Value.(keysFlagValue); !ok {
			f.Value = keysFlagValue{Value: f.Value, name: f.Name, bad: &v.badFlag}
		}
	})
	var pos []string
	for {
		if err := v.fs.Parse(args); err != nil {
			v.flagError(err)
			return nil, err
		}
		args = v.fs.Args()
		if len(args) == 0 {
			return pos, nil
		}
		pos = append(pos, args[0])
		args = args[1:]
	}
}

// flagError prints a parse refusal: the usage for -h, else a fixed line.
func (v *keysVerb) flagError(err error) {
	switch {
	case errors.Is(err, flag.ErrHelp):
		fmt.Fprint(v.env.stderr, keysUsage)
	case v.badFlag != "":
		v.failf(keysBadUsage, "the value of --%s is not valid (it is not echoed); see k3sm keys --help", v.badFlag)
	default:
		v.failf(keysBadUsage, "a flag is not defined for this verb or is missing its value (it is not echoed); see k3sm keys --help")
	}
}

// failf prints a refusal. It is the one choke point for store errors: the
// message is scrubbed of the store's roots (scrubPaths) before it is printed.
func (v *keysVerb) failf(code int, format string, a ...any) int {
	fmt.Fprintf(v.env.stderr, "k3sm keys %s: %s\n", v.name, scrubPaths(fmt.Errorf(format, a...), v.roots...))
	return code
}

// evictedCode prints err and returns its exit code: keysCommitted for a
// change made whose floor write evicted tombstones (keystore.Committed and
// keystore.ErrTombstoneEvicted), which the verb then reports as done, and
// keysRefused for anything else.
func (v *keysVerb) evictedCode(err error) int {
	if keystore.Committed(err) && errors.Is(err, keystore.ErrTombstoneEvicted) {
		return v.failf(keysCommitted, "%v", err)
	}
	return v.failf(keysRefused, "%v", err)
}

// raiseForRead runs the floor raise list and show make first. Its write is
// not the change the operator asked for, so an eviction it made
// (keystore.ErrTombstoneEvicted) is a warning on stderr and keysOK; any
// other failure refuses the verb.
func (v *keysVerb) raiseForRead(ctx context.Context, s keysStore) int {
	err := s.RaiseFloor(ctx)
	switch {
	case err == nil:
		return keysOK
	case errors.Is(err, keystore.ErrTombstoneEvicted):
		fmt.Fprintf(v.env.stderr, "k3sm keys %s: warning: %s\n", v.name, scrubPaths(err, v.roots...))
		return keysOK
	}
	return v.failf(keysRefused, "%v", err)
}

// warnMergePending prints a warning on stderr while a restore is unfinished
// (s.MergePending): the read verbs still read the restored entries, which
// the merge may yet delete again.
func (v *keysVerb) warnMergePending(s keysStore) {
	if err := s.MergePending(); err != nil {
		fmt.Fprintf(v.env.stderr, "k3sm keys %s: warning: a restore is unfinished: these are the restored entries before sudo k3sm keys floor merge has run, which may delete some of them again (%s)\n", v.name, scrubPaths(err, v.roots...))
	}
}

// requireRoot refuses unless the verb runs as root: the master and entries
// belong to the service user, and the floor beside them to root.
func (v *keysVerb) requireRoot() int {
	if v.env.euid() == 0 {
		return keysOK
	}
	return v.failf(keysRefused, "run as root (sudo k3sm keys %s ...): the keystore belongs to the service user and its floor to root", v.name)
}

// store opens the store the install layout places under the work dir.
func (v *keysVerb) store() (keysStore, error) {
	work := filepath.Clean(*v.workDir)
	if !filepath.IsAbs(work) {
		return nil, errors.New("--work-dir is not an absolute path (the value given is not echoed)")
	}
	cfg := keystoreLayout(work)
	v.roots = []string{work, cfg.MasterDir, cfg.DataRoot}
	uid, gid, err := v.env.serviceIDs()
	if err != nil {
		return nil, err
	}
	cfg.UID, cfg.GID = uid, gid
	s := v.env.open(cfg)
	if v.env.audit != nil {
		v.env.audit.store, v.env.audit.roots = s, v.roots
	}
	return s, nil
}

// keystoreLayout is the store's Config, without its owner, for the server
// work dir work (absolute and clean): the layout the keys verbs, the
// server's delivery reconciler and its socket all open. Every Config it
// returns for one work dir carries the same keystore.TreeState
// (keystoreTree), so the stores this process opens over the tree share one
// in-process lock and one set of usage figures.
func keystoreLayout(work string) keystore.Config {
	dir := filepath.Join(work, keystoreSubdir)
	return keystore.Config{
		Dir:       dir,
		MasterDir: filepath.Join(executor.CredDir(work), keystoreMasterSubdir),
		DataRoot:  executor.RuntimeRoot(work),
		Tree:      keystoreTree(dir),
	}
}

// keystoreTrees is this process's keystore.TreeState for each store
// directory it opened.
var keystoreTrees = struct {
	mu    sync.Mutex
	byDir map[string]*keystore.TreeState
}{byDir: map[string]*keystore.TreeState{}}

// keystoreTree is the one TreeState this process uses for the store at
// dir, keyed by the directory resolved (keystoreTreeKey), so two spellings
// of one tree (/var and /private/var, a symlinked work dir) share it.
func keystoreTree(dir string) *keystore.TreeState {
	key := keystoreTreeKey(dir)
	keystoreTrees.mu.Lock()
	defer keystoreTrees.mu.Unlock()
	t, ok := keystoreTrees.byDir[key]
	if !ok {
		t = keystore.NewTreeState()
		keystoreTrees.byDir[key] = t
	}
	return t
}

// keystoreTreeKey is dir with the symlinks of its nearest existing ancestor
// resolved and the rest of dir joined back on, so a store directory keyed
// before it is created gets the same key as after.
func keystoreTreeKey(dir string) string {
	dir = filepath.Clean(dir)
	rest := ""
	for p := dir; ; p = filepath.Dir(p) {
		if r, err := filepath.EvalSymlinks(p); err == nil {
			return filepath.Join(r, rest)
		}
		if filepath.Dir(p) == p {
			return dir
		}
		rest = filepath.Join(filepath.Base(p), rest)
	}
}

// scrubTokens name scrubPaths' roots, by position.
var scrubTokens = []string{"<work-dir>", "<master-dir>", "<data-root>"}

// scrubPaths is err's text with every occurrence of each root, and of its
// resolved and /private-prefixed forms, replaced by its token: roots[0] the
// work dir (<work-dir>), roots[1] MasterDir (<master-dir>), roots[2]
// DataRoot (<data-root>). The store's errors name the paths it opened, all
// under --work-dir, which may be a value typed in the wrong place. Longer
// paths are replaced first, so a path inside another keeps its own token;
// a root is replaced only at a path boundary (replaceAtPathBoundary); "/" is
// never replaced.
func scrubPaths(err error, roots ...string) string {
	msg := err.Error()
	type sub struct{ from, to string }
	var subs []sub
	for i, r := range roots {
		if i >= len(scrubTokens) || r == "" || r == "/" {
			continue
		}
		forms := []string{r, "/private" + r}
		if real, err := filepath.EvalSymlinks(r); err == nil {
			forms = append(forms, real)
		}
		for _, f := range forms {
			subs = append(subs, sub{f, scrubTokens[i]})
		}
	}
	slices.SortStableFunc(subs, func(a, b sub) int { return len(b.from) - len(a.from) })
	for _, x := range subs {
		msg = replaceAtPathBoundary(msg, x.from, x.to)
	}
	return msg
}

// replaceAtPathBoundary replaces each from in msg that ends at a path
// boundary: followed by '/', the end, or a character no path component
// here holds. So a root /a/server is replaced in /a/server/x and in
// "/a/server: ...", but not in /a/server2/x, a different path.
func replaceAtPathBoundary(msg, from, to string) string {
	var b strings.Builder
	for {
		i := strings.Index(msg, from)
		if i < 0 {
			b.WriteString(msg)
			return b.String()
		}
		end := i + len(from)
		if end == len(msg) || !pathByte(msg[end]) {
			b.WriteString(msg[:i])
			b.WriteString(to)
		} else {
			b.WriteString(msg[:end])
		}
		msg = msg[end:]
	}
}

// pathByte reports whether c may continue a path component: a letter, a
// digit, or one of ._-~+@, the characters file names here use; '/' ends a
// component and so is a boundary.
func pathByte(c byte) bool {
	return 'a' <= c && c <= 'z' || 'A' <= c && c <= 'Z' || '0' <= c && c <= '9' || strings.IndexByte("._-~+@", c) >= 0
}

// errUserScope refuses a user/... name: the grammar exists, this root
// command does not serve it.
var errUserScope = errors.New("user scopes are not reached through this root command: use a system/<name> entry (a user reaches theirs through the per-user socket)")

// errBadEntryName refuses a system/<name> whose name is not the store's
// grammar (keystore.CheckName), without echoing it.
var errBadEntryName = errors.New("the entry name is not valid (DNS-1123 subdomain); it is not echoed")

// parseKeyName turns a scope-qualified name into the store's entry name. It
// returns errUserScope for user/..., errBadEntryName for a system/<name>
// whose name the store would refuse, and a usage error for anything else that
// is not system/<name>. A refused argument is never echoed: it may be a value
// typed where the name belongs. A name it returns is valid, so it may be
// printed.
func parseKeyName(q string) (string, error) {
	scope, name, ok := strings.Cut(q, "/")
	switch {
	case !ok:
		return "", errors.New("entry names are scope-qualified: use system/<name>")
	case scope == "user":
		return "", errUserScope
	case scope != "system" || name == "" || strings.Contains(name, "/"):
		return "", errors.New("the argument is not a scope-qualified entry name: use system/<name>")
	}
	if keystore.CheckName(name) != nil {
		return "", errBadEntryName
	}
	return name, nil
}

// qualify is the display form of a system entry name.
func qualify(name string) string { return "system/" + name }

// nameArg takes the one positional a named verb accepts. A second positional
// is refused without echoing it: it may be a value typed where --in belongs.
func (v *keysVerb) nameArg(pos []string) (string, int) {
	switch {
	case len(pos) == 0:
		return "", v.failf(keysBadUsage, "missing the entry name (system/<name>)")
	case len(pos) > 1:
		return "", v.failf(keysBadUsage, "takes one entry name and no value argument: a value on the command line is visible to every local user; pass it with --in FILE, or --in - on stdin")
	}
	name, err := parseKeyName(pos[0])
	if errors.Is(err, errUserScope) {
		return "", v.failf(keysRefused, "%v", err)
	}
	if err != nil {
		return "", v.failf(keysBadUsage, "%v", err)
	}
	if v.env.audit != nil {
		v.env.audit.name = name
	}
	return name, keysOK
}

func runKeysWith(ctx context.Context, args []string, env keysEnv) int {
	if len(args) == 0 {
		fmt.Fprint(env.stderr, keysUsage)
		return keysBadUsage
	}
	audit := &keysAudit{}
	env.audit = audit
	code := runKeysVerb(ctx, args[0], args[1:], env)
	if audit.store == nil {
		return code
	}
	op := args[0]
	switch op {
	case "ls":
		op = "list"
	case "audit":
		op = "audit-rotate"
	}
	if audit.op != "" {
		op = audit.op
	}
	if err := audit.store.AuditRoot(ctx, op, audit.name, keysAuditResult(code)); err != nil {
		// The verb has run; what it did stands, and its exit code says so.
		fmt.Fprintf(env.stderr, "k3sm keys %s: warning: its audit line was not written: %v\n", op, scrubPaths(err, audit.roots...))
	}
	return code
}

// keysAuditResult is the audit line's result for a verb's exit code: ok,
// resumed (rewrap finished an earlier rewrap), committed (keysCommitted and
// keysNotRenamed: the change was made, and its report says what to read or
// rerun; a put, rotate or adopt whose store returned a keystore.Committed error
// exits keysCommitted), or refused.
func keysAuditResult(code int) string {
	switch code {
	case keysOK:
		return "ok"
	case keysResumed:
		return "resumed"
	case keysCommitted, keysNotRenamed:
		return "committed"
	default:
		return "refused"
	}
}

// runKeysVerb dispatches one verb.
func runKeysVerb(ctx context.Context, verb string, rest []string, env keysEnv) int {
	switch verb {
	case "-h", "--help", "help":
		fmt.Fprint(env.stdout, keysUsage)
		return keysOK
	case "put":
		return keysPut(ctx, rest, env)
	case "list", "ls":
		return keysList(ctx, rest, env)
	case "show":
		return keysShow(ctx, rest, env)
	case "rotate":
		return keysRotate(ctx, rest, env)
	case "rm":
		return keysRm(ctx, rest, env)
	case "adopt":
		return keysAdopt(ctx, rest, env)
	case "rewrap":
		return keysRewrap(ctx, rest, env)
	case "floor":
		return keysFloor(ctx, rest, env)
	case "deliver":
		return keysDeliver(ctx, rest, env)
	case "undeliver":
		return keysUndeliver(ctx, rest, env)
	case "rm-scope":
		return keysRmScope(ctx, rest, env)
	case "audit":
		return keysAuditVerb(ctx, rest, env)
	default:
		// The argument is not echoed: it may be a value typed in the wrong place.
		fmt.Fprintln(env.stderr, "k3sm keys: unknown subcommand (not echoed); see k3sm keys --help")
		return keysBadUsage
	}
}

// readValue reads a value from --in: a file, or "-" for stdin. A terminal on
// stdin is refused, because a value typed there is echoed and kept in
// scrollback. It reads at most one byte over the store's cap, so an
// oversized input is refused without reading it all, into one buffer the
// caller clears.
func (v *keysVerb) readValue(in string) ([]byte, error) {
	var r io.Reader
	switch in {
	case "":
		return nil, errors.New("--in is empty: pass --in FILE, or --in - to read stdin")
	case "-":
		if v.env.stdinTTY() {
			return nil, errors.New("stdin is a terminal: pipe the value in (... | sudo k3sm keys " + v.name + " system/<name> --in -), or pass --in FILE")
		}
		r = v.env.stdin
	default:
		f, err := v.openValueFile(in)
		if err != nil {
			return nil, err
		}
		defer func() { _ = f.Close() }() // read-only
		r = f
	}
	// One buffer, allocated before the read and never grown, so the value
	// has no copy elsewhere on the heap and the caller's clear covers it.
	buf := make([]byte, keystore.MaxValueSize+1)
	n, err := io.ReadFull(r, buf)
	switch {
	case err == nil:
		clear(buf)
		return nil, fmt.Errorf("the value is over the %d-byte limit", keystore.MaxValueSize)
	case errors.Is(err, io.EOF), errors.Is(err, io.ErrUnexpectedEOF):
		return buf[:n], nil
	default:
		clear(buf)
		return nil, pathFailure("read", "--in", err)
	}
}

// pathFailure is an error about a path flag's file that never carries the
// path: a value typed where the path belongs would otherwise be printed.
// It names the operation and the flag, and the errno's text when there is
// one; err is not wrapped, since an fs.PathError in it holds the path.
func pathFailure(op, flagName string, err error) error {
	class := "it failed"
	var errno syscall.Errno
	if errors.As(err, &errno) {
		class = errno.Error()
	}
	return fmt.Errorf("%s %s: %s (the path is not echoed)", op, flagName, class)
}

// openValueFile opens --in FILE for reading: a regular file, reached without
// following a symlink, and opened non-blocking so a FIFO is refused rather
// than waited on. A file group or others can read is used, with a warning:
// the value is already exposed there. So is one group or others can write,
// or that another user than this process's (root) owns, with a warning that
// someone else could have chosen the value.
func (v *keysVerb) openValueFile(path string) (*os.File, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, pathFailure("open", "--in", err)
	}
	fi, err := f.Stat()
	if err != nil {
		_ = f.Close() // read-only
		return nil, pathFailure("stat", "--in", err)
	}
	if !fi.Mode().IsRegular() {
		_ = f.Close() // read-only
		return nil, errors.New("--in is not a regular file")
	}
	if fi.Mode().Perm()&0o044 != 0 {
		fmt.Fprintf(v.env.stderr, "k3sm keys %s: warning: the --in file is mode %04o, readable by group or others: keep a value file readable by root only, and delete it once stored\n", v.name, fi.Mode().Perm())
	}
	if fi.Mode().Perm()&0o022 != 0 {
		fmt.Fprintf(v.env.stderr, "k3sm keys %s: warning: the --in file is mode %04o, writable by group or others, who could have chosen the value: keep a value file writable by root only\n", v.name, fi.Mode().Perm())
	}
	if st, ok := fi.Sys().(*syscall.Stat_t); !ok || int64(st.Uid) != int64(os.Geteuid()) {
		fmt.Fprintf(v.env.stderr, "k3sm keys %s: warning: the --in file is not owned by root, so its owner could have chosen the value: keep a value file owned by root\n", v.name)
	}
	return f, nil
}

func keysPut(ctx context.Context, args []string, env keysEnv) int {
	v := newKeysVerb("put", env)
	kindFlag := v.fs.String("kind", "opaque", "opaque or ed25519 (a 32-byte seed or a 64-byte private key)")
	in := v.fs.String("in", "-", "read the value from this file, or from stdin with -")
	pos, err := v.parse(args)
	if err != nil {
		return keysBadUsage
	}
	name, code := v.nameArg(pos)
	if code != keysOK {
		return code
	}
	var kind keystore.Kind
	switch *kindFlag {
	case "opaque":
		kind = keystore.KindOpaque
	case "ed25519":
		kind = keystore.KindEd25519
	default:
		return v.failf(keysBadUsage, "--kind: want opaque or ed25519 (the value given is not echoed)")
	}
	if code := v.requireRoot(); code != keysOK {
		return code
	}
	s, err := v.store()
	if err != nil {
		return v.failf(keysRefused, "%v", err)
	}
	value, err := v.readValue(*in)
	if err != nil {
		return v.failf(keysRefused, "%v", err)
	}
	defer clear(value)
	ver, err := s.Put(ctx, name, kind, value)
	code = keysOK
	if keystore.Committed(err) {
		// The change stands: it is reported as made, and the exit says a
		// later step failed.
		code = v.failf(keysCommitted, "%v", err)
		err = nil
	}
	if err != nil {
		if code = v.evictedCode(err); code == keysRefused {
			return code
		}
	}
	fmt.Fprintf(env.stdout, "created %s at version %d (%s, fingerprint %s)\n", qualify(name), ver.Version, ver.Kind, ver.Fingerprint)
	return code
}

func keysRotate(ctx context.Context, args []string, env keysEnv) int {
	v := newKeysVerb("rotate", env)
	in := v.fs.String("in", "-", "read the value from this file, or from stdin with -")
	from := v.fs.Uint64("from-version", 0, "store a copy of this version's bytes as the new version")
	pos, err := v.parse(args)
	if err != nil {
		return keysBadUsage
	}
	name, code := v.nameArg(pos)
	if code != keysOK {
		return code
	}
	var inSet, fromSet bool
	v.fs.Visit(func(f *flag.Flag) {
		inSet = inSet || f.Name == "in"
		fromSet = fromSet || f.Name == "from-version"
	})
	switch {
	case inSet && fromSet:
		return v.failf(keysBadUsage, "--in and --from-version are exclusive: the new value comes from one of them")
	case fromSet && *from == 0:
		return v.failf(keysBadUsage, "--from-version: versions start at 1")
	}
	if code := v.requireRoot(); code != keysOK {
		return code
	}
	s, err := v.store()
	if err != nil {
		return v.failf(keysRefused, "%v", err)
	}
	var value []byte
	if fromSet {
		_, value, err = s.Get(ctx, name, *from)
	} else {
		value, err = v.readValue(*in)
	}
	defer clear(value)
	if err != nil {
		return v.failf(keysRefused, "%v", err)
	}
	ver, err := s.Rotate(ctx, name, value)
	code = keysOK
	if keystore.Committed(err) {
		// The change stands: it is reported as made, and the exit says a
		// later step failed.
		code = v.failf(keysCommitted, "%v", err)
		err = nil
	}
	if err != nil {
		if code = v.evictedCode(err); code == keysRefused {
			return code
		}
	}
	if fromSet {
		fmt.Fprintf(env.stdout, "rotated %s to version %d, a copy of version %d (fingerprint %s)\n", qualify(name), ver.Version, *from, ver.Fingerprint)
		return code
	}
	fmt.Fprintf(env.stdout, "rotated %s to version %d (fingerprint %s)\n", qualify(name), ver.Version, ver.Fingerprint)
	return code
}

// keysListEntry is one entry of `keys list -o json`.
type keysListEntry struct {
	Name        string `json:"name"`
	Kind        string `json:"kind,omitempty"`
	Version     uint64 `json:"version,omitempty"`
	Versions    int    `json:"versions,omitempty"`
	Created     string `json:"created,omitempty"`
	Fingerprint string `json:"fingerprint,omitempty"`
	// Status is ok, corrupt (the entry fails to open as stored), or error
	// (it could not be read, for want of permission or an I/O error).
	Status string `json:"status"`
	Error  string `json:"error,omitempty"`
}

// keysEntryStatus is e's list row. Its error is a store error printed on
// stdout, so it is scrubbed of roots (scrubPaths) here, where it is built.
func keysEntryStatus(e keystore.Entry, roots ...string) keysListEntry {
	out := keysListEntry{Name: qualify(e.Name), Status: "ok"}
	if e.Err != nil {
		out.Status = "error"
		if errors.Is(e.Err, keystore.ErrCorrupt) {
			out.Status = "corrupt"
		}
		out.Error = scrubPaths(e.Err, roots...)
		return out
	}
	out.Kind = e.Current.Kind.String()
	out.Version = e.Current.Version
	out.Versions = len(e.Versions)
	out.Created = e.Current.Created.UTC().Format(time.RFC3339)
	out.Fingerprint = e.Current.Fingerprint
	return out
}

func keysList(ctx context.Context, args []string, env keysEnv) int {
	v := newKeysVerb("list", env)
	output := v.fs.String("o", "table", "output format: table or json")
	pos, err := v.parse(args)
	if err != nil {
		return keysBadUsage
	}
	if len(pos) > 0 {
		return v.failf(keysBadUsage, "takes no arguments")
	}
	if *output != "table" && *output != "json" {
		return v.failf(keysBadUsage, "-o: want table or json (the value given is not echoed)")
	}
	if code := v.requireRoot(); code != keysOK {
		return code
	}
	s, err := v.store()
	if err != nil {
		return v.failf(keysRefused, "%v", err)
	}
	v.warnMergePending(s)
	raised := v.raiseForRead(ctx, s)
	if raised != keysOK {
		return raised
	}
	entries, err := s.List(ctx)
	if err != nil {
		return v.failf(keysRefused, "%v", err)
	}
	rows := make([]keysListEntry, 0, len(entries))
	code := raised
	for _, e := range entries {
		r := keysEntryStatus(e, v.roots...)
		if r.Status != "ok" {
			code = keysRefused
		}
		rows = append(rows, r)
	}
	if *output == "json" {
		b, err := json.MarshalIndent(struct {
			Entries []keysListEntry `json:"entries"`
		}{rows}, "", "  ")
		if err != nil {
			return v.failf(keysRefused, "encode: %v", err)
		}
		fmt.Fprintf(env.stdout, "%s\n", b)
		return code
	}
	tw := tabwriter.NewWriter(env.stdout, 0, 0, 2, ' ', 0)
	fmt.Fprintln(tw, "NAME\tKIND\tVERSION\tCREATED\tFINGERPRINT\tSTATUS")
	for _, r := range rows {
		if r.Status != "ok" {
			fmt.Fprintf(tw, "%s\t-\t-\t-\t-\t%s: %s\n", r.Name, r.Status, r.Error)
			continue
		}
		fmt.Fprintf(tw, "%s\t%s\t%d\t%s\t%s\tok\n", r.Name, r.Kind, r.Version, r.Created, r.Fingerprint)
	}
	if err := tw.Flush(); err != nil {
		return v.failf(keysRefused, "write: %v", err)
	}
	return code
}

func keysShow(ctx context.Context, args []string, env keysEnv) int {
	v := newKeysVerb("show", env)
	version := v.fs.Uint64("version", 0, "show this version instead of the current one")
	reveal := v.fs.Bool("reveal", false, "print only the stored value, byte for byte")
	yes := v.fs.Bool("yes", false, "with --reveal, print the value even to a terminal")
	pos, err := v.parse(args)
	if err != nil {
		return keysBadUsage
	}
	name, code := v.nameArg(pos)
	if code != keysOK {
		return code
	}
	if code := v.requireRoot(); code != keysOK {
		return code
	}
	if *reveal && !*yes && env.stdoutTTY() {
		return v.failf(keysRefused, "stdout is a terminal, where --reveal would leave the value on screen and in scrollback: pipe it, or pass --yes")
	}
	s, err := v.store()
	if err != nil {
		return v.failf(keysRefused, "%v", err)
	}
	v.warnMergePending(s)
	raised := v.raiseForRead(ctx, s)
	if raised != keysOK {
		return raised
	}
	if !*reveal {
		ver, err := showMetadata(ctx, s, name, *version)
		if err != nil {
			return v.failf(keysRefused, "%v", err)
		}
		fmt.Fprintf(env.stdout, "name:        %s\n", qualify(name))
		fmt.Fprintf(env.stdout, "kind:        %s\n", ver.Kind)
		fmt.Fprintf(env.stdout, "version:     %d\n", ver.Version)
		fmt.Fprintf(env.stdout, "created:     %s\n", ver.Created.UTC().Format(time.RFC3339))
		fmt.Fprintf(env.stdout, "fingerprint: %s\n", ver.Fingerprint)
		return raised
	}
	var value []byte
	if *version != 0 {
		_, value, err = s.Get(ctx, name, *version)
	} else {
		_, value, err = s.Current(ctx, name)
	}
	defer clear(value)
	if err != nil {
		return v.failf(keysRefused, "%v", err)
	}
	if _, err := env.stdout.Write(value); err != nil {
		return v.failf(keysRefused, "write: %v", err)
	}
	return raised
}

// showMetadata is one version's metadata, taken from List so the verb never
// holds the value: version 0 is the current one. An entry List reports with
// Err is refused with that error. name is one parseKeyName validated, the
// only argument text its errors carry.
func showMetadata(ctx context.Context, s keysStore, name string, version uint64) (keystore.Version, error) {
	entries, err := s.List(ctx)
	if err != nil {
		return keystore.Version{}, err
	}
	for _, e := range entries {
		if e.Name != name {
			continue
		}
		if e.Err != nil {
			return keystore.Version{}, fmt.Errorf("%s: %w", name, e.Err)
		}
		if version == 0 {
			return e.Current, nil
		}
		for _, ver := range e.Versions {
			if ver.Version == version {
				return ver, nil
			}
		}
		return keystore.Version{}, fmt.Errorf("%s: version %d: %w", name, version, keystore.ErrVersionNotFound)
	}
	return keystore.Version{}, fmt.Errorf("%s: %w", qualify(name), keystore.ErrNotFound)
}

func keysRm(ctx context.Context, args []string, env keysEnv) int {
	v := newKeysVerb("rm", env)
	yes := v.fs.Bool("yes", false, "confirm: delete every version of the entry")
	pos, err := v.parse(args)
	if err != nil {
		return keysBadUsage
	}
	name, code := v.nameArg(pos)
	if code != keysOK {
		return code
	}
	if !*yes {
		return v.failf(keysBadUsage, "deleting %s removes every version and cannot be undone: pass --yes", qualify(name))
	}
	if code := v.requireRoot(); code != keysOK {
		return code
	}
	s, err := v.store()
	if err != nil {
		return v.failf(keysRefused, "%v", err)
	}
	// rm runs while a restore is unfinished, so it can make room for a
	// merge refused because the floor is full; it warns as list and show do.
	v.warnMergePending(s)
	code = keysOK
	if err := s.Delete(ctx, name); err != nil {
		// A Delete whose floor write evicted tombstones exits
		// keysCommitted; it is reported as done when it deleted the entry,
		// its tree left behind included (keystore.DeleteDone), and not when
		// only a floor raise before it wrote (ErrNotFound, say).
		if code = v.evictedCode(err); code == keysRefused {
			return code
		}
		if !keystore.DeleteDone(err) {
			return code
		}
	}
	fmt.Fprintf(env.stdout, "deleted %s\n", qualify(name))
	v.warnDeclared(name)
	return code
}

// keepFlag is floor merge's repeatable --keep system/<name>: the names whose
// restored generation the merge keeps live. A value parseKeyName refuses is
// refused without being echoed.
type keepFlag []string

func (k *keepFlag) String() string { return strings.Join(*k, ",") }

func (k *keepFlag) Set(q string) error {
	name, err := parseKeyName(q)
	if err != nil {
		return err
	}
	*k = append(*k, name)
	return nil
}

// keysFloorMergeUsage and keysFloorRebuildUsage are the floor verb's two
// forms, which its one usage line names together.
const (
	keysFloorMergeUsage   = "sudo k3sm keys floor merge [--keep system/<name>]... [--accept-drops] [--dry-run] [--undo]"
	keysFloorRebuildUsage = "sudo k3sm keys floor --rebuild"
)

// keysFloor is the floor verb: "floor merge", the system-scope floor merge
// after a restore (keysFloorMerge), or "floor --rebuild", the root
// maintenance verb that rebuilds the user-scope floor log
// (keysFloorRebuild).
func keysFloor(ctx context.Context, args []string, env keysEnv) int {
	if len(args) > 0 && args[0] == "merge" {
		return keysFloorMerge(ctx, args[1:], env)
	}
	return keysFloorRebuild(ctx, args, env)
}

// keysFloorMerge is "k3sm keys floor merge [--keep system/<name>]...
// [--accept-drops] [--dry-run] [--undo]": it
// merges the deleted generations the data root's moved-aside floor,
// keystore-floor.json.pre-restore, records into the live floor a restore put back (keystore.FileStore.MergeFloor),
// keeping live the restored generation of each entry --keep names, and
// prints a summary:
//
//	merged N
//	already present N
//	buried live N
//	kept N
//	retired N
//	dropped N
//	fenced N
//
// then one line per entry buried live ("buried live system/<name>: ..."),
// kept ("kept system/<name>: ..."), retired ("retired system/<name>: ...")
// and per burial dropped ("dropped
// system/<name>: ..."), preceded by "already merged" when the live floor
// already held everything the input records (a rerun: nothing is written,
// the input is only renamed). It exits 0 when the merge is written,
// keysCommitted, the report printed, when it is written but dropped a
// burial, and keysNotRenamed, the report printed, when it is written but
// its input could not be renamed or the restored tree not moved
// (keystore.Committed), which wins, a rerun or dry run that finds the floor
// already written and refuses what is staged included.
// keysCommitted also marks a merge that kept an entry (--keep), left one
// unverified, or moved aside what it found at the keystore directory; --dry-run exits as the merge itself would.
func keysFloorMerge(ctx context.Context, args []string, env keysEnv) int {
	v := newKeysVerb("floor merge", env)
	var keep keepFlag
	v.fs.Var(&keep, "keep", "keep this entry's restored version live (system/<name>; repeatable)")
	acceptDrops := v.fs.Bool("accept-drops", false, "write a merge that has to drop deletions since the backup to fit the floor, printing each one")
	dryRun := v.fs.Bool("dry-run", false, "print the report the merge would make; write and rename nothing")
	undo := v.fs.Bool("undo", false, "the reverse merge that undoes a restore: report the versions the restore retired (--keep brings them back) apart from the entries deleted since")
	pos, err := v.parse(args)
	if err != nil {
		return keysBadUsage
	}
	if v.env.audit != nil {
		// A dry run writes nothing, so its line says so: an auditor reading
		// floor-merge ok knows the floor was merged.
		v.env.audit.op = "floor-merge"
		if *dryRun {
			v.env.audit.op = "floor-merge-dry-run"
		}
	}
	if len(pos) != 0 {
		return v.failf(keysBadUsage, "takes no file: it reads only keystore-floor.json.pre-restore in the data root, the floor the restore recipe moves aside")
	}
	if code := v.requireRoot(); code != keysOK {
		return code
	}
	s, err := v.store()
	if err != nil {
		return v.failf(keysRefused, "%v", err)
	}
	r, err := s.MergeFloor(ctx, keystore.MergeOptions{Keep: keep, AcceptDrops: *acceptDrops, DryRun: *dryRun, Undo: *undo})
	// A dry run refused for the drops it would make prints that report
	// first.
	if err != nil && !keystore.Committed(err) && (!*dryRun || len(r.Dropped) == 0) {
		return v.failf(keysRefused, "%v", err)
	}
	if *dryRun {
		fmt.Fprintln(env.stdout, "dry run: nothing written")
	}
	if r.AlreadyMerged {
		fmt.Fprintln(env.stdout, "already merged")
	}
	if r.MovedAside != "" {
		// Something was planted where the recipe leaves nothing: a report
		// line, and on stderr too.
		dir, to := filepath.Join(v.roots[0], keystoreSubdir), filepath.Join(v.roots[2], "pre-restore.d", r.MovedAside)
		verb, verbIt := "moved aside", "moved it aside"
		if *dryRun {
			verb, verbIt = "would move aside", "would move it aside"
		}
		fmt.Fprintf(env.stdout, "%s %s %s to %s: the restore recipe leaves it absent while the restored keystore/ is staged, so the merge moves it into the root-only pre-restore.d, out of the service user's reach, unread\n", verb, r.MovedAsideType, dir, to)
		fmt.Fprintf(env.stderr, "k3sm keys floor merge: warning: %s was not absent while the restored keystore/ was staged: the merge %s, a %s, to %s; inspect it there\n", dir, verbIt, r.MovedAsideType, to)
	}
	fmt.Fprintf(env.stdout, "merged %d\nalready present %d\nburied live %d\nkept %d\nretired %d\ndropped %d\nfenced %d\n", r.Merged, r.AlreadyPresent, len(r.BuriedLive), len(r.Kept), len(r.Retired), len(r.Dropped), len(r.Fenced))
	for _, name := range r.BuriedLive {
		switch {
		case slices.Contains(r.RetiredByRestore, name):
			fmt.Fprintf(env.stdout, "buried live %s: retired by the restore: pass --keep %s to bring it back; without it the merge buries it and removes its files\n", qualify(name), qualify(name))
		case slices.Contains(r.DeletedSinceRestore, name):
			fmt.Fprintf(env.stdout, "buried live %s: deleted since the restore: stays deleted, and the merge removes its files\n", qualify(name))
		default:
			fmt.Fprintf(env.stdout, "buried live %s: the floor moved aside records this version as deleted, so the merge buries it and removes its restored files\n", qualify(name))
		}
	}
	revoked := 0
	for _, name := range r.Kept {
		if slices.Contains(r.Recorded, name) {
			fmt.Fprintf(env.stdout, "kept %s: recorded the moved-aside version as current, as --keep asked: the restored floor holds no record of this entry\n", qualify(name))
			continue
		}
		revoked++
		fmt.Fprintf(env.stdout, "kept %s: revoked, kept live: the floor moved aside records it as deleted since the backup, and --keep keeps the restored version live; if that deletion revoked the key, the revoked key is live again\n", qualify(name))
		// A downgrade of what the floor refuses, so on stderr too.
		fmt.Fprintf(env.stderr, "k3sm keys floor merge: warning: %s is kept live as --keep asked, though the floor moved aside records it as deleted since the backup; if that deletion revoked the key, the revoked key is live again\n", qualify(name))
	}
	for _, name := range r.Retired {
		fmt.Fprintf(env.stdout, "retired %s: its version current before the restore is not the restored one, so a copy of it put back is refused\n", qualify(name))
	}
	for _, name := range r.Unverified {
		fmt.Fprintf(env.stdout, "unverified %s: the restored pointer did not authenticate under the master, or is more than one version past the restored floor's record, so the merge leaves that record as the restored floor holds it: a copy below the recorded version is refused; one at it is accepted; one past it is accepted unless the merge fenced the entry, when one past it and at or below the fence is refused until a rotate numbers past the fence\n", qualify(name))
	}
	for _, name := range r.AsideUnverified {
		fmt.Fprintf(env.stdout, "unverified %s: the moved-aside pointer, in pre-restore.d/keystore, did not authenticate under the master, so the merge fences the entry one past the version the floor moved aside records, not past that pointer: a copy from before the restore numbered above that version may be accepted\n", qualify(name))
	}
	for _, name := range r.Dropped {
		fmt.Fprintf(env.stdout, "dropped %s: a deleted generation dropped to keep the floor within its caps; a copy of it put back is accepted\n", qualify(name))
	}
	if r.UserScoped {
		fmt.Fprintln(env.stdout, "user scope: the restored keystore holds user-scope entries, and the floor this merge writes is the system store's: user-scope deletions since the backup are not carried over until the user-scope floor lands, so a user/<uid>/ entry deleted since the backup is back")
	}
	if *dryRun && err != nil && !keystore.Committed(err) {
		return v.failf(keysRefused, "%v", err)
	}
	if err != nil {
		// Written, but the input was not renamed or the tree not moved: the
		// report above stands, drops included, and a rerun finishes it. A
		// dry run that finds an earlier run's floor written exits so too.
		return v.failf(keysNotRenamed, "%v; to recover, fix what this names, leave keystore-floor.json and keystore-floor.json.pre-restore as they are, and run sudo k3sm keys floor merge again: it never plans the written merge again, only finishes the steps after the floor write (docs/user/keys.md)", err)
	}
	// Done, but what the floor refuses changed in a way to read: a drop, a
	// kept entry, an unverified one, a target moved aside, or user-scope
	// entries carried over unchecked. A dry run exits as the merge would.
	var why []string
	if n := len(r.Dropped); n > 0 {
		why = append(why, fmt.Sprintf("dropped %d deleted generation(s) to keep the floor within its caps", n))
	}
	if n := len(r.Kept); n > 0 {
		why = append(why, fmt.Sprintf("kept %d entr(y/ies) with --keep (%d revoked since the backup)", n, revoked))
	}
	if n := len(unionStrings(r.Unverified, r.AsideUnverified)); n > 0 {
		why = append(why, fmt.Sprintf("left %d entr(y/ies) unverified", n))
	}
	if r.MovedAside != "" {
		why = append(why, fmt.Sprintf("moved aside the %s it found at the keystore directory", r.MovedAsideType))
	}
	if r.UserScoped {
		why = append(why, "carried over the restored user-scope entries without a floor check, so a user/<uid>/ entry deleted since the backup is back")
	}
	if len(why) > 0 {
		lead := "the merge is written, but it"
		if *dryRun {
			lead = "dry run: the merge would be written, but it"
		}
		return v.failf(keysCommitted, "%s %s; read the report above", lead, strings.Join(why, "; "))
	}
	return keysOK
}

// keysAdopt is `keys adopt`: it prints the entry's current version and the
// sealed version above it (Orphan), each with its kind, fingerprint, record
// digest, sealed issuedAt and created time, never a value, then makes that version
// current (Adopt) with --yes, or once a terminal on stdin confirms.
func keysAdopt(ctx context.Context, args []string, env keysEnv) int {
	v := newKeysVerb("adopt", env)
	yes := v.fs.Bool("yes", false, "confirm: make the orphaned version current")
	pos, err := v.parse(args)
	if err != nil {
		return keysBadUsage
	}
	name, code := v.nameArg(pos)
	if code != keysOK {
		return code
	}
	if code := v.requireRoot(); code != keysOK {
		return code
	}
	s, err := v.store()
	if err != nil {
		return v.failf(keysRefused, "%v", err)
	}
	info, err := s.Orphan(ctx, name)
	if err != nil {
		return v.failf(keysRefused, "%v", err)
	}
	fmt.Fprintf(env.stdout, "name:     %s\n", qualify(name))
	fmt.Fprintf(env.stdout, "current:  version %d, %s, pointer sequence %d\n", info.Current.Version, info.Current.Kind, info.Seq)
	printAdoptSide(env.stdout, info.Current, info.CurrentIssuedAt)
	fmt.Fprintf(env.stdout, "orphan:   version %d, %s\n", info.Orphan.Version, info.Orphan.Kind)
	printAdoptSide(env.stdout, info.Orphan, info.OrphanIssuedAt)
	if len(info.Others) > 0 {
		fmt.Fprintf(env.stdout, "beyond:   versions %v (a copied-back pointer: adopt refuses)\n", info.Others)
	}
	if !*yes {
		if !env.stdinTTY() {
			return v.failf(keysBadUsage, "adopting makes version %d of %s current: pass --yes, or run it at a terminal to confirm", info.Orphan.Version, qualify(name))
		}
		fmt.Fprintf(env.stdout, "make version %d current? [y/N] ", info.Orphan.Version)
		if !confirmed(env.stdin) {
			return v.failf(keysRefused, "not confirmed; nothing was changed")
		}
	}
	ver, err := s.Adopt(ctx, name, info.Orphan)
	code = keysOK
	if keystore.Committed(err) {
		code = v.failf(keysCommitted, "%v", err)
		err = nil
	}
	if err != nil {
		if code = v.evictedCode(err); code == keysRefused {
			return code
		}
	}
	fmt.Fprintf(env.stdout, "adopted %s version %d: it is current\n", qualify(name), ver.Version)
	return code
}

// printAdoptSide prints the metadata `keys adopt` shows under one side's
// heading, never a value: the fingerprint, the record digest, for a token or
// an oauth pair the issuedAt sealed in its envelope (issued, the zero time
// when it did not decode), and the record's created header, which is not
// authenticated.
func printAdoptSide(w io.Writer, v keystore.Version, issued time.Time) {
	fmt.Fprintf(w, "  fingerprint:    %s\n", v.Fingerprint)
	fmt.Fprintf(w, "  record digest:  %s\n", v.RecordDigest())
	if v.Kind == keystore.KindToken || v.Kind == keystore.KindOAuth {
		if issued.IsZero() {
			fmt.Fprintf(w, "  issuedAt:       unreadable (the sealed envelope does not decode)\n")
		} else {
			fmt.Fprintf(w, "  issuedAt:       %s (sealed)\n", issued.UTC().Format(time.RFC3339))
		}
	}
	fmt.Fprintf(w, "  created:        %s (unauthenticated)\n", v.Created.UTC().Format(time.RFC3339))
}

// confirmed reads one short answer line from r and reports whether it is
// y or yes, in any case. It reads at most a few bytes, so a stream that
// never ends a line is not read whole.
func confirmed(r io.Reader) bool {
	var b [8]byte
	var line []byte
	for len(line) < len(b) {
		n, err := r.Read(b[len(line) : len(line)+1])
		if n == 1 {
			if b[len(line)] == '\n' {
				break
			}
			line = b[:len(line)+1]
		}
		if err != nil {
			break
		}
	}
	answer := strings.ToLower(strings.TrimSpace(string(line)))
	return answer == "y" || answer == "yes"
}

// unionStrings is the strings in a or b, without repeats.
func unionStrings(a, b []string) []string {
	out := slices.Clone(a)
	for _, x := range b {
		if !slices.Contains(out, x) {
			out = append(out, x)
		}
	}
	return out
}

// keyOutFile is a key file writeKeyOut wrote, held through the directory
// handle it checked, so a later delete removes that file and no other that
// came to have its path.
type keyOutFile struct {
	root *os.Root
	base string
}

// remove deletes the key file through the checked directory.
func (k *keyOutFile) remove() error { return k.root.Remove(k.base) }

// close releases the directory handle; the file stays.
func (k *keyOutFile) close() { _ = k.root.Close() } // read-only handle; writes were synced

// writeKeyOut creates path as a new root-only file holding key: O_EXCL, so an
// existing file or symlink there is refused rather than overwritten or
// followed, mode 0600, and fsynced with its directory before rewrap uses it.
// path must be absolute. The directory must be owned by root (the running
// user, which requireRoot made root) and closed to group and others for
// writing, judged on the descriptor the file is created through, so no other
// user can swap or unlink the file. A failure after the file is created
// removes it, so a refusal never leaves a partial key behind. On success the
// caller holds that descriptor in the returned keyOutFile and closes it.
func writeKeyOut(path string, key []byte, step func(string) error) (out *keyOutFile, err error) {
	if step == nil {
		step = func(string) error { return nil }
	}
	if !filepath.IsAbs(path) {
		return nil, errors.New("--key-out is a relative path: give an absolute path")
	}
	dir, base := filepath.Dir(path), filepath.Base(path)
	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil, pathFailure("open the directory of", "--key-out", err)
	}
	defer func() {
		if err != nil {
			// No handle to a closed root, whatever a return above passed.
			out = nil
			_ = root.Close() // synced below when a file is written
		}
	}()
	if err := checkKeyOutDir(root); err != nil {
		return nil, err
	}
	f, err := root.OpenFile(base, os.O_WRONLY|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW, 0o600)
	if err != nil {
		return nil, pathFailure("create", "--key-out", err)
	}
	defer func() {
		if cerr := f.Close(); err == nil && cerr != nil {
			err = pathFailure("close", "--key-out", cerr)
		}
		if err != nil {
			if rerr := root.Remove(base); rerr != nil {
				err = fmt.Errorf("%w; and removing the partial key file failed, delete the --key-out file by hand: %w", err, pathFailure("remove", "--key-out", rerr))
			}
		}
	}()
	if err := f.Chmod(0o600); err != nil {
		return nil, pathFailure("chmod", "--key-out", err)
	}
	if err := step("chmod"); err != nil {
		return nil, err
	}
	if _, err := f.Write(key); err != nil {
		return nil, pathFailure("write", "--key-out", err)
	}
	if err := step("write"); err != nil {
		return nil, err
	}
	if err := f.Sync(); err != nil {
		return nil, pathFailure("sync", "--key-out", err)
	}
	if err := step("sync"); err != nil {
		return nil, err
	}
	d, err := root.Open(".")
	if err != nil {
		return nil, pathFailure("open the directory of", "--key-out", err)
	}
	defer func() { _ = d.Close() }() // read-only; synced below
	if err := d.Sync(); err != nil {
		return nil, pathFailure("sync the directory of", "--key-out", err)
	}
	return &keyOutFile{root: root, base: base}, nil
}

// checkKeyOutDir refuses a --key-out directory that is not owned by the
// running user (root) or that group or others can write.
func checkKeyOutDir(root *os.Root) error {
	fi, err := root.Stat(".")
	if err != nil {
		return pathFailure("stat the directory of", "--key-out", err)
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	switch {
	case !ok || int64(st.Uid) != int64(os.Geteuid()):
		return errors.New("the --key-out file's directory is not owned by this user (root): name a directory only root can write")
	case fi.Mode().Perm()&0o022 != 0:
		return fmt.Errorf("the --key-out file's directory is mode %04o, writable by group or others: name a directory only root can write", fi.Mode().Perm())
	}
	return nil
}

// readKeyIn reads a key saved by an earlier --key-out: a regular file, not a
// symlink, owned by this process's user and closed to group and others,
// holding exactly the master's 32 bytes. It opens non-blocking, as
// openValueFile does, so a FIFO is refused rather than waited on.
func readKeyIn(path string) ([]byte, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, pathFailure("open", "--key-in", err)
	}
	defer func() { _ = f.Close() }() // read-only
	fi, err := f.Stat()
	if err != nil {
		return nil, pathFailure("stat", "--key-in", err)
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	switch {
	case !fi.Mode().IsRegular():
		return nil, errors.New("--key-in is not a regular file")
	case !ok || int64(st.Uid) != int64(os.Geteuid()):
		return nil, errors.New("the --key-in file is not owned by this user (root)")
	case fi.Mode().Perm()&0o077 != 0:
		return nil, fmt.Errorf("the --key-in file is mode %04o: it must be closed to group and others (0600)", fi.Mode().Perm())
	}
	b, err := io.ReadAll(io.LimitReader(f, keysMasterSize+1))
	if err != nil {
		clear(b)
		return nil, pathFailure("read", "--key-in", err)
	}
	if len(b) != keysMasterSize {
		clear(b)
		return nil, fmt.Errorf("the --key-in file holds %d bytes, not a %d-byte key", len(b), keysMasterSize)
	}
	return b, nil
}

// checkKeyInRecorded refuses a --key-in key unless an interrupted rewrap
// used it: its SHA-256 is the recorded master.next.sha256, or some record
// already opens under it and not under the live master (a rewrap whose
// master.next was replaced or removed). --key-in finishes a rewrap k3sm
// started with a key it minted, and never makes an operator's key the
// master: no record opens under a key no rewrap sealed with.
func checkKeyInRecorded(ctx context.Context, s keysStore, key []byte) error {
	recorded, ok, err := s.InterruptedRewrap(ctx)
	if err != nil {
		return err
	}
	sum := sha256.Sum256(key)
	if ok && subtle.ConstantTimeCompare(sum[:], recorded[:]) == 1 {
		return nil
	}
	sealed, err := s.RecordsSealedUnder(ctx, key)
	if err != nil {
		return err
	}
	if sealed {
		return nil
	}
	if !ok {
		return errors.New("no interrupted rewrap is recorded, and --key-in only finishes one: to change the master key, run sudo k3sm keys rewrap --key-out FILE")
	}
	return errors.New("the key file is not the key the interrupted rewrap used: pass the file its --key-out wrote")
}

func keysRewrap(ctx context.Context, args []string, env keysEnv) int {
	v := newKeysVerb("rewrap", env)
	keyOut := v.fs.String("key-out", "", "write the new master key to this new file (mode 0600) before re-sealing")
	keyIn := v.fs.String("key-in", "", "finish an interrupted rewrap with the key its --key-out saved in this file")
	pos, err := v.parse(args)
	if err != nil {
		return keysBadUsage
	}
	switch {
	case len(pos) > 0:
		return v.failf(keysBadUsage, "takes no arguments")
	case (*keyOut == "") == (*keyIn == ""):
		return v.failf(keysBadUsage, "pass exactly one of --key-out FILE (a fresh key, saved there first) or --key-in FILE (a key saved by an earlier rewrap)")
	}
	if code := v.requireRoot(); code != keysOK {
		return code
	}
	s, err := v.store()
	if err != nil {
		return v.failf(keysRefused, "%v", err)
	}
	// While user scopes exist, say before the run and again after it
	// that Rewrap does not re-key them. The closing check is made again once
	// Rewrap returns, so a .user that appeared during the run is warned of.
	users, err := s.UserScopesExist(ctx)
	if err != nil {
		return v.failf(keysRefused, "%v; nothing was changed", err)
	}
	if users {
		fmt.Fprintln(env.stderr, keystore.UserScopeRewrapWarning)
	}
	defer func() {
		if !users {
			users, _ = s.UserScopesExist(ctx) // a check that fails warns of nothing new
		}
		if users {
			fmt.Fprintln(env.stderr, keystore.UserScopeRewrapWarning)
		}
	}()
	keyPath := *keyIn
	var key []byte
	var out *keyOutFile
	if keyPath != "" {
		key, err = readKeyIn(keyPath)
		if err != nil {
			return v.failf(keysRefused, "%v", err)
		}
		if err := checkKeyInRecorded(ctx, s, key); err != nil {
			clear(key)
			return v.failf(keysRefused, "%v; nothing was changed", err)
		}
	} else {
		keyPath = *keyOut
		key = make([]byte, keysMasterSize)
		if _, err := io.ReadFull(env.rand, key); err != nil {
			clear(key)
			return v.failf(keysRefused, "draw a new master key: %v", err)
		}
		out, err = writeKeyOut(keyPath, key, env.keyOutStep)
		if err != nil {
			clear(key)
			return v.failf(keysRefused, "%v; nothing was changed", err)
		}
		defer out.close()
		fmt.Fprintln(env.stderr, "k3sm keys rewrap: saved the new master key to the --key-out file (mode 0600). Keep this file until rewrap reports success, then delete it.")
	}
	defer clear(key)
	err = s.Rewrap(ctx, key)
	if err == nil {
		fmt.Fprintf(env.stdout, "rewrap complete: every entry is sealed under the new master key.\n"+
			"Now delete the %s file.\n"+
			"Backups of the keystore taken before this rewrap no longer open: back up the entries and the master key again.\n"+
			"Fingerprints of opaque entries have changed.\n", keyFlag(out))
		return keysOK
	}
	resumed := errors.Is(err, keystore.ErrRewrapResumed)
	code, next := keysRefused, ""
	if resumed {
		code, next = keysResumed, "\nrun rewrap again with a new key: sudo k3sm keys rewrap --key-out <new file>."
	}
	return v.failf(code, "%v%s\n%s", err, next, keyFileAfterFailure(err, out, resumed))
}

// keyFlag names the flag the run's key file came from: --key-out when this
// run wrote it (out set), else --key-in. Messages name the flag, never the
// path, which may be a value typed in the wrong place.
func keyFlag(out *keyOutFile) string {
	if out != nil {
		return "--key-out"
	}
	return "--key-in"
}

// keysResumeFailed is what rewrap says after keystore.ErrRewrapResumeFailed:
// the run was completing an earlier rewrap under that rewrap's key and
// failed partway, so the earlier key file finishes it.
const keysResumeFailed = "an earlier interrupted rewrap was advanced and did not finish; keep the earlier rewrap's key file; finish with: sudo k3sm keys rewrap --key-in <that earlier file>"

// keysSwapUnsynced is what rewrap says after keystore.ErrRewrapSwapUnsynced:
// the earlier rewrap's swap went through, so a new rewrap retires its key.
const keysSwapUnsynced = "the earlier rewrap's master swap completed but did not sync; run sudo k3sm keys rewrap --key-out FILE again; the earlier rewrap's key file is now a copy of the live master; delete it after this rewrap succeeds"

// keysOwnSwapUnsynced is what rewrap says after keystore.ErrRewrapSwapUnsynced
// on its own swap: the key file is kept, as the live master's only copy
// outside the store.
const keysOwnSwapUnsynced = "the master swap completed but did not sync; this run's key file is now a copy of the live master: keep it until a later rewrap succeeds, then delete it."

// keyFileAfterFailure decides, after a rewrap that did not succeed, what
// becomes of the key file, and says so. A file this run wrote (--key-out) is
// deleted only when the error is keystore.ErrRewrapNotStarted, which the
// store returns only before it writes anything under the key; after any
// other error a resume may need the file, so it is kept. After
// keystore.ErrRewrapResumeFailed the file is kept too, and the operator is
// sent to the earlier rewrap's key file, unless keystore.ErrRewrapSwapUnsynced
// says that rewrap completed: the unused file is deleted, and the operator
// runs a new rewrap. keystore.ErrRewrapSwapUnsynced alone is this run's own
// swap, complete: the file is the live master's copy and is kept. A --key-in file (out nil) is the
// operator's and is never deleted. The delete goes through out, the
// directory handle writeKeyOut checked, never through the path again. It
// names the flag, never the path.
func keyFileAfterFailure(err error, out *keyOutFile, resumed bool) string {
	wrote := out != nil
	if errors.Is(err, keystore.ErrRewrapSwapUnsynced) && !errors.Is(err, keystore.ErrRewrapResumeFailed) {
		// This run's own swap went through: its key is the live master.
		return keysOwnSwapUnsynced
	}
	if errors.Is(err, keystore.ErrRewrapSwapUnsynced) {
		// The earlier rewrap is complete; this run's key was never used.
		if !wrote {
			return keysSwapUnsynced
		}
		if rerr := out.remove(); rerr != nil && !errors.Is(rerr, fs.ErrNotExist) {
			return fmt.Sprintf("%s\nthis run's key was never used; delete the --key-out file by hand: %v", keysSwapUnsynced, pathFailure("remove", "--key-out", rerr))
		}
		return keysSwapUnsynced + "\nthis run's key was never used, so the --key-out file was deleted"
	}
	if errors.Is(err, keystore.ErrRewrapResumeFailed) {
		if wrote {
			return keysResumeFailed + "\nthis run's --key-out file was kept"
		}
		return keysResumeFailed
	}
	if !wrote || !errors.Is(err, keystore.ErrRewrapNotStarted) {
		return fmt.Sprintf("keep the %s file: a resume may need this file; finish with the same key: sudo k3sm keys rewrap --key-in <that file>", keyFlag(out))
	}
	what := "nothing was changed: nothing was sealed under the new key"
	if resumed {
		what = "the key this run drew was never used"
	}
	if rerr := out.remove(); rerr != nil && !errors.Is(rerr, fs.ErrNotExist) {
		return fmt.Sprintf("%s; delete the --key-out file by hand: %v", what, pathFailure("remove", "--key-out", rerr))
	}
	return fmt.Sprintf("%s, so the --key-out file was deleted", what)
}
