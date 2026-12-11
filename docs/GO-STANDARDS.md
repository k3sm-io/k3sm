# k3sm Go standards

The shared coding standards for every `k3sm.io/*` repo, kept identical across the four
modules.

Targets **darwin/arm64, macOS 26+**. Go **1.26 or later** (each `go.mod` declares `go 1.26.0`).

## Formatting & imports
- `gofmt` (tabs) is non-negotiable — `gofmt -l` must be empty. `goimports` for import grouping.
- Group imports in three blocks: stdlib, third-party, `k3sm.io/*`. One blank line between groups.
- No dead code, no commented-out blocks. Delete it — git remembers.

## Naming
- `MixedCaps` / `mixedCaps`, never `snake_case`. Acronyms keep case: `podID`, `HTTPServer`, `vmnetIP`.
- Package names: short, lowercase, single word, no underscores; the name is part of the API
  (`provider.HostProcess`, not `provider.ProviderHostProcess`). Avoid stutter and `util`/`common` dumps.
- Exported identifiers have a doc comment that **starts with the identifier name**.
- Receivers: short and consistent (`p *HostProcess`), 1–2 letters.

## Errors
- Return errors; **never `panic` in library code** (only `main`/init for truly unrecoverable setup).
- Wrap with context: `fmt.Errorf("create pod %s: %w", name, err)`. Preserve the chain with `%w`.
- Error strings: lowercase, no trailing punctuation. Sentinels via `errors.New`; compare with
  `errors.Is` / `errors.As`, never string matching.
- Check every error. If intentionally ignored, `_ = f()` with a reason, or a `//lint:ignore <Check> <reason>` note (see the staticcheck suppression syntax under Commit gates).

## Context
- `ctx context.Context` is the **first** parameter of any blocking/IO/RPC function.
- Never store a `Context` in a struct. Honor cancellation; pass it down; don't `context.Background()`
  deep in a call tree.

## Package layout
- `cmd/<bin>/` for executables (thin `main`), `pkg/` for importable libraries, `internal/` for
  private packages. A `doc.go` carries the package comment for non-trivial packages.
- **No import cycles.** Shared contracts (gRPC protos, cross-repo Go types, CRD types) live in
  **`k3sm.io/apis`**, which depends on nothing in this org. If you need a shared type, add it to
  `apis` — don't duplicate it or reach sideways.

## Interfaces & types
- Define interfaces at the **consumer**, not the producer. Keep them small (1–3 methods).
- Accept interfaces, return concrete types. Zero values should be usable where practical.
- Use `any` over `interface{}`; avoid empty-interface APIs unless unavoidable.

## Concurrency
- Guard shared state with `sync.Mutex`/`RWMutex`; document the locking discipline in a comment.
  Run `cb` callbacks (e.g. VK `NotifyPods`) **outside** held locks to avoid re-entrancy deadlock.
- Every goroutine has a clear lifetime and a way to stop (`ctx`/done channel). No leaks.
- The sender closes channels, never the receiver. Tests must pass under `-race`; run `go test -race ./...` before a concurrency change.

## Logging
- Structured logging via `log/slog`. No `fmt.Print*` in library code. Levels: Error/Warn/Info/Debug.
- Don't log-and-return the same error (double reporting); log at the boundary that handles it.

## Testing
- Table-driven tests with `t.Run` subtests; descriptive case names. Fixtures in `testdata/`
  (golden files where useful).
- `go test ./...` must pass, and `go test -race ./...` too; the `apis`, `runtimed`, `darwin-net` and `k3sm` gates run `-race`. No network or real privilege in unit tests — fake at
  seams (interfaces). Integration/e2e tests are build-tagged and live separately.
- Unit tests are hermetic. A test never times with the wall clock: it uses an injected clock (a
  small `clock` interface at the consumer, per §Interfaces) or `testing/synctest`, whose bubble
  makes `time.Sleep`, timers and `time.Now` virtual. Listeners bind `127.0.0.1:0` and read the port
  back. No test depends on another test's side effects or on the order tests run in.
- A root check in an integration-tagged test goes through `k3smtest.SkipUnless(t, k3smtest.Root)`
  (`k3sm.io/apis`), never a hand-rolled `os.Geteuid()` gate; `darwin-net`'s gate fails on a raw
  `Geteuid` there.

## Dependencies
- Keep the graph minimal. `go mod tidy` before every commit. Pin versions; no `@latest` in committed go.mod.
- Document every `replace`/`exclude` with a one-line why (e.g. k3sm's `genproto` replace resolves the
  monolith-vs-split ambiguous import).
- **Write it before you import it.** If you need a narrow slice of a library (roughly 300 lines or
  less, with tests), write it in the repo after reading reference implementations. A substantially
  ported function names its upstream file and license in a comment, and the license must be
  Apache-2.0 compatible. Cryptography, TLS, authentication, password hashing, and parsers or
  decompressors of untrusted input are the exception: they stay on maintained libraries however
  little of them you use. Where no broadly accepted library does the job, write it in the repo and
  treat it as security-critical: a security review, fuzz tests with committed seeds, explicit size
  and count limits, and fail-closed handling of anything it does not recognise.
- **Every dependency change is visible and checked.** `hack/deps.lock` records the full module
  graph, and `hack/verify-deps.sh` (run by `hack/ci.sh`) fails on any drift until the lock is
  regenerated with `--update`. A PR that adds or bumps a module explains why the module is needed
  and why an in-repo implementation will not do.
- **Fourteen-day cooldown.** A module version published less than 14 days before adoption fails
  `verify-deps` unless `hack/deps.cooldown-exempt` names it with a reason (an urgent security fix).
- **Verification stays on.** Never set `GOSUMDB`, `GOPROXY`, `GONOSUMDB`, `GONOSUMCHECK`,
  `GOINSECURE`, `GOPRIVATE` or `GOFLAGS` in a way that weakens checksum verification.
  `verify-deps` also fails on any module version with a malicious-package (`MAL-*`) advisory in
  OSV, and `govulncheck` runs in every repo's `hack/ci.sh`.
- Pin every `go install`/`go run` of a remote module to an exact version, and verify every
  downloaded artifact against a pinned digest before use.

## Darwin / cgo
- Prefer `golang.org/x/sys/unix` over raw `syscall`. Use **cgo only when necessary** (darwin SPI
  with no Go binding); isolate it in `*_darwin.go` / cgo-tagged files behind a clean Go interface.
- Document any **private/deprecated SPI** use (sandbox/`libsandbox`, `memorystatus`, `clonefile`) at
  the call site, and keep it behind the swappable abstraction + a CI symbol-canary (see DESIGN.md).
- **CGO posture per repo** (set `CGO_ENABLED` accordingly in build/test):
  - `apis`, `darwin-net` — pure Go (`CGO_ENABLED=0`) for now.
  - `k3sm` — **`CGO_ENABLED=1`** (imports runtimed's cgo-backed capability probes; a CGO=0
    build compiles but reports those capabilities unavailable). kine is **not** embedded: the
    executor runs it as a pinned **child process**, built on demand out-of-module
    (`go install …/kine@pin`, built `CGO_ENABLED=0` against kine's pure-Go
    `modernc.org/sqlite` backend); `mattn/go-sqlite3` is not a
    dependency of any `k3sm.io` module and no longer ships in the kine child either.
  - `runtimed` — **`CGO_ENABLED=1`** (darwin syscall shims).

## Project conventions
- Vanity import paths are `k3sm.io/<repo>` (hosted at `github.com/k3sm-io/<repo>`).
- Reverse-DNS identifiers are `io.k3sm.*` (launchd labels, `os_log` subsystem); annotations/labels
  are `k3sm.io/*`; CRD groups are `<area>.k3sm.io`.

## Commit gates (run before every commit)
```sh
gofmt -l .                  # must print nothing
go vet ./...                # clean
go build ./...              # builds
go test ./...               # passes (run -race too; the k3sm gate does)
hack/verify-boilerplate.sh  # every .go file carries the Apache-2.0 header
go mod tidy                 # no diff
staticcheck -tests=false ./...  # clean (pinned version below)
hack/verify-deps.sh         # module graph matches hack/deps.lock, cooldown, OSV (needs network)
govulncheck ./...           # clean (pinned version below)
```

**staticcheck is pinned**, and this line is where the pin lives:
`go install honnef.co/go/tools/cmd/staticcheck@2026.2.2`. Every repo's `hack/ci.sh` carries the
same version as its `STATICCHECK_VERSION` constant and goes red when the installed binary is
missing or reports any other version, because a different staticcheck reports different findings.
The gate looks for `$(go env GOPATH)/bin/staticcheck-<version>` first, then `staticcheck` on `PATH`,
then `$(go env GOPATH)/bin/staticcheck`, and uses the first that reports exactly the pin. The
versioned name lets two pins be installed side by side while the repos move from one to the other:
`GOBIN=<tmp> go install` the pinned release, then move `<tmp>/staticcheck` to
`$(go env GOPATH)/bin/staticcheck-<version>`. These tools run in a k3sm pod: the install lines here
are the pinned builds inside the pod, never an install on the host Mac (containers only, see
`CONTRIBUTING.md`).
govulncheck is pinned the same way, at `golang.org/x/vuln/cmd/govulncheck@v1.9.0`, in each repo's
`GOVULNCHECK_VERSION`.
- **Scope**: `-tests=false` checks non-test code only. Each repo's `hack/ci.sh` says why at the stage.
- **Suppressions**: one syntax, on the line before the finding:
  `//lint:ignore <Check> <reason>`. A reason is required. `//nolint:...` is golangci-lint's
  spelling and suppresses nothing under bare staticcheck. No file- or package-wide ignores.
- **Bumping the pin**: bump it with the Go toolchain. An older staticcheck cannot read export data
  from a newer Go (2025.1 does not run under go1.27), so a toolchain bump can strand the old pin.
  Change this line and every `STATICCHECK_VERSION` together, and fix the new findings in the same change.

Keep commits small and focused. **Sign off every commit** for the Developer Certificate of Origin (see
`DCO` / `CONTRIBUTING.md`): use `git commit -s`, which adds a `Signed-off-by` line certifying the DCO.
Don't push unless asked.

**Message format.** Commit subjects and PR titles follow **Conventional Commits**; PR bodies follow
a fixed section order. The subject grammar, the closed `type` set, the scope vocabulary (your scope
is the package directory you changed), the breaking-change marking, and the PR-body template are
defined once in **`CONTRIBUTING.md` § Commit messages and pull requests** — this file cites, it does
not restate. The format is **additive**: the sign-off above is still required on every commit.
