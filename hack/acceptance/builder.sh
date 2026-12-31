#!/usr/bin/env bash
#
# k3sm builder acceptance — the runnable proof that `k3sm builder up` brings a
# buildkitd engine up in the cluster and hands `k3sm build` a dial endpoint for
# RUN-capable builds.
#
# TWO TIERS, split by what can be proven without a live cluster:
#
#   CI TIER (always runs, GOARCH=arm64 CGO_ENABLED=1 pinned) — the unit-provable
#   half: the Pod/Service/PVC render (guest-root, NO securityContext, the vm
#   RuntimeClass, the cache mount, the ClusterIP Service), BOTH buildx pins (the
#   in-pod linux asset and the host darwin asset), the host-side fetch/verify
#   refusal, the builder-instance create/repair decision, the `k3sm builder
#   buildx` passthrough, the `k3sm build` engine ROUTING over a faked engine, the
#   SINK MATRIX (the node's image store is the default terminal state; --output
#   additionally writes the artifact) over a faked store, the --push TARGET
#   RESOLUTION table and the store-then-push ORDER (a faked pusher, plus a real
#   upload to an in-process registry on loopback), the lifecycle state machine
#   over a fake kube/exec seam, the buildx ENV SHAPE that suppresses the Docker
#   Desktop deep link without losing the user's registry credentials, and the
#   legible-absence contract.
#
#   LIVE TIER (needs $KUBECONFIG on a vm-capable node) — the engine actually
#   serving. It is PRINTED AS OWED here, not run: it needs a booted vm guest, a
#   real buildkitd worker and a real RUN build, which is the orchestrator's
#   single-node lab step, not a CI leg (CI is disabled).
#
# The GOARCH=arm64 pin is a CORRECTNESS requirement: a Mac's Go toolchain may be
# x86_64-under-Rosetta, and an unpinned build produces an x86_64 binary this
# arm64-only product cannot run.
#
# Usage:
#   hack/acceptance/builder.sh          # CI tier; prints the owed live tier
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
K3SM_ROOT="$(cd "$HERE/../.." && pwd)"
SELF="$HERE/builder.sh"

PASS=0; FAIL=0; PENDING=0
ladder() { if [ "$1" = ok ]; then echo "PASS  $2"; PASS=$((PASS+1)); else echo "FAIL  $2"; FAIL=$((FAIL+1)); fi; }
owed() { echo "OWED  $1"; PENDING=$((PENDING+1)); }

echo "==> k3sm builder acceptance"

# ---- builder.0 — the gate parses and its sources exist ---------------------
b0=ok
[ -f "$SELF" ] && bash -n "$SELF" || b0=no
[ -d "$K3SM_ROOT/pkg/builder" ] || b0=no
[ -f "$K3SM_ROOT/cmd/k3sm/builder.go" ] || b0=no
[ -f "$K3SM_ROOT/pkg/builder/assets/entrypoint.sh" ] || b0=no
ladder "$b0" "builder.0  gate parses (bash -n) + pkg/builder, the CLI and the entrypoint are present"
if [ "$b0" != ok ]; then
	echo "----------------------------------------"
	echo "builder: the gate or its sources are missing/unparseable — nothing else can run" >&2
	echo "builder: $PASS passed, $FAIL failed" >&2
	exit 1
fi

# ---- builder.0b — the embedded entrypoint is a valid POSIX sh script --------
if bash -n "$K3SM_ROOT/pkg/builder/assets/entrypoint.sh" 2>/dev/null; then
	ladder ok "builder.0b the embedded entrypoint parses (bash -n)"
else
	ladder no "builder.0b the embedded entrypoint parses (bash -n)"
fi

# ---- builder.0c — the entrypoint mounts a WORKING cgroup2 unconditionally ---
# The per-container cgroup2 the guest hands us can be an empty, non-functional
# hierarchy; runc then fails every RUN step with "no cgroup mount found in
# mountinfo". The fix stacks a fresh cgroup2 UNCONDITIONALLY (no is_mounted
# guard) and asserts cgroup.controllers appears. This structural check pins that
# posture so a "skip if already mounted" regression cannot land silently.
EP="$K3SM_ROOT/pkg/builder/assets/entrypoint.sh"
b0c=ok
grep -qE 'mount -t cgroup2 none /sys/fs/cgroup' "$EP" || b0c=no
# The cgroup2 mount must NOT sit behind an `is_mounted /sys/fs/cgroup` guard.
grep -qE 'is_mounted[[:space:]]+/sys/fs/cgroup' "$EP" && b0c=no
# And it must verify controllers rather than trust the mount.
grep -qE '/sys/fs/cgroup/cgroup\.controllers' "$EP" || b0c=no
ladder "$b0c" "builder.0c the entrypoint stacks cgroup2 unconditionally and verifies cgroup.controllers"

# ---- Go leg runner (GOARCH=arm64 CGO_ENABLED=1) ----------------------------
GOFLAGS_ENV=(env GOARCH=arm64 CGO_ENABLED=1)

# run_test <id> <min-subtests> <TestName> <pkg>
# Asserts the leg actually RAN its subtests: `go test -run <filter>` EXITS 0 on a
# zero-match filter, so a renamed test would read PASS forever.
run_test() {
	local id="$1" min="$2" name="$3" pkg="$4" out rc=0 ran
	out="$(cd "$K3SM_ROOT" && "${GOFLAGS_ENV[@]}" go test -count=1 -v -run "^${name}\$" "$pkg" 2>&1)" || rc=$?
	if [ "$rc" -ne 0 ]; then
		printf '%s\n' "$out" | tail -30
		ladder no "$id  $name ($pkg) passed"
		return
	fi
	if grep -qE 'no tests to run|no test files' <<<"$out"; then
		ladder no "$id  $name ($pkg) actually RAN — go test reported no tests to run (renamed test?)"
		return
	fi
	ran="$(printf '%s\n' "$out" | grep -cE "^[[:space:]]*--- PASS: ${name}([ /]|$)" || true)"
	if [ "$ran" -ge "$min" ]; then
		ladder ok "$id  $name ($pkg): $ran result(s) passed (min $min)"
	else
		ladder no "$id  $name ($pkg): only $ran passed, want >= $min"
	fi
}

# ---- builder.1 — the Pod/Service/PVC render (the posture) ------------------
# Guest-root with NO securityContext is the load-bearing fact:
# the vm is the isolation boundary and buildkitd needs real root.
run_test "builder.1a" 9 TestPodSpec ./pkg/builder/
run_test "builder.1b" 1 TestServiceSpec ./pkg/builder/
run_test "builder.1c" 1 TestPVCSpec ./pkg/builder/
run_test "builder.1d" 1 TestPodEnvCarriesBuildxPin ./pkg/builder/

# ---- builder.2 — the buildx pin verification ------------------------------
run_test "builder.2a" 3 TestBuildxPinIsWellFormed ./pkg/builder/
run_test "builder.2b" 6 TestValidatePin ./pkg/builder/

# ---- builder.3 — the lifecycle state machine (fake kube/exec seam) ---------
run_test "builder.3a" 6 TestStatus ./pkg/builder/
run_test "builder.3b" 1 TestUpToReady ./pkg/builder/
run_test "builder.3c" 1 TestUpWaitsThenReady ./pkg/builder/
run_test "builder.3d" 1 TestDownKeepsCache ./pkg/builder/
run_test "builder.3e" 3 TestEndpoint ./pkg/builder/
run_test "builder.3f" 1 TestUpCreatesNamespaceBeforePVC ./pkg/builder/
# Delete is the full reset (Pod, Service, cache PVC AND namespace) — the contrast
# to Down, which keeps the cache. builder.3g asserts all four are removed.
run_test "builder.3g" 1 TestDeleteRemovesCacheAndNamespace ./pkg/builder/

# ---- builder.4 — legible-absence + the image-source default ---------------
run_test "builder.4a" 1 TestStatusAbsentIsLegible ./pkg/builder/
run_test "builder.4b" 1 TestDefaultImageIsUpstreamAtMirrorDigest ./pkg/builder/
run_test "builder.4c" 1 TestBuilderAbsentControlPlaneIsLegible ./cmd/k3sm/

# ---- builder.5 — the CLI wiring -------------------------------------------
run_test "builder.5a" 1 TestBuilderConfigMapping ./cmd/k3sm/
run_test "builder.5b" 1 TestParseBuilderArgsDefaults ./cmd/k3sm/
if grep -qF '{name: "builder", mark: verbOpen, run: argsError(runBuilder)}' "$K3SM_ROOT/cmd/k3sm/verbs.go"; then
	ladder ok "builder.5c k3sm builder is dispatched from the verb table"
else
	ladder no "builder.5c k3sm builder is dispatched from the verb table"
fi
run_test "builder.5d" 1 TestBuilderAcceptsDelete ./cmd/k3sm/
# The delete verb must reach mgr.Delete in the runBuilderVerb dispatch switch —
# a grep pins the wiring the arg-parse test cannot see past the cluster boundary.
if grep -qE 'case "delete":' "$K3SM_ROOT/cmd/k3sm/builder.go"; then
	ladder ok "builder.5e k3sm builder delete is dispatched to mgr.Delete"
else
	ladder no "builder.5e k3sm builder delete is dispatched to mgr.Delete"
fi

# ---- builder.6 — the HOST buildx pin and its fetch/verify contract ---------
# The host asset is a SECOND pin (darwin-arm64, same release tag) because the Mac
# runs buildx to drive the engine. Its bytes are verified on every call, and a
# mismatch must install nothing at all.
run_test "builder.6a" 5 TestHostBuildxPinIsWellFormed ./pkg/builder/
run_test "builder.6b" 5 TestEnsureVerifiedBinary ./pkg/builder/
if grep -q 'darwin-arm64' "$K3SM_ROOT/pkg/builder/buildxhost.go"; then
	ladder ok "builder.6c the host pin names the darwin-arm64 asset"
else
	ladder no "builder.6c the host pin names the darwin-arm64 asset"
fi

# ---- builder.7 — the builder instance and the passthrough ------------------
# BUILDX_CONFIG must be k3sm-owned and identical at create and build time, or
# buildx silently falls back to the docker context; the argv after `buildx` is
# never parsed by k3sm.
run_test "builder.7a" 6 TestEnsureBuilderInstance ./pkg/builder/
run_test "builder.7b" 6 TestInstanceEndpoints ./pkg/builder/
run_test "builder.7c" 3 TestBuildxArgsPassThrough ./pkg/builder/
run_test "builder.7d" 2 TestBuildxEnvForcesConfigDir ./pkg/builder/
run_test "builder.7e" 1 TestBuilderAcceptsBuildx ./cmd/k3sm/
run_test "builder.7f" 1 TestBuilderUsageListsBuildx ./cmd/k3sm/
run_test "builder.7g" 1 TestBuilderBuildxNeedsACommand ./cmd/k3sm/
if grep -qE 'case "buildx":' "$K3SM_ROOT/cmd/k3sm/builder.go"; then
	ladder ok "builder.7h k3sm builder buildx is dispatched from runBuilder"
else
	ladder no "builder.7h k3sm builder buildx is dispatched from runBuilder"
fi
# The passthrough must not grow a flag parser: one FlagSet in the buildx path
# would swallow a buildx flag k3sm has never heard of.
if grep -q 'flag\.' "$K3SM_ROOT/cmd/k3sm/builderbuildx.go"; then
	ladder no "builder.7i the buildx passthrough parses no flags of its own"
else
	ladder ok "builder.7i the buildx passthrough parses no flags of its own"
fi

# ---- builder.8 — `k3sm build` routes a RUN Dockerfile to the engine --------
# THE RED→GREEN RUNG. On main a RUN-bearing Dockerfile is REFUSED
# (oci.ErrRunUnsupported); here it must route to the build engine instead, with
# the engine faked at its seam so the routing is provable without a cluster. A
# malformed Dockerfile still fails natively — booting an engine to re-derive a
# syntax error answers nothing.
run_test "builder.8a" 16 TestNeedsBuildEngine ./cmd/k3sm/
run_test "builder.8b" 5 TestBuildRouting ./cmd/k3sm/
run_test "builder.8c" 4 TestEngineBuildPlatform ./cmd/k3sm/
run_test "builder.8d" 1 TestEngineBuildArgs ./cmd/k3sm/
run_test "builder.8e" 2 TestBuildShortFlags ./cmd/k3sm/
run_test "builder.8f" 4 TestEnsureRunning ./pkg/builder/
# The routing must be wired into the real entry point, not only the seam.
if grep -q 'needsBuildEngine(err)' "$K3SM_ROOT/cmd/k3sm/build.go"; then
	ladder ok "builder.8g k3sm build consults the engine classification"
else
	ladder no "builder.8g k3sm build consults the engine classification"
fi

# ---- builder.9: the sink matrix (the registry by default, artifact on request) ---
# Docker parity: `k3sm build -t app:dev .` is followed by naming app:dev in a
# Pod, with nothing in between and no difference between the two build paths.
# The store is faked at its seam, so the CI tier needs no runtimed.
run_test "builder.9a" 6 TestBuildSinkMatrix ./cmd/k3sm/
run_test "builder.9b" 4 TestBuildTagRequiredWithoutOutput ./cmd/k3sm/
# BOTH paths must deliver through the one function, with the one recorder, or
# the two terminal states drift and "which engine built it" becomes visible
# again. The engine path is handed the caller's recorder, not a copy of its own.
C="$K3SM_ROOT/cmd/k3sm"
b9c=ok
grep -q 'deliver(ctx, o, ref, built{' "$C/build.go" || b9c=no
grep -q 'tr.engine(engineFor(record))' "$C/build.go" || b9c=no
grep -q 'return engineBuildRecorded(ctx, o, out, record)' "$C/buildengine.go" || b9c=no
grep -q 'deliver(ctx, o, ref, b, out, record, pushBuilt, ' "$C/buildengine.go" || b9c=no
ladder "$b9c" "builder.9c both build paths deliver through the same store+artifact function"
# The recording is the cluster registry, through the shared upload path, and the
# node's cache is warmed by the daemon's own pull: the CLI never writes the node
# store itself (the daemon is its sole writer). The deprecated LoadImage ingest
# is gone from the CLI, so no command can reach the store around the puller.
b9d=ok
grep -q 'recordInRegistry(pushBuilt, defaultCacheWarmer(), ' "$C/build.go" || b9d=no
grep -q 'recordInto(ctx, ref, b, workDirFromEnv(), push, warm)' "$C/buildstore.go" || b9d=no
grep -q 'if err := push(ctx, target, b, dest); err != nil' "$C/buildstore.go" || b9d=no
grep -q 'if err := warm(ctx, ref); err != nil' "$C/buildstore.go" || b9d=no
grep -q 'imagePull(ctx, runtimev1.NewImagesClient(cc), o, io.Discard)' "$C/buildstore.go" || b9d=no
grep -q 'policy: runtimev1.ImagePullPolicy_IMAGE_PULL_POLICY_ALWAYS, cacheOnly: true' "$C/buildstore.go" || b9d=no
grep -q 'recordInto(ctx, ref, b, o.workDir, push, warm)' "$C/imageload.go" || b9d=no
if grep -q . <<<"$(grep -lE '\.LoadImage\(' "$C"/*.go 2>/dev/null | grep -v '_test\.go$')"; then b9d=no; fi
ladder "$b9d" "builder.9d the recording goes to the cluster registry and the node cache is written only by the daemon's pull"

# ---- builder.10 — `k3sm build --push` (the build→push one-liner) ----------
# THE SECOND RED→GREEN RUNG. On main there is no --push at all: an image reached
# a registry only through a separate `k3sm image push` of an --output layout. The
# resolution table is the load-bearing half — a BARE tag goes to THIS node's
# ingest registry (the push-side mirror of bare-name pull resolution), a tag that
# names a registry is untouched, and a bare tag on a node with no registry is
# REFUSED rather than normalised to Docker Hub, which would publish a private
# image to the internet.
run_test "builder.10a" 12 TestResolvePushTarget ./cmd/k3sm/
run_test "builder.10b" 5 TestBuildPushOrdering ./cmd/k3sm/
run_test "builder.10c" 4 TestBuildPushFlag ./cmd/k3sm/
# The end-to-end rung: a real build, the real upload path, a real registry on
# loopback, and the node's own per-boot credential discovered and presented.
run_test "builder.10d" 2 TestBuildPushToRegistry ./cmd/k3sm/
# The upload must go through the ONE path `k3sm image push` uses. A second
# remote.Write would fork the credential chain, the plain-HTTP selection and the
# failure taxonomy, and the fork is the copy nobody re-reads. The recording,
# --push to another registry, the image verb and load/import all reach
# pushImage/pushIndex, and those are the only uploads in the CLI.
b10e=ok
grep -q 'func pushImage(' "$C/imagepush.go" || b10e=no
grep -q 'if err := pushImage(ctx, target, img, dest); err != nil' "$C/imagepush.go" || b10e=no
grep -q 'return pushIndex(ctx, ref, b.index, dest)' "$C/buildpush.go" || b10e=no
grep -q 'return pushImage(ctx, ref, b.image, dest)' "$C/buildpush.go" || b10e=no
grep -q 'if err := push(ctx, target, b, dest); err != nil' "$C/buildpush.go" || b10e=no
grep -q 'recordInRegistry(pushBuilt, defaultCacheWarmer(), os.Stderr), pushBuilt)' "$C/build.go" || b10e=no
grep -q 'record, pushBuilt, sess.endpoint, platform)' "$C/buildengine.go" || b10e=no
grep -q 'var ingestPusher imagePusher = pushBuilt' "$C/imageload.go" || b10e=no
uploads="$(grep -hE 'remote\.Write(Index)?\(' $(ls "$C"/*.go | grep -v '_test\.go$') | grep -vE '^[[:space:]]*//' | wc -l | tr -d ' ')"
[ "$uploads" = 2 ] || b10e=no
[ "$(grep -cE '^[[:space:]]*if err := remote\.Write(Index)?\(' "$C/imagepush.go")" = 2 ] || b10e=no
ladder "$b10e" "builder.10e both build paths push through the same upload path k3sm image push uses"
# A failed upload says where the image is left. A tag naming the cluster
# registry is uploaded by the recording itself, so --push uploads only what was
# NOT recorded (a foreign tag or --no-record), and its failure names --output or
# nowhere. A recording whose upload succeeded but whose cache warm failed says
# the image is in the cluster registry.
b10f=ok
grep -q 'return name.Tag{}, pushFailure(o, ref, err)' "$C/buildpush.go" || b10f=no
grep -q 'was written to %s and not recorded (%s); push failed: %w' "$C/buildpush.go" || b10f=no
grep -q 'was not recorded (%s) and has no --output; push failed: %w' "$C/buildpush.go" || b10f=no
grep -q 'is in the cluster registry; warming this node' "$C/buildstore.go" || b10f=no
grep -q 'return &cacheWarmError{ref: ref, err: err}' "$C/buildstore.go" || b10f=no
ladder "$b10f" "builder.10f a failed push or cache warm reports where the image is left"

# ---- builder.11 — `--platform` is a first-class target ---------------------
# THE THIRD RED→GREEN RUNG. On main --platform only qualified a build the
# DOCKERFILE had already routed: a COPY-only Dockerfile with --platform
# linux/arm64 built a darwin image. Here the TARGET decides — the native
# packager copies host files into a darwin image and cannot produce a Linux one,
# so an explicit Linux target is an engine build whatever the Dockerfile says.
run_test "builder.11a" 12 TestParsePlatforms ./cmd/k3sm/
run_test "builder.11b" 12 TestBuildPlatformRouting ./cmd/k3sm/
# The engine's guest is arm64 and installs no emulator, which is a fact of THIS
# repo (the entrypoint asserts the arch and adds no binfmt handler), so a RUN
# step for another architecture is refused by name before the engine starts.
if grep -qE 'aarch64\|arm64\) : ;;' "$K3SM_ROOT/pkg/builder/assets/entrypoint.sh"; then
	ladder ok "builder.11c the engine entrypoint pins the guest arch the emulation refusal is derived from"
else
	ladder no "builder.11c the engine entrypoint pins the guest arch the emulation refusal is derived from"
fi
if grep -q 'engineGuestArch = platformArch(enginePlatform)' "$K3SM_ROOT/cmd/k3sm/buildplatform.go"; then
	ladder ok "builder.11d the refusal derives the guest arch from enginePlatform rather than restating it"
else
	ladder no "builder.11d the refusal derives the guest arch from enginePlatform rather than restating it"
fi

# ---- builder.12 — multi-platform delivery ---------------------------------
# Several platforms at once produce an INDEX. --output (as oci) and --push carry
# every platform; this node's store holds one image per name, so it records the
# platform this node's Linux guests run and the summary says which.
run_test "builder.12a" 3 TestSelectStoreImage ./cmd/k3sm/
run_test "builder.12b" 1 TestMultiPlatformDelivery ./cmd/k3sm/
run_test "builder.12c" 4 TestMultiPlatformFormat ./cmd/k3sm/
run_test "builder.12d" 2 TestLayoutSinkWriteIndex ./pkg/oci/

# ---- builder.13 — no Docker Desktop deep link ------------------------------
# A Mac that once used Desktop's build backend made buildx end every build with
# "View build details: docker-desktop://…". buildx (read at v0.17.1; the shipped pin is v0.38.0) gates that print on
# os.Stat($HOME/.docker/desktop-build/.lastaccess) taken from os.UserHomeDir()
# LITERALLY (util/desktop/desktop.go), so the only lever is HOME — and moving
# HOME is safe only because DOCKER_CONFIG hands the credentials back. Both
# halves are one env shape, so one test pins the whole suppression.
run_test "builder.13a" 7 TestBuildxEnvSuppressesTheDesktopLink ./pkg/builder/
# The live half was run on this rig 2026-09-03: `k3sm builder buildx build` and
# `k3sm build` both printed the line before the change and neither prints it
# after, and a --push to an authed registry (credential reachable ONLY through
# the pinned DOCKER_CONFIG) authenticated — the same run with DOCKER_CONFIG
# unpinned is 401, which is what makes the pin load-bearing rather than tidy.
if grep -q 'DOCKER_CONFIG=' "$K3SM_ROOT/pkg/builder/buildxhost.go" && grep -q 'HOME=' "$K3SM_ROOT/pkg/builder/buildxhost.go"; then
	ladder ok "builder.13b the buildx env sets BOTH the redirected HOME and the credential-preserving DOCKER_CONFIG"
else
	ladder no "builder.13b the buildx env sets BOTH the redirected HOME and the credential-preserving DOCKER_CONFIG"
fi

# ---- LIVE TIER (owed — the orchestrator's single-node lab step) ------------
owed "builder.20 live: \`k3sm builder up\` registers a buildkit worker          (needs a vm-capable node)"
owed "builder.21 live: a RUN-containing build through Endpoint() produces an OCI layout"
owed "builder.22 live: \`k3sm builder buildx build --output type=oci,dest=out .\` of a RUN Dockerfile succeeds"
owed "builder.23 live: \`k3sm build -t app:dev .\` on a RUN Dockerfile starts the engine and records app:dev in the store"
owed "builder.23b live: \`k3sm image inspect app:dev\` finds that entry in the node store and a Pod naming app:dev runs (both build paths)"
owed "builder.24 live: \`k3sm image push\` of the layout, then a Pod runs it"
owed "builder.25 live: \`k3sm builder down\` deletes the Pod but keeps the cache PVC"
owed "builder.26 live: \`k3sm builder delete\` removes the Pod, Service, cache PVC AND the namespace (full reset)"
owed "builder.27 live: \`k3sm build -t myapp:v1 --push .\` on a node with --registry-port lands the image in that node's registry and a Pod naming myapp:v1 pulls it back"
owed "builder.28 live: \`k3sm build -t myapp:v1 --push .\` with the registry DISABLED exits non-zero, names --registry-port, and \`k3sm image inspect myapp:v1\` still finds it in the node store"
owed "builder.29 live: \`k3sm build -t myapp:v1 --platform linux/arm64 .\` on a COPY-only Dockerfile produces a LINUX image (k3sm image inspect reports linux/arm64) and a runtimeClassName: vm Pod runs it"
owed "builder.30 live: \`k3sm build -t myapp:v1 --platform linux/arm64,linux/amd64 --format oci -o out .\` writes an index holding both, the store records linux/arm64, and --push publishes the whole index"
owed "builder.31 live: \`k3sm build --platform linux/amd64 .\` on a COPY-only Dockerfile — does buildkit accept a target its worker cannot execute? (the one multi-arch behaviour no offline gate can settle)"

echo "----------------------------------------"
echo "builder: $PASS passed, $FAIL failed, $PENDING OWED (live)"
[ "$FAIL" -eq 0 ] || exit 1
echo "builder: CI TIER GREEN — the LIVE tier is OWED and did NOT run, so this exit 0"
echo "         does NOT mean the engine serves a real build. The orchestrator runs the live tier."
exit 0
