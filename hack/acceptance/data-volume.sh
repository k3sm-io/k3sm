#!/usr/bin/env bash
#
# k3sm data volume acceptance gate — the runnable proof that k3sm's data root can live
# on an APFS volume k3sm creates, bounds, mounts, migrates onto and destroys.
#
# The problem it closes: /var/lib/k3sm is a directory on the boot volume, so a
# cluster's images, volumes and datastore compete with the operator's disk for
# the same free space and are bounded by nothing. A k3sm-owned APFS volume with
# a quota gives the data root a ceiling that is enforced by the filesystem, a
# mount posture (nobrowse,nosuid,nodev) Finder and workloads cannot undo, and a
# lifecycle — create, adopt, mount at boot, migrate onto, delete — that is one
# code path (pkg/datavol) rather than a runbook.
#
# TWO TIERS, split by what a single Mac can prove without touching its disk:
#
#   CI TIER (always runs, CGO_ENABLED=1 — k3sm's posture) — the unit-provable
#   halves: the record and its precedence over /etc/fstab, the create/adopt
#   decision table, the idempotent mount, the fail-safe migration, the delete
#   refusals and ordering, the install sequencing, the status rows, the CLI.
#   Plus the structural pins that a later edit would quietly undo: the daemon
#   label and its position in the artifact manifest, the mount-option literal,
#   the refusal text that names the repair command.
#
#   LAB TIER (K3SM_LAB=1, ONE Mac, root) — the only tier that can prove the
#   thing the feature is about: a real APFS volume. It creates its own small
#   scratch volumes under /Library/k3sm-acceptance-datavol/ and destroys them
#   again. It NEVER writes /var/lib/k3sm, /Library/k3sm or /etc/fstab — the
#   rig's real data volume, its record and its fstab line are out of scope by
#   construction, and the helper it drives refuses any path outside the scratch
#   root before it does any disk work. Announced LAB-PENDING when K3SM_LAB is
#   unset; never silently passed. Its last rungs load a REAL launchd oneshot,
#   rendered like io.k3sm.datavol but under a scratch label suffixed with the
#   run's PID, and read the datavol row of `k3sm status` scoped to that label
#   and a scratch record (--datavol-label/--datavol-record/--datavol-root). The
#   real io.k3sm.datavol job and /Library/LaunchDaemons are never touched; that
#   status run only READS the installed state, as every status run does.
#
# Usage:  hack/acceptance/data-volume.sh            # CI tier only
#         K3SM_LAB=1 hack/acceptance/data-volume.sh # + the one-Mac lab tier (root; prompts for sudo)
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
K3SM_ROOT="$(cd "$HERE/../.." && pwd)"
SELF="$HERE/data-volume.sh"

PASS=0; FAIL=0
ladder() { if [ "$1" = ok ]; then echo "PASS  $2"; PASS=$((PASS+1)); else echo "FAIL  $2"; FAIL=$((FAIL+1)); fi; }
lab_pending() { echo "LAB-PENDING  $1"; }

echo "==> k3sm data volume acceptance (the data root on a k3sm-owned APFS volume)"

# ---- data-volume.0 — the gate parses and its sources exist -------------------------
b0=ok
[ -f "$SELF" ] && bash -n "$SELF" || b0=no
[ -f "$K3SM_ROOT/pkg/datavol/seams.go" ] || b0=no
[ -f "$K3SM_ROOT/cmd/k3sm/datavol.go" ] || b0=no
[ -f "$K3SM_ROOT/pkg/install/plist.go" ] || b0=no
[ -f "$K3SM_ROOT/pkg/install/manifest.go" ] || b0=no
[ -f "$K3SM_ROOT/hack/acceptance/data-volume-helper/main.go" ] || b0=no
ladder "$b0" "data-volume.0  gate parses (bash -n) + pkg/datavol/seams.go + cmd/k3sm/datavol.go + pkg/install/{plist,manifest}.go + data-volume-helper present"
if [ "$b0" != ok ]; then
	echo "----------------------------------------"
	echo "data volume: the gate or its wiring source is missing/unparseable — nothing else can run" >&2
	echo "data volume: $PASS passed, $FAIL failed" >&2
	exit 1
fi

# ---- data-volume.1 — the WIRING, read straight out of the source ------------------
# Six properties no unit test can pin, because each is a fact about where a
# literal or a line lives rather than about a function's behaviour.
w=ok
# The literal lives in the order leaf (moved there by the restart-order refactor,
# #928); pkg/install re-exports it, and both halves are pinned.
grep -qE 'DatavolLabel[[:space:]]*=[[:space:]]*"io\.k3sm\.datavol"' "$K3SM_ROOT/pkg/install/order/order.go" || w=no
grep -qE 'DatavolLabel[[:space:]]*=[[:space:]]*order\.DatavolLabel' "$K3SM_ROOT/pkg/install/install.go" || w=no
grep -qE '^[[:space:]]*case DatavolLabel:' "$K3SM_ROOT/pkg/install/plist.go" || w=no
grep -q 'SuccessfulExit' "$K3SM_ROOT/pkg/install/plist.go" || w=no
ladder "$w" "data-volume.1  io.k3sm.datavol is a labelled daemon with a plistContent case and a KeepAlive SuccessfulExit dict"

# The mount daemon must be TORN DOWN LAST and BROUGHT UP FIRST, which the
# manifest expresses as an ordering: the data volume carries everything netd and
# the server write, so a manifest that put netd first would unmount the volume
# out from under the daemons still using it. Since #928 the manifest derives its
# daemon entries from order.Start, so the order is pinned there: the datavol job
# is appended before LongRunning, whose first job is netd.
o=ok
ORDER_GO="$K3SM_ROOT/pkg/install/order/order.go"
grep -q 'order\.Start(' "$K3SM_ROOT/pkg/install/manifest.go" || o=no
dv_line="$(grep -nE 'Job\{Label: DatavolLabel' "$ORDER_GO" | sed -n 1p | cut -d: -f1 || true)"
nd_line="$(grep -nE 'append\(jobs, LongRunning\(r\)' "$ORDER_GO" | sed -n 1p | cut -d: -f1 || true)"
if [ -z "$dv_line" ] || [ -z "$nd_line" ] || [ "$dv_line" -ge "$nd_line" ]; then o=no; fi
grep -qE 'return \[\]Job\{\{Label: NetdLabel\}' "$ORDER_GO" || o=no
ladder "$o" "data-volume.1  the datavol job precedes netd in order.Start, which artifactManifest uses (lines ${dv_line:-?} < ${nd_line:-?})"

r=ok
grep -q 'k3sm datavol mount' <<<"$(grep -A4 'func Refusal' "$K3SM_ROOT/pkg/dataroot/dataroot.go")" || r=no
grep -q '/Library/Preferences/io\.k3sm\.datavol\.json' "$K3SM_ROOT/pkg/dataroot/record.go" || r=no
ladder "$r" "data-volume.1  the shadowed-root refusal names \`sudo k3sm datavol mount\` + the record path literal is pkg/dataroot's"

# The helper is a `go run` tool in hack/, deliberately NOT hidden verbs on the
# shipped binary: a privileged create/migrate primitive reachable from the
# product's argv is a primitive an operator can reach by accident.
h=ok
if grep -rq '_ensure\|_migrate' "$K3SM_ROOT/cmd/"; then h=no; fi
ladder "$h" "data-volume.1  no hidden _ensure/_migrate verb leaked into cmd/ (the gate drives pkg/datavol through hack/acceptance/data-volume-helper)"

m=ok
grep -q 'nobrowse,nosuid,nodev' "$K3SM_ROOT/pkg/datavol/seams.go" || m=no
grep -q '"crypto/rand"' "$K3SM_ROOT/pkg/datavol/ensure.go" || m=no
ladder "$m" "data-volume.1  MountOptions is the one nobrowse,nosuid,nodev literal + the passphrase comes from crypto/rand"

# ---- Go leg runner ---------------------------------------------------------
# GOARCH is pinned to arm64: a Mac whose Go toolchain is itself x86_64-under-
# Rosetta would otherwise build the wrong arch for a darwin/arm64-only product.
#
# run_test <id> <min-subtests> <TestName> <pkg> <dir> <cgo>
# Asserts the leg actually RAN: `go test -run <filter>` EXITS 0 on a zero-match
# filter, so a renamed test would read PASS forever. Each leg fails unless the
# top-level `--- PASS: <TestName>` line is present and the subtest count meets
# the pinned minimum (0 for a leg with no subtests). The minimums are the counts
# the branch actually carries, so DELETING a case reddens the gate.
run_test() {
	local id="$1" min="$2" name="$3" pkg="$4" dir="$5" cgo="$6" out rc=0 ran
	out="$(cd "$dir" && env GOARCH=arm64 CGO_ENABLED="$cgo" go test -count=1 -v -run "^${name}\$" "$pkg" 2>&1)" || rc=$?
	if [ "$rc" -ne 0 ]; then
		printf '%s\n' "$out" | tail -30
		ladder no "$id  $name ($pkg) passed"
		return
	fi
	if grep -qE 'no tests to run|no test files' <<<"$out"; then
		ladder no "$id  $name ($pkg) actually RAN — go test reported no tests to run (renamed test?)"
		return
	fi
	if ! grep -qE "^[[:space:]]*--- PASS: ${name}( |\$)" <<<"$out"; then
		ladder no "$id  $name ($pkg) actually RAN — no top-level --- PASS line"
		return
	fi
	ran="$(printf '%s\n' "$out" | grep -cE "^[[:space:]]*--- PASS: ${name}/" || true)"
	if [ "$ran" -ge "$min" ]; then
		ladder ok "$id  $name ($pkg): $ran subtests passed (min $min)"
	else
		ladder no "$id  $name ($pkg): only $ran subtests passed, want >= $min"
	fi
}

# ---- data-volume.2 — the declaration: the record and its precedence ---------------
run_test "data-volume.2" 7 TestReadDeclaresFromRecord ./pkg/dataroot/ "$K3SM_ROOT" 1

# ---- data-volume.3 — pkg/datavol: the volume lifecycle ----------------------------
# TestEnsureCreatesOrAdopts is the leg that matters most: it is the decision
# table for "is this volume k3sm's", and every wrong answer in it either adopts
# a stranger's volume or creates a second one over a live data root.
run_test "data-volume.3" 17 TestEnsureCreatesOrAdopts ./pkg/datavol/ "$K3SM_ROOT" 1
run_test "data-volume.3" 7 TestMountRecordedIsIdempotent ./pkg/datavol/ "$K3SM_ROOT" 1
run_test "data-volume.3" 3 TestMountRecordedRefuses ./pkg/datavol/ "$K3SM_ROOT" 1
run_test "data-volume.3" 9 TestMigrateFailsSafe ./pkg/datavol/ "$K3SM_ROOT" 1
run_test "data-volume.3" 5 TestEnsureFstabLine ./pkg/datavol/ "$K3SM_ROOT" 1
run_test "data-volume.3" 4 TestRemoveFstabLine ./pkg/datavol/ "$K3SM_ROOT" 1
run_test "data-volume.3" 8 TestDeleteRefuses ./pkg/datavol/ "$K3SM_ROOT" 1
run_test "data-volume.3" 6 TestDeleteSequence ./pkg/datavol/ "$K3SM_ROOT" 1
run_test "data-volume.3" 14 TestParseSize ./pkg/datavol/ "$K3SM_ROOT" 1
run_test "data-volume.3" 7 TestPlistDictReader ./pkg/datavol/ "$K3SM_ROOT" 1

# ---- data-volume.4 — pkg/install: the sequencing -----------------------------------
run_test "data-volume.4" 6 TestInstallWithDataVolumeSequencing ./pkg/install/ "$K3SM_ROOT" 1
run_test "data-volume.4" 0 TestDatavolPlist ./pkg/install/ "$K3SM_ROOT" 1

# ---- data-volume.5 — pkg/status and the CLI ---------------------------------------
run_test "data-volume.5" 8 TestDataRootRowNamesVolume ./pkg/status/ "$K3SM_ROOT" 1
run_test "data-volume.5" 4 TestInstallRowCountsDatavolPlist ./pkg/status/ "$K3SM_ROOT" 1
run_test "data-volume.5" 5 TestOneshotRow ./pkg/status/ "$K3SM_ROOT" 1
run_test "data-volume.5" 6 TestInstallFlagsDataVolume ./cmd/k3sm/ "$K3SM_ROOT" 1
run_test "data-volume.5" 3 TestDatavolStatusJSONShape ./cmd/k3sm/ "$K3SM_ROOT" 1
run_test "data-volume.5" 4 TestDatavolStatusUsedSource ./cmd/k3sm/ "$K3SM_ROOT" 1

# ---- data-volume.6 — the packages are formatted and vet-clean ---------------------
DATAVOL_PKGS="./pkg/dataroot/... ./pkg/datavol/... ./pkg/install/... ./pkg/status/... ./cmd/k3sm/... ./hack/acceptance/data-volume-helper/..."
f=ok
unformatted="$(cd "$K3SM_ROOT" && gofmt -l pkg/dataroot pkg/datavol pkg/install pkg/status cmd/k3sm hack/acceptance/data-volume-helper 2>&1 || true)"
[ -z "$unformatted" ] || { printf '%s\n' "$unformatted"; f=no; }
ladder "$f" "data-volume.6  gofmt -l is empty over the data-volume packages"

v=ok
vetout="$(cd "$K3SM_ROOT" && env GOARCH=arm64 CGO_ENABLED=1 go vet $DATAVOL_PKGS 2>&1)" || v=no
[ "$v" = ok ] || printf '%s\n' "$vetout" | tail -20
ladder "$v" "data-volume.6  go vet is clean over the data-volume packages (CGO_ENABLED=1)"

# ============================================================================
# LAB TIER — ONE MAC, ROOT, REAL APFS VOLUMES (K3SM_LAB=1).
# ============================================================================
SCRATCH_ROOT=/Library/k3sm-acceptance-datavol

if [ "${K3SM_LAB:-}" != 1 ]; then
	echo "----------------------------------------"
	echo "LAB tier (ONE Mac, root; set K3SM_LAB=1 to run — it creates and destroys real APFS volumes under $SCRATCH_ROOT):"
	lab_pending "data-volume.L0  the boot APFS container is discoverable and has >= 4 GiB free"
	lab_pending "data-volume.L1  a created volume is case-sensitive APFS, quota-capped, mounted nobrowse,nosuid,nodev, un-indexed and Time-Machine-excluded"
	lab_pending "data-volume.L2  statfs reports the quota, a 1 GiB write lands on the volume, and a write past the cap fails with ENOSPC"
	lab_pending "data-volume.L3  after an unmount, \`k3sm datavol mount --record\` remounts it and hands it to _k3sm"
	lab_pending "data-volume.L4  an encrypted volume's passphrase is in the System keychain and \`datavol mount\` unlocks a locked volume"
	lab_pending "data-volume.L5  \`k3sm datavol delete --yes\` destroys the volume, the record, the mount point and the keychain item"
	lab_pending "data-volume.L6  a plain data root migrates onto a volume with every file and the datastore's bytes intact, leaving .pre-volume behind"
	lab_pending "data-volume.L7  the scratch oneshot plist carries the key fields of pkg/install's DatavolPlist template and parses as a plist"
	lab_pending "data-volume.L8  a real oneshot under a PID-suffixed scratch label exits 0 and \`k3sm status --datavol-label/--datavol-record\` reports its datavol row ok from that exit"
	lab_pending "data-volume.L9  the same label re-bootstrapped onto a failing invocation exits non-zero and the datavol row renders failed with that exit"
	lab_pending "data-volume.L10 after cleanup no scratch launchd job, no scratch volume and no scratch tree remains"
	echo
	echo "  It runs on ONE Mac and needs root. Nothing it touches is the lab host's: every"
	echo "  path lives under $SCRATCH_ROOT, and /var/lib/k3sm, /Library/k3sm and"
	echo "  /etc/fstab are never written (the helper refuses any other path). L8/L9's"
	echo "  scoped \`k3sm status\` reads the installed state the report always reads, and"
	echo "  their launchd job is a scratch label, never io.k3sm.datavol."
else
	echo "----------------------------------------"
	echo "LAB tier: creating real APFS volumes under $SCRATCH_ROOT (root; each step prompts sudo as needed)"

	GATE_DIR="$SCRATCH_ROOT/gate-$$"
	MP="$GATE_DIR/mnt"
	REC="$GATE_DIR/record.json"
	MP_E="$GATE_DIR/mnt-e"
	REC_E="$GATE_DIR/record-e.json"
	SRC="$GATE_DIR/src"
	REC_M="$GATE_DIR/record-m.json"
	STAGING="$GATE_DIR/staging"
	K3SM_BIN="$GATE_DIR/k3sm"
	VOL="k3sm-gate-$$"
	VOL_E="k3sm-gate-${$}e"
	VOL_M="k3sm-gate-${$}m"
	GO_BIN="$(command -v go)"
	GOWORK_FILE="${GOWORK:-$(go env GOWORK)}"
	CREATED_UUIDS=""
	# The scratch oneshot. Its label is suffixed with this run's PID and is
	# never io.k3sm.datavol; its plist, log and failing record live in the
	# scratch tree, not in /Library/LaunchDaemons.
	ONESHOT_LABEL="io.k3sm.datavol.gate-$$"
	ONESHOT_PLIST="$GATE_DIR/$ONESHOT_LABEL.plist"
	ONESHOT_LOG="$GATE_DIR/oneshot.log"
	BAD_REC="$GATE_DIR/record-bad.json"

	# Registered BEFORE the first mutation. It unmounts and destroys every
	# volume this run created (by UUID, and by name for one that was created
	# but whose UUID never reached us), drops the keychain items, and removes
	# the scratch tree. It never names a path outside $SCRATCH_ROOT.
	cleanup() {
		echo "--- data-volume cleanup: removing this run's launchd job, volumes, records and directories"
		# The scratch oneshot goes FIRST: a loaded job with KeepAlive-on-failure
		# would otherwise respawn into the volumes being destroyed below. bootout
		# of a label that was never bootstrapped is a harmless error.
		sudo launchctl bootout "system/$ONESHOT_LABEL" >/dev/null 2>&1 || true
		for u in $CREATED_UUIDS; do
			sudo diskutil unmount force "$u" >/dev/null 2>&1 || true
			sudo diskutil apfs deleteVolume "$u" >/dev/null 2>&1 || true
			sudo security delete-generic-password -s "$u" /Library/Keychains/System.keychain >/dev/null 2>&1 || true
		done
		for n in "$VOL" "$VOL_E" "$VOL_M"; do
			sudo diskutil unmount force "$n" >/dev/null 2>&1 || true
			sudo diskutil apfs deleteVolume "$n" >/dev/null 2>&1 || true
		done
		for d in "$MP" "$MP_E" "$SRC" "$STAGING"; do
			sudo diskutil unmount force "$d" >/dev/null 2>&1 || true
		done
		sudo rm -rf "$GATE_DIR"
	}
	trap cleanup EXIT

	# helper_uuid <verb> <args...> — runs data-volume-helper under sudo with the
	# toolchain environment passed through explicitly (sudo drops it), echoes
	# its output, and records the UUID it printed so cleanup can destroy the
	# volume even if a later rung fails.
	HELPER_OUT=""
	HELPER_UUID=""
	helper() {
		local rc=0
		HELPER_OUT="$(cd "$K3SM_ROOT" && sudo env GOWORK="$GOWORK_FILE" GOARCH=arm64 CGO_ENABLED=1 \
			"$GO_BIN" run ./hack/acceptance/data-volume-helper "$@" 2>&1)" || rc=$?
		printf '%s\n' "$HELPER_OUT" | sed 's/^/    | /'
		HELPER_UUID="$(printf '%s\n' "$HELPER_OUT" | sed -n 's/^uuid=//p' | sed -n 1p)"
		if [ -n "$HELPER_UUID" ]; then CREATED_UUIDS="$CREATED_UUIDS $HELPER_UUID"; fi
		return $rc
	}

	# plist_volume <key> <uuid> — one volume's field from the container listing.
	plist_volume() {
		diskutil apfs list -plist "$CONTAINER" | plutil -convert json -o - - | python3 -c '
import json,sys
key,want=sys.argv[1],sys.argv[2].upper()
for c in json.load(sys.stdin).get("Containers",[]):
    for v in c.get("Volumes",[]):
        if str(v.get("APFSVolumeUUID","")).upper()==want:
            print(v.get(key,"")); raise SystemExit(0)
raise SystemExit(1)' "$1" "$2"
	}

	# mountedAt <dir> — a mount point is a directory whose device differs from
	# its parent's. The one test that survives macOS printing resolved paths.
	mountedAt() { [ "$(stat -f %d "$1" 2>/dev/null)" != "$(stat -f %d "$(dirname "$1")" 2>/dev/null)" ]; }

	# json_field <dotted.path> — one number out of `datavol status -o json`, on
	# stdin. A missing key reads 0 so a malformed report reddens the rung below
	# rather than aborting the gate on an integer compare.
	json_field() { python3 -c 'import json,sys
d=json.load(sys.stdin)
for k in sys.argv[1].split("."):
    d = d.get(k) if isinstance(d, dict) else None
print(d if isinstance(d, int) else 0)' "$1"; }

	# ---- data-volume.L0 — the lab host can host the tier at all ------------------------
	# A missing diskutil or a full container is a HARD FAIL, never a skip: a
	# green that quietly ran no lab rung would mean "data volume was not checked".
	CONTAINER=""
	FREE=0
	l0=ok
	command -v diskutil >/dev/null 2>&1 || l0=no
	command -v python3 >/dev/null 2>&1 || l0=no
	if [ "$l0" = ok ]; then
		CONTAINER="$(diskutil info -plist / | plutil -extract APFSContainerReference raw -o - - 2>/dev/null || true)"
		[ -n "$CONTAINER" ] || l0=no
	fi
	if [ "$l0" = ok ]; then
		FREE="$(diskutil apfs list -plist "$CONTAINER" | plutil -extract Containers.0.CapacityFree raw -o - - 2>/dev/null || echo 0)"
		[ "$FREE" -ge $((4 * 1024 * 1024 * 1024)) ] || l0=no
	fi
	ladder "$l0" "data-volume.L0  boot APFS container ${CONTAINER:-<unknown>} has $FREE bytes free (>= 4 GiB) and diskutil/python3 are present"
	if [ "$l0" != ok ]; then
		echo "----------------------------------------"
		echo "data volume: the lab tier cannot run on this Mac (no diskutil/python3, or < 4 GiB free) — nothing below was checked" >&2
		echo "data volume: $PASS passed, $FAIL failed" >&2
		exit 1
	fi

	sudo mkdir -p "$GATE_DIR"

	# The lane's own binary, built to the scratch tree. Every `k3sm datavol`
	# rung below runs THIS build, never whatever is installed at /usr/local/bin.
	b=ok
	BUILD_TMP="$(mktemp -d)"
	(cd "$K3SM_ROOT" && env GOARCH=arm64 CGO_ENABLED=1 go build -o "$BUILD_TMP/k3sm" ./cmd/k3sm) || b=no
	if [ "$b" = ok ]; then sudo cp "$BUILD_TMP/k3sm" "$K3SM_BIN" || b=no; fi
	rm -rf "$BUILD_TMP"
	ladder "$b" "data-volume.Lb  the lane's cmd/k3sm builds and is staged at $K3SM_BIN"

	# ---- data-volume.L1 — a created volume has every property k3sm claims ---------
	QUOTA=$((2 * 1024 * 1024 * 1024))
	l1=ok
	helper ensure --name "$VOL" --size 2g --mountpoint "$MP" --record "$REC" || l1=no
	UUID="$HELPER_UUID"
	[ -n "$UUID" ] || l1=no
	if [ "$l1" = ok ]; then
		fsname="$(diskutil info -plist "$UUID" | plutil -extract FilesystemName raw -o - - 2>/dev/null || true)"
		[ "$fsname" = "Case-sensitive APFS" ] || { echo "    FilesystemName=$fsname"; l1=no; }
		gotquota="$(plist_volume CapacityQuota "$UUID" 2>/dev/null || echo 0)"
		[ "$gotquota" = "$QUOTA" ] || { echo "    CapacityQuota=$gotquota want $QUOTA"; l1=no; }
		mountline="$(mount | grep -F " on $MP " || true)"
		for opt in nobrowse nosuid nodev; do
			grep -q "$opt" <<<"$mountline" || { echo "    mount line lacks $opt: $mountline"; l1=no; }
		done
		# The scratch mount point is root-owned 0700, so both of these answer
		# [UNKNOWN] / "invalid path" when run unprivileged — they are asked as
		# root, which is also how the installer asks them.
		sudo test -f "$MP/.metadata_never_index" || { echo "    no .metadata_never_index marker"; l1=no; }
		md="$(sudo mdutil -s "$MP" 2>&1 || true)"
		grep -qiE 'indexing disabled|unknown indexing state' <<<"$md" || { echo "    mdutil -s: $md"; l1=no; }
		# A nobrowse volume is not tracked by Spotlight at all, so "unknown
		# indexing state" and "Indexing disabled" both mean not indexed.
		tm="$(sudo tmutil isexcluded "$MP" 2>&1 || true)"
		grep -q '\[Excluded\]' <<<"$tm" || { echo "    tmutil isexcluded: $tm"; l1=no; }
	fi
	ladder "$l1" "data-volume.L1  $VOL is case-sensitive APFS, quota $QUOTA, mounted nobrowse/nosuid/nodev at $MP, un-indexed and TM-excluded"

	# ---- data-volume.L2 — the quota is real, and it bounds THIS volume ------------
	l2=ok
	st_json="$(sudo "$K3SM_BIN" datavol status --record "$REC" -o json 2>&1)" || l2=no
	if [ "$l2" = ok ]; then
		total="$(printf '%s' "$st_json" | json_field statfs.totalBytes)"
		if [ "$total" -gt $((QUOTA + 64 * 1024 * 1024)) ]; then
			echo "    statfs.totalBytes=$total exceeds the quota by more than 64 MiB"; l2=no
		fi
		avail_before="$(printf '%s' "$st_json" | json_field statfs.availBytes)"
		boot_used_before="$(df -k / | awk 'NR==2 {print $3}')"
		boot_avail_before="$(df -k / | awk 'NR==2 {print $4}')"
		sudo dd if=/dev/zero of="$MP/fill" bs=1m count=1024 status=none 2>/dev/null || { echo "    the 1 GiB write failed"; l2=no; }
		avail_after="$(sudo "$K3SM_BIN" datavol status --record "$REC" -o json | json_field statfs.availBytes)"
		boot_used_after="$(df -k / | awk 'NR==2 {print $3}')"
		boot_avail_after="$(df -k / | awk 'NR==2 {print $4}')"
		dropped=$((avail_before - avail_after))
		[ "$dropped" -ge $((1024 * 1024 * 1024)) ] || { echo "    the volume's availBytes fell by only $dropped"; l2=no; }
		# The BOOT VOLUME'S OWN USAGE is what must not move: an APFS volume's
		# bytes come out of the shared container, so `df /`'s AVAILABLE column
		# necessarily follows this write down (it reports container free space).
		# Used is the discriminator — it is per-volume, and the whole claim is
		# that the gigabyte landed on the data volume and not on the system one.
		boot_used_delta=$(((boot_used_after - boot_used_before) * 1024))
		[ "${boot_used_delta#-}" -lt $((256 * 1024 * 1024)) ] || { echo "    the boot volume's used bytes moved by $boot_used_delta"; l2=no; }
		echo "    NOTE  df / avail went $boot_avail_before KiB -> $boot_avail_after KiB (shared container free space, expected to follow the write)"
		# Past the cap: the quota is enforced by the filesystem, not by k3sm.
		dd_err="$(sudo dd if=/dev/zero of="$MP/overflow" bs=1m count=2048 2>&1 >/dev/null || true)"
		grep -q 'No space left on device' <<<"$dd_err" || { echo "    a write past the cap did not report ENOSPC: $dd_err"; l2=no; }
		sudo rm -f "$MP/fill" "$MP/overflow"
	fi
	ladder "$l2" "data-volume.L2  statfs reports the quota, a 1 GiB write lands on the volume, and a write past the cap fails with ENOSPC"

	# ---- data-volume.L3 — the mount verb is the boot path -------------------------
	l3=ok
	sudo diskutil unmount "$MP" >/dev/null 2>&1 || { echo "    could not unmount $MP"; l3=no; }
	if mountedAt "$MP"; then echo "    $MP is still a mount point after the unmount"; l3=no; fi
	sudo "$K3SM_BIN" datavol mount --record "$REC" || { echo "    k3sm datavol mount failed"; l3=no; }
	mountedAt "$MP" || { echo "    $MP is not a mount point after k3sm datavol mount"; l3=no; }
	if id -u _k3sm >/dev/null 2>&1; then
		owner="$(stat -f %Su "$MP" 2>/dev/null || true)"
		[ "$owner" = "_k3sm" ] || { echo "    $MP is owned by ${owner:-<unknown>}, want _k3sm"; l3=no; }
	else
		echo "    NOTE  the _k3sm service user does not exist on this Mac; the ownership assertion is skipped"
	fi
	ladder "$l3" "data-volume.L3  after an unmount, \`k3sm datavol mount --record\` remounts $MP by device id and hands it to _k3sm"

	# ---- data-volume.L4 — encryption: the keychain holds the only copy ------------
	l4=ok
	helper ensure --name "$VOL_E" --size 2g --mountpoint "$MP_E" --record "$REC_E" --encrypt || l4=no
	UUID_E="$HELPER_UUID"
	[ -n "$UUID_E" ] || l4=no
	if [ "$l4" = ok ]; then
		sudo security find-generic-password -s "$UUID_E" /Library/Keychains/System.keychain >/dev/null 2>&1 || { echo "    no System-keychain item for $UUID_E"; l4=no; }
		sudo diskutil unmount "$MP_E" >/dev/null 2>&1 || { echo "    could not unmount $MP_E"; l4=no; }
		# Unmounting an encrypted APFS volume locks it on macOS 26 (proven on the
		# rig: lockVolume afterwards answers "already locked" and exits 1), so the
		# explicit lock is best-effort and the Locked= read below is the assertion.
		sudo diskutil apfs lockVolume "$UUID_E" >/dev/null 2>&1 || true
		locked="$(diskutil info -plist "$UUID_E" | plutil -extract Locked raw -o - - 2>/dev/null || true)"
		[ "$locked" = "true" ] || { echo "    Locked=$locked after apfs lockVolume"; l4=no; }
		sudo "$K3SM_BIN" datavol mount --record "$REC_E" || { echo "    k3sm datavol mount did not unlock and mount $UUID_E"; l4=no; }
		mountedAt "$MP_E" || { echo "    $MP_E is not a mount point after the unlock"; l4=no; }
	fi
	ladder "$l4" "data-volume.L4  an encrypted volume's passphrase lives in the System keychain and \`datavol mount\` unlocks a locked volume"

	# ---- data-volume.L5 — delete removes every trace ------------------------------
	l5=ok
	sudo "$K3SM_BIN" datavol delete --yes --record "$REC" || { echo "    delete failed for $REC"; l5=no; }
	sudo "$K3SM_BIN" datavol delete --yes --record "$REC_E" || { echo "    delete failed for $REC_E"; l5=no; }
	for u in "$UUID" "$UUID_E"; do
		if diskutil info "$u" >/dev/null 2>&1; then echo "    volume $u survived the delete"; l5=no; fi
	done
	for f in "$REC" "$REC_E"; do
		if sudo test -e "$f"; then echo "    record $f survived the delete"; l5=no; fi
	done
	for d in "$MP" "$MP_E"; do
		if sudo test -e "$d"; then echo "    mount point $d survived the delete"; l5=no; fi
	done
	if sudo security find-generic-password -s "$UUID_E" /Library/Keychains/System.keychain >/dev/null 2>&1; then
		echo "    the keychain item for $UUID_E survived the delete"; l5=no
	fi
	ladder "$l5" "data-volume.L5  \`k3sm datavol delete --yes\` destroyed both volumes, their records, their mount points and the keychain item"

	# ---- data-volume.L6 — the migration carries the datastore across --------------
	# 200 files, one of them the kine datastore: Migrate verifies counts, sizes,
	# modes and ownership for the tree and the sha256 of server/db/state.db, so
	# the rung asserts the same two facts from outside the code under test.
	l6=ok
	sudo /bin/bash -c 'set -e; src="$1"; mkdir -p "$src/server/db"
		for i in $(seq 1 199); do printf "data-volume fixture file %s\n" "$i" > "$src/f$i.txt"; done
		dd if=/dev/urandom of="$src/server/db/state.db" bs=1024 count=64 status=none' _ "$SRC" || l6=no
	want_sha="$(sudo shasum -a 256 "$SRC/server/db/state.db" | awk '{print $1}')"
	want_files="$(sudo find "$SRC" -type f | wc -l | tr -d ' ')"
	helper migrate --name "$VOL_M" --size 2g --from "$SRC" --record "$REC_M" --staging "$STAGING" || l6=no
	stats_line="$(printf '%s\n' "$HELPER_OUT" | grep -E '^files=' | sed -n 1p || true)"
	if [ "$l6" = ok ]; then
		mountedAt "$SRC" || { echo "    $SRC is not a mount point after the migration"; l6=no; }
		sudo test -d "$SRC.pre-volume" || { echo "    $SRC.pre-volume is missing — the old data root was not preserved"; l6=no; }
		# The migrated tree is now a mounted volume, and macOS puts .Trashes,
		# .fseventsd and friends at its root; .Trashes is unreadable even by
		# root (EPERM), which under set -e would abort the gate mid-rung. Prune
		# the metadata entries the product's verify walk also ignores.
		got_files="$(sudo find "$SRC" \( -name .Trashes -o -name .fseventsd -o -name .Spotlight-V100 -o -name .TemporaryItems -o -name .DocumentRevisions-V100 \) -prune -o -type f ! -name .k3sm-datavol ! -name .metadata_never_index ! -name .DS_Store -print 2>/dev/null | wc -l | tr -d ' ')"
		[ "$got_files" = "$want_files" ] || { echo "    $got_files files on the volume, $want_files at the source"; l6=no; }
		got_sha="$(sudo shasum -a 256 "$SRC/server/db/state.db" | awk '{print $1}')"
		[ "$got_sha" = "$want_sha" ] || { echo "    state.db hashes $got_sha on the volume, $want_sha at the source"; l6=no; }
		grep -q 'copy=' <<<"$stats_line" || { echo "    the stats line does not name a copy duration: $stats_line"; l6=no; }
		grep -q 'verify=' <<<"$stats_line" || { echo "    the stats line does not name a verify duration: $stats_line"; l6=no; }
	fi
	ladder "$l6" "data-volume.L6  $want_files files and the datastore's bytes migrated onto $VOL_M, .pre-volume preserved ($stats_line)"

	# ---- data-volume.L7..L10 — the datavol row against a REAL launchd oneshot -----
	# Every rung above drives the CLI directly. These load the mount oneshot
	# into launchd — rendered as pkg/install renders io.k3sm.datavol, but under
	# $ONESHOT_LABEL, running the staged tree build, mounting the L6 volume from
	# its scratch record — and read the row `k3sm status` sources from the job's
	# last exit, scoped to that label, record and data root.

	# oneshot_plist <record> — the scratch oneshot's plist on stdout. It is
	# written the way renderPlist writes DatavolPlist (L7 pins the parity):
	# root (no UserName), `datavol mount`, RunAtLoad, KeepAlive only on a
	# failed exit, launchd's ten-second throttle.
	oneshot_plist() {
		cat <<PLIST
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key>
  <string>$ONESHOT_LABEL</string>
  <key>ProgramArguments</key>
  <array>
    <string>$K3SM_BIN</string>
    <string>datavol</string>
    <string>mount</string>
    <string>--record</string>
    <string>$1</string>
  </array>
  <key>RunAtLoad</key>
  <true/>
  <key>KeepAlive</key>
  <dict>
    <key>SuccessfulExit</key>
    <false/>
  </dict>
  <key>ThrottleInterval</key>
  <integer>10</integer>
  <key>StandardOutPath</key>
  <string>$ONESHOT_LOG</string>
  <key>StandardErrorPath</key>
  <string>$ONESHOT_LOG</string>
</dict>
</plist>
PLIST
	}

	# oneshot_load <record> — (re)write the plist root:wheel 0644, as launchd
	# requires of a system-domain job, and bootstrap it.
	oneshot_load() {
		oneshot_plist "$1" | sudo tee "$ONESHOT_PLIST" >/dev/null
		sudo chown root:wheel "$ONESHOT_PLIST"
		sudo chmod 0644 "$ONESHOT_PLIST"
		sudo launchctl bootstrap system "$ONESHOT_PLIST"
	}

	# oneshot_unload — bootout, then wait until launchd has actually let go of
	# the label: a bootstrap racing an unfinished bootout fails with EIO.
	oneshot_unload() {
		sudo launchctl bootout "system/$ONESHOT_LABEL" >/dev/null 2>&1 || true
		for _ in $(seq 1 50); do
			sudo launchctl print "system/$ONESHOT_LABEL" >/dev/null 2>&1 || return 0
			sleep 0.2
		done
		return 1
	}

	# oneshot_key <key> — one `key = value` scalar from launchctl print (the
	# first occurrence, as pkg/status's parser takes it).
	oneshot_key() {
		sudo launchctl print "system/$ONESHOT_LABEL" 2>/dev/null |
			sed -n "s/^[[:space:]]*$1 = //p" | sed -n 1p || true
	}

	# oneshot_wait <want> — poll until the job has run and exited with a code
	# matching <want> (zero or nonzero) and is not running; 60s budget.
	oneshot_wait() {
		local want="$1" code state runs
		for _ in $(seq 1 120); do
			code="$(oneshot_key 'last exit code')"
			state="$(oneshot_key state)"
			runs="$(oneshot_key runs)"
			if [ "${runs:-0}" -ge 1 ] 2>/dev/null && [ "$state" != running ] && grep -qE '^-?[0-9]+$' <<<"$code"; then
				if [ "$want" = zero ] && [ "$code" = 0 ]; then return 0; fi
				if [ "$want" = nonzero ] && [ "$code" != 0 ]; then return 0; fi
			fi
			sleep 0.5
		done
		echo "    launchctl: state=$state runs=$runs last exit code=$code after 60s (want $want)"
		return 1
	}

	# datavol_row <field> — one field of the datavol row out of `k3sm status
	# -o json` on stdin ("wide.<key>" reaches into the wide map). Prints
	# <absent> when the report carries no datavol row at all, and <no report>
	# when stdin is not JSON, so a broken report reddens the rung rather than
	# aborting the gate under set -e.
	datavol_row() { python3 -c 'import json,sys
try: rep=json.load(sys.stdin)
except ValueError: print("<no report>"); raise SystemExit(0)
rows=[r for r in rep.get("rows",[]) if r.get("name")=="datavol"]
if not rows: print("<absent>"); raise SystemExit(0)
d=rows[0]
for k in sys.argv[1].split(".",1):
    d = d.get(k, "") if isinstance(d, dict) else ""
print(d)' "$1"; }

	# scoped_status — the staged build's `status -o json`, scoped to this
	# run's oneshot label, the L6 record and the root it declares. Its exit
	# code is the whole-Mac verdict, which this rung does not assert on.
	scoped_status() {
		sudo "$K3SM_BIN" status --datavol-label "$ONESHOT_LABEL" --datavol-record "$REC_M" --datavol-root "$SRC" -o json 2>/dev/null || true
	}

	# ---- data-volume.L7 — the scratch plist IS the product's template -------------
	# The product has no standalone render path for a relabelled plist
	# (DatavolPlist fixes the label and the log path), so the plist above is
	# hand-written. Its parity with the product is asserted from both sides:
	# the template's source still says what the plist says, and the plist
	# carries every fragment TestDatavolPlist pins on the rendered bytes.
	l7=ok
	dv_src="$(sed -n '/^func DatavolPlist(/,/^}/p' "$K3SM_ROOT/pkg/install/datavol.go")"
	for pat in 'Label:[[:space:]]+DatavolLabel' '"datavol", "mount"' 'RunAtLoad:[[:space:]]+true' \
		'KeepAliveOnFailure:[[:space:]]+true' 'ThrottleInterval:[[:space:]]+datavolThrottleSeconds'; do
		grep -qE "$pat" <<<"$dv_src" || { echo "    DatavolPlist no longer carries /$pat/"; l7=no; }
	done
	# A field line, not the "// No UserName:" comment the template carries.
	if grep -qE '^[[:space:]]*UserName:' <<<"$dv_src"; then echo "    DatavolPlist now names a UserName; the scratch plist runs as root"; l7=no; fi
	grep -qE 'datavolThrottleSeconds[[:space:]]*=[[:space:]]*10$' "$K3SM_ROOT/pkg/install/datavol.go" || { echo "    datavolThrottleSeconds is no longer 10"; l7=no; }
	grep -q '<key>KeepAlive</key>\\n  <dict>\\n    <key>SuccessfulExit</key>\\n    <false/>' "$K3SM_ROOT/pkg/install/plist.go" || { echo "    renderPlist no longer writes the SuccessfulExit dict"; l7=no; }
	rendered="$(oneshot_plist "$REC_M")"
	for frag in "<key>Label</key>|  <string>$ONESHOT_LABEL</string>" "<string>datavol</string>|    <string>mount</string>" \
		"<key>RunAtLoad</key>|  <true/>" "<key>KeepAlive</key>|  <dict>|    <key>SuccessfulExit</key>|    <false/>|  </dict>" \
		"<key>ThrottleInterval</key>|  <integer>10</integer>" "<string>$K3SM_BIN</string>"; do
		want="$(printf '%s' "$frag" | tr '|' '\n')"
		case "$rendered" in *"$want"*) ;; *) echo "    the scratch plist lacks: $frag"; l7=no ;; esac
	done
	case "$rendered" in *"<key>UserName</key>"*) echo "    the scratch plist names a UserName"; l7=no ;; esac
	[ "$ONESHOT_LABEL" != "io.k3sm.datavol" ] || { echo "    the scratch label is the real one"; l7=no; }
	# plutil -lint accepts almost anything (bare text is an OpenStep string),
	# so the parse check reads keys back out of the plist instead.
	p_label="$(printf '%s' "$rendered" | plutil -extract Label raw -o - - 2>/dev/null || true)"
	p_keep="$(printf '%s' "$rendered" | plutil -extract KeepAlive.SuccessfulExit raw -o - - 2>/dev/null || true)"
	[ "$p_label" = "$ONESHOT_LABEL" ] && [ "$p_keep" = false ] || { echo "    plutil reads Label=$p_label KeepAlive.SuccessfulExit=$p_keep"; l7=no; }
	ladder "$l7" "data-volume.L7  the scratch oneshot plist carries DatavolPlist's key fields (root, datavol mount, RunAtLoad, KeepAlive{SuccessfulExit:false}, throttle 10) and parses as a plist"

	# ---- data-volume.L8 — a clean oneshot exit is the row's ok ---------------------
	l8=ok
	if sudo launchctl print "system/$ONESHOT_LABEL" >/dev/null 2>&1; then
		echo "    $ONESHOT_LABEL is already loaded before this run bootstrapped it"; l8=no
	fi
	if [ "$l8" = ok ]; then
		oneshot_load "$REC_M" || { echo "    launchctl bootstrap failed"; l8=no; }
	fi
	if [ "$l8" = ok ]; then
		oneshot_wait zero || l8=no
		code="$(oneshot_key 'last exit code')"
		[ "$code" = 0 ] || { echo "    launchctl print: last exit code = $code, want 0"; sudo tail -5 "$ONESHOT_LOG" 2>/dev/null | sed 's/^/    | /'; l8=no; }
		mountedAt "$SRC" || { echo "    $SRC is not mounted after the oneshot ran"; l8=no; }
		st="$(scoped_status)"
		r_state="$(printf '%s' "$st" | datavol_row state)"
		r_sev="$(printf '%s' "$st" | datavol_row severity)"
		r_detail="$(printf '%s' "$st" | datavol_row detail)"
		r_label="$(printf '%s' "$st" | datavol_row wide.label)"
		r_exit="$(printf '%s' "$st" | datavol_row wide.last-exit)"
		r_runs="$(printf '%s' "$st" | datavol_row wide.runs)"
		echo "    datavol row: state=$r_state severity=$r_sev detail=\"$r_detail\" label=$r_label last-exit=$r_exit runs=$r_runs"
		[ "$r_state" = ok ] && [ "$r_sev" = ok ] || { echo "    the datavol row is not ok"; l8=no; }
		[ "$r_detail" = "last run exit 0" ] || { echo "    the datavol row's detail is not the exit-0 provenance"; l8=no; }
		[ "$r_label" = "$ONESHOT_LABEL" ] || { echo "    the datavol row reports label $r_label, not the scratch job"; l8=no; }
		[ "$r_exit" = 0 ] || { echo "    the datavol row's last-exit is $r_exit, want 0"; l8=no; }
		[ "${r_runs:-0}" -ge 1 ] 2>/dev/null || { echo "    the datavol row counts $r_runs runs, want >= 1"; l8=no; }
	fi
	ladder "$l8" "data-volume.L8  $ONESHOT_LABEL ran \`datavol mount\` to exit 0 under launchd and \`k3sm status --datavol-label\` reports the datavol row ok, \"last run exit 0\""

	# ---- data-volume.L9 — a failing oneshot exit is the row's failure --------------
	# The same label, re-bootstrapped onto a record that does not parse:
	# `datavol mount` refuses it before any disk work, so the job exits
	# non-zero and launchd keeps it (KeepAlive on failure) at the throttle.
	l9=ok
	printf '{not json\n' | sudo tee "$BAD_REC" >/dev/null
	oneshot_unload || { echo "    $ONESHOT_LABEL did not leave launchd after bootout"; l9=no; }
	if [ "$l9" = ok ]; then
		oneshot_load "$BAD_REC" || { echo "    launchctl bootstrap (failing variant) failed"; l9=no; }
	fi
	if [ "$l9" = ok ]; then
		oneshot_wait nonzero || l9=no
		code="$(oneshot_key 'last exit code')"
		st="$(scoped_status)"
		r_state="$(printf '%s' "$st" | datavol_row state)"
		r_sev="$(printf '%s' "$st" | datavol_row severity)"
		r_detail="$(printf '%s' "$st" | datavol_row detail)"
		r_exit="$(printf '%s' "$st" | datavol_row wide.last-exit)"
		r_remedy="$(printf '%s' "$st" | datavol_row remedy)"
		echo "    launchctl last exit code = $code; datavol row: state=$r_state severity=$r_sev detail=\"$r_detail\" last-exit=$r_exit"
		[ "$r_state" = failed ] && [ "$r_sev" = fail ] || { echo "    the datavol row is not failed/fail"; l9=no; }
		case "$r_detail" in "last run exit $code ("*) ;; *) echo "    the datavol row's detail does not name exit $code"; l9=no ;; esac
		[ "$r_exit" = "$code" ] || { echo "    the datavol row's last-exit is $r_exit, launchctl says $code"; l9=no; }
		[ "$r_remedy" = "sudo k3sm datavol mount" ] || { echo "    the datavol row's remedy is \"$r_remedy\""; l9=no; }
	fi
	ladder "$l9" "data-volume.L9  $ONESHOT_LABEL re-bootstrapped onto an unparseable record exits ${code:-?} and the datavol row renders failed with that exit"

	trap - EXIT
	cleanup

	# ---- data-volume.L10 — cleanup left nothing behind -----------------------------
	l10=ok
	if sudo launchctl print "system/$ONESHOT_LABEL" >/dev/null 2>&1; then
		echo "    $ONESHOT_LABEL is still loaded in the system domain"; l10=no
	fi
	for n in "$VOL" "$VOL_E" "$VOL_M" $CREATED_UUIDS; do
		if diskutil info "$n" >/dev/null 2>&1; then echo "    volume $n survived cleanup"; l10=no; fi
	done
	if sudo test -e "$GATE_DIR"; then echo "    $GATE_DIR survived cleanup"; l10=no; fi
	ladder "$l10" "data-volume.L10 after cleanup no job $ONESHOT_LABEL, no volume $VOL/$VOL_E/$VOL_M and no $GATE_DIR remain"
fi

echo "----------------------------------------"
echo "data volume: $PASS passed, $FAIL failed"
[ "$FAIL" -eq 0 ] || exit 1
if [ "${K3SM_LAB:-}" = 1 ]; then
	echo "================ data volume GREEN (CI + lab tiers) ================"
else
	echo "================ data volume GREEN (CI tier; the lab tier needs K3SM_LAB=1 and root) ================"
fi
