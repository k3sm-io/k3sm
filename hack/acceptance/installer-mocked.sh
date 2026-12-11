#!/usr/bin/env bash
#
# k3sm installer acceptance gate — the fully mocked end-to-end proof of the gen-1
# curl|sh installer (install.sh): download → sha256-verify → sudo k3sm install,
# with every external seam substituted (loopback HTTP release server; PATH stubs
# for sudo/uname/sw_vers/sysctl; a stub k3sm that logs its argv). The gate's
# verdict is a function of the tree, never of the host OS or the network.
#
# Unit-tier by construction: the HTTP server binds 127.0.0.1:0 only (hermetic,
# no external egress), no real privilege is exercised (sudo is a PATH stub),
# and fixtures are built from scratch per run. shellcheck is HARD-REQUIRED —
# a missing tool is a FAIL (shellcheck runs in a k3sm pod, never installed on the host; see CONTRIBUTING.md), never a silent skip.
#
# Usage: hack/acceptance/installer-mocked.sh
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
REPO_ROOT="$(cd "$HERE/../.." && pwd)"
SCRIPT="$REPO_ROOT/install.sh"
CONFIG="$REPO_ROOT/.goreleaser.yaml"

PASS=0; FAIL=0
ladder() { if [ "$1" = ok ]; then echo "PASS  $2"; PASS=$((PASS+1)); else echo "FAIL  $2"; FAIL=$((FAIL+1)); fi; }

echo "==> k3sm installer acceptance (gen-1 curl|sh installer, fully mocked e2e)"

# ---- static checks ----------------------------------------------------------

# installer-mocked.0 — the script exists and parses.
if [ -f "$SCRIPT" ] && sh -n "$SCRIPT"; then
	ladder ok "installer-mocked.0  install.sh present + parses (sh -n)"
else
	ladder no "installer-mocked.0  install.sh present + parses (sh -n)"
	echo "----------------------------------------"
	echo "installer: install.sh missing or unparseable — nothing else can run" >&2
	echo "installer: $PASS passed, $((FAIL)) failed" >&2
	exit 1
fi

# installer-mocked.1 — shellcheck-clean. Tool absence is a HARD FAIL (no fail-open skip).
if ! command -v shellcheck >/dev/null 2>&1; then
	ladder no "installer-mocked.1  shellcheck clean (shellcheck NOT ON THIS HOST — it runs in a k3sm pod, never installed on the host)"
elif shellcheck -s sh "$SCRIPT"; then
	ladder ok "installer-mocked.1  shellcheck -s sh clean"
else
	ladder no "installer-mocked.1  shellcheck -s sh clean"
fi

# installer-mocked.2 — the truncation invariant, structurally: the last non-blank,
# non-comment line is exactly `main "$@"`. A curl|sh stream cut anywhere
# before the end then executes nothing.
last_code_line="$(grep -Ev '^[[:space:]]*(#|$)' "$SCRIPT" | tail -1)"
if [ "$last_code_line" = 'main "$@"' ]; then
	ladder ok "installer-mocked.2  last code line is exactly: main \"\$@\""
else
	ladder no "installer-mocked.2  last code line is exactly: main \"\$@\" (got: $last_code_line)"
fi

# installer-mocked.3 — asset-name cross-check: the goreleaser name templates are a frozen
# public contract (they are also the install script's download URLs). If either
# template changes, this goes red instead of every future release silently
# 404ing for the live script.
if grep -qF 'name_template: "{{ .ProjectName }}_{{ .Version }}_{{ .Os }}_{{ .Arch }}"' "$CONFIG" \
	&& grep -qF 'name_template: "{{ .ProjectName }}_{{ .Version }}_checksums.txt"' "$CONFIG" \
	&& grep -qF 'ARCHIVE="k3sm_${VERSION}_darwin_arm64.tar.gz"' "$SCRIPT" \
	&& grep -qF 'CHECKSUMS="k3sm_${VERSION}_checksums.txt"' "$SCRIPT"; then
	ladder ok "installer-mocked.3  asset names match the .goreleaser.yaml templates (frozen contract)"
else
	ladder no "installer-mocked.3  asset names match the .goreleaser.yaml templates (frozen contract)"
fi

# installer-mocked.4 — the install line passes no flag. install.sh's own
# `"$STAGE/k3sm" install` must end at `install`, so the published one-liner
# installs with k3sm's built-in defaults, the same ones the k3sm.app install
# uses (the app adds only --from-staging and --user). A default added here and
# not in the app, or the reverse, would make the two installs differ. The check
# is a function of the file so the case below can prove it rejects a copy with
# a flag appended.
install_line_problems() { # <script> — prints each offending line, non-zero on any
	local f="$1" lines rc=0 line rest
	lines="$(grep -F '"$STAGE/k3sm" install' "$f" | grep -Ev '^[[:space:]]*#' || true)"
	if [ -z "$lines" ]; then
		echo "no \"\$STAGE/k3sm\" install line found"
		return 1
	fi
	while IFS= read -r line; do
		rest="${line#*\"\$STAGE/k3sm\" install}"
		if ! [[ "$rest" =~ ^[[:space:]]*(\;.*)?$ ]]; then
			echo "passes arguments after install: $line"
			rc=1
		fi
	done <<<"$lines"
	return "$rc"
}
if problems="$(install_line_problems "$SCRIPT")"; then
	ladder ok "installer-mocked.4  install.sh's \"\$STAGE/k3sm\" install line passes no flag"
else
	ladder no "installer-mocked.4  install.sh's \"\$STAGE/k3sm\" install line passes no flag ($problems)"
fi
FLAGCOPY="$(mktemp /tmp/installer-mocked-flag.XXXXXX)"
sed 's|"$STAGE/k3sm" install;|"$STAGE/k3sm" install --lan-access;|' "$SCRIPT" >"$FLAGCOPY"
if cmp -s "$SCRIPT" "$FLAGCOPY"; then
	ladder no "installer-mocked.4r the flag-appended copy differs from install.sh (the sed matched nothing)"
elif install_line_problems "$FLAGCOPY" >/dev/null; then
	ladder no "installer-mocked.4r a copy of install.sh with a flag appended is rejected"
else
	ladder ok "installer-mocked.4r a copy of install.sh with a flag appended is rejected"
fi
rm -f "$FLAGCOPY"

# ---- python3 presence (the mock server needs it) ----------------------------
if ! command -v python3 >/dev/null 2>&1; then
	echo "FAIL  installer-mocked  python3 not found — the loopback mock server requires it" >&2
	exit 1
fi

# ---- fixtures ---------------------------------------------------------------
WORK="$(mktemp -d /tmp/installer-mocked.XXXXXX)"
# The pids go to FILES, not an array: start_server is called in a command
# substitution, so its subshell's `$!` never reaches this scope — the array
# stayed empty and every mock server outlived the run. A leaked server also
# holds the inherited stderr open, which hangs any `installer-mocked.sh | tail`.
cleanup() {
	for f in "$WORK"/pid-*; do [ -f "$f" ] && kill "$(cat "$f")" 2>/dev/null; done
	rm -rf "$WORK"
}
trap cleanup EXIT INT TERM

FIXROOT="$WORK/fixtures"
mk_release() { # <version-without-v> <checksum-mode: good|corrupt|missing-entry>
	local ver="$1" mode="$2"
	local dir="$FIXROOT/releases/download/v$ver" stagedir
	mkdir -p "$dir"
	stagedir="$WORK/stage-$ver"
	mkdir -p "$stagedir"
	cat >"$stagedir/k3sm" <<'STUB'
#!/bin/sh
printf 'k3sm %s\n' "$*" >>"${K3SM_STUB_LOG:?}"
if [ -n "${K3SM_STUB_ENV_LOG:-}" ]; then
	printf 'SUDO_USER=%s\n' "${SUDO_USER:-}" >>"$K3SM_STUB_ENV_LOG"
fi
exit "${K3SM_STUB_EXIT:-0}"
STUB
	chmod +x "$stagedir/k3sm"
	cp "$stagedir/k3sm" "$stagedir/k3sm-netd"
	touch "$stagedir/LICENSE" "$stagedir/NOTICE"
	tar -czf "$dir/k3sm_${ver}_darwin_arm64.tar.gz" -C "$stagedir" k3sm k3sm-netd LICENSE NOTICE
	(cd "$dir" && shasum -a 256 "k3sm_${ver}_darwin_arm64.tar.gz" >"k3sm_${ver}_checksums.txt")
	case "$mode" in
	good) ;;
	corrupt) # flip the hash to all-zeros — valid format, wrong digest
		awk '{ printf "%064d  %s\n", 0, $2 }' "$dir/k3sm_${ver}_checksums.txt" >"$dir/tmp" \
			&& mv "$dir/tmp" "$dir/k3sm_${ver}_checksums.txt" ;;
	missing-entry) # a checksums file that names a DIFFERENT asset only
		awk '{ printf "%s  some_other_asset.tar.gz\n", $1 }' "$dir/k3sm_${ver}_checksums.txt" >"$dir/tmp" \
			&& mv "$dir/tmp" "$dir/k3sm_${ver}_checksums.txt" ;;
	esac
}
mk_release 9.9.9 good
mk_release 6.6.6 corrupt
mk_release 5.5.5 missing-entry
mk_release 7.7.7 good   # the NEWER of the two pre-stable releases
mk_release 4.4.4 good   # the older one, listed FIRST by the API fixture

# ---- the loopback mock release server ---------------------------------------
cat >"$WORK/server.py" <<'PY'
import http.server, json, os, socketserver, sys

ROOT = sys.argv[1]
MODE = sys.argv[2]  # "ok" | "zerorelease" | "prerelease" | "badtag"


def rel(tag, published):
    """One release object shaped like the live API's: the nested author and
    asset objects are present precisely because the resolver must NOT pick up
    their timestamps."""
    return {
        "url": "http://x/releases/1", "html_url": "http://x/releases/tag/" + tag,
        "id": 1, "author": {"login": "a", "id": 2, "created_at": "1999-01-01T00:00:00Z"},
        "tag_name": tag, "name": tag, "draft": False, "prerelease": True,
        "created_at": published, "published_at": published,
        "assets": [{"id": 3, "name": "k3sm.tar.gz",
                    "created_at": "1999-01-01T00:00:00Z",
                    "updated_at": "1999-01-01T00:00:00Z"}],
    }


# The NEWER release is listed SECOND on purpose: the live endpoint is not
# ordered newest-first (verified against the real repo), so a resolver that
# takes element 0 installs the wrong version.
API = {
    "prerelease": [rel("v4.4.4", "2026-01-01T00:00:00Z"),
                   rel("v7.7.7", "2026-06-01T00:00:00Z")],
    "badtag": [rel("v9.9.9/../../../etc/passwd", "2026-06-01T00:00:00Z")],
}


class H(http.server.BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def _route(self, send_body):
        p = self.path
        if p == "/releases/latest":
            target = "/releases/tag/v9.9.9" if MODE == "ok" else "/releases"
            self.send_response(302); self.send_header("Location", target); self.end_headers()
            return
        if p.startswith("/releases?"):
            body = json.dumps(API.get(MODE, [])).encode()
            self.send_response(200); self.send_header("Content-Length", str(len(body))); self.end_headers()
            if send_body: self.wfile.write(body)
            return
        if p in ("/releases", "/releases/tag/v9.9.9"):
            body = b"releases page\n"
            self.send_response(200); self.send_header("Content-Length", str(len(body))); self.end_headers()
            if send_body: self.wfile.write(body)
            return
        if p.startswith("/releases/download/"):
            f = os.path.join(ROOT, p.lstrip("/"))
            if os.path.isfile(f):
                data = open(f, "rb").read()
                self.send_response(200); self.send_header("Content-Length", str(len(data))); self.end_headers()
                if send_body: self.wfile.write(data)
                return
        self.send_response(404); self.end_headers()
    def do_GET(self):  self._route(True)
    def do_HEAD(self): self._route(False)

with socketserver.TCPServer(("127.0.0.1", 0), H) as srv:
    print(srv.server_address[1], flush=True)  # ready-handshake: port on stdout
    srv.serve_forever()
PY

start_server() { # <mode> — echoes the port
	local portfile="$WORK/port-$1"
	python3 "$WORK/server.py" "$FIXROOT" "$1" >"$portfile" 2>>"$WORK/server-err.log" &
	echo $! >"$WORK/pid-$1"
	local i=0
	while [ ! -s "$portfile" ]; do
		i=$((i + 1))
		[ "$i" -le 100 ] || { echo "mock server ($1) never printed its port" >&2; exit 1; }
		sleep 0.05
	done
	cat "$portfile"
}
PORT_OK="$(start_server ok)"
PORT_ZERO="$(start_server zerorelease)"
PORT_PRE="$(start_server prerelease)"
PORT_BADTAG="$(start_server badtag)"
BASE_OK="http://127.0.0.1:$PORT_OK/releases"
BASE_ZERO="http://127.0.0.1:$PORT_ZERO/releases"
BASE_PRE="http://127.0.0.1:$PORT_PRE/releases"
BASE_BADTAG="http://127.0.0.1:$PORT_BADTAG/releases"

# ---- PATH stubs (uniform: sudo, id, uname, sw_vers, sysctl) -----------------
STUBS="$WORK/stubs"
mkdir -p "$STUBS"
cat >"$STUBS/sudo" <<'STUB'
#!/bin/bash
printf 'sudo %s\n' "$*" >>"${SUDO_LOG:?}"
if [ "${1:-}" = "-n" ]; then exit "${SUDO_N_EXIT:-0}"; fi
if [ "${STUB_ID_U:-501}" = "0" ]; then export SUDO_USER=root; fi
exec "$@"
STUB
cat >"$STUBS/id" <<'STUB'
#!/bin/bash
if [ "${1:-}" = "-u" ]; then echo "${STUB_ID_U:-501}"; exit 0; fi
exec /usr/bin/id "$@"
STUB
cat >"$STUBS/uname" <<'STUB'
#!/bin/bash
echo "${STUB_UNAME_S:-Darwin}"
STUB
cat >"$STUBS/sw_vers" <<'STUB'
#!/bin/bash
echo "${STUB_SWVERS:-26.1}"
STUB
cat >"$STUBS/sysctl" <<'STUB'
#!/bin/bash
case "${STUB_SYSCTL_MODE:-arm}" in
arm) echo 1 ;;
zero) echo 0 ;;
missing) exit 1 ;;  # Intel shape: key absent — no output, non-zero
esac
STUB
chmod +x "$STUBS"/*

# ---- the case runner --------------------------------------------------------
# Each case: fresh scratch cwd + pinned TMPDIR; the script is fed as a REAL
# pipe (cat | sh). SUDO_LOG points at the same output file the script's stdout
# appends to, so banner-vs-sudo ORDER is directly observable in one stream.
CASE_RC=0
run_case() { # <name> [ENV=VAL ...]
	local name="$1"; shift
	CASE_DIR="$WORK/case-$name"
	CASE_TMP="$CASE_DIR/tmp"
	OUT="$CASE_DIR/out.log"
	KLOG="$CASE_DIR/k3sm-stub.log"
	mkdir -p "$CASE_DIR" "$CASE_TMP"
	: >"$OUT"; : >"$KLOG"
	set +e
	(cd "$CASE_DIR" && cat "$SCRIPT" | env \
		PATH="$STUBS:$PATH" TMPDIR="$CASE_TMP" \
		SUDO_LOG="$OUT" K3SM_STUB_LOG="$KLOG" \
		"$@" sh >>"$OUT" 2>&1)
	CASE_RC=$?
	set -e
}
has()        { grep -qF "$1" "$OUT"; }
sudo_ran()   { grep -qE '^sudo .*k3sm install$' "$OUT"; }
k3sm_ran()   { grep -qE '^k3sm install$' "$KLOG"; }
no_exec()    { ! grep -qE '^sudo ' "$OUT" && [ ! -s "$KLOG" ]; }
staging_gone() { ! grep -q . <<<"$(find "$CASE_TMP" -mindepth 1 -maxdepth 1 -name 'k3sm-install.*' 2>/dev/null)"; }
banner_before_sudo() {
	local b s
	b="$(grep -nF 'about to run: sudo' "$OUT" | sed -n 1p | cut -d: -f1)"
	s="$(grep -nE '^sudo ' "$OUT" | sed -n 1p | cut -d: -f1)"
	[ -n "$b" ] && [ -n "$s" ] && [ "$b" -lt "$s" ]
}

# T1 — happy path, pinned version.
run_case t1 K3SM_INSTALL_BASE_URL="$BASE_OK" K3SM_INSTALL_VERSION=v9.9.9
if [ "$CASE_RC" -eq 0 ] && sudo_ran && k3sm_ran && banner_before_sudo && staging_gone; then
	ladder ok "installer-mocked.T1  happy pinned: exit 0, banner→sudo→k3sm install, staging cleaned"
else
	ladder no "installer-mocked.T1  happy pinned: exit 0, banner→sudo→k3sm install, staging cleaned (rc=$CASE_RC)"
fi

# T2 — happy path via the releases/latest 302.
run_case t2 K3SM_INSTALL_BASE_URL="$BASE_OK"
if [ "$CASE_RC" -eq 0 ] && sudo_ran && k3sm_ran && has 'v9.9.9'; then
	ladder ok "installer-mocked.T2  happy latest: 302 resolves v9.9.9, install runs"
else
	ladder no "installer-mocked.T2  happy latest: 302 resolves v9.9.9, install runs (rc=$CASE_RC)"
fi

# T3 — corrupted checksum: abort, NOTHING executes.
run_case t3 K3SM_INSTALL_BASE_URL="$BASE_OK" K3SM_INSTALL_VERSION=v6.6.6
if [ "$CASE_RC" -ne 0 ] && has 'sha256 verification FAILED' && no_exec; then
	ladder ok "installer-mocked.T3  corrupted checksum: non-zero, nothing executed"
else
	ladder no "installer-mocked.T3  corrupted checksum: non-zero, nothing executed (rc=$CASE_RC)"
fi

# T4 — wrong arch (sysctl says 0) and Intel shape (key missing): fail closed.
run_case t4a K3SM_INSTALL_BASE_URL="$BASE_OK" STUB_SYSCTL_MODE=zero
rc_a=$CASE_RC; msg_a=false; has 'Apple silicon' && msg_a=true
run_case t4b K3SM_INSTALL_BASE_URL="$BASE_OK" STUB_SYSCTL_MODE=missing
if [ "$rc_a" -ne 0 ] && $msg_a && [ "$CASE_RC" -ne 0 ] && has 'Apple silicon'; then
	ladder ok "installer-mocked.T4  non-arm64: sysctl=0 AND missing-key both fail closed"
else
	ladder no "installer-mocked.T4  non-arm64: sysctl=0 AND missing-key both fail closed"
fi

# T5 — non-Darwin.
run_case t5 K3SM_INSTALL_BASE_URL="$BASE_OK" STUB_UNAME_S=Linux
if [ "$CASE_RC" -ne 0 ] && has 'macOS-only'; then
	ladder ok "installer-mocked.T5  non-Darwin uname aborts"
else
	ladder no "installer-mocked.T5  non-Darwin uname aborts (rc=$CASE_RC)"
fi

# T6 — macOS too old.
run_case t6 K3SM_INSTALL_BASE_URL="$BASE_OK" STUB_SWVERS=15.6
if [ "$CASE_RC" -ne 0 ] && has 'macOS 26 or newer'; then
	ladder ok "installer-mocked.T6  macOS < 26 aborts"
else
	ladder no "installer-mocked.T6  macOS < 26 aborts (rc=$CASE_RC)"
fi

# T7 — non-tty + no cached sudo creds: abort naming the download-only escape.
# Detached from the controlling tty via os.setsid (macOS ships no setsid(1)).
t7_dir="$WORK/case-t7"; mkdir -p "$t7_dir/tmp"
t7_out="$t7_dir/out.log"; t7_klog="$t7_dir/k3sm-stub.log"
: >"$t7_out"; : >"$t7_klog"
set +e
(cd "$t7_dir" && env \
	PATH="$STUBS:$PATH" TMPDIR="$t7_dir/tmp" \
	SUDO_LOG="$t7_out" K3SM_STUB_LOG="$t7_klog" SUDO_N_EXIT=1 \
	K3SM_INSTALL_BASE_URL="$BASE_OK" K3SM_INSTALL_VERSION=v9.9.9 \
	python3 -c 'import os,subprocess,sys
p=subprocess.run(["sh"],stdin=open(sys.argv[1],"rb"),stdout=open(sys.argv[2],"ab"),stderr=subprocess.STDOUT,preexec_fn=os.setsid)
sys.exit(p.returncode)' "$SCRIPT" "$t7_out")
t7_rc=$?
set -e
if [ "$t7_rc" -ne 0 ] && grep -qF 'K3SM_INSTALL_DOWNLOAD_ONLY=1' "$t7_out" && [ ! -s "$t7_klog" ]; then
	ladder ok "installer-mocked.T7  non-tty + no cached creds: abort names the download-only escape"
else
	ladder no "installer-mocked.T7  non-tty + no cached creds: abort names the download-only escape (rc=$t7_rc)"
fi

# T8 — download-only: verified artifacts land in the cwd, sudo never runs.
run_case t8 K3SM_INSTALL_BASE_URL="$BASE_OK" K3SM_INSTALL_VERSION=v9.9.9 K3SM_INSTALL_DOWNLOAD_ONLY=1
if [ "$CASE_RC" -eq 0 ] && [ -f "$CASE_DIR/k3sm_9.9.9_darwin_arm64.tar.gz" ] \
	&& [ -f "$CASE_DIR/k3sm_9.9.9_checksums.txt" ] && no_exec; then
	ladder ok "installer-mocked.T8  download-only: artifacts in cwd, no sudo"
else
	ladder no "installer-mocked.T8  download-only: artifacts in cwd, no sudo (rc=$CASE_RC)"
fi

# T9 — zero-release latest shape (a channel with no published release yet).
run_case t9 K3SM_INSTALL_BASE_URL="$BASE_ZERO"
if [ "$CASE_RC" -ne 0 ] && has 'published yet' && no_exec; then
	ladder ok "installer-mocked.T9  zero-release latest: friendly 'published yet?' abort"
else
	ladder no "installer-mocked.T9  zero-release latest: friendly 'published yet?' abort (rc=$CASE_RC)"
fi

# T10 — pinned version that does not exist: friendly 404 message.
run_case t10 K3SM_INSTALL_BASE_URL="$BASE_OK" K3SM_INSTALL_VERSION=v0.0.404
if [ "$CASE_RC" -ne 0 ] && has 'published yet' && no_exec; then
	ladder ok "installer-mocked.T10 pinned 404: friendly 'published yet?' abort"
else
	ladder no "installer-mocked.T10 pinned 404: friendly 'published yet?' abort (rc=$CASE_RC)"
fi

# T11 — checksums file lacks the archive's entry: abort BEFORE shasum.
run_case t11 K3SM_INSTALL_BASE_URL="$BASE_OK" K3SM_INSTALL_VERSION=v5.5.5
if [ "$CASE_RC" -ne 0 ] && has 'no entry for' && no_exec; then
	ladder ok "installer-mocked.T11 missing checksum entry: hard-fail before shasum, nothing executed"
else
	ladder no "installer-mocked.T11 missing checksum entry: hard-fail before shasum, nothing executed (rc=$CASE_RC)"
fi

# T12 — truncated stream executes nothing (last line dropped + mid-file cut).
t12_ok=true
total="$(wc -l <"$SCRIPT")"
for n in $((total - 1)) $((total / 2)); do
	t12_dir="$WORK/case-t12-$n"; mkdir -p "$t12_dir/tmp"
	t12_out="$t12_dir/out.log"; t12_klog="$t12_dir/k3sm-stub.log"
	: >"$t12_out"; : >"$t12_klog"
	set +e
	(cd "$t12_dir" && head -"$n" "$SCRIPT" | env \
		PATH="$STUBS:$PATH" TMPDIR="$t12_dir/tmp" \
		SUDO_LOG="$t12_out" K3SM_STUB_LOG="$t12_klog" \
		K3SM_INSTALL_BASE_URL="$BASE_OK" K3SM_INSTALL_VERSION=v9.9.9 \
		sh >>"$t12_out" 2>&1)
	set -e
	if grep -qE '^sudo ' "$t12_out" || [ -s "$t12_klog" ] \
		|| grep -qF '[k3sm-install]' "$t12_out"; then
		t12_ok=false
	fi
done
if $t12_ok; then
	ladder ok "installer-mocked.T12 truncated stream (last-line + mid-file cuts): zero side effects"
else
	ladder no "installer-mocked.T12 truncated stream (last-line + mid-file cuts): zero side effects"
fi

# T13 — version normalization: the unprefixed form resolves the v-tag + assets.
run_case t13 K3SM_INSTALL_BASE_URL="$BASE_OK" K3SM_INSTALL_VERSION=9.9.9
if [ "$CASE_RC" -eq 0 ] && sudo_ran && k3sm_ran && has 'k3sm_9.9.9_darwin_arm64.tar.gz'; then
	ladder ok "installer-mocked.T13 unprefixed version normalizes to the v-tag and installs"
else
	ladder no "installer-mocked.T13 unprefixed version normalizes to the v-tag and installs (rc=$CASE_RC)"
fi

# T14 — cached sudo timestamp (sudo -n succeeds): the banner STILL precedes
# the first sudo invocation — consent never depends on the password prompt.
run_case t14 K3SM_INSTALL_BASE_URL="$BASE_OK" K3SM_INSTALL_VERSION=v9.9.9 SUDO_N_EXIT=0
if [ "$CASE_RC" -eq 0 ] && banner_before_sudo && sudo_ran; then
	ladder ok "installer-mocked.T14 cached-sudo path: pre-escalation banner precedes every sudo line"
else
	ladder no "installer-mocked.T14 cached-sudo path: pre-escalation banner precedes every sudo line (rc=$CASE_RC)"
fi

# T15 — the pre-stable channel: no stable release, so releases/latest resolves
# nothing and the newest release of any kind is taken from the releases API.
# The fixture lists the OLDER release first, so position-based selection fails.
run_case t15 K3SM_INSTALL_BASE_URL="$BASE_PRE"
if [ "$CASE_RC" -eq 0 ] && sudo_ran && k3sm_ran \
	&& has 'k3sm_7.7.7_darwin_arm64.tar.gz' && ! has '4.4.4'; then
	ladder ok "installer-mocked.T15 pre-stable fallback: newest prerelease by published_at, not by position"
else
	ladder no "installer-mocked.T15 pre-stable fallback: newest prerelease by published_at, not by position (rc=$CASE_RC)"
fi

# T16 — a path-traversing tag from the releases API is refused outright; it is
# never quoted into a download URL or an asset name.
run_case t16 K3SM_INSTALL_BASE_URL="$BASE_BADTAG"
if [ "$CASE_RC" -ne 0 ] && has 'refusing an unusable release tag' && no_exec; then
	ladder ok "installer-mocked.T16 hostile resolved tag: refused before any fetch, nothing executed"
else
	ladder no "installer-mocked.T16 hostile resolved tag: refused before any fetch, nothing executed (rc=$CASE_RC)"
fi

# T17/T18 — the CLOSING HINT, which no other case asserts on. The old script
# ended with an unconditional "try: k3sm kubectl get nodes" that could not work:
# nothing had put k3sm on PATH. Both branches are pinned hermetically by
# restricting PATH so the resolution has one answer.
#
# PATH is "$STUBS:/usr/bin:/bin" — env applies assignments in order, so the
# per-case PATH below overrides run_case's own. The stubs supply sudo, uname,
# sw_vers and sysctl (sysctl lives in /usr/sbin, which is excluded); /usr/bin
# and /bin supply the rest of the script's bare-name commands (curl, awk, tr,
# shasum, tar, mktemp, rm, cp). Neither directory holds a k3sm, so T17's
# `command -v k3sm` cannot find one however the host is set up.
HINT_PATH="$STUBS:/usr/bin:/bin"

# T17 — no k3sm on PATH: the hint names the launcher and the PATH remedy.
run_case t17 PATH="$HINT_PATH" \
	K3SM_INSTALL_BASE_URL="$BASE_OK" K3SM_INSTALL_VERSION=v9.9.9
if [ "$CASE_RC" -eq 0 ] && sudo_ran && k3sm_ran \
	&& has 'installed to /Library/k3sm; /usr/local/bin/k3sm is the launcher' \
	&& ! has 'installed. Try:'; then
	ladder ok "installer-mocked.T17 k3sm NOT on PATH: closing hint names the launcher + the PATH remedy"
else
	ladder no "installer-mocked.T17 k3sm NOT on PATH: closing hint names the launcher + the PATH remedy (rc=$CASE_RC)"
fi

# T18 — k3sm resolvable on PATH (the post-install steady state the symlink
# creates): the hint is the runnable one.
HINT_STUBS="$WORK/stubs-t18"
mkdir -p "$HINT_STUBS"
cat >"$HINT_STUBS/k3sm" <<'STUB'
#!/bin/bash
exit 0
STUB
chmod +x "$HINT_STUBS/k3sm"
run_case t18 PATH="$STUBS:$HINT_STUBS:/usr/bin:/bin" \
	K3SM_INSTALL_BASE_URL="$BASE_OK" K3SM_INSTALL_VERSION=v9.9.9
if [ "$CASE_RC" -eq 0 ] && sudo_ran && k3sm_ran \
	&& has 'installed. Try: k3sm status, then k3sm kubectl get nodes' \
	&& ! has 'is the launcher'; then
	ladder ok "installer-mocked.T18 k3sm ON PATH: closing hint is the runnable one"
else
	ladder no "installer-mocked.T18 k3sm ON PATH: closing hint is the runnable one (rc=$CASE_RC)"
fi

# T19 — k3sm install exits non-zero: recovery hint on stderr never names the
# transient $STAGE directory (which the EXIT trap removes immediately), and
# $STAGE is still cleaned up.
t19_dir="$WORK/case-t19"; mkdir -p "$t19_dir/tmp"
t19_out="$t19_dir/out.log"; t19_err="$t19_dir/err.log"; t19_klog="$t19_dir/k3sm-stub.log"
: >"$t19_out"; : >"$t19_err"; : >"$t19_klog"
set +e
(cd "$t19_dir" && cat "$SCRIPT" | env \
	PATH="$STUBS:$PATH" TMPDIR="$t19_dir/tmp" \
	SUDO_LOG="$t19_out" K3SM_STUB_LOG="$t19_klog" K3SM_STUB_EXIT=1 \
	K3SM_INSTALL_BASE_URL="$BASE_OK" K3SM_INSTALL_VERSION=v9.9.9 \
	sh >"$t19_out" 2>"$t19_err")
t19_rc=$?
set -e
t19_stage_left="$(find "$t19_dir/tmp" -mindepth 1 -maxdepth 1 -name 'k3sm-install.*' 2>/dev/null)"
if [ "$t19_rc" -ne 0 ] \
	&& grep -qF 'A partial install is safe to retire' "$t19_err" \
	&& grep -qF 'uninstall' "$t19_err" \
	&& ! grep -qF 'k3sm-install.' "$t19_err" \
	&& [ -z "$t19_stage_left" ]; then
	ladder ok "installer-mocked.T19 failed k3sm install: recovery hint omits \$STAGE and \$STAGE is cleaned"
else
	ladder no "installer-mocked.T19 failed k3sm install: recovery hint omits \$STAGE and \$STAGE is cleaned (rc=$t19_rc)"
fi

# T20 — `curl ... | sudo sh` (uid 0 with non-root SUDO_USER=alice): runs
# k3sm install directly without inner sudo so SUDO_USER=alice is preserved.
t20_env="$WORK/t20-env.log"; : >"$t20_env"
run_case t20 STUB_ID_U=0 SUDO_USER=alice K3SM_STUB_ENV_LOG="$t20_env" \
	K3SM_INSTALL_BASE_URL="$BASE_OK" K3SM_INSTALL_VERSION=v9.9.9
if [ "$CASE_RC" -eq 0 ] && ! grep -qE '^sudo ' "$OUT" && k3sm_ran \
	&& grep -qxF 'SUDO_USER=alice' "$t20_env" && staging_gone; then
	ladder ok "installer-mocked.T20 uid 0 + SUDO_USER=alice: skips inner sudo and preserves SUDO_USER=alice"
else
	ladder no "installer-mocked.T20 uid 0 + SUDO_USER=alice: skips inner sudo and preserves SUDO_USER=alice (rc=$CASE_RC)"
fi

# T21 — uid 0 from a root shell (SUDO_USER=root or empty/unset): fails fast
# before running k3sm install.
run_case t21a STUB_ID_U=0 SUDO_USER=root \
	K3SM_INSTALL_BASE_URL="$BASE_OK" K3SM_INSTALL_VERSION=v9.9.9
rc_21a=$CASE_RC; ok_21a=false
if [ "$rc_21a" -ne 0 ] && has 'root shell' && no_exec && staging_gone; then ok_21a=true; fi
run_case t21b STUB_ID_U=0 SUDO_USER="" \
	K3SM_INSTALL_BASE_URL="$BASE_OK" K3SM_INSTALL_VERSION=v9.9.9
if $ok_21a && [ "$CASE_RC" -ne 0 ] && has 'root shell' && no_exec && staging_gone; then
	ladder ok "installer-mocked.T21 uid 0 + SUDO_USER=root or unset: fails fast before k3sm install"
else
	ladder no "installer-mocked.T21 uid 0 + SUDO_USER=root or unset: fails fast before k3sm install (rc_root=$rc_21a, rc_unset=$CASE_RC)"
fi

# T22 — HTTPS BASE_URL pins curl to --proto '=https' --proto-redir '=https'.
CURL_STUBS="$WORK/stubs-t22"; mkdir -p "$CURL_STUBS"
CURL_LOG="$WORK/t22-curl.log"; : >"$CURL_LOG"
cat >"$CURL_STUBS/curl" <<'STUB'
#!/bin/bash
printf 'curl %s\n' "$*" >>"${STUB_CURL_LOG:?}"
o="" u=""
while [ $# -gt 0 ]; do
	case "$1" in
	-o) o="$2"; shift 2 ;;
	--proto|--proto-redir) shift 2 ;;
	-*) shift ;;
	*) u="$1"; shift ;;
	esac
done
f="${STUB_CURL_DIR:?}/${u##*/}"
[ -n "$o" ] && [ -f "$f" ] && cp "$f" "$o" && exit 0
exit 22
STUB
chmod +x "$CURL_STUBS/curl"
run_case t22 PATH="$CURL_STUBS:$STUBS:/usr/bin:/bin" \
	STUB_CURL_LOG="$CURL_LOG" STUB_CURL_DIR="$FIXROOT/releases/download/v9.9.9" \
	K3SM_INSTALL_BASE_URL="https://github.com/k3sm-io/k3sm/releases" \
	K3SM_INSTALL_VERSION=v9.9.9 K3SM_INSTALL_DOWNLOAD_ONLY=1
if [ "$CASE_RC" -eq 0 ] \
	&& grep -qF -- '--proto =https --proto-redir =https' "$CURL_LOG" \
	&& no_exec; then
	ladder ok "installer-mocked.T22 https BASE_URL: curl pinned with --proto '=https' --proto-redir '=https'"
else
	ladder no "installer-mocked.T22 https BASE_URL: curl pinned with --proto '=https' --proto-redir '=https' (rc=$CASE_RC)"
fi

echo "----------------------------------------"
echo "installer: $PASS passed, $FAIL failed"
[ "$FAIL" -eq 0 ] || exit 1
echo "================ installer GREEN ================"
