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
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"slices"
	"strconv"
	"strings"
	"time"

	"k3sm.io/k3sm/pkg/bootstrap"
	"k3sm.io/k3sm/pkg/certs"
	"k3sm.io/k3sm/pkg/dataroot"
	"k3sm.io/k3sm/pkg/executor"
	"k3sm.io/k3sm/pkg/install"
	"k3sm.io/k3sm/pkg/provider"
)

// certificateUsage is the `k3sm certificate` help text. It states the two honesty
// caveats up front, because "rotate" invites both wrong readings: that superseded
// certs stop working, and that worker nodes are covered.
const certificateUsage = `Usage: k3sm certificate rotate [--restart|--yes] [--work-dir <dir>] [--apiserver-port <n>]

Re-issue the control plane's CA-signed LEAF credentials over the EXISTING CA
hierarchy. Every boot already re-issues them, so a rotation is a restart plus a
verification that the CA hierarchy came through untouched — the cluster CA and the
signing CA are never re-minted (re-minting either would orphan every node).

Without --restart the command REPORTS ONLY: it prints the CA pins, the artifacts a
restart would re-issue, and the blast radius. --restart (alias --yes) performs it.

  --work-dir <dir>   control-plane state root (default: this posture's work dir)
  --restart, --yes   restart the control-plane daemon to perform the rotation
  --apiserver-port   port the post-restart health probe checks (default %d); the
                     address is the installed --mesh-ip on a multi-node server
                     (the apiserver binds only that), else 127.0.0.1

Caveats:
  * Rotation does NOT revoke. k3sm publishes no CRL/OCSP and --client-ca-file trust
    is CA-wide, so a superseded certificate stays valid until it expires. This is
    renewal hygiene, NOT a response to a compromised credential.
  * Worker/agent node certs are out of scope, and a restart does not touch them:
    an agent REUSES the credential it stored at join instead of re-joining. A node
    client cert is issued for one year, so rotating one means forcing a rejoin before
    it expires (a fresh join token, or remove the agent's stored credential files).
`

// runCertificate dispatches the `k3sm certificate` subcommands.
func runCertificate(args []string) error {
	if len(args) == 0 {
		return fmt.Errorf("%s", fmt.Sprintf(certificateUsage, executor.DefaultAPIServerPort))
	}
	switch args[0] {
	case "rotate":
		return runCertificateRotate(args[1:])
	case "rotate-ca":
		// Reserved as an explicit, informative refusal rather than an
		// unknown-subcommand error: an operator reaching for it has a specific,
		// unsupported intent and deserves to be told why k3sm will not do it.
		return errors.New("refusing to re-mint the cluster CA: every node pins it as K10<sha256(cluster CA)> in its join token, and every node and component client cert chains to the CA hierarchy — re-minting orphans the whole cluster and would require re-joining every node. k3sm ships no CA-replacement flow; recreate the cluster instead")
	default:
		return fmt.Errorf("unknown certificate subcommand %q (want: rotate)", args[0])
	}
}

// rotateProbeDeadline is how long a --restart rotation waits for a NEW daemon
// instance to answer the health probe at the apiserver's bound address. It is
// stated here, not left to the executor's zero-value default, so the failure
// message can name exactly how long the probe waited.
const rotateProbeDeadline = executor.DefaultRotateHealthTimeout

// runCertificateRotate parses the flags and wires the real seams — the darwin launchd
// System and the anchored health probe at the apiserver's bound address — into
// certificateRotate.
func runCertificateRotate(args []string) error {
	fs := flag.NewFlagSet("certificate rotate", flag.ExitOnError)
	// Posture-aware default (the _k3sm control plane writes <home>/server, not the
	// root-only const); a resolve failure falls back to the const, overridable.
	defaultWorkDir, err := executor.ResolveWorkDir()
	if err != nil {
		defaultWorkDir = executor.DefaultWorkDir
	}
	workDir := fs.String("work-dir", defaultWorkDir, "control-plane state root (the CA hierarchy lives here)")
	restart := fs.Bool("restart", false, "restart the control-plane daemon to perform the rotation (pods keep running and are re-attached)")
	yes := fs.Bool("yes", false, "alias for --restart")
	port := fs.Int("apiserver-port", executor.DefaultAPIServerPort, "apiserver secure port the post-restart health probe checks")
	fs.Usage = func() { fmt.Fprintf(os.Stderr, certificateUsage, executor.DefaultAPIServerPort) }
	_ = fs.Parse(args)

	ctx, sys, perform := context.Background(), install.NewDarwinSystem(), *restart || *yes
	rotate := func() error {
		return rotateInstalled(ctx, os.Stdout, os.ReadFile, installedPlistPath(install.ServerLabel), dataroot.DefaultServerArgsRecordPath,
			*workDir, perform, *port, sys)
	}
	return rotateAwake(ctx, sys, certificateRestartConfig(), perform, rotate)
}

// rotateAwake runs rotate, and holds this Mac awake across it when it performs
// the rotation, which restarts the control-plane daemon. A report holds nothing.
func rotateAwake(ctx context.Context, sys install.System, cfg install.Config, perform bool, rotate func() error) error {
	if !perform {
		return rotate()
	}
	return install.KeepAwakeAcross(ctx, sys, cfg, install.ServerLabel, rotate)
}

// certificateRestartConfig is what a --restart rotation hands the installer
// package to hold this Mac awake with.
func certificateRestartConfig() install.Config {
	return install.Config{StayAwakeOptions: install.StayAwakeOptions{StayAwake: provider.SleepBlocker{}}, Logger: slog.Default()}
}

// rotateInstalled is runCertificateRotate past flag parsing: it builds the options
// from the installed server (rotateOptions) and only then runs the rotation, so a
// failed read returns before restarter is ever asked to kickstart anything.
func rotateInstalled(ctx context.Context, out io.Writer, read func(string) ([]byte, error), plistPath, recordPath, workDir string, restart bool, port int, restarter executor.DaemonRestarter) error {
	opts, addr, err := rotateOptions(read, plistPath, recordPath, workDir, restart, port)
	if err != nil {
		return err
	}
	opts.Restarter = restarter
	return certificateRotate(ctx, out, opts, addr)
}

// rotateOptions builds the rotation's options from the installed server, every
// read BEFORE the restart: a rotation that cannot tell what it restarted, or
// verify that it came back, must not incur the blast radius.
//
// What a rotation re-issues does not depend on the installed topology (every
// server mints the same set), so a dry run reads nothing. With restart it resolves
// the probe's trust anchor (the cluster CA), the probe address (read from the
// installed server plist, else the server-arguments record; a failed read aborts
// before the restart), and the recorded --tls-san names, and wires the health
// check; addr is "" on a dry run. The caller supplies the Restarter.
func rotateOptions(read func(string) ([]byte, error), plistPath, recordPath, workDir string, restart bool, port int) (executor.RotateOptions, string, error) {
	opts := executor.RotateOptions{WorkDir: workDir, Restart: restart}
	if !restart {
		return opts, "", nil
	}
	// Resolve the probe's trust anchor BEFORE the restart: a probe that cannot
	// tell the real apiserver from any other process holding the port is not a
	// verification, and finding that out after the blast radius is incurred is
	// the wrong order (same fail-closed reasoning as ErrNoHealthProbe).
	anchor, anchorPath, err := apiServerTrustAnchor(workDir)
	if err != nil {
		return opts, "", err
	}
	// Same pre-restart ordering for the address: a probe aimed where the
	// apiserver does not listen would report a completed rotation as failed.
	addr, err := apiServerProbeAddr(read, plistPath, recordPath, port)
	if err != nil {
		return opts, "", err
	}
	// The restarted server reissues the apiserver leaf from its own argv, which
	// carries the recorded --tls-san names; the rotation checks the new leaf
	// still names every one, so a rotation can never silently drop them.
	sans, err := install.InstalledTLSSANs(read, plistPath, recordPath)
	if err != nil {
		return opts, "", fmt.Errorf("read the recorded --%s names (needed to verify the reissued apiserver certificate keeps them): %w", install.TLSSANFlag, err)
	}
	opts.Health = func(ctx context.Context) error {
		if err := probeAPIServerServing(ctx, addr, anchor, anchorPath); err != nil {
			return err
		}
		return servingCertCarriesSANs(certs.APIServerServingCertPath(workDir), sans)
	}
	opts.HealthTimeout = rotateProbeDeadline
	return opts, addr, nil
}

// apiServerProbeAddr is the host:port the post-restart health probe dials: the
// address the restarted apiserver actually binds.
//
// A multi-node server (`k3sm server --mesh-ip <ip>`) binds the apiserver to its
// mesh IP ONLY, so loopback is refused there; a single-node server binds every
// interface and is probed on 127.0.0.1. The mesh IP is read the way the installer
// carries it over (install.InstalledMeshIP: the installed server plist, else the
// server-arguments record) — the argv the restarted daemon runs with, and the same
// plist `k3sm status` reports. port is --apiserver-port, unchanged.
//
// A recorded mesh IP that does not parse is an error, not a loopback fallback: the
// daemon would refuse to start on it, and guessing an address would turn that into
// a misleading "did not come back".
func apiServerProbeAddr(read func(string) ([]byte, error), plistPath, recordPath string, port int) (string, error) {
	meshIP, err := install.InstalledMeshIP(read, plistPath, recordPath)
	if err != nil {
		return "", fmt.Errorf("resolve the address the apiserver binds (needed to verify the control plane came back; refusing to restart without it): %w", err)
	}
	host := "127.0.0.1"
	if meshIP != "" {
		ip := net.ParseIP(meshIP)
		if ip == nil {
			return "", fmt.Errorf("the installed server arguments carry --mesh-ip %q, which is not an IP address; refusing to restart a control plane whose bound address cannot be probed", meshIP)
		}
		host = ip.String()
	}
	return net.JoinHostPort(host, strconv.Itoa(port)), nil
}

// servingCertCarriesSANs reports an error when the reissued apiserver serving
// certificate at certPath is unreadable or does not parse, or names the first of
// sans (the recorded --tls-san names) it does not carry. Every topology issues
// that leaf, so it is read on every rotation, with or without names.
func servingCertCarriesSANs(certPath string, sans []string) error {
	raw, err := os.ReadFile(certPath)
	if err != nil {
		return fmt.Errorf("read the reissued apiserver serving certificate: %w", err)
	}
	block, _ := pem.Decode(raw)
	if block == nil || block.Type != "CERTIFICATE" {
		return fmt.Errorf("apiserver serving certificate %s holds no certificate", certPath)
	}
	leaf, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return fmt.Errorf("parse the apiserver serving certificate %s: %w", certPath, err)
	}
	for _, san := range sans {
		if ip := net.ParseIP(san); ip != nil {
			if !slices.ContainsFunc(leaf.IPAddresses, ip.Equal) {
				return fmt.Errorf("the reissued apiserver serving certificate %s does not carry the recorded --%s %s", certPath, install.TLSSANFlag, san)
			}
			continue
		}
		if !slices.Contains(leaf.DNSNames, strings.ToLower(san)) {
			return fmt.Errorf("the reissued apiserver serving certificate %s does not carry the recorded --%s %s", certPath, install.TLSSANFlag, san)
		}
	}
	return nil
}

// certificateRotate runs the rotation and renders its report to out. It binds the
// launchd label (so the daemon identity lives in one place) and turns each typed
// failure into an actionable message; the orchestration itself is executor's.
//
// probeAddr is the host:port opts.Health dials ("" on a dry run); it is named in
// the error when the restarted control plane never answers there.
func certificateRotate(ctx context.Context, out io.Writer, opts executor.RotateOptions, probeAddr string) error {
	if opts.DaemonLabel == "" {
		opts.DaemonLabel = install.ServerLabel
	}
	rep, err := executor.RotateCertificates(ctx, opts)
	if rep != nil {
		// Append the credentials package main owns the layout of, so the out-of-scope
		// list is complete rather than only executor-owned.
		rep.OutOfScope = append(rep.OutOfScope,
			executor.RotationArtifact{
				Path:    serverSecretPath(opts.WorkDir),
				Detail:  "HA server-join secret — mint a new one by deleting it and re-running k3sm token create --server",
				Present: fileExists(serverSecretPath(opts.WorkDir)),
			},
			executor.RotationArtifact{
				Path:    bootstrap.TokensPath(opts.WorkDir),
				Detail:  "worker join-token store (bcrypt hashes) — tokens are TTL-bounded; mint a fresh one with k3sm token create",
				Present: fileExists(bootstrap.TokensPath(opts.WorkDir)),
			},
		)
		renderRotationReport(out, rep, opts, err)
	}
	if err != nil {
		return annotateRotateError(err, rep, opts, probeAddr)
	}
	return nil
}

// annotateRotateError turns a typed rotation failure into an actionable one. The
// wrapped error is preserved with %w so callers keep errors.Is.
func annotateRotateError(err error, rep *executor.RotationReport, opts executor.RotateOptions, probeAddr string) error {
	switch {
	case errors.Is(err, certs.ErrNoHierarchy):
		return fmt.Errorf("%w — no CA hierarchy under %s; that state root is owned by the %s service user, so run `sudo k3sm certificate rotate` (or point --work-dir at the right state root). Nothing was created or restarted",
			err, opts.WorkDir, install.DefaultServiceUser)
	case errors.Is(err, os.ErrPermission):
		// Same remedy as an absent hierarchy, reached by the other route: the PKI is
		// there but unreadable as this user. Without this case an EACCES surfaces as
		// a bare "permission denied" with no hint that sudo is the answer.
		return fmt.Errorf("%w — the CA hierarchy under %s is not readable as this user; that state root is owned by the %s service user, so run `sudo k3sm certificate rotate`. Nothing was restarted",
			err, opts.WorkDir, install.DefaultServiceUser)
	case errors.Is(err, certs.ErrIncompleteHierarchy):
		return fmt.Errorf("%w — the CA hierarchy under %s is damaged (a CA certificate without its private key, or a PKI path that is not a regular file); the control plane refuses to boot on it and rotation cannot repair it. Nothing was restarted",
			err, opts.WorkDir)
	case errors.Is(err, executor.ErrCAPinChanged):
		return fmt.Errorf("%w — every node's join token and every issued client cert are now orphaned; do NOT re-join nodes until the CA hierarchy under %s is restored from backup",
			err, opts.WorkDir)
	case errors.Is(err, executor.ErrRestartUnconfirmed):
		return fmt.Errorf("%w — launchd never reported a new instance of %s (the one that answered before the restart was the OLD, draining one, which is why this is a failure and not a success): inspect %s and `launchctl print system/%s`",
			err, opts.DaemonLabel, install.ServerLogPath(), opts.DaemonLabel)
	case rep != nil && rep.Restarted:
		wait := opts.HealthTimeout
		if wait <= 0 {
			wait = executor.DefaultRotateHealthTimeout
		}
		return fmt.Errorf("%w — %s was restarted but did not answer the health probe at https://%s/healthz within %s: inspect %s and `launchctl print system/%s`",
			err, opts.DaemonLabel, probeAddr, wait, install.ServerLogPath(), opts.DaemonLabel)
	case opts.Restart:
		return fmt.Errorf("%w — is the daemon installed and loaded? check `launchctl print system/%s`, and run `sudo k3sm install` if it is absent",
			err, opts.DaemonLabel)
	}
	return err
}

// renderRotationReport prints the rotation report: the CA pins that did NOT change,
// what a boot re-issues, what stays untouched, the honesty caveats, and the blast
// radius of a restart. outcome (the rotation's error, or nil) decides the closing
// line — a failed rotation must never print the success sentence.
func renderRotationReport(w io.Writer, rep *executor.RotationReport, opts executor.RotateOptions, outcome error) {
	label := opts.DaemonLabel
	fmt.Fprintf(w, "k3sm certificate rotate — work dir %s\n\n", rep.WorkDir)

	fmt.Fprint(w, "CA hierarchy (never re-minted — these pins MUST NOT change):\n")
	fmt.Fprintf(w, "  cluster CA         sha256:%s\n", rep.ClusterCAPin)
	fmt.Fprintf(w, "  signing CA         sha256:%s\n", rep.SigningCAPin)
	fmt.Fprintf(w, "  request-header CA  sha256:%s\n\n", rep.RequestHeaderCAPin)

	fmt.Fprint(w, "Leaf credentials the control plane re-issues from those CAs on its next boot:\n")
	writeArtifacts(w, rep.Reissued)
	fmt.Fprint(w, "\nNOT rotated by this command:\n")
	writeArtifacts(w, rep.OutOfScope)

	fmt.Fprint(w, `
Rotation does not revoke. k3sm publishes no CRL/OCSP and --client-ca-file trust is
CA-wide, so a superseded certificate stays valid until it expires — this is renewal
hygiene, not a response to a compromised credential.

Worker/agent node certs are out of scope, and an agent RESTART does not refresh
them: a joined agent presents the credential it stored at join rather than re-running
the join, so its certificates are not re-issued. A node client cert is issued for one
year. Rotating one today means forcing a rejoin before
it expires — start the agent with a fresh token (k3sm token create), or remove its
stored credential files (node.kubeconfig, kubelet-serving.crt, kubelet-serving.key,
kubelet-client-ca.crt) from the agent work dir. In-process node-cert rotation is not
implemented.
`)

	fmt.Fprintf(w, `
BLAST RADIUS — a rotation restarts %s:
`, label)
	fmt.Fprint(w, `  * pods keep running: the restarted daemon re-attaches every pod whose processes
    are still alive (see "What Survives a Node-Daemon Restart" in the
    limitations doc).
  * the apiserver is unavailable for roughly 5-90s while kine and the apiserver come
    back, and the watch cache is rebuilt from the datastore.
  * on an HA control plane the scheduler/controller-manager leader-election leases flap.
`)

	switch {
	case outcome != nil && rep.Restarted:
		fmt.Fprintf(w, "\n%s was restarted, but the rotation did NOT complete — see the error.\n", label)
	case outcome != nil:
		fmt.Fprint(w, "\nThe rotation did NOT complete and nothing was restarted — see the error.\n")
	case rep.Restarted:
		fmt.Fprintf(w, "\nRestarted %s (pid %d -> %d); the NEW instance is serving and both CA pins re-verified unchanged.\n",
			label, rep.PriorPID, rep.NewPID)
	default:
		fmt.Fprint(w, "\nDry run — nothing was restarted. Re-run with --restart (or --yes) to perform the rotation.\n")
	}
}

// writeArtifacts prints one artifact per line with its presence and reason.
func writeArtifacts(w io.Writer, arts []executor.RotationArtifact) {
	for _, a := range arts {
		mark := "absent "
		if a.Present {
			mark = "present"
		}
		fmt.Fprintf(w, "  [%s] %s\n            %s\n", mark, a.Path, a.Detail)
	}
}

// apiServerTrustAnchor returns the pool the health probe verifies the local
// apiserver's certificate against, and the path it came from: the cluster CA, which
// issues the apiserver's serving leaf on every topology. It is a 0644 PUBLIC
// certificate; reading it is not a credential read, and the rotation's
// write-nothing rule forbids MODIFYING the work dir, never reading it. An absent
// anchor is a hard failure: an unverified probe accepts any local TLS listener, so
// falling back to one would be worse than refusing to restart.
func apiServerTrustAnchor(workDir string) (*x509.CertPool, string, error) {
	path := certs.ClusterCACertPath(workDir)
	pem, err := os.ReadFile(path)
	if err != nil {
		return nil, "", fmt.Errorf("read the apiserver's trust anchor %s (needed to verify the control plane came back; refusing to restart without it): %w", path, err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(pem) {
		return nil, "", fmt.Errorf("apiserver trust anchor %s holds no certificate", path)
	}
	return pool, path, nil
}

// probeAPIServerServing reports whether the apiserver at addr is serving again after
// a restart. It is deliberately CREDENTIAL-FREE: with --anonymous-auth=false the
// apiserver answers an unauthenticated /healthz with 401, which still proves the TLS
// listener, the HTTP server, and the authenticator are up — the "the control plane
// came back" signal a rotation needs. Reading the admin bearer token out of the 0600
// kubeconfig to earn a 200 would pull a live credential into a CLI process (and its
// terminal-visible error strings) for no extra liveness information.
//
// Because the status code alone is that weak, the PEER must be verified: without it
// the whole predicate reduces to "something completed a TLS handshake on this port",
// which any local process that squats the (non-privileged) port during the restart
// window satisfies — manufacturing a false success and putting a squatter in front of
// clients that reconnect. anchor is therefore required, and the presented chain is
// verified against it.
//
// The hostname check is deliberately skipped (InsecureSkipVerify + a hand-built
// verification in VerifyPeerCertificate): the serving cert's SANs carry the node's
// identity and need not cover the loopback address this probe dials, while the
// ISSUER is exactly what must be proven. Chain validity, not name matching, is the
// property that keeps a squatter out.
func probeAPIServerServing(ctx context.Context, addr string, anchor *x509.CertPool, anchorPath string) error {
	if anchor == nil {
		return errors.New("no apiserver trust anchor: refusing to accept an unverified TLS listener as the control plane")
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://"+addr+"/healthz", nil)
	if err != nil {
		return fmt.Errorf("build healthz request: %w", err)
	}
	client := &http.Client{
		Timeout: 3 * time.Second,
		Transport: &http.Transport{TLSClientConfig: &tls.Config{
			MinVersion:            tls.VersionTLS12,
			InsecureSkipVerify:    true, // hostname only — the chain is verified below
			VerifyPeerCertificate: verifyAgainstAnchor(anchor, anchorPath),
		}},
	}
	resp, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("apiserver not reachable on %s: %w", addr, err)
	}
	defer func() { _ = resp.Body.Close() }()
	switch resp.StatusCode {
	case http.StatusOK, http.StatusUnauthorized, http.StatusForbidden:
		// 200 is healthz ok; 401/403 mean the server answered and authenticated the
		// (credential-free) request — either way the control plane is serving.
		return nil
	default:
		return fmt.Errorf("apiserver on %s answered healthz with HTTP %d", addr, resp.StatusCode)
	}
}

// verifyAgainstAnchor builds the tls.Config VerifyPeerCertificate callback that
// verifies the presented chain against anchor for ServerAuth. anchorPath appears in
// the failure so an operator can see WHICH anchor rejected the peer; no certificate
// body is ever put into the error.
func verifyAgainstAnchor(anchor *x509.CertPool, anchorPath string) func([][]byte, [][]*x509.Certificate) error {
	return func(rawCerts [][]byte, _ [][]*x509.Certificate) error {
		if len(rawCerts) == 0 {
			return errors.New("apiserver presented no certificate")
		}
		certsPresented := make([]*x509.Certificate, 0, len(rawCerts))
		for _, der := range rawCerts {
			crt, err := x509.ParseCertificate(der)
			if err != nil {
				return fmt.Errorf("parse the certificate the apiserver presented: %w", err)
			}
			certsPresented = append(certsPresented, crt)
		}
		inter := x509.NewCertPool()
		for _, crt := range certsPresented[1:] {
			inter.AddCert(crt)
		}
		if _, err := certsPresented[0].Verify(x509.VerifyOptions{
			Roots:         anchor,
			Intermediates: inter,
			KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		}); err != nil {
			return fmt.Errorf("the certificate on this port does not chain to %s — this is not the k3sm apiserver: %w", anchorPath, err)
		}
		return nil
	}
}
