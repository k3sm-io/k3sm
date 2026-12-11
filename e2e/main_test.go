//go:build e2e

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

package e2e

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"testing"
)

// helperBins maps a conformance helper name (hello-http, conftool, request-header-echo) to the
// absolute path TestMain built it at. It is the set of native "images" the
// conformance pods exec; empty until TestMain builds them (only when a cluster is
// targeted — see TestMain).
var helperBins = map[string]string{}

// conformanceHelpers are the helper binaries built from e2e/testdata/cmd. They are
// stdlib-only native Mach-O binaries (the workload's "image" in k3sm's native
// model), built once and ad-hoc-signed so they exec under the default-deny
// Seatbelt profile. The list must name every subdirectory of testdata/cmd, since
// hack/lib/conformance-stage.sh stages them all to the worker
// (TestConformanceHelpersMatchTestdata enforces it).
var conformanceHelpers = []string{"hello-http", "conftool", "request-header-echo", "pullprobe"}

// helperBin returns the absolute path of a built conformance helper, skipping the
// test when TestMain did not build it (no $KUBECONFIG → the compile-smoke, where
// every test already skips in Up). It never returns an empty path to a pod spec.
func helperBin(t *testing.T, name string) string {
	t.Helper()
	p := helperBins[name]
	if p == "" {
		t.Skipf("conformance helper %q not built (no $KUBECONFIG — compile-smoke run)", name)
	}
	return p
}

// TestMain builds + ad-hoc-signs the conformance helper binaries ONCE before the
// suite, but ONLY when a cluster is targeted ($KUBECONFIG set). The no-$KUBECONFIG
// compile-smoke (the e2e package built and vetted without a cluster) skips every test in Up, so building —
// and codesign, which is macOS-only — would be wasted work and a portability
// hazard. Determinism: CGO_ENABLED=0, a fixed output dir (helperBinDir), one
// ad-hoc signature per binary.
func TestMain(m *testing.M) {
	if os.Getenv("KUBECONFIG") != "" {
		if err := buildHelperBins(); err != nil {
			fmt.Fprintf(os.Stderr, "e2e: build conformance helpers: %v\n", err)
			os.Exit(1)
		}
	}
	os.Exit(m.Run())
}

// helperBinDir is where the conformance helpers are built. It honors
// $K3SM_CONFORMANCE_BIN so the integration gate can place them on a path the
// Seatbelt profile admits for exec; otherwise a stable per-host temp dir.
func helperBinDir() string {
	if d := os.Getenv("K3SM_CONFORMANCE_BIN"); d != "" {
		return d
	}
	return filepath.Join(os.TempDir(), "k3sm-conformance-bin")
}

// buildHelperBins builds each helper under testdata/cmd to helperBinDir, ad-hoc
// signs it (best-effort: codesign is macOS-only and only matters on the
// integration host), and records the path in helperBins. A build failure is fatal
// (the suite cannot run without its workloads).
func buildHelperBins() error {
	dir := helperBinDir()
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return fmt.Errorf("mkdir helper bin dir %s: %w", dir, err)
	}
	for _, name := range conformanceHelpers {
		out := filepath.Join(dir, name)
		build := exec.Command("go", "build", "-o", out, "./testdata/cmd/"+name)
		build.Env = append(os.Environ(), "CGO_ENABLED=0")
		if b, err := build.CombinedOutput(); err != nil {
			return fmt.Errorf("build helper %s: %w\n%s", name, err, b)
		}
		// Ad-hoc sign so the binary execs under the default-deny Seatbelt profile.
		// Best-effort: a non-macOS host has no codesign and skips every Seatbelt
		// test anyway; on the integration Mac a real failure surfaces as the pod
		// failing to exec (caught by the per-criterion gate).
		if out, err := exec.Command("codesign", "-s", "-", "-f", out).CombinedOutput(); err != nil {
			fmt.Fprintf(os.Stderr, "e2e: codesign %s (non-fatal): %v\n%s\n", name, err, out)
		}
		helperBins[name] = out
	}
	return nil
}

// TestConformanceHelpersMatchTestdata fails when conformanceHelpers and the
// subdirectories of testdata/cmd differ. hack/lib/conformance-stage.sh stages
// every subdirectory to the worker, so a helper TestMain does not build makes
// hack/lab/m3.sh fail with "helper not built". Needs no cluster.
func TestConformanceHelpersMatchTestdata(t *testing.T) {
	entries, err := os.ReadDir(filepath.Join("testdata", "cmd"))
	if err != nil {
		t.Fatalf("read testdata/cmd: %v", err)
	}
	var dirs []string
	for _, e := range entries {
		if e.IsDir() {
			dirs = append(dirs, e.Name())
		}
	}
	slices.Sort(dirs)
	want := slices.Sorted(slices.Values(conformanceHelpers))
	var missing, extra []string
	for _, d := range dirs {
		if !slices.Contains(want, d) {
			missing = append(missing, d)
		}
	}
	for _, h := range want {
		if !slices.Contains(dirs, h) {
			extra = append(extra, h)
		}
	}
	if len(missing)+len(extra) > 0 {
		t.Fatalf("conformanceHelpers differs from testdata/cmd: in testdata/cmd but not built by TestMain: %v; built by TestMain but no testdata/cmd directory: %v", missing, extra)
	}
}
