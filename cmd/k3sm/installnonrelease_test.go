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
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"runtime/debug"
	"slices"
	"strings"
	"testing"

	"k3sm.io/k3sm/pkg/install"
)

const (
	nonReleaseStage     = install.DefaultStagingRoot + "/0.4.0.AbCdEfGh"
	nonReleaseInstalled = install.DefaultInstallDir + "/k3sm"
	nonReleaseWarnText  = "because --allow-non-release was passed"
)

// nonReleaseSeam is a trusted staging directory that holds only the staged
// k3sm, over a team-signed install. It is both the filesystem and the signature
// seam, and records the order of the signature and version reads.
type nonReleaseSeam struct {
	installed string // the installed version, "" for a read that fails
	adHoc     bool   // the staged k3sm is ad-hoc signed
	first     bool   // nothing is installed
	calls     []string
}

func (s *nonReleaseSeam) Lstat(path string) (install.StagedEntry, error) {
	return install.StagedEntry{Path: path, Mode: fs.ModeDir | 0o700, Dev: 1, Nlink: 1}, nil
}

func (s *nonReleaseSeam) WalkNoFollow(string) ([]install.StagedEntry, error) { return nil, nil }

func (s *nonReleaseSeam) ReadTokenFile(path string) ([]byte, install.StagedEntry, error) {
	return nil, install.StagedEntry{}, fmt.Errorf("open %s: %w", path, fs.ErrNotExist)
}

func (s *nonReleaseSeam) RemoveFile(string) error { return nil }

func (s *nonReleaseSeam) BinaryVersion(path string) (string, error) {
	s.calls = append(s.calls, "BinaryVersion:"+path)
	if s.first {
		return "", fmt.Errorf("open %s: %w", path, fs.ErrNotExist)
	}
	if s.installed == "" {
		return "", errors.New("the installed version cannot be read")
	}
	return s.installed, nil
}

func (s *nonReleaseSeam) MachO(string) (bool, error) { return false, nil }

func (s *nonReleaseSeam) ResolveInstalled(path string) (string, error) { return path, nil }

func (s *nonReleaseSeam) TeamID(_ context.Context, path string) (string, error) {
	s.calls = append(s.calls, "TeamID:"+path)
	if s.first && path == nonReleaseInstalled {
		return "", fmt.Errorf("open %s: %w", path, fs.ErrNotExist)
	}
	if s.adHoc && path != nonReleaseInstalled {
		return "", install.ErrNoTeamID
	}
	return "ABCDE12345", nil
}

func (s *nonReleaseSeam) DeveloperID(context.Context, string, string) (bool, error) {
	return true, nil
}

// TestInstallNonReleaseFlag pins --allow-non-release from the command line to
// the verdict of the install. Each case parses an argv and runs the install over
// fake seams. An admitted build passes every --from-staging check and stops at
// the next refusal, the missing kubeconfig owner, before anything is written.
func TestInstallNonReleaseFlag(t *testing.T) {
	t.Parallel()
	const (
		sha     = "2eda966a1b2c"
		flag    = "--allow-non-release"
		down    = "--allow-downgrade"
		newer   = "v0.5.0"
		older   = "v0.3.0"
		devMode = "--developer-mode"
	)
	type nonReleaseCase struct {
		name      string
		args      []string
		staged    string
		installed string
		adHoc     bool
		first     bool  // nothing is installed
		marker    bool  // a valid developer-mode marker is on disk
		want      error // nil: admitted
		warn      bool  // admitted by the flag, with its warning
	}
	cases := []nonReleaseCase{
		{name: "a newer release needs no flag", staged: "v0.4.0", installed: older},
		{name: "a newer release with the flag", args: []string{flag}, staged: "v0.4.0", installed: older},
		{name: "a newer candidate with the flag", args: []string{flag}, staged: "v0.4.0-rc.1", installed: older},
		{name: "an older release with the flag alone", args: []string{flag}, staged: "v0.4.0", installed: newer, want: install.ErrDowngrade},
		{name: "an older release with both flags", args: []string{flag, down}, staged: "v0.4.0", installed: newer},
		{name: "a release over an unordered install with the flag alone", args: []string{flag}, staged: "v0.4.0", installed: "dev", want: install.ErrDowngrade},
		{name: "a release over an unreadable install with the flag alone", args: []string{flag}, staged: "v0.4.0", want: install.ErrDowngrade},
		{name: "a full build over an unreadable install", args: []string{flag}, staged: "0.4.0-full.57+" + sha, warn: true},
		{name: "an ad-hoc build over a team-signed install", args: []string{flag}, staged: "0.4.0-full.57+" + sha, installed: newer, adHoc: true, want: install.ErrTeamIDMismatch},
		{name: "an ad-hoc build in developer mode with the flag", args: []string{flag, devMode, "on"}, staged: "0.4.0-full.57+" + sha, installed: newer, adHoc: true, warn: true},
		{name: "a full build on a first install with the flag", args: []string{flag}, staged: "0.4.0-full.57+" + sha, first: true, warn: true},
		// Without the flag no build that is not a release is admitted, whatever is installed.
		{name: "a full build above the installed version without the flag", staged: "0.4.0-full.57+" + sha, installed: older, want: install.ErrUnversioned},
		{name: "a dirty roll above the installed version without the flag", staged: "0.4.0-rc.0.57+" + sha + ".dirty", installed: older, want: install.ErrUnversioned},
		{name: "a full build on a first install without the flag", staged: "0.4.0-full.57+" + sha, first: true, want: install.ErrUnversioned},
		{name: "a dirty roll below the installed version with --allow-downgrade", args: []string{down}, staged: "0.4.0-rc.0.57+" + sha + ".dirty", installed: newer, want: install.ErrUnversioned},
	}
	for _, c := range []struct{ name, staged string }{
		{"roll", "0.4.0-rc.0.57+" + sha},
		{"full", "0.4.0-full.57+" + sha},
		{"dirty full", "0.4.0-full.57+" + sha + ".dirty"},
		{"test", "0.4.0-test.57+" + sha},
		{"dirty test", "0.4.0-test.57+" + sha + ".dirty"},
		{"old dev", "0.1.0-dev." + sha},
		{"dirty old dev", "0.1.0-dev." + sha + ".dirty"},
	} {
		cases = append(cases,
			nonReleaseCase{name: c.name + " with the flag", args: []string{flag}, staged: c.staged, installed: newer, warn: true},
			nonReleaseCase{name: c.name + " with both flags", args: []string{flag, down}, staged: c.staged, installed: newer, warn: true},
			nonReleaseCase{name: c.name + " without the flag", staged: c.staged, installed: newer, want: install.ErrUnversioned},
			nonReleaseCase{name: c.name + " with --allow-downgrade", args: []string{down}, staged: c.staged, installed: newer, want: install.ErrUnversioned},
			nonReleaseCase{name: c.name + " in developer mode by the flag", args: []string{devMode, "on"}, staged: c.staged, installed: newer, want: install.ErrUnversioned},
			nonReleaseCase{name: c.name + " in developer mode by the marker", marker: true, staged: c.staged, installed: newer, want: install.ErrUnversioned},
		)
	}
	for _, c := range []struct{ name, staged string }{
		{"dirty roll", "0.4.0-rc.0.57+" + sha + ".dirty"},
		{"unstamped", "dev"},
		{"pseudo-version", "v0.4.1-0.20261015120000-0123456789ab"},
		{"snapshot", "0.4.0-snapshot-2eda966"},
		{"candidate zero", "0.4.0-rc.0"},
		{"release with a tail", "0.4.0+" + sha},
		{"over a limit", "0.4.0-full.1000000000"},
		{"malformed", "0.4.0-full"},
	} {
		cases = append(cases,
			nonReleaseCase{name: c.name + " with the flag", args: []string{flag}, staged: c.staged, installed: older, want: install.ErrUnversioned},
			nonReleaseCase{name: c.name + " with both flags", args: []string{flag, down}, staged: c.staged, installed: older, want: install.ErrUnversioned},
			nonReleaseCase{name: c.name + " with the flag in developer mode", args: []string{flag, devMode, "on"}, staged: c.staged, installed: older, want: install.ErrUnversioned},
		)
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			o, err := parseInstallFlags(append([]string{"--user", "", "--from-staging", nonReleaseStage}, tc.args...))
			if err != nil {
				t.Fatalf("parseInstallFlags = %v, want accepted", err)
			}
			var logs strings.Builder
			cfg := o.installConfig(nonReleaseStage+"/k3sm", nil, slog.New(slog.NewTextHandler(&logs, nil)))
			if passed := slices.Contains(tc.args, flag); cfg.AllowNonRelease != passed {
				t.Fatalf("AllowNonRelease = %v, want %v", cfg.AllowNonRelease, passed)
			}
			seam := &nonReleaseSeam{installed: tc.installed, adHoc: tc.adHoc, first: tc.first}
			cfg.StagingFS, cfg.Signer, cfg.StagedVersion = seam, seam, tc.staged
			// Not the test binary's own, which may be built with any tags.
			cfg.StagedBuildInfo = func() (*debug.BuildInfo, bool) { return &debug.BuildInfo{}, true }
			sys := devModeSystem{owners: map[string]install.OwnedEntry{}}
			if tc.marker {
				sys.owners["/"] = install.OwnedEntry{Kind: install.EntryDir, Mode: 0o755}
				sys.owners["/Library"] = install.OwnedEntry{Kind: install.EntryDir, Mode: 0o755}
				sys.owners[install.DeveloperModeMarkerPath] = install.OwnedEntry{Kind: install.EntryRegular, Mode: 0o644}
			}

			err = install.Install(context.Background(), sys, cfg)
			if tc.want == nil {
				if err == nil || !strings.Contains(err.Error(), "TargetUser") {
					t.Fatalf("Install = %v, want the staged build admitted and the missing TargetUser refused", err)
				}
			} else if !errors.Is(err, tc.want) {
				t.Fatalf("Install = %v, want %v", err, tc.want)
			}
			if warned := strings.Contains(logs.String(), nonReleaseWarnText); warned != tc.warn {
				t.Errorf("warned = %v, want %v; logs:\n%s", warned, tc.warn, logs.String())
			}
			if tc.warn {
				for _, v := range []string{tc.staged, tc.installed} {
					if !strings.Contains(logs.String(), v) {
						t.Errorf("the warning does not name %q; logs:\n%s", v, logs.String())
					}
				}
			}
			if tc.adHoc && tc.want == nil && !strings.Contains(logs.String(), "signature was not compared with the installed one") {
				t.Errorf("no developer-mode warning for the skipped signature check; logs:\n%s", logs.String())
			}
			refusedEarly := tc.want == install.ErrTeamIDMismatch || tc.want == install.ErrUnversioned
			if refusedEarly && slices.Contains(seam.calls, "BinaryVersion:"+nonReleaseInstalled) {
				t.Errorf("the installed version was read for a build refused before it; calls = %v", seam.calls)
			}
		})
	}
	t.Run("the flag without --from-staging", func(t *testing.T) {
		t.Parallel()
		for _, extra := range [][]string{nil, {devMode, "on"}} {
			_, err := parseInstallFlags(append([]string{"--user", "admin", flag}, extra...))
			if err == nil || !strings.Contains(err.Error(), "--allow-non-release needs --from-staging") {
				t.Errorf("parseInstallFlags with %q = %v, want a refusal naming --from-staging", extra, err)
			}
		}
	})
}
