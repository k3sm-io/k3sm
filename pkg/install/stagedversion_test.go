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

package install

import (
	"context"
	"errors"
	"log/slog"
	"runtime/debug"
	"strings"
	"testing"
)

// buildInfoWithTags is a build-information reader for a binary built with the
// given -tags value. An empty one records no setting, as the go command does.
func buildInfoWithTags(tags string) func() (*debug.BuildInfo, bool) {
	return func() (*debug.BuildInfo, bool) {
		bi := &debug.BuildInfo{}
		if tags != "" {
			bi.Settings = []debug.BuildSetting{{Key: "-tags", Value: tags}}
		}
		return bi, true
	}
}

// TestCheckStagedVersionMatrix pins which flag admits which staged build. Each
// row is one kind of staged build over one installed version, and each of its
// columns is one set of flags. The two flags together admit what either admits.
func TestCheckStagedVersionMatrix(t *testing.T) {
	t.Parallel()
	const (
		sha     = "2eda966a1b2c"
		release = "v0.4.0"
		older   = "v0.3.0"
		newer   = "v0.5.0"
		flagTag = "k3sm_flag_" + "pod_connect"
	)
	noBuildInfo := func() (*debug.BuildInfo, bool) { return nil, false }
	// What each row does under no flag, --allow-downgrade, --allow-non-release
	// and both.
	type columns struct{ none, downgrade, nonRelease, both bool }
	var (
		always         = columns{true, true, true, true}
		downgradeOnly  = columns{false, true, false, true}
		nonReleaseOnly = columns{false, false, true, true}
		never          = columns{}
	)
	unreadable := errors.New("the installed version cannot be read")
	for _, row := range []struct {
		name      string
		staged    string
		installed string // "" = nothing is installed, unless readErr is set
		readErr   error
		buildInfo func() (*debug.BuildInfo, bool) // nil = readable, no tags
		admitted  columns
		want      error  // of a refusal, when it does not follow from admitted
		hint      string // what a refusal says about the build
	}{
		{name: "canonical over an older release", staged: release, installed: older, admitted: always},
		{name: "canonical over the same release", staged: release, installed: "0.4.0", admitted: always},
		{name: "canonical over its candidate", staged: release, installed: "v0.4.0-rc.2", admitted: always},
		{name: "canonical on a first install", staged: release, admitted: always},
		{name: "candidate over an older release", staged: "v0.4.0-rc.1", installed: older, admitted: always},

		{name: "canonical over a newer release", staged: release, installed: newer, admitted: downgradeOnly},
		{name: "candidate over its release", staged: "v0.4.0-rc.1", installed: release, admitted: downgradeOnly},

		{name: "canonical over an unreadable install", staged: release, readErr: unreadable, admitted: downgradeOnly},
		{name: "canonical over an unstamped install", staged: release, installed: "dev", admitted: downgradeOnly},
		{name: "canonical over a roll", staged: release, installed: "0.3.0-rc.0.57+" + sha, admitted: downgradeOnly},
		{name: "canonical over a full build", staged: release, installed: "0.3.0-full.57+" + sha, admitted: downgradeOnly},
		{name: "canonical over a test build", staged: release, installed: "0.3.0-test.57+" + sha, admitted: downgradeOnly},
		{name: "canonical over an old dev build", staged: release, installed: "0.1.0-dev." + sha, admitted: downgradeOnly},
		{name: "canonical over candidate zero", staged: release, installed: "0.3.0-rc.0", admitted: downgradeOnly},

		{name: "roll, clean", staged: "0.4.0-rc.0.57+" + sha, installed: older, admitted: nonReleaseOnly},
		{name: "roll, clean, over an older roll", staged: "0.4.0-rc.0.57+" + sha, installed: "0.4.0-rc.0.56+" + sha, admitted: nonReleaseOnly},
		{name: "roll, clean, on a first install", staged: "0.4.0-rc.0.57+" + sha, admitted: nonReleaseOnly},

		{name: "full, clean", staged: "0.4.0-full.57+" + sha, installed: older, admitted: nonReleaseOnly},
		{name: "full, clean, over a newer release", staged: "0.4.0-full.57+" + sha, installed: newer, admitted: nonReleaseOnly},
		{name: "full, clean, over an unreadable install", staged: "0.4.0-full.57+" + sha, readErr: unreadable, admitted: nonReleaseOnly},
		{name: "full, dirty", staged: "0.4.0-full.57+" + sha + ".dirty", installed: older, admitted: nonReleaseOnly},
		{name: "test, clean", staged: "0.4.0-test.57+" + sha, installed: older, admitted: nonReleaseOnly},
		{name: "test, dirty", staged: "0.4.0-test.57+" + sha + ".dirty", installed: older, admitted: nonReleaseOnly},

		{name: "old dev, clean", staged: "0.1.0-dev." + sha, installed: "v0.0.9", admitted: nonReleaseOnly},
		{name: "old dev, dirty", staged: "0.1.0-dev." + sha + ".dirty", installed: "v0.0.9", admitted: nonReleaseOnly},

		{name: "canonical with an unrelated tag", staged: release, installed: older, buildInfo: buildInfoWithTags("netgo"), admitted: always},
		{name: "canonical with a flag tag", staged: release, installed: older, buildInfo: buildInfoWithTags("netgo," + flagTag), admitted: nonReleaseOnly, want: ErrNotRelease, hint: "built with a development flag"},
		{name: "canonical with a flag tag on a first install", staged: release, buildInfo: buildInfoWithTags(flagTag), admitted: nonReleaseOnly, want: ErrNotRelease, hint: "built with a development flag"},
		{name: "canonical with a flag tag over a newer release", staged: release, installed: newer, buildInfo: buildInfoWithTags(flagTag), admitted: nonReleaseOnly, want: ErrNotRelease, hint: "built with a development flag"},
		{name: "candidate with a flag tag", staged: "v0.4.0-rc.1", installed: older, buildInfo: buildInfoWithTags(flagTag), admitted: nonReleaseOnly, want: ErrNotRelease, hint: "built with a development flag"},
		{name: "canonical with no build information", staged: release, installed: older, buildInfo: noBuildInfo, admitted: nonReleaseOnly, want: ErrNotRelease, hint: "build information cannot be read"},
		{name: "full with a flag tag", staged: "0.4.0-full.57+" + sha, installed: older, buildInfo: buildInfoWithTags(flagTag), admitted: nonReleaseOnly},
		{name: "full with no build information", staged: "0.4.0-full.57+" + sha, installed: older, buildInfo: noBuildInfo, admitted: nonReleaseOnly},
		{name: "unstamped with a flag tag", staged: "dev", installed: older, buildInfo: buildInfoWithTags(flagTag), admitted: never, hint: "carries no version"},

		{name: "dirty roll", staged: "0.4.0-rc.0.57+" + sha + ".dirty", installed: older, admitted: never, hint: "built from a modified tree"},
		{name: "dirty roll on a first install", staged: "0.4.0-rc.0.57+" + sha + ".dirty", admitted: never, hint: "built from a modified tree"},

		{name: "unstamped", staged: "dev", installed: older, admitted: never, hint: "carries no version"},
		{name: "pseudo-version", staged: "v0.4.1-0.20261015120000-0123456789ab", installed: older, admitted: never, hint: "pseudo-version"},
		{name: "snapshot", staged: "0.4.0-snapshot-2eda966", installed: older, admitted: never, hint: "snapshot"},
		{name: "candidate zero", staged: "0.4.0-rc.0", installed: older, admitted: never, hint: "0.4.0-rc.0"},
		{name: "canonical with a tail", staged: "0.4.0+" + sha, installed: older, admitted: never, hint: "not a build version"},
		{name: "over a limit", staged: "0.4.0-full.1000000000", installed: older, admitted: never, hint: "limit"},
		{name: "malformed", staged: "0.4.0-beta.1", installed: older, admitted: never, hint: "not a build version"},
		{name: "empty", staged: "", installed: older, admitted: never, hint: "not a build version"},
	} {
		// The sentinel and the flag a refusal names follow from the row.
		hints := []string{row.hint}
		wantErr := ErrUnversioned
		switch row.admitted {
		case downgradeOnly:
			wantErr, hints = ErrDowngrade, []string{"pass --allow-downgrade"}
		case nonReleaseOnly:
			hints = append(hints, "pass --allow-non-release", "--allow-downgrade does not admit it")
		case never:
			hints = append(hints, "no flag admits it")
		}
		if row.want != nil {
			wantErr = row.want
		}
		for _, col := range []struct {
			name                  string
			downgrade, nonRelease bool
			admitted              bool
		}{
			{"no flag", false, false, row.admitted.none},
			{"--allow-downgrade", true, false, row.admitted.downgrade},
			{"--allow-non-release", false, true, row.admitted.nonRelease},
			{"both flags", true, true, row.admitted.both},
		} {
			t.Run(row.name+"/"+col.name, func(t *testing.T) {
				t.Parallel()
				sfs, cfg := stagedFixture()
				path := cfg.installedBinary()
				if row.installed != "" {
					sfs.versions[path] = row.installed
				}
				if row.readErr != nil {
					sfs.verErr[path] = row.readErr
				}
				if row.buildInfo != nil {
					cfg.StagedBuildInfo = row.buildInfo
				}
				var logs strings.Builder
				cfg.Logger = slog.New(slog.NewTextHandler(&logs, nil))
				cfg.StagedVersion, cfg.AllowDowngrade, cfg.AllowNonRelease = row.staged, col.downgrade, col.nonRelease

				err := checkStagedVersion(cfg, path)
				if warned, want := strings.Contains(logs.String(), nonReleaseWarning), col.admitted && row.admitted == nonReleaseOnly; warned != want {
					t.Errorf("non-release warning = %v, want %v; logs:\n%s", warned, want, logs.String())
				}
				if col.admitted {
					if err != nil {
						t.Fatalf("checkStagedVersion = %v, want admitted", err)
					}
					return
				}
				if !errors.Is(err, wantErr) {
					t.Fatalf("checkStagedVersion = %v, want %v", err, wantErr)
				}
				for _, hint := range hints {
					if !strings.Contains(err.Error(), hint) {
						t.Errorf("checkStagedVersion = %v, want it to say %q", err, hint)
					}
				}
				if wantErr == ErrNotRelease && strings.Contains(err.Error(), path) {
					t.Errorf("checkStagedVersion = %v, want no host path", err)
				}
			})
		}
	}
}

// answeringFS reads the installed version from what a version run printed, as
// the real seam does.
type answeringFS struct {
	*fakeStagingFS
	out string
}

func (f answeringFS) BinaryVersion(path string) (string, error) {
	return readBinaryVersion(path,
		func(context.Context, string) ([]byte, error) { return []byte(f.out), nil },
		func(string) (*debug.BuildInfo, error) { return nil, errors.New("no build information") })
}

// TestStagedVersionReadsLineOne pins that only the first line of a version run
// names the version: a forged later line neither replaces it nor turns a refused
// install into an accepted one.
func TestStagedVersionReadsLineOne(t *testing.T) {
	t.Parallel()
	const staged = "v0.4.0"
	for _, tc := range []struct {
		name string
		out  string
		read string // the version read, "" for ErrMalformedVersion
		want error  // of installing staged over it
	}{
		{name: "an older release and its details", out: "k3sm v0.3.0\n  commit: abc\n", read: "v0.3.0"},
		{name: "a forged newer line after an older release", out: "k3sm v0.3.0\nk3sm v0.5.0\n", read: "v0.3.0"},
		{name: "a forged older line after a newer release", out: "k3sm v0.5.0\nk3sm v0.3.0\n", read: "v0.5.0", want: ErrDowngrade},
		{name: "a forged build tier after a full build", out: "k3sm 0.3.0-full.57\n  build tier: release\n", read: "0.3.0-full.57", want: ErrDowngrade},
		{name: "a forged release line after a full build", out: "k3sm 0.3.0-full.57\nk3sm v0.3.0\n", read: "0.3.0-full.57", want: ErrDowngrade},
		{name: "the version on the second line", out: "\nk3sm v0.3.0\n", want: ErrDowngrade},
		{name: "a bare version with a forged line", out: "0.5.0\n0.3.0\n", want: ErrDowngrade},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			sfs, cfg := stagedFixture()
			seam := answeringFS{fakeStagingFS: sfs, out: tc.out}
			got, err := seam.BinaryVersion(cfg.installedBinary())
			if got != tc.read || (tc.read == "") != errors.Is(err, ErrMalformedVersion) {
				t.Errorf("BinaryVersion = %q, %v; want %q", got, err, tc.read)
			}
			cfg.StagingFS, cfg.StagedVersion = seam, staged
			if err := checkStagedVersion(cfg, cfg.installedBinary()); !errors.Is(err, tc.want) {
				t.Errorf("checkStagedVersion = %v, want %v", err, tc.want)
			}
		})
	}
}
