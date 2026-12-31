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
	"strings"
	"testing"

	"k3sm.io/apis/buildversion"
)

// TestClassifyStaged pins which staged builds only --allow-non-release admits: the
// named forms, and over the shared corpus nothing beyond them.
func TestClassifyStaged(t *testing.T) {
	t.Parallel()
	const sha = "2eda966a1b2c"
	for _, tc := range []struct {
		staged string
		want   stagedKind
	}{
		{"0.4.0", stagedRelease},
		{"v0.4.0-rc.1", stagedRelease},
		{"0.4.0-rc.0.57", stagedNonRelease},
		{"0.4.0-rc.0.57+" + sha, stagedNonRelease},
		{"0.4.0-full.57+" + sha, stagedNonRelease},
		{"0.4.0-full.57." + sha + ".dirty", stagedNonRelease},
		{"0.4.0-test.57+" + sha, stagedNonRelease},
		{"0.4.0-test.57+" + sha + ".dirty", stagedNonRelease},
		{"0.1.0-dev." + sha, stagedNonRelease},
		{"0.1.0-dev." + sha + ".dirty", stagedNonRelease},
		{"0.4.0-rc.0.57+" + sha + ".dirty", stagedRefused},
		{"0.4.0-rc.0.57." + sha + ".dirty", stagedRefused},
		{"0.4.0-rc.0", stagedRefused},
		{"0.4.0+" + sha, stagedRefused},
		{"0.4.0-rc.1+" + sha, stagedRefused},
		{"0.4.0-snapshot-2eda966", stagedRefused},
		{"v0.4.1-0.20261015120000-0123456789ab", stagedRefused},
		{"0.4.0-full.1000000000", stagedRefused},
		{"0.4.0-full.57.dirty", stagedRefused},
		{"0.4.0-dev", stagedRefused},
		{"dev", stagedRefused},
		{"", stagedRefused},
	} {
		if got := classifyStaged(tc.staged); got != tc.want {
			t.Errorf("classifyStaged(%q) = %d, want %d", tc.staged, got, tc.want)
		}
	}

	rows := 0
	for line := range strings.Lines(buildversion.Corpus) {
		line = strings.TrimSuffix(line, "\n")
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		cols := strings.SplitN(line, " ", 3)
		if len(cols) != 3 {
			t.Fatalf("corpus line %q has no three columns", line)
		}
		rows++
		class, tier, version := cols[0], cols[1], cols[2]
		want := stagedRefused
		switch class {
		case "release", "candidate":
			want = stagedRelease
		case "roll", "full", "test":
			want = stagedNonRelease
		case "unknown":
			// The corpus gives a dirty build its tier word, and an old
			// development build none.
			if tier == "full" || tier == "test" || strings.HasPrefix(version, "0.1.0-dev.") {
				want = stagedNonRelease
			}
		}
		if got := classifyStaged(version); got != want {
			t.Errorf("classifyStaged(%q) = %d, want %d (corpus class %s, tier %s)", version, got, want, class, tier)
		}
	}
	if rows == 0 {
		t.Fatal("the corpus holds no case")
	}
}

// TestAllowNonReleaseFollowsTheSignatureChecks pins the order: with
// AllowNonRelease the last signature read still precedes the version verdict, a
// refused signature is the refusal reported, and the flag needs a staging
// directory.
func TestAllowNonReleaseFollowsTheSignatureChecks(t *testing.T) {
	t.Parallel()
	const staged = "0.4.0-full.57+2eda966a1b2c"
	for _, tc := range []struct {
		name   string
		signer func(installed string) fakeSigner
		want   error
	}{
		{name: "a tree signed by the installed team is admitted", signer: func(installed string) fakeSigner {
			return fakeSigner{ids: signedTree(map[string]string{installed: testTeamID})}
		}},
		{name: "an ad-hoc tree over a team-signed install is refused", want: ErrTeamIDMismatch, signer: func(installed string) fakeSigner {
			return fakeSigner{ids: map[string]string{installed: testTeamID}, errs: adHocTree()}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			sfs, cfg := stagedFixture()
			installed := cfg.installedBinary()
			sfs.versions[installed] = "v0.5.0"
			signer := tc.signer(installed)
			signer.rec = sfs
			var logs strings.Builder
			cfg.Logger = slog.New(slog.NewTextHandler(&logs, nil))
			cfg.Signer, cfg.StagedVersion, cfg.AllowNonRelease = signer, staged, true
			err := preflightFromStaging(context.Background(), &cfg)
			if !errors.Is(err, tc.want) {
				t.Fatalf("preflightFromStaging = %v, want %v", err, tc.want)
			}
			lastTeam, version := -1, -1
			for i, c := range sfs.calls {
				switch {
				case strings.HasPrefix(c, "TeamID:"):
					lastTeam = i
				case strings.HasPrefix(c, "BinaryVersion:"):
					version = i
				}
			}
			warned := strings.Contains(logs.String(), nonReleaseWarning)
			if tc.want != nil {
				if version >= 0 || warned {
					t.Errorf("the flag was consulted after a refused signature; calls = %v, logs:\n%s", sfs.calls, logs.String())
				}
				return
			}
			if lastTeam < 0 || version < lastTeam {
				t.Errorf("TeamID last at %d, BinaryVersion at %d; calls = %v", lastTeam, version, sfs.calls)
			}
			if !warned || !strings.Contains(logs.String(), staged) || !strings.Contains(logs.String(), "v0.5.0") {
				t.Errorf("no warning naming both versions; logs:\n%s", logs.String())
			}
		})
	}
	t.Run("without a staging directory", func(t *testing.T) {
		t.Parallel()
		cfg := Config{StagingOptions: StagingOptions{AllowNonRelease: true}}.withDefaults()
		if err := preflightFromStaging(context.Background(), &cfg); err == nil {
			t.Fatal("preflightFromStaging accepted AllowNonRelease without a staging directory")
		}
	})
}
