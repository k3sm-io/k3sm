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

package version

import (
	"encoding/json"
	"os"
	"path/filepath"
	"runtime/debug"
	"strings"
	"testing"
)

// tagsReader is a build-info reader for a binary built with the given -tags
// value. An empty one records no setting, as the go command does.
func tagsReader(mainVersion, tags string) func() (*debug.BuildInfo, bool) {
	return func() (*debug.BuildInfo, bool) {
		bi := &debug.BuildInfo{Main: debug.Module{Path: "k3sm.io/k3sm", Version: mainVersion}}
		if tags != "" {
			bi.Settings = []debug.BuildSetting{{Key: "-tags", Value: tags}}
		}
		return bi, true
	}
}

// TestDevelopmentFlag pins which build information carries a development flag,
// and that missing build information is not read as "no flag".
func TestDevelopmentFlag(t *testing.T) {
	t.Parallel()
	const flag = "k3sm_flag_" + "pod_connect"
	for _, tt := range []struct {
		name           string
		reader         func() (*debug.BuildInfo, bool)
		flagged, known bool
	}{
		{"no tags", tagsReader("(devel)", ""), false, true},
		{"other tags", tagsReader("(devel)", "netgo,no_"+flag), false, true},
		{"a flag", tagsReader("(devel)", flag), true, true},
		{"a flag after another tag", tagsReader("(devel)", "netgo,"+flag), true, true},
		{"no build information", func() (*debug.BuildInfo, bool) { return nil, false }, false, false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			if flagged, known := DevelopmentFlag(tt.reader); flagged != tt.flagged || known != tt.known {
				t.Errorf("DevelopmentFlag = %v, %v; want %v, %v", flagged, known, tt.flagged, tt.known)
			}
		})
	}
}

// TestInfoBuildTier pins the build tier of each form of version, that a
// development flag in the build info wins over the version, and that status JSON
// and `k3sm version` both carry the word.
func TestInfoBuildTier(t *testing.T) {
	t.Parallel()

	const (
		sha  = "2eda966a1b2c"
		flag = "k3sm_flag_" + "pod_connect"
	)
	noBuildInfo := func() (*debug.BuildInfo, bool) { return nil, false }

	tests := []struct {
		name    string
		version string
		reader  func() (*debug.BuildInfo, bool)
		want    string
	}{
		{"release", "v0.3.2", tagsReader("(devel)", ""), "release"},
		{"release without the v", "0.3.2", tagsReader("(devel)", ""), "release"},
		{"cut candidate", "v0.3.2-rc.1", tagsReader("(devel)", ""), "rc"},
		{"candidate zero", "v0.3.2-rc.0", tagsReader("(devel)", ""), "rc"},
		{"roll", "0.3.2-rc.0.57+" + sha, tagsReader("(devel)", ""), "rc"},
		{"full", "0.3.2-full.57+" + sha, tagsReader("(devel)", ""), "full"},
		{"test", "0.3.2-test.57+" + sha, tagsReader("(devel)", ""), "test"},

		{"flag tag wins over a release", "v0.3.2", tagsReader("(devel)", flag), "full"},
		{"flag tag wins over a test build", "0.3.2-test.57+" + sha, tagsReader("(devel)", flag), "full"},
		{"flag tag wins over an unknown version", "dev", tagsReader("(devel)", flag), "full"},
		{"flag tag after another tag", "v0.3.2", tagsReader("(devel)", "netgo,"+flag), "full"},
		{"other tags are not flags", "v0.3.2", tagsReader("(devel)", "netgo,osusergo"), "release"},
		{"the prefix inside a tag is not a flag", "v0.3.2", tagsReader("(devel)", "no_"+flag), "release"},

		{"unstamped", "dev", tagsReader("(devel)", ""), "unknown"},
		{"empty", "", tagsReader("(devel)", ""), "unknown"},
		{"malformed", "v0.3.2-alpha", tagsReader("(devel)", ""), "unknown"},
		{"old development form", "0.1.0-dev." + sha, tagsReader("(devel)", ""), "unknown"},
		{"modified tree", "0.3.2-test.57+" + sha + ".dirty", tagsReader("(devel)", ""), "unknown"},

		{"version recovered from build info", "dev", tagsReader("v0.3.2", ""), "release"},
		{"pseudo-version recovered from build info", "dev", tagsReader("v0.3.2-0.20261015120000-0123456789ab", ""), "unknown"},
		{"no build info, release", "v0.3.2", noBuildInfo, "release"},
		{"no build info, unstamped", "dev", noBuildInfo, "unknown"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			info := get(tt.version, "", "", "v1.37.3", "v0.17.2", tt.reader)
			if info.BuildTier != tt.want {
				t.Errorf("BuildTier = %q, want %q", info.BuildTier, tt.want)
			}
			if line := "\n  build tier:    " + tt.want + "\n"; !strings.Contains(info.String(), line) {
				t.Errorf("String() does not contain %q:\n%s", line, info)
			}
			raw, err := json.Marshal(info)
			if err != nil {
				t.Fatal(err)
			}
			var doc map[string]any
			if err := json.Unmarshal(raw, &doc); err != nil {
				t.Fatal(err)
			}
			if doc["buildTier"] != tt.want {
				t.Errorf("JSON buildTier = %v, want %q", doc["buildTier"], tt.want)
			}
		})
	}
}

// TestVersionOutputGolden pins the whole `k3sm version` output, and its line 1
// on its own: installers and scripts read the version there, so it holds the
// name and the version and nothing else.
func TestVersionOutputGolden(t *testing.T) {
	t.Parallel()

	tests := []struct {
		golden  string
		version string
		tags    string
		line1   string
	}{
		{"version_release.golden", "v0.3.2", "", "k3sm v0.3.2"},
		{"version_flagged.golden", "0.3.2-test.57+2eda966a1b2c", "k3sm_flag_" + "pod_connect", "k3sm 0.3.2-test.57+2eda966a1b2c"},
		{"version_unknown.golden", "dev", "", "k3sm dev"},
	}
	for _, tt := range tests {
		t.Run(tt.golden, func(t *testing.T) {
			t.Parallel()
			info := get(tt.version, "0123456789abcdef0123456789abcdef01234567", "2026-10-01T00:00:00Z",
				"v1.37.3", "v0.17.2", tagsReader("(devel)", tt.tags))
			// These two and the module list come from the toolchain and the link
			// stamps of the running test.
			info.GoVersion, info.Platform = "go1.27.5", "darwin/arm64"
			info.Modules = []ModuleRef{{Path: "k3sm.io/k3sm", SHA: "(devel)"}}

			got := info.String()
			if line1, _, _ := strings.Cut(got, "\n"); line1 != tt.line1 {
				t.Errorf("line 1 = %q, want %q", line1, tt.line1)
			}
			want, err := os.ReadFile(filepath.Join("testdata", tt.golden))
			if err != nil {
				t.Fatal(err)
			}
			if got != string(want) {
				t.Errorf("output differs from %s\n--- got ---\n%s--- want ---\n%s", tt.golden, got, want)
			}
		})
	}
}
