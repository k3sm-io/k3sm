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
	"fmt"
	"io/fs"
	"regexp"
	"runtime/debug"
	"strconv"
	"strings"
	"time"

	"k3sm.io/apis/buildversion"
	"k3sm.io/k3sm/pkg/version"
)

var (
	// ErrUnversioned reports a staged build that carries no release version.
	ErrUnversioned = errors.New("the staged k3sm carries no release version")
	// ErrDowngrade reports a staged version lower than the installed one, or
	// an installed version this install cannot compare against.
	ErrDowngrade = errors.New("the staged k3sm would replace a newer or unknown installed version")
)

// checkStagedVersion refuses an unversioned staged build, and a staged version
// lower than the installed one unless AllowDowngrade. An installed version
// that cannot be read or compared is treated as a downgrade: the override is
// the same flag, and the default is to refuse. The installed version is what
// the installed binary reports, so this guards against operator error, not
// against a tampered install: a tampered binary can lie. It runs only after
// the signing checks have passed. installedPath is the installed k3sm as
// preflightFromStaging resolved it, the file the signing checks read.
//
// AllowNonRelease admits the builds classifyStaged calls stagedNonRelease,
// with a warning and no order check, because such a build has no order against
// a release. A staged release stays under the downgrade rule, and any other
// staged build is refused.
func checkStagedVersion(cfg Config, installedPath string) error {
	if cfg.AllowNonRelease {
		switch classifyStaged(cfg.StagedVersion) {
		case stagedNonRelease:
			warnNonRelease(cfg, installedPath)
			return nil
		case stagedRelease:
		default:
			return fmt.Errorf("install: %w: %q is neither a release version nor a build that --allow-non-release admits", ErrUnversioned, cfg.StagedVersion)
		}
	}
	staged, ok := parseReleaseVersion(cfg.StagedVersion)
	if !ok {
		return fmt.Errorf("install: %w: %q is not a version that can be compared with the installed one, and an install from a staging directory needs one", ErrUnversioned, cfg.StagedVersion)
	}
	raw, err := cfg.StagingFS.BinaryVersion(installedPath)
	var reason string
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return nil
	case err != nil:
		reason = fmt.Sprintf("the version of the installed %s could not be read (%v)", installedPath, err)
	default:
		installed, ok := parseReleaseVersion(raw)
		switch {
		case !ok:
			reason = fmt.Sprintf("the installed %s reports %q, which is not a release version", installedPath, raw)
		case staged.compare(installed) < 0:
			reason = fmt.Sprintf("the installed k3sm is %s and this one is %s", raw, cfg.StagedVersion)
		default:
			return nil
		}
	}
	if cfg.AllowDowngrade {
		cfg.Logger.Warn("installing over a newer or unknown version because --allow-downgrade was passed", "reason", reason)
		return nil
	}
	return fmt.Errorf("install: %w: %s; pass --allow-downgrade to install it anyway", ErrDowngrade, reason)
}

// stagedKind says what an install with AllowNonRelease does with a staged build.
type stagedKind uint8

const (
	// stagedRefused is a build no flag admits. It is the zero value, so a
	// version nobody classified is refused.
	stagedRefused stagedKind = iota
	// stagedRelease is a release or a cut release candidate. AllowNonRelease
	// changes nothing for it.
	stagedRelease
	// stagedNonRelease is a build AllowNonRelease admits with no order check.
	stagedNonRelease
)

// classifyStaged sorts the version of a staged build for an install with
// AllowNonRelease. It names every form it admits and refuses the rest: a dirty
// roll, X.Y.Z-rc.0, an unstamped build, a Go pseudo-version, a snapshot, a
// release with a tail, and anything malformed or over a limit.
func classifyStaged(raw string) stagedKind {
	v, err := buildversion.Parse(raw)
	switch v.Class {
	case buildversion.ClassRelease, buildversion.ClassCandidate:
		return stagedRelease
	case buildversion.ClassRoll, buildversion.ClassFull, buildversion.ClassTest:
		return stagedNonRelease
	case buildversion.ClassCandidateZero:
		return stagedRefused
	case buildversion.ClassUnknown:
		switch {
		case errors.Is(err, buildversion.ErrOldDev):
			return stagedNonRelease
		case errors.Is(err, buildversion.ErrDirty) && (v.Tier() == "full" || v.Tier() == "test"):
			// A dirty build has no class, so the tier word is what tells a
			// full or test build from a roll.
			return stagedNonRelease
		}
	}
	return stagedRefused
}

// warnNonRelease logs the staged and the installed version of an install that
// AllowNonRelease admitted. An installed version that cannot be read does not
// refuse: there is no order to check it for.
func warnNonRelease(cfg Config, installedPath string) {
	installed, err := cfg.StagingFS.BinaryVersion(installedPath)
	attrs := []any{"staged", cfg.StagedVersion}
	switch {
	case errors.Is(err, fs.ErrNotExist):
		attrs = append(attrs, "installed", "none")
	case err != nil:
		attrs = append(attrs, "installed", "unknown", "err", err)
	default:
		attrs = append(attrs, "installed", installed)
	}
	cfg.Logger.Warn(nonReleaseWarning, attrs...)
}

// nonReleaseWarning is the Warn of an install that AllowNonRelease admitted.
const nonReleaseWarning = "installing a build that is not a release because --allow-non-release was passed; its version was not compared with the installed one"

// CompareReleaseVersions orders the release versions a and b by semver
// precedence (-1, 0 or 1), the order the --from-staging downgrade check uses.
// ok is false when either is not a release version ("dev", a Go
// pseudo-version, anything that is not semver).
func CompareReleaseVersions(a, b string) (cmp int, ok bool) {
	va, okA := parseReleaseVersion(a)
	vb, okB := parseReleaseVersion(b)
	if !okA || !okB {
		return 0, false
	}
	return va.compare(vb), true
}

// releaseVersion is a parsed semantic version. Build metadata is dropped, as
// semver orders it.
type releaseVersion struct {
	major, minor, patch uint64
	pre                 []string
}

// semverPattern is MAJOR.MINOR.PATCH with an optional leading v, an optional
// pre-release and optional build metadata.
var semverPattern = regexp.MustCompile(`^v?(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)(?:-([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?(?:\+[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?$`)

// pseudoVersionTail is the timestamp-and-commit tail of a Go pseudo-version
// (v0.0.0-20261013000000-abcdefabcdef and its variants): the version a build
// with no release stamp reports, which is not a release.
var pseudoVersionTail = regexp.MustCompile(`(^|[.-])\d{14}-[0-9a-f]{12}$`)

// parseReleaseVersion parses a release version. "dev", an empty string, a Go
// pseudo-version and anything else that is not semver report false.
func parseReleaseVersion(s string) (releaseVersion, bool) {
	m := semverPattern.FindStringSubmatch(strings.TrimSpace(s))
	if m == nil {
		return releaseVersion{}, false
	}
	if m[4] != "" && pseudoVersionTail.MatchString(m[4]) {
		return releaseVersion{}, false
	}
	var v releaseVersion
	var err error
	if v.major, err = strconv.ParseUint(m[1], 10, 64); err != nil {
		return releaseVersion{}, false
	}
	if v.minor, err = strconv.ParseUint(m[2], 10, 64); err != nil {
		return releaseVersion{}, false
	}
	if v.patch, err = strconv.ParseUint(m[3], 10, 64); err != nil {
		return releaseVersion{}, false
	}
	if m[4] != "" {
		v.pre = strings.Split(m[4], ".")
	}
	return v, true
}

// compare orders two versions by semver precedence: -1, 0 or 1.
func (v releaseVersion) compare(o releaseVersion) int {
	for _, d := range [][2]uint64{{v.major, o.major}, {v.minor, o.minor}, {v.patch, o.patch}} {
		if d[0] != d[1] {
			if d[0] < d[1] {
				return -1
			}
			return 1
		}
	}
	// A release outranks any of its pre-releases.
	switch {
	case len(v.pre) == 0 && len(o.pre) == 0:
		return 0
	case len(v.pre) == 0:
		return 1
	case len(o.pre) == 0:
		return -1
	}
	for i := 0; i < len(v.pre) && i < len(o.pre); i++ {
		if c := comparePreIdent(v.pre[i], o.pre[i]); c != 0 {
			return c
		}
	}
	switch {
	case len(v.pre) < len(o.pre):
		return -1
	case len(v.pre) > len(o.pre):
		return 1
	}
	return 0
}

// comparePreIdent orders two pre-release identifiers: numeric ones
// numerically and below alphanumeric ones, alphanumeric ones in ASCII order.
func comparePreIdent(a, b string) int {
	an, aerr := strconv.ParseUint(a, 10, 64)
	bn, berr := strconv.ParseUint(b, 10, 64)
	switch {
	case aerr == nil && berr == nil:
		switch {
		case an < bn:
			return -1
		case an > bn:
			return 1
		}
		return 0
	case aerr == nil:
		return -1
	case berr == nil:
		return 1
	}
	return strings.Compare(a, b)
}

// binaryVersionTimeout bounds one `<binary> version --short` run.
const binaryVersionTimeout = 10 * time.Second

// maxVersionOutput bounds what a version run may print before it is
// disregarded.
const maxVersionOutput = 4 << 10

// versionRunner runs the k3sm binary at path as `version --short` and returns
// what it printed on stdout.
type versionRunner func(ctx context.Context, path string) ([]byte, error)

// ErrMalformedVersion reports that the installed binary answered
// `version --short` with something that is not one release tag. The install
// is refused rather than guessed at from the build information.
var ErrMalformedVersion = errors.New("the binary's version answer is malformed")

// readBinaryVersion is the release version of the k3sm binary at path, as the
// binary itself reports it. It runs the binary (`version --short`, bounded by
// binaryVersionTimeout) because that is the one answer that cannot depend on
// how it was built: a release build is made with -trimpath, under which Go
// records no -ldflags, so the version stamp is not in the build information
// and stampedVersion would read the module's pseudo-version instead. Only
// when the run gives no answer (it fails, prints nothing, or prints more than
// maxVersionOutput) is the build information read; an answer that is not one
// valid tag is ErrMalformedVersion.
func readBinaryVersion(path string, run versionRunner, readBI func(string) (*debug.BuildInfo, error)) (string, error) {
	if run != nil {
		ctx, cancel := context.WithTimeout(context.Background(), binaryVersionTimeout)
		out, err := run(ctx, path)
		cancel()
		if err == nil && len(out) > 0 && len(out) <= maxVersionOutput {
			v, ok := versionFromOutput(out)
			if !ok {
				return "", fmt.Errorf("%s: %w", path, ErrMalformedVersion)
			}
			return v, nil
		}
	}
	bi, err := readBI(path)
	if err != nil {
		return "", fmt.Errorf("read the build information of %s: %w", path, err)
	}
	return stampedVersion(bi), nil
}

// versionFromOutput is the version a `version --short` run printed: one line
// that is a valid tag. A binary from before --short ignores the flag and
// prints the full report, whose first line is exactly "k3sm <version>"; that
// line is read the same way.
func versionFromOutput(out []byte) (string, bool) {
	first, rest, _ := strings.Cut(string(out), "\n")
	if after, ok := strings.CutPrefix(first, "k3sm "); ok {
		first = after
	} else if strings.TrimSpace(rest) != "" {
		return "", false
	}
	if !version.ValidTag(first) {
		return "", false
	}
	return first, true
}

// versionStampPrefix is the -X flag the release pipeline stamps the version
// with (pkg/version.Version).
const versionStampPrefix = "k3sm.io/k3sm/pkg/version.Version="

// stampedVersion is the version a k3sm binary reports, from its build
// information: the -X stamp in the recorded -ldflags when there is one,
// otherwise the main module's version, otherwise "dev".
func stampedVersion(bi *debug.BuildInfo) string {
	for _, s := range bi.Settings {
		if s.Key != "-ldflags" {
			continue
		}
		fields := strings.Fields(s.Value)
		for i, f := range fields {
			f = strings.Trim(f, `"'`)
			switch {
			case f == "-X" && i+1 < len(fields):
				if v, ok := strings.CutPrefix(strings.Trim(fields[i+1], `"'`), versionStampPrefix); ok {
					return v
				}
			case strings.HasPrefix(f, "-X="):
				if v, ok := strings.CutPrefix(strings.TrimPrefix(f, "-X="), versionStampPrefix); ok {
					return v
				}
			}
		}
	}
	if v := bi.Main.Version; v != "" && v != "(devel)" {
		return v
	}
	return "dev"
}
