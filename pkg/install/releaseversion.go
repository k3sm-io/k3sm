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
	"runtime/debug"
	"strings"
	"time"

	"k3sm.io/apis/buildversion"
	"k3sm.io/k3sm/pkg/version"
)

var (
	// ErrUnversioned reports a staged build that is not a release: one that
	// needs AllowNonRelease and did not get it, or one that no flag admits.
	ErrUnversioned = errors.New("the staged k3sm carries no release version")
	// ErrNotRelease reports a staged build that carries a release version but
	// is not a release (classifyStagedBuild), without AllowNonRelease.
	ErrNotRelease = errors.New("the staged k3sm is not a release")
	// ErrDowngrade reports a staged version lower than the installed one, or
	// an installed version this install cannot compare against.
	ErrDowngrade = errors.New("the staged k3sm would replace a newer or unknown installed version")
)

// checkStagedVersion decides from the class of the staged build which rule it is
// under. It runs only after the signing checks have passed.
//
//   - A release or a cut candidate is under the downgrade rule
//     (checkStagedOrder), which AllowNonRelease does not relax.
//   - A build that is not a release (stagedNonRelease) is refused unless
//     AllowNonRelease. AllowDowngrade speaks about the installed side only and
//     never admits one. Such a build has no order against a release, so an
//     admitted one is not compared: a warning names both versions.
//   - Anything else is refused whatever the flags.
//
// A release version alone does not make a release: see classifyStagedBuild.
//
// installedPath is the installed k3sm as preflightFromStaging resolved it, the
// file the signing checks read.
func checkStagedVersion(cfg Config, installedPath string) error {
	kind, reason := classifyStagedBuild(cfg)
	switch kind {
	case stagedRelease:
		return checkStagedOrder(cfg, installedPath)
	case stagedNonRelease:
		if !cfg.AllowNonRelease && reason != "" {
			return fmt.Errorf("install: %w: its version is %q, but %s; pass --allow-non-release to install it anyway (--allow-downgrade does not admit it)", ErrNotRelease, cfg.StagedVersion, reason)
		}
		if !cfg.AllowNonRelease {
			return fmt.Errorf("install: %w: %q is not a release or a release candidate; pass --allow-non-release to install it anyway (--allow-downgrade does not admit it)", ErrUnversioned, cfg.StagedVersion)
		}
		warnNonRelease(cfg, installedPath, reason)
		return nil
	default:
		return fmt.Errorf("install: %w: %s; no flag admits it, --allow-non-release included", ErrUnversioned, refusedReason(cfg.StagedVersion))
	}
}

// refusedReason says why no flag admits the staged version raw. Parse gives
// the reason for every form but X.Y.Z-rc.0, which it knows and no gate takes.
func refusedReason(raw string) string {
	if _, err := buildversion.Parse(raw); err != nil {
		return err.Error()
	}
	return fmt.Sprintf("%q is not a version that is ever released", raw)
}

// checkStagedOrder refuses a staged release older than the installed k3sm
// unless AllowDowngrade. An installed version that cannot be read or compared
// is treated as a downgrade: the override is the same flag, and the default is
// to refuse. The installed version is what the installed binary reports, so
// this guards against operator error, not against a tampered install: a
// tampered binary can lie.
func checkStagedOrder(cfg Config, installedPath string) error {
	installed, err := cfg.StagingFS.BinaryVersion(installedPath)
	var reason string
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return nil
	case err != nil:
		reason = fmt.Sprintf("the version of the installed %s could not be read (%v)", installedPath, err)
	default:
		order, ok := version.CompareReleases(cfg.StagedVersion, installed)
		switch {
		case !ok:
			reason = fmt.Sprintf("the installed %s reports %q, which cannot be compared with the release %s", installedPath, installed, cfg.StagedVersion)
		case order < 0:
			reason = fmt.Sprintf("the installed k3sm is %s and this one is %s", installed, cfg.StagedVersion)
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

// stagedKind says which rule of checkStagedVersion a staged build is under.
type stagedKind uint8

const (
	// stagedRefused is a build no flag admits. It is the zero value, so a
	// version nobody classified is refused.
	stagedRefused stagedKind = iota
	// stagedRelease is a release or a cut release candidate: the downgrade
	// rule applies, and AllowNonRelease changes nothing.
	stagedRelease
	// stagedNonRelease is a build only AllowNonRelease admits, with no order check.
	stagedNonRelease
)

// classifyStaged sorts the version of a staged build for checkStagedVersion.
// It names every form an install can take and refuses the rest: a dirty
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
// refuse: there is no order to check it for. reason, when there is one, says why
// a build with a release version is not a release.
func warnNonRelease(cfg Config, installedPath, reason string) {
	installed, err := cfg.StagingFS.BinaryVersion(installedPath)
	attrs := []any{"staged", cfg.StagedVersion}
	if reason != "" {
		attrs = append(attrs, "reason", reason)
	}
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
// line is read the same way, and nothing after it is read as a version. A bare
// version with more text after it is no known answer, so it is refused.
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
