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
	"runtime/debug"

	"k3sm.io/k3sm/pkg/version"
)

// Why a staged build that carries a release version is not a release.
const (
	reasonDevelopmentFlag = "it was built with a development flag"
	reasonNoBuildInfo     = "its build information cannot be read, so a development flag cannot be ruled out"
)

// classifyStagedBuild is classifyStaged with the staged build's own build
// information taken into account. A version is only a stamp, so a build that
// carries a release version is a release only when its build information is there
// and shows no development flag. Otherwise it is a stagedNonRelease, and reason
// says why. Every other version keeps its class, with no reason.
//
// The staged k3sm is the running process, so it answers for itself. This guards
// against operator error; the signature checks are what establish trust.
func classifyStagedBuild(cfg Config) (kind stagedKind, reason string) {
	kind = classifyStaged(cfg.StagedVersion)
	if kind != stagedRelease {
		return kind, ""
	}
	read := cfg.StagedBuildInfo
	if read == nil {
		read = debug.ReadBuildInfo
	}
	flagged, known := version.DevelopmentFlag(read)
	switch {
	case !known:
		return stagedNonRelease, reasonNoBuildInfo
	case flagged:
		return stagedNonRelease, reasonDevelopmentFlag
	}
	return stagedRelease, ""
}
