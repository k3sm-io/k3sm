//go:build k3sm_flag_namespace_bounds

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
	"regexp"
	"time"

	"k3sm.io/k3sm/pkg/doctor"
	"k3sm.io/k3sm/pkg/install"
	"k3sm.io/k3sm/pkg/status"
)

// doctorPodBoundsTimeout bounds every read of the row together.
const doctorPodBoundsTimeout = time.Minute

// absolutePaths matches each absolute path in an error's text, up to a space or the
// punctuation that follows a path there. A slash inside a word or a URL starts none.
var absolutePaths = regexp.MustCompile("(^|[\\s\"'`(=])/[^\\s\"'`:;,)]+")

// clientFailure is the text of err, the error of a client that could not be made, without
// the paths of the files it was made from and without credentials. status.Redact leaves
// paths in place, so they are taken out first.
func clientFailure(err error) string {
	return status.Redact(absolutePaths.ReplaceAllString(err.Error(), "${1}<path>"))
}

func init() {
	extraDoctorChecks = append(extraDoctorChecks, doctorCheck{"pods-outside-bounds", checkPodsOutsideBounds})
}

// checkPodsOutsideBounds is the row that lists the Pods which do not meet the bounds of
// their namespace (doctor.CheckPodBounds). Only a server's Mac has the credential to read
// them, and only root can read that, so the row is SKIP elsewhere.
func checkPodsOutsideBounds(env doctorEnv) checkResult {
	const name = "pods-outside-bounds"
	switch role, installed := env.nodeRole(); {
	case !installed:
		return checkResult{name: name, status: statusSkip, detail: "Pods not checked against the bounds of their namespace: no k3sm server is installed on this Mac"}
	case role == install.RoleAgent:
		return checkResult{name: name, status: statusSkip, detail: "Pods not checked against the bounds of their namespace: run k3sm doctor on a server"}
	case env.clusterClient == nil:
		return checkResult{name: name, status: statusSkip, detail: "not probed"}
	}
	cs, err := env.clusterClient()
	switch {
	case errors.Is(err, errFilesNeedRoot):
		return checkResult{name: name, status: statusSkip, detail: fmt.Sprintf("Pods not checked against the bounds of their namespace: %v", err), remedy: "sudo k3sm doctor"}
	case err != nil:
		return checkResult{name: name, status: statusWarn, detail: fmt.Sprintf("Pods not checked against the bounds of their namespace: %s", clientFailure(err)), remedy: "sudo k3sm status   # see whether the server has started"}
	}
	ctx, cancel := context.WithTimeout(context.Background(), doctorPodBoundsTimeout)
	defer cancel()
	r := doctor.CheckPodBounds(ctx, cs)
	verdict := statusWarn
	if r.Severity == status.SeverityOK {
		verdict = statusPass
	}
	return checkResult{name: name, status: verdict, detail: r.Detail, remedy: r.Remedy}
}
