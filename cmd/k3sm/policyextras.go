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
	"log/slog"
	"time"

	"k8s.io/client-go/kubernetes"
)

// extraClusterPolicies provisions the cluster policies that only a build with a
// development flag has. It is empty in every other build: a file under a flag's build
// tag appends to it from an init function. Each entry's error says what is not enforced
// without its policies.
var extraClusterPolicies []func(context.Context, kubernetes.Interface) error

// An entry that fails is run again, since one passing API error at a server's first start
// would otherwise leave its policies out until the next start. The wait doubles after
// each attempt, so an entry that never succeeds holds bring-up for 3.5 seconds.
const (
	extraClusterPolicyAttempts = 4
	extraClusterPolicyBackoff  = 500 * time.Millisecond
)

// provisionExtraClusterPolicies runs every entry of extraClusterPolicies, each with a
// bounded number of attempts. It logs the last failure and goes on to the next entry, as
// provisionClusterPolicies does for its own steps.
func provisionExtraClusterPolicies(ctx context.Context, cs kubernetes.Interface, logger *slog.Logger) {
	for _, provision := range extraClusterPolicies {
		if err := provisionWithRetry(ctx, cs, provision); err != nil {
			logger.Error("provision an extra cluster policy", "err", err)
		}
	}
}

// provisionWithRetry runs provision until it succeeds, extraClusterPolicyAttempts are
// spent or ctx is done, and returns the last attempt's error.
func provisionWithRetry(ctx context.Context, cs kubernetes.Interface, provision func(context.Context, kubernetes.Interface) error) error {
	backoff := extraClusterPolicyBackoff
	for attempt := 1; ; attempt++ {
		err := provision(ctx, cs)
		if err == nil || attempt == extraClusterPolicyAttempts {
			return err
		}
		select {
		case <-ctx.Done():
			return errors.Join(err, ctx.Err())
		case <-time.After(backoff):
		}
		backoff *= 2
	}
}
