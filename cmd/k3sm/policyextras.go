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

// clusterPolicy is one provisioning step that a failure does not halt bring-up for, and
// that is tried again until it succeeds.
type clusterPolicy struct {
	// control names what the step's objects enforce. It begins a log line.
	control string
	// provision creates the step's objects, or brings them up to date. It may run again.
	provision func(context.Context, kubernetes.Interface) error
}

// extraClusterPolicies holds the cluster policies that only a build with a development
// flag has. It is empty in every other build: a file under a flag's build tag appends to
// it from an init function.
var extraClusterPolicies []clusterPolicy

// An entry that fails is run again, since one passing API error at a server's first start
// would otherwise leave its policies out. The wait doubles after each attempt, so an entry
// that never succeeds holds bring-up for 3.5 seconds.
const (
	extraClusterPolicyAttempts = 4
	extraClusterPolicyBackoff  = 500 * time.Millisecond
)

// An entry that fails all of those is tried again in the background. The first round
// waits clusterPolicyRetryBackoff, and the wait doubles up to clusterPolicyRetryMaxBackoff.
const (
	clusterPolicyRetryBackoff    = 5 * time.Second
	clusterPolicyRetryMaxBackoff = time.Minute
)

// policyNotProvisioned ends the log line of a failed attempt. It says "may": the error
// does not tell whether an earlier start stored the objects, which then still enforce.
const policyNotProvisioned = " could not be provisioned; it may not be enforced (a copy stored earlier may still be in force)"

// provisionExtraClusterPolicies provisions extraClusterPolicies and returns the entries
// that failed.
func provisionExtraClusterPolicies(ctx context.Context, cs kubernetes.Interface, logger *slog.Logger) (failed []clusterPolicy) {
	return provisionPolicies(ctx, cs, extraClusterPolicies, logger)
}

// provisionPolicies runs every one of policies, each with a bounded number of attempts.
// It logs the last failure of one and goes on to the next. It returns the ones that
// failed, for startPolicyRetry.
func provisionPolicies(ctx context.Context, cs kubernetes.Interface, policies []clusterPolicy, logger *slog.Logger) (failed []clusterPolicy) {
	for _, p := range policies {
		if err := provisionWithRetry(ctx, cs, p.provision); err != nil {
			logger.Error(p.control+policyNotProvisioned, "err", err)
			failed = append(failed, p)
		}
	}
	return failed
}

// startPolicyRetry tries failed again in the background until every one of them is
// provisioned or ctx is done. The returned stop ends that and waits for it; it is never
// nil.
//
// Call it once, after the last attempt that bring-up makes itself: its one goroutine is
// then the only writer of these objects in this process.
func startPolicyRetry(ctx context.Context, cs kubernetes.Interface, failed []clusterPolicy, logger *slog.Logger) (stop func()) {
	if len(failed) == 0 {
		return noStop
	}
	ctx, cancel := context.WithCancel(ctx)
	done := make(chan struct{})
	go func() {
		defer close(done)
		retryPolicies(ctx, cs, failed, logger)
	}()
	return func() {
		cancel()
		<-done
	}
}

// retryPolicies is startPolicyRetry's loop. Each round runs every policy that is still
// missing once, one after the other. It warns of each that fails, and logs once for each
// that succeeds.
func retryPolicies(ctx context.Context, cs kubernetes.Interface, missing []clusterPolicy, logger *slog.Logger) {
	for wait := clusterPolicyRetryBackoff; len(missing) > 0; {
		select {
		case <-ctx.Done():
			return
		case <-time.After(wait):
		}
		wait = min(2*wait, clusterPolicyRetryMaxBackoff)
		var failed []clusterPolicy
		for _, p := range missing {
			err := p.provision(ctx, cs)
			switch {
			case err == nil:
				logger.Info(p.control + " provisioned; objects admitted before this are not judged again")
			case ctx.Err() != nil:
				return // the server is stopping, which is no failure to report
			default:
				logger.Warn(p.control+policyNotProvisioned, "err", err, "retry-in", wait)
				failed = append(failed, p)
			}
		}
		missing = failed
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
