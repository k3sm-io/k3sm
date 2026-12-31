//go:build k3sm_flag_namespace_expiry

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
	"log/slog"

	"k8s.io/client-go/rest"

	"k3sm.io/k3sm/pkg/nsexpiry"
	"k3sm.io/k3sm/pkg/policy"
)

func init() {
	serverOperators = append(serverOperators, serverOperator{name: "namespace-expiry", start: startNamespaceExpiry})
}

// startNamespaceExpiry starts the reconciler that deletes a namespace whose declared
// lifetime lapsed (pkg/nsexpiry). Its client has no client-side rate limit, because
// a pass slowed by one would look like a pause and start every measurement again. A
// reconciler that cannot be built is logged and stop is noStop.
func startNamespaceExpiry(ctx context.Context, restCfg *rest.Config, logger *slog.Logger) (stop func()) {
	cs, err := policy.NewClient(restCfg)
	if err != nil {
		logger.Error("namespace expiry disabled", "err", err)
		return noStop
	}
	r, err := nsexpiry.New(nsexpiry.Config{Client: cs, Log: logger})
	if err != nil {
		logger.Error("namespace expiry disabled", "err", err)
		return noStop
	}
	eCtx, cancel := context.WithCancel(ctx)
	done := make(chan struct{})
	go func() {
		defer close(done)
		if err := r.Run(eCtx); err != nil && eCtx.Err() == nil {
			logger.Error("namespace expiry", "err", err)
		}
	}()
	return func() {
		cancel()
		<-done
	}
}
