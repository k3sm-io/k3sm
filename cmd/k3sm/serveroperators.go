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
)

// serverOperator is an operator that a build adds to the server.
type serverOperator struct {
	// name identifies the operator in the log.
	name string
	// start starts it and returns the func that stops it and waits. An operator
	// that cannot start logs why and returns noStop.
	start func(ctx context.Context, restCfg *rest.Config, logger *slog.Logger) (stop func())
}

// serverOperators holds the operators that only some builds have. Each is appended
// by an init function under its build tag, so a build with no tag has none.
var serverOperators []serverOperator

// startListedOperators starts ops in order. Its stop stops them in reverse.
func startListedOperators(ctx context.Context, ops []serverOperator, restCfg *rest.Config, logger *slog.Logger) (stop func()) {
	stops := make([]func(), 0, len(ops))
	for _, op := range ops {
		logger.Info("starting an optional server operator", "operator", op.name)
		stops = append(stops, op.start(ctx, restCfg, logger))
	}
	return func() {
		for i := len(stops) - 1; i >= 0; i-- {
			stops[i]()
		}
	}
}
