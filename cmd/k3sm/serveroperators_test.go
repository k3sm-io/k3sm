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
	"io"
	"log/slog"
	"slices"
	"testing"

	"k8s.io/client-go/rest"
)

// wantServerOperators names the operators this build must list. It is empty but for
// what the test files of a flag add from an init function, under the flag's tag.
var wantServerOperators []string

// TestBuildListsItsServerOperators asserts on the operators the binary links: a
// build with no flag lists none.
func TestBuildListsItsServerOperators(t *testing.T) {
	var got []string
	for _, op := range serverOperators {
		got = append(got, op.name)
		if op.start == nil {
			t.Errorf("the %s operator is listed without a start func", op.name)
		}
	}
	if !slices.Equal(got, wantServerOperators) {
		t.Fatalf("this build lists the server operators %q, want %q", got, wantServerOperators)
	}
}

// TestStartListedOperatorsOrder checks that every listed operator is started in
// order and stopped in reverse, and that an empty list has a stop to call.
func TestStartListedOperatorsOrder(t *testing.T) {
	var calls []string
	op := func(name string) serverOperator {
		return serverOperator{name: name, start: func(context.Context, *rest.Config, *slog.Logger) func() {
			calls = append(calls, "start "+name)
			return func() { calls = append(calls, "stop "+name) }
		}}
	}
	for _, tc := range []struct {
		name string
		ops  []serverOperator
		want []string
	}{
		{"none", nil, nil},
		{"two", []serverOperator{op("a"), op("b")}, []string{"start a", "start b", "stop b", "stop a"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			calls = nil
			startListedOperators(context.Background(), tc.ops, &rest.Config{}, slog.New(slog.NewTextHandler(io.Discard, nil)))()
			if !slices.Equal(calls, tc.want) {
				t.Fatalf("calls = %q, want %q", calls, tc.want)
			}
		})
	}
}
