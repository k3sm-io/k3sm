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

package executor

import (
	"sync"
	"testing"
)

// processObservation is one thing a test can need the kernel to tell it about a
// real process through processExited. A sandbox may allow some and refuse others:
// one that lets a process read its own state can still refuse a child's.
type processObservation string

const (
	readOwnPID       processObservation = "the state of the test's own process"
	readRunningChild processObservation = "the state of a running child"
	readUnreapedExit processObservation = "the exit of a child that is not reaped yet"
	readReapedExit   processObservation = "the exit of a child that is already reaped"
)

// processProbe is the answer of observeProcessState, taken once per test binary.
var processProbe struct {
	once    sync.Once
	refused map[processObservation]error
	err     error
}

// requireProcessStateReadable skips t when the kernel refuses one of the
// observations t needs. processExited fails safe on a refused read and reports
// the process as running, so there such a test would fail, or pass, without
// saying anything about the code.
//
// Only a refused read skips. A read that is answered and then misjudged by
// processExited is a defect, and the calling test must fail on it.
func requireProcessStateReadable(t *testing.T, needs ...processObservation) {
	t.Helper()
	processProbe.once.Do(func() {
		processProbe.refused, processProbe.err = observeProcessState()
	})
	if processProbe.err != nil {
		t.Fatalf("probe what process state is readable: %v", processProbe.err)
	}
	for _, need := range needs {
		if err := processProbe.refused[need]; err != nil {
			t.Skipf("cannot observe %s here: %v", need, err)
		}
	}
}
