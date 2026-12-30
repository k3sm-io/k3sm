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
	"errors"
	"os"
	"path/filepath"
	"testing"

	"k3sm.io/k3sm/internal/boundedread"
	"k3sm.io/k3sm/pkg/executor"
	"k3sm.io/k3sm/pkg/status"
)

// TestStatusCollectorsWireTheCrashRecordReader pins that every production
// status collector reads the crash record through the bounded, no-follow reader:
// a nil seam silently skips the crash-loop read, and a reader that followed the
// planted link would return the valid record behind it.
func TestStatusCollectorsWireTheCrashRecordReader(t *testing.T) {
	target := filepath.Join(t.TempDir(), "elsewhere.json")
	if err := executor.WriteCrashRecord(target, executor.CrashRecord{}); err != nil {
		t.Fatal(err)
	}
	link := executor.CrashLoopPath(t.TempDir())
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	for name, c := range map[string]status.Collector{
		"newStatusCollector":  newStatusCollector(),
		"newDaemonsCollector": newDaemonsCollector(),
	} {
		if c.ReadCrashRecord == nil {
			t.Errorf("%s: ReadCrashRecord is nil", name)
			continue
		}
		if _, err := c.ReadCrashRecord(target); err != nil {
			t.Errorf("%s: reading a real record: %v", name, err)
		}
		if _, err := c.ReadCrashRecord(link); !errors.Is(err, boundedread.ErrRefused) {
			t.Errorf("%s: reading a linked record: %v, want boundedread.ErrRefused", name, err)
		}
	}
}
