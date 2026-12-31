//go:build integration && darwin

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
	"path/filepath"
	"testing"
)

// TestRootKubectlPathIsSystemDirectoriesOnly pins the list against the check root
// holds kubectl to, on this Mac's real directories. It reads the host, so it
// runs only with the integration tag.
func TestRootKubectlPathIsSystemDirectoriesOnly(t *testing.T) {
	for _, dir := range filepath.SplitList(rootKubectlPath) {
		if !filepath.IsAbs(dir) {
			t.Errorf("%q is not absolute", dir)
		}
		resolved, err := filepath.EvalSymlinks(dir)
		if err != nil {
			t.Errorf("%s: %v", dir, err)
			continue
		}
		for d := resolved; ; d = filepath.Dir(d) {
			uid, mode, err := lstatOwner(d)
			if err != nil {
				t.Errorf("%s: %v", d, err)
				break
			}
			if err := rootOwnedNotWritable(d, uid, mode); err != nil {
				t.Errorf("%s: %v", dir, err)
			}
			if d == filepath.Dir(d) {
				break
			}
		}
	}
}
