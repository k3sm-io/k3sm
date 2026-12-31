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

package testenv

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestSocketDirFitsALongTempDir pins SocketDir under a temp directory no socket
// path fits in: every directory it hands out leaves room for the socket, is
// really in the temp directory, and stays usable after the next one is taken.
func TestSocketDirFitsALongTempDir(t *testing.T) {
	base := filepath.Join(t.TempDir(), strings.Repeat("d", 150))
	if err := os.Mkdir(base, 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("TMPDIR", base)

	const longest = "k3sm/run/netd.sock"
	dirs := []string{SocketDir(t, longest), SocketDir(t, longest)}
	if dirs[0] == dirs[1] {
		t.Fatalf("two calls returned one directory, %s", dirs[0])
	}
	for _, dir := range dirs {
		if n := len(filepath.Join(dir, longest)); n > maxSocketPath {
			t.Errorf("a socket under %s has a path of %d bytes, over the limit of %d", dir, n, maxSocketPath)
		}
		if err := os.WriteFile(filepath.Join(dir, "f"), nil, 0o600); err != nil {
			t.Errorf("%s is not usable: %v", dir, err)
			continue
		}
		if _, err := os.Stat(filepath.Join(base, filepath.Base(dir), "f")); err != nil {
			t.Errorf("%s is not in the temp directory: %v", dir, err)
		}
	}
}
