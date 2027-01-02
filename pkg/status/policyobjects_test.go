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

package status

import (
	"errors"
	"fmt"
	"io/fs"
	"syscall"
	"testing"
)

// TestStoredPresence holds what each outcome of a read and a comparison says of an object.
func TestStoredPresence(t *testing.T) {
	t.Parallel()
	answer := func(same bool, err error) func([]byte) (bool, error) {
		return func([]byte) (bool, error) { return same, err }
	}
	for _, tc := range []struct {
		name    string
		found   bool
		unread  UnreadReason
		current func([]byte) (bool, error)

		want   ObjectPresence
		reason UnreadReason
	}{
		{name: "present", found: true, current: answer(true, nil), want: ObjectPresent},
		{name: "altered", found: true, current: answer(false, nil), want: ObjectAltered},
		{name: "missing", current: answer(true, nil), want: ObjectMissing},
		{name: "not read", unread: UnreadForbidden, current: answer(true, nil), want: ObjectUnknown, reason: UnreadForbidden},
		{name: "not comparable", found: true, current: answer(false, errors.New("broken")), want: ObjectUnknown, reason: UnreadOther},
		{name: "an error beats an answer", found: true, current: answer(true, errors.New("broken")), want: ObjectUnknown, reason: UnreadOther},
		{
			// The error as the system gives it: the errno in it is a net.Error too.
			name: "compared with a file of root's", found: true,
			current: answer(false, fmt.Errorf("read: %w", &fs.PathError{Op: "open", Path: "file", Err: syscall.EACCES})),
			want:    ObjectUnknown, reason: UnreadNeedsAdmin,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got, reason := StoredPresence([]byte("{}"), tc.found, tc.unread, tc.current)
			if got != tc.want || reason != tc.reason {
				t.Errorf("StoredPresence = %q, %q, want %q, %q", got, reason, tc.want, tc.reason)
			}
		})
	}
}
