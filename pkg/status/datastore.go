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
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"io/fs"

	"k3sm.io/k3sm/internal/boundedread"
)

// sqliteHeaderSize is the fixed length of a SQLite database header.
const sqliteHeaderSize = 100

// DatastorePosture reads the kine SQLite datastore posture WITHOUT creating,
// writing, or checkpointing the db. It opens the file READ-ONLY (absent → present
// false) and parses the 100-byte SQLite database header directly:
//
//	offset 0..15  magic string "SQLite format 3\000"
//	offset 18     file-format write version (1 = rollback journal, 2 = WAL)
//	offset 60..63 user_version (big-endian uint32)
//
// This is strictly read-only: a naive sql.Open()+Ping() would CREATE an empty
// state.db on a fresh node — a forbidden side effect — and would need a cgo
// sqlite driver dependency. The header parse avoids both.
//
// The work dir is writable by the service user and the reader may be root, so
// the header is read through boundedread.ReadHeadBounded: a symlink or a
// non-regular file at path is an error (boundedread.ErrRefused), never followed
// or blocked on.
//
// It lives here rather than beside `k3sm doctor` because both commands report
// the same posture, and two header parsers would eventually disagree about what
// "wal" means.
func DatastorePosture(path string) (present bool, userVersion int, journalMode string, err error) {
	hdr, err := boundedread.ReadHeadBounded(path, sqliteHeaderSize) // read-only; never creates
	if errors.Is(err, fs.ErrNotExist) {
		return false, 0, "", nil
	}
	if err != nil {
		return false, 0, "", err
	}
	if len(hdr) < sqliteHeaderSize {
		return false, 0, "", fmt.Errorf("read sqlite header: %w", io.ErrUnexpectedEOF)
	}
	if string(hdr[0:16]) != "SQLite format 3\x00" {
		return false, 0, "", errors.New("not a sqlite database (bad header magic)")
	}
	userVersion = int(binary.BigEndian.Uint32(hdr[60:64]))
	switch hdr[18] {
	case 2:
		journalMode = "wal"
	case 1:
		journalMode = "rollback"
	default:
		journalMode = fmt.Sprintf("unknown(%d)", hdr[18])
	}
	return true, userVersion, journalMode, nil
}
