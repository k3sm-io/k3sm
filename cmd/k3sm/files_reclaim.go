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
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"

	runtimev1 "k3sm.io/apis/runtime/v1"
	"k3sm.io/k3sm/pkg/install"
	"k3sm.io/runtimed/pkg/files"
	"k3sm.io/runtimed/pkg/image"
	runtimed "k3sm.io/runtimed/pkg/runtime"
)

// reclaimPodRoot deliberately never sends the bare UID. A normal DeletePod
// could stop a live pod. Older daemons ignore the invalid ID and report
// success, so confirm absence through the installed root.
func reclaimPodRoot(ctx context.Context, p files.PodRoot) error {
	id, err := image.ParsePodID(p.UID)
	if err != nil {
		return err
	}
	cc, closer, err := dialRuntimed(ctx, runtimed.DefaultSocketPath)
	if err != nil {
		return err
	}
	defer func() { _ = closer.Close() }()
	resp, err := runtimev1.NewRuntimeClient(cc).DeletePod(ctx, &runtimev1.DeletePodRequest{PodId: p.ReclaimID()})
	if err != nil {
		return err
	}
	if resp.GetError() != nil {
		return errors.New("runtime refused removal")
	}
	_, err = os.Lstat(filepath.Join(install.DefaultDataRoot, image.PodsSubdir, id.String()))
	if !errors.Is(err, os.ErrNotExist) {
		return errors.New("removal not confirmed")
	}
	return nil
}

type reclaimEntry struct {
	UID        string `json:"uid"`
	AgeSeconds int64  `json:"ageSeconds"`
	Bytes      int64  `json:"bytes"`
	Result     string `json:"result"`
}
type reclaimManifest struct {
	DryRun  bool           `json:"dryRun"`
	Bytes   int64          `json:"bytes"`
	Entries []reclaimEntry `json:"entries"`
}

func reclaimCandidates(ctx context.Context, env filesEnv, o filesOptions) ([]orphanRow, error) {
	deadline, _ := ctx.Deadline()
	o.maxTime = time.Until(deadline)
	if o.maxTime <= 0 {
		return nil, context.DeadlineExceeded
	}
	r, err := findOrphans(ctx, env, o)
	if err != nil {
		return nil, err
	}
	if r.PodRootsNotExamined != "" {
		return nil, errors.New("pod roots not examined")
	}
	return r.Orphans, ctx.Err()
}

func runReclaim(ctx context.Context, env filesEnv, o filesOptions, out, errOut io.Writer) int {
	ctx, cancel := context.WithTimeout(ctx, o.maxTime)
	defer cancel()
	rows, err := reclaimCandidates(ctx, env, o)
	if err != nil {
		fmt.Fprintln(errOut, "k3sm files reclaim: scan or cluster check failed; nothing removed")
		return exitInternalError
	}
	m := reclaimManifest{DryRun: !o.yes, Entries: []reclaimEntry{}}
	rc := 0
	for _, row := range rows {
		if len(m.Entries) >= o.maxCount {
			break
		}
		if row.Bytes > o.maxBytes-m.Bytes {
			continue
		}
		m.Bytes += row.Bytes
		m.Entries = append(m.Entries, reclaimEntry{row.UID, row.AgeSeconds, row.Bytes, "preview"})
		if !o.yes {
			continue
		}
		e := &m.Entries[len(m.Entries)-1]
		e.Result = "not removed"
		fresh, err := reclaimCandidates(ctx, env, o)
		if err != nil {
			rc = exitInternalError
			break
		}
		for _, p := range fresh {
			if p.UID != row.UID {
				continue
			}
			if p.root.ReclaimID() == row.root.ReclaimID() && p.Bytes == row.Bytes && ctx.Err() == nil {
				if err := env.remove(ctx, p.root); err == nil {
					e.Result = "removed"
				} else {
					e.Result = "removal unconfirmed, possibly partial"
				}
			}
			break
		}
		if e.Result != "removed" {
			rc = exitInternalError
		}
	}
	if o.output == "json" {
		err = writeFilesJSON(out, m)
	} else {
		_, err = fmt.Fprintf(out, "Dry run: %t   Directories: %d   Logical bytes: %d\nUID\tAGE (s)\tBYTES\tRESULT\n", m.DryRun, len(m.Entries), m.Bytes)
		for _, e := range m.Entries {
			if err != nil {
				break
			}
			_, err = fmt.Fprintf(out, "%s\t%d\t%d\t%s\n", e.UID, e.AgeSeconds, e.Bytes, e.Result)
		}
	}
	if err != nil {
		return exitInternalError
	}
	return rc
}
