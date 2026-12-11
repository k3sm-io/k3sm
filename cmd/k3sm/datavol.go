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
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"time"

	"golang.org/x/sys/unix"

	"k3sm.io/k3sm/pkg/dataroot"
	"k3sm.io/k3sm/pkg/datavol"
	"k3sm.io/k3sm/pkg/install"
)

const datavolUsage = `k3sm datavol — the APFS volume k3sm keeps its data root on

Usage: k3sm datavol <subcommand> [flags]

  mount    mount the recorded data volume (root; what the io.k3sm.datavol LaunchDaemon runs)
  status   report the volume, its quota, its usage and any pre-migration copy (no privilege needed)
  delete   destroy the volume and every declaration of it (root; needs --yes)

The volume is created by 'sudo k3sm install --data-volume'. See docs/user/storage.md.
`

// runDatavol dispatches the three data-volume subcommands.
//
// They are three verbs and not one because they are three different privilege
// and consequence classes: mount is root and idempotent, status is
// unprivileged and read-only, delete is root and destroys every cluster object
// on the volume. Nothing here creates a volume — that is `k3sm install
// --data-volume`, where the rest of the install sequencing lives.
func runDatavol(args []string) error {
	if len(args) == 0 {
		fmt.Fprint(os.Stderr, datavolUsage)
		return fmt.Errorf("a subcommand is required: mount, status or delete")
	}
	switch args[0] {
	case "-h", "--help", "help":
		fmt.Print(datavolUsage)
		return nil
	case "mount":
		return runDatavolMount(args[1:])
	case "status":
		return runDatavolStatus(args[1:], os.Stdout)
	case "delete":
		return runDatavolDelete(args[1:])
	default:
		fmt.Fprint(os.Stderr, datavolUsage)
		return fmt.Errorf("unknown subcommand %q", args[0])
	}
}

// runDatavolMount mounts the recorded data volume. It is what the
// io.k3sm.datavol LaunchDaemon execs at boot, and it is safe to run by hand at
// any time: MountRecorded returns immediately if the volume is already mounted,
// and retries the transient failures early-boot disk arbitration produces.
//
// A Mac with NO record exits 0 after saying so. That is the load-bearing
// behaviour of the whole command: a leftover plist on a machine whose volume
// was deleted must not turn into a launchd relaunch loop, and "there is no data
// volume here" is a correct outcome, not a failure.
func runDatavolMount(args []string) error {
	fs := flag.NewFlagSet("datavol mount", flag.ContinueOnError)
	record := fs.String("record", dataroot.DefaultRecordPath, "the data-volume record to mount from")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if os.Geteuid() != 0 {
		return fmt.Errorf("k3sm datavol mount must run as root — use 'sudo k3sm datavol mount'")
	}
	logger := newDaemonLogger(os.Stderr, slog.LevelInfo)

	rec, err := dataroot.ReadRecord(dataroot.OSFS{}, *record)
	if err != nil {
		return err
	}
	if rec == nil {
		logger.Info("no data volume is recorded on this Mac; nothing to mount", "record", *record)
		return nil
	}

	// The mount point IS the data root, which is root's (install.OwnershipOf),
	// so the mount hands it to nobody: the zero Owner leaves it as the volume
	// presents it, and netd applies the table's root row when it starts.
	if err := datavol.MountRecorded(context.Background(), datavol.NewDarwin(), dataroot.OSFS{}, *rec, datavol.Owner{}, logger); err != nil {
		return err
	}
	logger.Info("data volume mounted", "volume", rec.Name, "uuid", rec.UUID, "mountpoint", rec.Mountpoint)
	return nil
}

// datavolStatusReport is the machine shape of `k3sm datavol status -o json`.
// The text screen is rendered from the same values, so the two cannot disagree.
type datavolStatusReport struct {
	// Record is the declaration itself, verbatim.
	Record *dataroot.Record `json:"record"`
	// Mounted reports that something is mounted ON the record's mount point,
	// decided by the device compare rather than by a path string.
	Mounted bool `json:"mounted"`
	// Statfs is the volume's capacity as the kernel reports it, present only
	// when the volume is mounted.
	Statfs *datavolStatfs `json:"statfs,omitempty"`
	// PreVolume reports the pre-migration copy of the old data root.
	PreVolume datavolPreVolume `json:"preVolume"`
}

// datavolStatfs is the mounted volume's capacity. Total and avail are what
// statfs(2) says -- the numbers the reclaim ladder and the DiskPressure floor
// actually read, which is why status reports them rather than the quota alone.
//
// Used is not always statfs's, and UsedSource says so. On a quota-less APFS
// volume statfs reports the whole CONTAINER's block counts, so its "used" is
// the entire disk's usage wearing the volume's name; diskutil's container
// listing is the only source of the volume's own figure there. A consumer reads
// usedSource before it trusts usedBytes.
type datavolStatfs struct {
	TotalBytes uint64 `json:"totalBytes"`
	AvailBytes uint64 `json:"availBytes"`
	// UsedBytes is absent when no probe could measure it. It is a pointer so
	// that absence cannot be read as an empty volume: a report that says a full
	// volume is empty is worse than one that says nothing.
	UsedBytes *uint64 `json:"usedBytes,omitempty"`
	// UsedSource is "statfs", "apfs" or "unknown".
	UsedSource string `json:"usedSource"`
}

// datavolPreVolume reports the copy a migration left beside the data root.
type datavolPreVolume struct {
	Present bool   `json:"present"`
	Bytes   uint64 `json:"bytes"`
}

// runDatavolStatus reports the data volume, for a human or for a script. It
// needs no privilege: every fact it reads is a mode-0644 record, a statfs and a
// directory stat.
func runDatavolStatus(args []string, out io.Writer) error {
	fs := flag.NewFlagSet("datavol status", flag.ContinueOnError)
	record := fs.String("record", dataroot.DefaultRecordPath, "the data-volume record to report on")
	mountpoint := fs.String("mountpoint", "", "the mount point to probe (default: the record's)")
	format := fs.String("o", "text", "output format: text or json")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *format != "text" && *format != "json" {
		return fmt.Errorf("unknown output format %q, want text or json", *format)
	}

	rec, err := dataroot.ReadRecord(dataroot.OSFS{}, *record)
	if err != nil {
		return err
	}
	dir := *mountpoint
	if dir == "" {
		if rec == nil {
			dir = install.DefaultDataRoot
		} else {
			dir = rec.Mountpoint
		}
	}

	report := datavolStatusReport{Record: rec}
	st, err := dataroot.Read(dataroot.OSFS{}, dir)
	if err != nil {
		return fmt.Errorf("inspect %s: %w", dir, err)
	}
	report.Mounted = st.Mounted
	if st.Mounted {
		var sfs unix.Statfs_t
		if err := unix.Statfs(dir, &sfs); err != nil {
			return fmt.Errorf("statfs %s: %w", dir, err)
		}
		report.Statfs = volumeCapacity(&sfs, rec, func(uuid string) (uint64, bool) {
			return apfsVolumeUsed(context.Background(), uuid)
		})
	}
	preVolume := dir + datavol.PreVolumeSuffix
	if info, err := os.Stat(preVolume); err == nil && info.IsDir() {
		report.PreVolume = datavolPreVolume{Present: true, Bytes: treeBytes(preVolume)}
	}

	if *format == "json" {
		enc := json.NewEncoder(out)
		enc.SetIndent("", "  ")
		return enc.Encode(report)
	}
	return writeDatavolStatusText(out, dir, report)
}

// writeDatavolStatusText renders the human screen: one fact per line, the same
// vocabulary `k3sm status` uses on its data-root row.
func writeDatavolStatusText(out io.Writer, dir string, r datavolStatusReport) error {
	if r.Record == nil {
		if _, err := fmt.Fprintf(out, "no data volume is recorded on this Mac; %s is a plain directory\ncreate one: sudo k3sm install --data-volume\n", dir); err != nil {
			return err
		}
		return nil
	}
	quota := "none (the volume can grow to fill its container)"
	if r.Record.QuotaBytes > 0 {
		quota = datavol.FormatSize(r.Record.QuotaBytes)
	}
	lines := [][2]string{
		{"volume", r.Record.Name},
		{"uuid", r.Record.UUID},
		{"mountpoint", r.Record.Mountpoint},
		{"quota", quota},
		{"encrypted", fmt.Sprint(r.Record.Encrypted)},
		{"mounted", fmt.Sprint(r.Mounted)},
	}
	if r.Statfs != nil {
		if r.Statfs.UsedBytes != nil {
			lines = append(lines, [2]string{"used", datavol.FormatSize(*r.Statfs.UsedBytes) + " (from " + r.Statfs.UsedSource + ")"})
		}
		lines = append(lines,
			[2]string{"avail", datavol.FormatSize(r.Statfs.AvailBytes)},
			[2]string{"total", datavol.FormatSize(r.Statfs.TotalBytes)},
		)
	}
	if r.PreVolume.Present {
		lines = append(lines, [2]string{"pre-volume", fmt.Sprintf("%s%s (%s)", r.Record.Mountpoint, datavol.PreVolumeSuffix, datavol.FormatSize(r.PreVolume.Bytes))})
	}
	for _, l := range lines {
		if _, err := fmt.Fprintf(out, "%-12s %s\n", l[0], l[1]); err != nil {
			return err
		}
	}
	return nil
}

// volumeCapacity assembles the capacity block, choosing the source of the USED
// figure by whether the volume carries a quota.
//
// With a quota, statfs reports the volume's own bound and usage, which is also
// what runtimed's reclaim ladder reads, so it stays the source. Without one,
// statfs reports the CONTAINER's block counts -- its "used" is the whole disk's
// -- and diskutil is the only source of the volume's own figure. When that
// cannot be reached the figure is omitted, because printing the container's
// usage under the volume's name is worse than printing nothing.
//
// apfsUsed is a parameter so this decision is testable without a disk.
func volumeCapacity(sfs *unix.Statfs_t, rec *dataroot.Record, apfsUsed func(uuid string) (uint64, bool)) *datavolStatfs {
	capacity := &datavolStatfs{
		TotalBytes: sfs.Blocks * uint64(sfs.Bsize),
		AvailBytes: sfs.Bavail * uint64(sfs.Bsize),
		UsedSource: usedFromNowhere,
	}
	switch {
	case rec == nil:
		// No record: nothing claims this directory is a k3sm volume, so there is
		// no volume whose usage could be asked for.
	case rec.QuotaBytes > 0:
		used := (sfs.Blocks - sfs.Bfree) * uint64(sfs.Bsize)
		capacity.UsedBytes, capacity.UsedSource = &used, usedFromStatfs
	default:
		if used, ok := apfsUsed(rec.UUID); ok {
			capacity.UsedBytes, capacity.UsedSource = &used, usedFromAPFS
		}
	}
	return capacity
}

// The three answers to "where did the used figure come from". They are the same
// tokens `k3sm status` puts in its used-source column, stated here because the
// JSON is a machine interface and the two must not drift.
const (
	usedFromStatfs  = "statfs"
	usedFromAPFS    = "apfs"
	usedFromNowhere = "unknown"
)

// apfsVolumeUsed asks diskutil how much the volume itself is using: one Info to
// learn its container, one Capacity to read its usage inside it. Both are
// unprivileged, and both are bounded -- a status command that hangs on a disk
// probe is a status command nobody runs twice.
func apfsVolumeUsed(ctx context.Context, uuid string) (uint64, bool) {
	if uuid == "" {
		return 0, false
	}
	ctx, cancel := context.WithTimeout(ctx, datavolProbeBudget)
	defer cancel()
	volumes := datavol.NewDarwin().Volumes
	info, err := volumes.Info(ctx, uuid)
	if err != nil || info.ContainerReference == "" {
		return 0, false
	}
	capacity, err := volumes.Capacity(ctx, info.ContainerReference, uuid)
	if err != nil {
		return 0, false
	}
	return capacity.InUse, true
}

// datavolProbeBudget bounds the two diskutil reads together.
const datavolProbeBudget = 3 * time.Second

// treeBytes totals the regular files under root. It is best effort by design:
// an unreadable subtree contributes nothing rather than failing a status
// command, because the number is there to tell an operator whether the leftover
// copy is worth reclaiming, not to balance a ledger.
func treeBytes(root string) uint64 {
	var total uint64
	_ = filepath.WalkDir(root, func(_ string, d fs.DirEntry, err error) error {
		if err != nil {
			return nil //nolint:nilerr // an unreadable subtree is skipped, never fatal
		}
		if !d.Type().IsRegular() {
			return nil
		}
		if info, err := d.Info(); err == nil {
			total += uint64(info.Size())
		}
		return nil
	})
	return total
}

// runDatavolDelete destroys the volume and every declaration of it.
//
// It is the ONE primitive that removes a data volume, and it is deliberately
// hard to reach: --yes is required, pkg/datavol refuses while either daemon is
// loaded (when the record's mount point is the live data root), and it refuses a mount point no k3sm data root could be at. It never
// touches the .pre-volume copy of a migrated data root — that is the operator's
// rollback and only the operator deletes it.
func runDatavolDelete(args []string) error {
	fs := flag.NewFlagSet("datavol delete", flag.ContinueOnError)
	record := fs.String("record", dataroot.DefaultRecordPath, "the data-volume record to delete from")
	yes := fs.Bool("yes", false, "confirm: destroy the volume and everything on it")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if os.Geteuid() != 0 {
		return fmt.Errorf("k3sm datavol delete must run as root — use 'sudo k3sm datavol delete --yes'")
	}
	rec, err := dataroot.ReadRecord(dataroot.OSFS{}, *record)
	if err != nil {
		return err
	}
	if rec == nil {
		return fmt.Errorf("no data volume is recorded at %s; there is nothing to delete", *record)
	}
	opts := datavol.DeleteOptions{
		Yes:       *yes,
		FstabPath: dataroot.FstabPath,
		// The running-daemons refusal guards the LIVE data root, which is the
		// only volume netd and the server hold open. A scratch volume
		// recorded elsewhere (the acceptance gate's, an operator's) is
		// deletable without stopping the cluster.
		NetdLabel:           install.NetdLabel,
		ServerLabel:         install.ServerLabel,
		ProtectedMountpoint: install.DefaultDataRoot,
	}
	if err := datavol.Delete(context.Background(), datavol.NewDarwin(), dataroot.OSFS{}, datavolLaunchd{}, *record, *rec, opts); err != nil {
		return err
	}
	fmt.Printf("data volume %s (%s) deleted; %s is gone with it\n", rec.Name, rec.UUID, rec.Mountpoint)
	return nil
}

// datavolLaunchd answers datavol.Delete's one question — is this LaunchDaemon
// loaded — from launchctl. It reuses the status command's print wrapper rather
// than shelling out a second way, so "loaded" means the same thing to the
// delete guard as it does to the status report.
type datavolLaunchd struct{}

// Loaded reports whether launchd has the label in the system domain. A
// non-zero exit is launchctl's answer for "no such service", which is the only
// thing this needs to tell apart.
func (datavolLaunchd) Loaded(label string) bool {
	_, err := launchctlProbe{}.Print(label)
	return err == nil
}
