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
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"math"
	"strings"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"

	"k3sm.io/k3sm/pkg/executor"
	"k3sm.io/k3sm/pkg/install"
	"k3sm.io/runtimed/pkg/files"
)

const (
	uidListed = "0b1e6a2c-1111-4c3e-9a55-000000000001"
	uidOld    = "0b1e6a2c-2222-4c3e-9a55-000000000002"
	uidYoung  = "0b1e6a2c-3333-4c3e-9a55-000000000003"
)

var filesTestNow = time.Date(2026, 12, 15, 12, 0, 0, 0, time.UTC)

// fakeFilesEnv is a root env over a fixed scan and listing.
func fakeFilesEnv(live map[string]bool, listErr error) (filesEnv, *int) {
	scans := 0
	return filesEnv{
		geteuid: func() int { return 0 },
		scan: func(root string, _ files.Options) (files.Report, error) {
			scans++
			return files.Report{
				Root: root,
				Classes: []files.Usage{
					{Class: files.ClassPodRoot, Bytes: 600, Entries: 9},
					{Class: files.ClassImages, Bytes: 1000, Entries: 3},
				},
				PodRoots: []files.PodRoot{
					{UID: uidListed, ModTime: filesTestNow.Add(-5 * time.Hour), Bytes: 100, Complete: true},
					{UID: uidOld, ModTime: filesTestNow.Add(-2 * time.Hour), Bytes: 200, HasImagesJSON: true, Complete: true},
					{UID: uidYoung, ModTime: filesTestNow.Add(-10 * time.Minute), Bytes: 300, Complete: true},
				},
			}, nil
		},
		listPods: func(context.Context, string) (map[string]bool, error) { return live, listErr },
		now:      func() time.Time { return filesTestNow },
	}, &scans
}

// TestFindOrphansKeepsListedAndYoung proves the three checks: a listed pod's
// directory is kept, an unlisted one inside the grace is counted but not
// reported, and only the unlisted one past the grace is an orphan.
func TestFindOrphansKeepsListedAndYoung(t *testing.T) {
	t.Parallel()
	env, _ := fakeFilesEnv(map[string]bool{uidListed: true}, nil)
	rep, err := findOrphans(context.Background(), env, defaultFilesOptions())
	if err != nil {
		t.Fatalf("findOrphans: %v", err)
	}
	if rep.Count != 1 || len(rep.Orphans) != 1 || rep.Orphans[0].UID != uidOld {
		t.Fatalf("orphans = %+v, want only %s", rep.Orphans, uidOld)
	}
	o := rep.Orphans[0]
	if o.AgeSeconds != int64((2*time.Hour)/time.Second) || o.Bytes != 200 || !o.HasImagesJSON {
		t.Errorf("row = %+v, want age 2h, 200 bytes, images.json present", o)
	}
	if rep.WithinGrace != 1 || rep.Bytes != 200 || rep.PodRoots != 3 || rep.ListedPods != 1 {
		t.Errorf("report = %+v, want one within grace, 200 bytes, 3 pod roots, 1 listed", rep)
	}
}

// TestFindOrphansRefusesWithoutListing proves a failed listing reports no
// directory at all.
func TestFindOrphansRefusesWithoutListing(t *testing.T) {
	t.Parallel()
	env, _ := fakeFilesEnv(nil, errors.New("apiserver down"))
	rep, err := findOrphans(context.Background(), env, defaultFilesOptions())
	if err == nil || !strings.Contains(err.Error(), "no complete pod listing") {
		t.Fatalf("findOrphans = %+v, %v; want a refusal", rep, err)
	}
	if rep.Count != 0 || len(rep.Orphans) != 0 {
		t.Errorf("orphans = %+v, want none on a refusal", rep.Orphans)
	}
}

// TestListAllPodUIDsFollowsContinue proves the listing is a quorum read that
// follows every page, and that a page it cannot follow fails the listing.
func TestListAllPodUIDsFollowsContinue(t *testing.T) {
	t.Parallel()
	pod := func(uid string) corev1.Pod { return corev1.Pod{ObjectMeta: metav1.ObjectMeta{UID: types.UID(uid)}} }

	t.Run("two-pages", func(t *testing.T) {
		t.Parallel()
		var calls []metav1.ListOptions
		list := func(_ context.Context, o metav1.ListOptions) (*corev1.PodList, error) {
			calls = append(calls, o)
			if o.Continue == "" {
				return &corev1.PodList{ListMeta: metav1.ListMeta{Continue: "next"}, Items: []corev1.Pod{pod(uidListed)}}, nil
			}
			return &corev1.PodList{Items: []corev1.Pod{pod(uidOld)}}, nil
		}
		uids, err := listAllPodUIDs(context.Background(), list)
		if err != nil {
			t.Fatalf("listAllPodUIDs: %v", err)
		}
		if !uids[uidListed] || !uids[uidOld] || len(uids) != 2 {
			t.Errorf("uids = %v, want both pages", uids)
		}
		if len(calls) != 2 || calls[0].ResourceVersion != "" || calls[1].Continue != "next" {
			t.Errorf("calls = %+v, want a quorum first page then the continue token", calls)
		}
	})

	t.Run("broken-continue", func(t *testing.T) {
		t.Parallel()
		list := func(_ context.Context, o metav1.ListOptions) (*corev1.PodList, error) {
			if o.Continue == "" {
				return &corev1.PodList{ListMeta: metav1.ListMeta{Continue: "next"}, Items: []corev1.Pod{pod(uidListed)}}, nil
			}
			return nil, errors.New("410 Gone: the continue token has expired")
		}
		if uids, err := listAllPodUIDs(context.Background(), list); err == nil || uids != nil {
			t.Errorf("listAllPodUIDs = %v, %v; want an incomplete-listing error", uids, err)
		}
	})

	t.Run("pod-without-uid", func(t *testing.T) {
		t.Parallel()
		list := func(context.Context, metav1.ListOptions) (*corev1.PodList, error) {
			return &corev1.PodList{Items: []corev1.Pod{pod("")}}, nil
		}
		if _, err := listAllPodUIDs(context.Background(), list); err == nil {
			t.Error("listAllPodUIDs accepted a pod without a UID")
		}
	})
}

// TestRunFilesRefusesWithoutRoot proves both verbs refuse an account that
// cannot read the data root, before any scan, naming sudo.
func TestRunFilesRefusesWithoutRoot(t *testing.T) {
	t.Parallel()
	for _, verb := range []string{"usage", "orphans"} {
		env, scans := fakeFilesEnv(nil, nil)
		env.geteuid = func() int { return 501 }
		var out, errOut bytes.Buffer
		code := runFilesWith(context.Background(), []string{verb}, &out, &errOut, env)
		if code == 0 || *scans != 0 || !strings.Contains(errOut.String(), "sudo k3sm files "+verb) {
			t.Errorf("%s: code %d, scans %d, stderr %q; want a refusal naming sudo and no scan", verb, code, *scans, errOut.String())
		}
	}
}

// TestRunFilesOutputs proves the two verbs' text and JSON carry the numbers
// and validated UIDs, and that orphans names the old directory only.
func TestRunFilesOutputs(t *testing.T) {
	t.Parallel()
	env, _ := fakeFilesEnv(map[string]bool{uidListed: true}, nil)

	var out, errOut bytes.Buffer
	if code := runFilesWith(context.Background(), []string{"usage", "-o", "json", "--data-root", "/d"}, &out, &errOut, env); code != 0 {
		t.Fatalf("usage: code %d, stderr %q", code, errOut.String())
	}
	var u filesUsageReport
	if err := json.Unmarshal(out.Bytes(), &u); err != nil {
		t.Fatalf("usage json: %v (%q)", err, out.String())
	}
	if u.Root != "/d" || u.TotalBytes != 1600 || u.PodRoots != 3 {
		t.Errorf("usage = %+v, want root /d, 1600 bytes, 3 pod roots", u)
	}

	out.Reset()
	if code := runFilesWith(context.Background(), []string{"orphans"}, &out, &errOut, env); code != 0 {
		t.Fatalf("orphans: code %d, stderr %q", code, errOut.String())
	}
	text := out.String()
	if !strings.Contains(text, uidOld) || strings.Contains(text, uidListed) || strings.Contains(text, uidYoung) {
		t.Errorf("orphans text = %q, want only %s", text, uidOld)
	}
	if !strings.Contains(text, "nothing was removed") {
		t.Errorf("orphans text = %q, want it to say nothing was removed", text)
	}
}

// TestCheckFilesOrphans proves the doctor row warns on orphans and never
// fails.
func TestCheckFilesOrphans(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name string
		seam func(context.Context) (orphanReport, error)
		want doctorStatus
	}{
		{"unprobed", nil, statusSkip},
		{"not-root", func(context.Context) (orphanReport, error) { return orphanReport{}, errFilesNeedRoot }, statusSkip},
		{"error", func(context.Context) (orphanReport, error) { return orphanReport{}, errors.New("apiserver down") }, statusWarn},
		{"orphans", func(context.Context) (orphanReport, error) { return orphanReport{Count: 3}, nil }, statusWarn},
		{"not-examined", func(context.Context) (orphanReport, error) {
			return orphanReport{PodRootsNotExamined: "the pods root is on another device"}, nil
		}, statusWarn},
		{"none", func(context.Context) (orphanReport, error) { return orphanReport{}, nil }, statusPass},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			r := checkFilesOrphans(doctorEnv{filesOrphans: tc.seam})
			if r.name != "files-orphans" || r.status != tc.want {
				t.Errorf("row = %+v, want files-orphans %s", r, tc.want)
			}
			if r.status == statusFail {
				t.Error("the row failed doctor")
			}
			if tc.name == "not-examined" && !strings.Contains(r.detail, "pod roots not examined") {
				t.Errorf("detail = %q, want it to say pod roots not examined", r.detail)
			}
			if tc.name == "orphans" && !strings.Contains(r.remedy, "sudo k3sm files orphans") {
				t.Errorf("remedy = %q, want it to name sudo k3sm files orphans", r.remedy)
			}
		})
	}
}

// TestFindOrphansRefusesEmptyListingBesideRecentPods proves an empty pod
// listing next to pod directories used in the last day is refused, while an
// empty listing beside only old directories is believed.
func TestFindOrphansRefusesEmptyListingBesideRecentPods(t *testing.T) {
	t.Parallel()
	env, _ := fakeFilesEnv(map[string]bool{}, nil)
	rep, err := findOrphans(context.Background(), env, defaultFilesOptions())
	if err == nil || !strings.Contains(err.Error(), "pod listing is empty") || rep.Count != 0 {
		t.Fatalf("findOrphans = %+v, %v; want a refusal naming the empty listing", rep, err)
	}

	var out, errOut bytes.Buffer
	if code := runFilesWith(context.Background(), []string{"orphans"}, &out, &errOut, env); code == 0 || out.Len() != 0 ||
		!strings.Contains(errOut.String(), "pod listing is empty") {
		t.Errorf("orphans: code %d, stdout %q, stderr %q; want a refusal with nothing reported", code, out.String(), errOut.String())
	}

	old := env.scan
	env.scan = func(root string, o files.Options) (files.Report, error) {
		r, err := old(root, o)
		r.PodRoots = r.PodRoots[:1] // only the 5-hour-old one
		r.PodRoots[0].ModTime = filesTestNow.Add(-48 * time.Hour)
		return r, err
	}
	rep, err = findOrphans(context.Background(), env, defaultFilesOptions())
	if err != nil || rep.Count != 1 {
		t.Errorf("findOrphans = %+v, %v; want the old directory reported", rep, err)
	}
}

// TestFindOrphansPodRootsNotExamined proves a pods root the scan could not
// list is reported as not examined, with no rows, no listing, and a non-zero
// exit, instead of as no orphans.
func TestFindOrphansPodRootsNotExamined(t *testing.T) {
	t.Parallel()
	env, _ := fakeFilesEnv(map[string]bool{uidListed: true}, nil)
	listed := false
	env.listPods = func(context.Context, string) (map[string]bool, error) {
		listed = true
		return nil, nil
	}
	env.scan = func(root string, _ files.Options) (files.Report, error) {
		return files.Report{Root: root, PodRootsNotExamined: "the pods root is on another device"}, nil
	}
	rep, err := findOrphans(context.Background(), env, defaultFilesOptions())
	if err != nil || rep.PodRootsNotExamined == "" || rep.Count != 0 || listed {
		t.Fatalf("findOrphans = %+v, %v (listed %v); want not examined, no listing", rep, err, listed)
	}
	var out, errOut bytes.Buffer
	code := runFilesWith(context.Background(), []string{"orphans"}, &out, &errOut, env)
	if code == 0 || !strings.Contains(out.String(), "pod roots not examined") || strings.Contains(out.String(), "0 orphaned") {
		t.Errorf("orphans: code %d, stdout %q; want a non-zero exit saying pod roots were not examined", code, out.String())
	}
}

// TestFilesUsageSaturatesTotal proves the usage total saturates instead of
// wrapping and that no byte count in the JSON is negative.
func TestFilesUsageSaturatesTotal(t *testing.T) {
	t.Parallel()
	rep := files.Report{Root: "/d", Classes: []files.Usage{
		{Class: files.ClassPodRoot, Bytes: math.MaxInt64 - 1},
		{Class: files.ClassImages, Bytes: math.MaxInt64 - 1},
		{Class: files.ClassOther, Bytes: -7},
	}}
	var out bytes.Buffer
	if err := writeFilesUsage(&out, rep, "json"); err != nil {
		t.Fatalf("writeFilesUsage: %v", err)
	}
	var u filesUsageReport
	if err := json.Unmarshal(out.Bytes(), &u); err != nil {
		t.Fatalf("json: %v", err)
	}
	if u.TotalBytes != math.MaxInt64 {
		t.Errorf("totalBytes = %d, want math.MaxInt64", u.TotalBytes)
	}
	for _, c := range u.Classes {
		if c.Bytes < 0 {
			t.Errorf("class %s bytes = %d, want never negative", c.Class, c.Bytes)
		}
	}
	if got := addSatBytes(math.MaxInt64, math.MaxInt64); got != math.MaxInt64 {
		t.Errorf("addSatBytes = %d, want math.MaxInt64", got)
	}
}

func TestFilesReclaimDryRunByDefault(t *testing.T) {
	for _, tc := range []struct {
		name        string
		flags       []string
		wantCalls   int
		wantFailure bool
	}{
		{"preview", nil, 0, false},
		{"confirmed", []string{"--yes"}, 1, false},
		{"size cap", []string{"--yes", "--max-bytes=199"}, 0, false},
		{"count cap", []string{"--yes", "--max-count=1"}, 1, false},
		{"too young", []string{"--yes"}, 0, false},
		{"reappeared", []string{"--yes"}, 0, true},
		{"replaced", []string{"--yes"}, 0, true},
		{"grew", []string{"--yes"}, 0, true},
		{"truncated", []string{"--yes"}, 0, true},
		{"incomplete", []string{"--yes"}, 0, false},
		{"wrong cluster", []string{"--yes"}, 0, true},
		{"refused", []string{"--yes"}, 1, true},
		{"short grace", []string{"--yes", "--grace=1s"}, 0, true},
		{"wrong root", []string{"--yes", "--data-root=/tmp"}, 0, true},
		{"wrong config", []string{"--yes", "--kubeconfig=other"}, 0, true},
		{"timeout", []string{"--yes"}, 0, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			live := map[string]bool{uidListed: true}
			env, scans := fakeFilesEnv(live, nil)
			scan := env.scan
			env.scan = func(root string, opts files.Options) (files.Report, error) {
				rep, err := scan(root, opts)
				p := &rep.PodRoots[1]
				p.Changed = p.ModTime
				switch tc.name {
				case "too young":
					p.Changed = filesTestNow
				case "count cap":
					rep.PodRoots[2].Changed = p.Changed
				case "truncated":
					rep.Truncated = true
				case "incomplete":
					p.Complete = false
				case "wrong cluster":
					delete(live, uidListed)
					live["elsewhere"] = true
				}
				if *scans == 2 {
					switch tc.name {
					case "reappeared":
						live[uidOld] = true
					case "replaced":
						p.Inode++
					case "grew":
						p.Bytes++
					}
				}
				return rep, err
			}
			calls := 0
			env.remove = func(ctx context.Context, p files.PodRoot) error {
				calls++
				if *scans != 2 || p.UID != uidOld || ctx.Err() != nil {
					t.Fatal("missing fresh check")
				}
				if tc.name == "refused" {
					return errors.New("private runtime details")
				}
				return nil
			}
			var out, stderr bytes.Buffer
			args := append([]string{"reclaim", "-o", "json"}, tc.flags...)
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			if tc.name == "timeout" {
				cancel()
			}
			rc := runFilesWith(ctx, args, &out, &stderr, env)
			if (rc != 0) != tc.wantFailure || calls != tc.wantCalls || strings.Contains(out.String()+stderr.String(), "private runtime details") {
				t.Fatalf("rc=%d calls=%d out=%s err=%s", rc, calls, out.String(), stderr.String())
			}
			if tc.name == "preview" {
				var m reclaimManifest
				if err := json.Unmarshal(out.Bytes(), &m); err != nil || !m.DryRun || m.Bytes != 200 || len(m.Entries) != 1 || m.Entries[0].UID != uidOld || *scans != 1 {
					t.Fatalf("manifest: %s", out.String())
				}
			}
		})
	}
}

func TestFilesReclaimPinsInstalledCA(t *testing.T) {
	path := executor.KubeconfigPath(executor.DefaultWorkDir)
	anchor := fixtureCA(t)
	cfgs := map[string]sudoKubeconfigFile{
		path:                       regular(299, 0600, kubeconfigWithUser("{token: inline-token}")),
		install.AgentClusterCAPath: regular(0, 0644, string(anchor)),
	}
	root := fakeRootSources("alice", cfgs, nil)
	cfg, err := filesServerConfig(root)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(cfg.CAData, anchor) {
		t.Fatal("client did not pin the root CA")
	}
	delete(cfgs, install.AgentClusterCAPath)
	if _, err := filesServerConfig(root); err == nil {
		t.Fatal("accepted missing CA")
	}
}
