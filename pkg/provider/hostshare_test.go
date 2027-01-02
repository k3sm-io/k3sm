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

package provider

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/tools/record"

	"k3sm.io/runtimed/pkg/hostshare"
)

func hostSharePod(path, mountPath string, readOnly bool) *corev1.Pod {
	return &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Namespace: "default", Name: "hs", UID: types.UID("uid-hs")},
		Spec: corev1.PodSpec{
			Volumes: []corev1.Volume{{Name: "code", VolumeSource: corev1.VolumeSource{HostPath: &corev1.HostPathVolumeSource{Path: path}}}},
			Containers: []corev1.Container{{
				Name: "c0", Image: "native", Command: []string{"/bin/sh"},
				VolumeMounts: []corev1.VolumeMount{{Name: "code", MountPath: mountPath, ReadOnly: readOnly}},
			}},
		},
	}
}

// TestCreatePodHostShare pins the provider's half of the host-share decision:
// a native pod's hostPath volume reaches the runtime, with a Normal
// HostShareGranted Event naming the path, only when the node's allowlist
// admits it at its own path; otherwise the pod is refused before the RPC with
// one FailedHostShare Event.
func TestCreatePodHostShare(t *testing.T) {
	t.Parallel()
	// /private/tmp, not t.TempDir: TMPDIR on a Mac resolves under /private/var,
	// a tree no share may name.
	base, err := os.MkdirTemp("/private/tmp", "k3sm-hs-")
	if err != nil {
		t.Skip(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(base) })
	share, other := filepath.Join(base, "share"), filepath.Join(base, "other")
	for _, d := range []string{share + "/sub", other} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	entries := []hostshare.Entry{{Mode: hostshare.ModeReadWrite, Path: share}}
	load := func(string) (hostshare.Effective, error) { return hostshare.Effective{Entries: entries}, nil }

	newRT := func(rec *record.FakeRecorder) (*fakeRuntimeServer, *runtimedRuntime) {
		f := newFakeRuntimeServer()
		r := newRuntimedWith(f, RuntimedConfig{
			NodeName: "n", NodeIP: "192.168.1.10", Root: t.TempDir(), PodLogsDir: t.TempDir(), Recorder: rec,
			HostSharesFile: "/node/host-shares",
		}, nil, nil)
		r.loadHostShares = load
		return f, r
	}

	t.Run("granted", func(t *testing.T) {
		t.Parallel()
		rec := record.NewFakeRecorder(16)
		f, r := newRT(rec)
		pod := hostSharePod(share+"/sub", share+"/sub", false)
		if err := r.CreatePod(context.Background(), pod); err != nil {
			t.Fatalf("CreatePod = %v, want the admitted share to reach the runtime", err)
		}
		f.mu.Lock()
		box := f.created[string(pod.UID)]
		f.mu.Unlock()
		if v := boxVolume(box, "code"); v == nil || v.GetHostPath().GetPath() != share+"/sub" {
			t.Fatalf("runtime got volume %v, want hostPath %s", v, share+"/sub")
		}
		events := strings.Join(pendingEvents(rec.Events), "|")
		if !strings.Contains(events, reasonHostShareGranted) || !strings.Contains(events, share+"/sub") {
			t.Errorf("events %q lack a HostShareGranted naming the path", events)
		}
	})
	for _, tc := range []struct {
		name string
		pod  *corev1.Pod
	}{
		{"not_listed", hostSharePod(other, other, false)},
		{"other_mount_path", hostSharePod(share, "/workspace", false)},
	} {
		t.Run("refused/"+tc.name, func(t *testing.T) {
			t.Parallel()
			rec := record.NewFakeRecorder(16)
			f, r := newRT(rec)
			err := r.CreatePod(context.Background(), tc.pod)
			if !errors.Is(err, hostshare.ErrNotShared) || !errors.Is(err, ErrVolumeSourceUnsupported) {
				t.Fatalf("CreatePod = %v, want ErrNotShared and ErrVolumeSourceUnsupported", err)
			}
			f.mu.Lock()
			creates := f.createCalls
			f.mu.Unlock()
			if creates != 0 {
				t.Errorf("CreatePod RPC calls = %d, want 0", creates)
			}
			assertOneRefusalEvent(t, pendingEvents(rec.Events), reasonFailedHostShare, "code")
		})
	}
}

// TestCreatePodHostShareNamespace pins the provider's half of a namespaced
// share: a line naming namespaces reaches the runtime only from a pod in one
// of them; a pod in any other namespace is refused before the RPC with one
// FailedHostShare Event that names its own namespace and no other; and a line
// naming none still admits every namespace.
func TestCreatePodHostShareNamespace(t *testing.T) {
	t.Parallel()
	base, err := os.MkdirTemp("/private/tmp", "k3sm-hsns-")
	if err != nil {
		t.Skip(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(base) })
	scoped, open := filepath.Join(base, "scoped"), filepath.Join(base, "open")
	for _, d := range []string{scoped, open} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	entries := []hostshare.Entry{
		{Mode: hostshare.ModeReadWrite, Path: scoped, Namespaces: []string{"acme-system", "acme-p-*"}},
		{Mode: hostshare.ModeReadWrite, Path: open},
	}
	run := func(t *testing.T, ns, path string) (int, []string, error) {
		t.Helper()
		rec := record.NewFakeRecorder(16)
		f := newFakeRuntimeServer()
		r := newRuntimedWith(f, RuntimedConfig{
			NodeName: "n", NodeIP: "192.168.1.10", Root: t.TempDir(), PodLogsDir: t.TempDir(), Recorder: rec,
			HostSharesFile: "/node/host-shares",
		}, nil, nil)
		r.loadHostShares = func(string) (hostshare.Effective, error) { return hostshare.Effective{Entries: entries}, nil }
		pod := hostSharePod(path, path, false)
		pod.Namespace = ns
		err := r.CreatePod(context.Background(), pod)
		f.mu.Lock()
		defer f.mu.Unlock()
		return f.createCalls, pendingEvents(rec.Events), err
	}
	for _, tc := range []struct{ ns, path string }{
		{"acme-system", scoped},
		{"acme-p-app", scoped},
		{"default", open},
		{"acme-p-app", open},
	} {
		t.Run("granted/"+tc.ns+"/"+filepath.Base(tc.path), func(t *testing.T) {
			t.Parallel()
			creates, events, err := run(t, tc.ns, tc.path)
			if err != nil || creates != 1 {
				t.Fatalf("CreatePod = %v (RPC calls %d), want the share admitted", err, creates)
			}
			if !strings.Contains(strings.Join(events, "|"), reasonHostShareGranted) {
				t.Errorf("events %q lack HostShareGranted", events)
			}
		})
	}
	for _, ns := range []string{"default", "acme-q-app", "acme-systemx"} {
		t.Run("refused/"+ns, func(t *testing.T) {
			t.Parallel()
			creates, events, err := run(t, ns, scoped)
			if !errors.Is(err, hostshare.ErrNotShared) || !errors.Is(err, ErrVolumeSourceUnsupported) {
				t.Fatalf("CreatePod = %v, want ErrNotShared and ErrVolumeSourceUnsupported", err)
			}
			if creates != 0 {
				t.Errorf("CreatePod RPC calls = %d, want 0", creates)
			}
			assertOneRefusalEvent(t, events, reasonFailedHostShare, "code")
			ev := strings.Join(events, "|")
			if !strings.Contains(ev, fmt.Sprintf("namespace %q", ns)) {
				t.Errorf("event %q does not name the pod's namespace %q", ev, ns)
			}
			if strings.Contains(ev, "acme-p-*") || strings.Contains(ev, `"acme-system"`) {
				t.Errorf("event %q reveals the namespaces the share admits", ev)
			}
		})
	}
}

// TestCreatePodHostShareNamespaceSamePath pins one path on two lines: rw for
// acme-system and ro for every acme-* namespace. A project pod mounts it
// read-only and is refused read-write; acme-system mounts it read-write; a
// default pod is refused.
func TestCreatePodHostShareNamespaceSamePath(t *testing.T) {
	t.Parallel()
	code, err := os.MkdirTemp("/private/tmp", "k3sm-hsnsp-")
	if err != nil {
		t.Skip(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(code) })
	entries := []hostshare.Entry{
		{Mode: hostshare.ModeReadWrite, Path: code, Namespaces: []string{"acme-system"}},
		{Mode: hostshare.ModeReadOnly, Path: code, Namespaces: []string{"acme-*"}},
	}
	for _, tc := range []struct {
		name, ns string
		ro, ok   bool
	}{
		{"project_ro", "acme-foo", true, true},
		{"project_rw_refused", "acme-foo", false, false},
		{"system_rw", "acme-system", false, true},
		{"default_refused", "default", true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			rec := record.NewFakeRecorder(16)
			f := newFakeRuntimeServer()
			r := newRuntimedWith(f, RuntimedConfig{
				NodeName: "n", NodeIP: "192.168.1.10", Root: t.TempDir(), PodLogsDir: t.TempDir(), Recorder: rec,
				HostSharesFile: "/node/host-shares",
			}, nil, nil)
			r.loadHostShares = func(string) (hostshare.Effective, error) { return hostshare.Effective{Entries: entries}, nil }
			pod := hostSharePod(code, code, tc.ro)
			pod.Namespace = tc.ns
			err := r.CreatePod(context.Background(), pod)
			events := pendingEvents(rec.Events)
			if tc.ok {
				if err != nil {
					t.Fatalf("CreatePod = %v, want admitted", err)
				}
				if !strings.Contains(strings.Join(events, "|"), reasonHostShareGranted) {
					t.Errorf("events %q lack HostShareGranted", events)
				}
				return
			}
			if !errors.Is(err, hostshare.ErrNotShared) {
				t.Fatalf("CreatePod = %v, want ErrNotShared", err)
			}
			assertOneRefusalEvent(t, events, reasonFailedHostShare, "code")
		})
	}
}
