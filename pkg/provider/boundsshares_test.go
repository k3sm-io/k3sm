//go:build k3sm_flag_namespace_bounds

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
	"cmp"
	"context"
	"errors"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/client-go/tools/record"

	runtimev1 "k3sm.io/apis/runtime/v1"
	"k3sm.io/k3sm/pkg/runtimeclass"
	"k3sm.io/runtimed/pkg/hostshare"
	runtimed "k3sm.io/runtimed/pkg/runtime"
)

// TestBoundedPodMountsOnlyNamedShare pins what a pod with the bounds stamp may mount: a
// directory on a line of the root-owned file that names its namespace exactly, with that
// line's mode. Anything else refuses it before the RPC, with one text in the Event and in
// the error, so the pod's owner cannot tell whether a share covers the path. The same pod
// without the stamp is admitted by each share that is refused only for the stamp.
func TestBoundedPodMountsOnlyNamedShare(t *testing.T) {
	const ns = "team-a"
	// /private/tmp, not t.TempDir: TMPDIR on a Mac resolves under /private/var,
	// a tree no share may name.
	base, err := os.MkdirTemp("/private/tmp", "k3sm-bs-")
	if os.IsPermission(err) {
		// A build pod may not write there, and no tree it may write can be shared.
		// Every other failure of the fixtures is fatal, so a skip has this one cause.
		t.Skipf("no directory a share may name can be made here: %v", err)
	}
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(base) })
	dir, other, socket := filepath.Join(base, "code"), filepath.Join(base, "other"), filepath.Join(base, "s.sock")
	child, link := filepath.Join(dir, "child"), filepath.Join(dir, "link")
	for _, d := range []string{child, other} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Symlink(other, link); err != nil {
		t.Fatal(err)
	}
	l, err := net.Listen("unix", socket)
	if err != nil {
		t.Fatalf("listen on a socket to share: %v", err)
	}
	t.Cleanup(func() { _ = l.Close() })

	share := func(mode hostshare.Mode, path string, namespaces ...string) hostshare.Entry {
		return hostshare.Entry{Mode: mode, Path: path, Namespaces: namespaces}
	}
	const ro, rw = hostshare.ModeReadOnly, hostshare.ModeReadWrite
	type entries = []hostshare.Entry
	// effective is what the loader returns for the lines of the root-owned file and those
	// of a delegated user's file.
	effective := func(root, delegated entries) hostshare.Effective {
		eff := hostshare.Effective{Owners: map[string]uint32{}}
		eff.Entries = append(eff.Entries, root...)
		for _, e := range delegated {
			eff.Entries = append(eff.Entries, e)
			eff.Owners[e.String()] = 501
		}
		return eff
	}
	config := func(t *testing.T, rec record.EventRecorder) RuntimedConfig {
		t.Helper()
		return RuntimedConfig{
			NodeName: "n", NodeIP: "192.168.1.10", Root: t.TempDir(), PodLogsDir: t.TempDir(), Recorder: rec,
			HostSharesFile: "/node/host-shares",
			// Without one the node refuses every stamped pod.
			BoundedLocalPorts: []int{10250},
		}
	}
	// outcome is what came of a CreatePod: how many pods the runtime was sent, the last
	// one's box, the Events, the error and the node's log.
	type outcome struct {
		creates int
		box     *runtimev1.PodBox
		events  []string
		err     error
		logs    *lockedLog
	}
	// create creates pod with the given stamp; an empty one leaves it off. The runtime
	// answers with refusals first.
	create := func(t *testing.T, load func(string) (hostshare.Effective, error), pod *corev1.Pod, stamp string, refusals ...*runtimev1.CreatePodResponse) outcome {
		t.Helper()
		rec := record.NewFakeRecorder(16)
		f := newFakeRuntimeServer()
		for _, refusal := range refusals {
			f.pushCreate(refusal)
		}
		logs := &lockedLog{}
		r := newRuntimedWith(f, config(t, rec), nil, slog.New(slog.NewTextHandler(logs, nil)))
		r.loadHostShares = load
		pod = pod.DeepCopy()
		pod.Namespace = ns
		if stamp != "" {
			pod.Annotations = map[string]string{boundsStampAnnotation: stamp}
		}
		err := r.CreatePod(context.Background(), pod)
		f.mu.Lock()
		defer f.mu.Unlock()
		return outcome{f.createCalls, f.created[string(pod.UID)], pendingEvents(rec.Events), err, logs}
	}
	assertGranted := func(t *testing.T, got outcome) {
		t.Helper()
		if got.err != nil || got.creates != 1 {
			t.Fatalf("CreatePod = %v (RPC calls %d), want the share admitted with 1 call", got.err, got.creates)
		}
		granted := 0
		for _, ev := range got.events {
			if strings.HasPrefix(ev, corev1.EventTypeNormal+" "+reasonHostShareGranted+" ") {
				granted++
			}
		}
		if granted != 1 {
			t.Errorf("%d HostShareGranted events in %q, want 1", granted, got.events)
		}
	}

	const why = "the node admin must share the directory with this pod's namespace by its exact name, " +
		"and the pod must mount it at that same path, with no symlink in it, with no subPath, " +
		"and with readOnly: true if it is shared read-only; the node's k3sm log has the details"
	// assertRefused holds a refusal to the one text, for the pod's volume.
	assertRefused := func(t *testing.T, got outcome, volume string) {
		t.Helper()
		if !errors.Is(got.err, hostshare.ErrNotShared) || !errors.Is(got.err, ErrVolumeSourceUnsupported) {
			t.Fatalf("CreatePod = %v, want ErrNotShared and ErrVolumeSourceUnsupported", got.err)
		}
		if got.creates != 0 {
			t.Errorf("CreatePod RPC calls = %d, want 0", got.creates)
		}
		assertOneRefusalEvent(t, got.events, reasonFailedHostShare, volume)
		wantEvent := corev1.EventTypeWarning + " FailedHostShare Error: hostPath volume \"" + volume + "\" is not shared with this pod: " + why + "."
		wantError := "translate pod " + ns + "/hs: volume \"" + volume + "\" (hostPath): volume source is not supported on this node: " + why
		for _, ev := range got.events {
			if strings.Contains(ev, reasonFailedHostShare) && ev != wantEvent {
				t.Errorf("event = %q,\n    want %q", ev, wantEvent)
			}
		}
		if errText(got.err) != wantError {
			t.Errorf("error = %q,\n    want %q", errText(got.err), wantError)
		}
		for _, text := range append(got.events, errText(got.err)) {
			if strings.Contains(text, "delegated") {
				t.Errorf("%q sends the pod's owner to a delegated user", text)
			}
		}
	}

	// mount adds a volume at its own host path to the pod's container.
	mount := func(volume, path string) func(*corev1.Pod) {
		return func(p *corev1.Pod) {
			p.Spec.Volumes = append(p.Spec.Volumes, corev1.Volume{Name: volume, VolumeSource: corev1.VolumeSource{
				HostPath: &corev1.HostPathVolumeSource{Path: path},
			}})
			p.Spec.Containers[0].VolumeMounts = append(p.Spec.Containers[0].VolumeMounts, corev1.VolumeMount{Name: volume, MountPath: path})
		}
	}
	const readOnly, readWrite = true, false

	for _, tc := range []struct {
		name string
		// root are the lines of the root-owned file, delegated those of a user's file.
		root, delegated entries
		path            string
		readOnly        bool
		edit            func(*corev1.Pod)
		stamp           string // "v1" when empty
		admitted        bool
		// control: the same pod without the stamp is admitted.
		control bool
		refused string   // the volume the refusal names, "code" when empty
		logged  []string // what the node's log line of the refusal holds
	}{
		{name: "named ro share mounted read-only", root: entries{share(ro, dir, ns)}, path: dir, readOnly: readOnly, admitted: true, control: true},
		{name: "named ro share mounted read-write", root: entries{share(ro, dir, ns)}, path: dir, readOnly: readWrite},
		{name: "named rw share mounted read-write", root: entries{share(rw, dir, ns)}, path: dir, readOnly: readWrite, admitted: true, control: true},
		{name: "no share", path: dir, logged: []string{"no host share entry", `detail="no entry covers `}},
		{name: "node-wide share", root: entries{share(rw, dir)}, path: dir, control: true},
		{name: "share for another namespace", root: entries{share(rw, dir, "team-b")}, path: dir},
		{name: "share for a pattern only", root: entries{share(rw, dir, "team-*")}, path: dir, control: true},
		{name: "delegated share that names the namespace", delegated: entries{share(rw, dir, ns)}, path: dir, control: true},
		{name: "named socket share", root: entries{share(hostshare.ModeSocket, socket, ns)}, path: socket, control: true},
		{name: "unknown stamp on a node-wide share", root: entries{share(rw, dir)}, path: dir, stamp: "v2", control: true},

		// A narrower line that the pod may not use still narrows its share, and never
		// widens it.
		{name: "node-wide ro child of a named rw share mounted read-write", root: entries{share(rw, dir, ns), share(ro, child)}, path: child, logged: []string{"the host share is read-only"}},
		{name: "node-wide rw child of a named ro share mounted read-write", root: entries{share(ro, dir, ns), share(rw, child)}, path: child, control: true},
		{name: "node-wide rw child of a named ro share mounted read-only", root: entries{share(ro, dir, ns), share(rw, child)}, path: child, readOnly: readOnly, admitted: true, control: true},
		{name: "delegated rw line beside a named ro share mounted read-write", root: entries{share(ro, dir, ns)}, delegated: entries{share(rw, dir, ns)}, path: dir, control: true},

		{name: "symlink in a named share to a directory outside it", root: entries{share(rw, dir, ns)}, path: link},
		{name: "subPath of a named share", root: entries{share(rw, dir, ns)}, path: dir, edit: func(p *corev1.Pod) {
			p.Spec.Containers[0].VolumeMounts[0].SubPath = "child"
		}},
		{name: "a second volume that is not named", root: entries{share(rw, dir, ns), share(rw, other)}, path: dir, edit: mount("extra", other), refused: "extra"},
		{name: "a volume that is not named, mounted by an init container alone", root: entries{share(rw, dir)}, path: dir, control: true, edit: func(p *corev1.Pod) {
			first := p.Spec.Containers[0].DeepCopy()
			first.Name = "i0"
			p.Spec.InitContainers = []corev1.Container{*first}
			p.Spec.Containers[0].VolumeMounts = nil
		}},
	} {
		eff := effective(tc.root, tc.delegated)
		load := func(string) (hostshare.Effective, error) { return eff, nil }
		pod := hostSharePod(tc.path, tc.path, tc.readOnly)
		if tc.edit != nil {
			tc.edit(pod)
		}
		t.Run(tc.name, func(t *testing.T) {
			got := create(t, load, pod, cmp.Or(tc.stamp, "v1"))
			if !tc.admitted {
				assertRefused(t, got, cmp.Or(tc.refused, "code"))
				line := got.logs.line("hostPath volume of a stamped pod refused")
				if line == "" {
					t.Error("the node did not log the refusal")
				}
				for _, want := range tc.logged {
					if !strings.Contains(line, want) {
						t.Errorf("the node logged the refusal as %q, want it to hold %q", line, want)
					}
				}
				return
			}
			assertGranted(t, got)
			// The runtime checks the path again, and must not take a socket there.
			if hp := boxVolume(got.box, "code").GetHostPath(); hp.GetPath() != tc.path || hp.GetType() != "Directory" {
				t.Errorf("the runtime got the hostPath %v, want %s as a Directory", hp, tc.path)
			}
			for _, c := range got.box.GetContainers() {
				for _, m := range c.GetVolumeMounts() {
					if m.GetName() == "code" && m.GetReadOnly() != tc.readOnly {
						t.Errorf("the runtime got the mount readOnly = %t, want %t", m.GetReadOnly(), tc.readOnly)
					}
				}
			}
		})
		if tc.control {
			t.Run(tc.name+"/without the stamp", func(t *testing.T) {
				got := create(t, load, pod, "")
				assertGranted(t, got)
				if typ := boxVolume(got.box, "code").GetHostPath().GetType(); typ != "" {
					t.Errorf("the runtime got the hostPath type %q, want it as the pod has it, empty", typ)
				}
			})
		}
	}

	// A socket line would be refused later too, since the box then asks for a directory, so
	// the list itself is held here.
	t.Run("only the named directory lines are kept", func(t *testing.T) {
		both := share(rw, child, "team-b", ns)
		eff := effective(
			entries{share(ro, dir, ns), share(rw, dir), share(rw, dir, "team-*"), share(rw, dir, "team-b"), share(hostshare.ModeSocket, socket, ns), both},
			entries{share(rw, other, ns)})
		pod := hostSharePod(dir, dir, true)
		pod.Namespace = ns
		pod.Annotations = map[string]string{boundsStampAnnotation: "v1"}
		got, bounded := boundedShares(pod, eff)
		if want := (entries{share(ro, dir, ns), both}); !bounded || !reflect.DeepEqual(got, want) {
			t.Errorf("boundedShares = %v, %t, want %v and true", got, bounded, want)
		}
	})

	t.Run("an unreadable share file names neither itself nor a delegated user", func(t *testing.T) {
		got := create(t, func(string) (hostshare.Effective, error) {
			return hostshare.Effective{}, errors.New("open /node/host-shares: refused")
		}, hostSharePod(dir, dir, false), "v1")
		if got.err == nil || got.creates != 0 {
			t.Fatalf("CreatePod = %v (RPC calls %d), want a refusal with none", got.err, got.creates)
		}
		assertOneRefusalEvent(t, got.events, reasonFailedHostShare, "code")
		wantEvent := corev1.EventTypeWarning + " FailedHostShare Error: hostPath volume \"code\" is not shared with this pod: " +
			"the node's host-share list could not be read, so it shares nothing (see the node log)."
		if !slices.Contains(got.events, wantEvent) {
			t.Errorf("events = %q,\n    want %q", got.events, wantEvent)
		}
		wantError := "translate pod " + ns + "/hs: the node could not prepare the pod's configuration; the node's k3sm log has the details"
		if errText(got.err) != wantError {
			t.Errorf("error = %q,\n    want %q", errText(got.err), wantError)
		}
	})

	// The share file can change between the provider's read and the runtime's.
	t.Run("a share the runtime refuses after the provider admitted it", func(t *testing.T) {
		load := func(string) (hostshare.Effective, error) { return effective(entries{share(rw, dir, ns)}, nil), nil }
		const cause = "the host share is read-only; mount it with readOnly: true"
		message := hostshare.ErrNotShared.Error() + ": volume \"code\": " + cause
		refusal := func() *runtimev1.CreatePodResponse {
			return createRefusal(runtimev1.FailureReason_FAILURE_REASON_UNSUPPORTED, message)
		}

		got := create(t, load, hostSharePod(dir, dir, false), "v1", refusal())
		if got.creates != 1 || !errors.Is(got.err, hostshare.ErrNotShared) {
			t.Fatalf("CreatePod = %v (RPC calls %d), want ErrNotShared after 1 call", got.err, got.creates)
		}
		wantError := "runtimed create pod " + ns + "/hs: the node could not create the pod; the node's k3sm log has the details"
		if errText(got.err) != wantError {
			t.Errorf("error = %q,\n    want %q", errText(got.err), wantError)
		}
		if all := strings.Join(got.events, "|"); strings.Contains(all, cause) {
			t.Errorf("events %q give the runtime's reason", all)
		}
		if got.logs.line(cause) == "" {
			t.Errorf("the node's log does not have the runtime's reason %q", cause)
		}

		got = create(t, load, hostSharePod(dir, dir, false), "", refusal())
		if got.creates != 1 || !strings.Contains(errText(got.err), message) {
			t.Errorf("without the stamp, CreatePod = %v (RPC calls %d), want the runtime's own text after 1 call", got.err, got.creates)
		}
	})

	// A parked pod's create is retried with no caller to return an error to: the refusal
	// becomes its status, and the retry's worker puts the returned message in an Event.
	t.Run("a share the runtime refuses when a parked pod is retried", func(t *testing.T) {
		const cause = "the host share is read-only; mount it with readOnly: true"
		message := "invalid pod box: pod uid-hs: " + hostshare.ErrNotShared.Error() + ": volume \"code\": " + cause
		for _, tc := range []struct{ name, stamp, want string }{
			{"with the stamp", "v1", "the node could not create the pod; the node's k3sm log has the details"},
			{"without the stamp", "", message},
		} {
			t.Run(tc.name, func(t *testing.T) {
				ctx := context.Background()
				f := newFakeRuntimeServer()
				f.pushCreateErr(runtimed.ErrPodGroupStillAlive)
				f.pushCreate(createRefusal(runtimev1.FailureReason_FAILURE_REASON_INVALID_POD_BOX, message))
				logs := &lockedLog{}
				r := newRuntimedWith(f, config(t, record.NewFakeRecorder(16)), nil, slog.New(slog.NewTextHandler(logs, nil)))
				r.loadHostShares = func(string) (hostshare.Effective, error) { return effective(entries{share(rw, dir, ns)}, nil), nil }
				pod := hostSharePod(dir, dir, false)
				pod.Namespace = ns
				pod.Spec.Containers[0].Image = pullImage
				if tc.stamp != "" {
					pod.Annotations = map[string]string{boundsStampAnnotation: tc.stamp}
				}
				if err := r.CreatePod(ctx, pod); err != nil {
					t.Fatalf("CreatePod = %v, want the pod parked", err)
				}
				tr := r.trackByID(string(pod.UID))
				if tr == nil || tr.parkedFailure() == nil {
					t.Fatal("the pod did not park")
				}

				_, got, err := r.retryParkedCreate(ctx, pod, tr)
				if err != nil || got != tc.want {
					t.Errorf("retry = %q, %v, want %q and no error", got, err, tc.want)
				}
				for _, cs := range r.synthesizedStatus(pod, tr).GetContainerStatuses() {
					if text := cs.GetState().GetWaiting().GetMessage(); text != tc.want {
						t.Errorf("container %s waits with %q, want %q", cs.GetName(), text, tc.want)
					}
				}
				if tc.stamp != "" && logs.line(cause) == "" {
					t.Errorf("the node's log does not have the runtime's reason %q", cause)
				}
			})
		}
	})

	// No share reaches a vm guest: the volume is refused as a source, before the shares.
	t.Run("a pod of the vm class", func(t *testing.T) {
		rec := record.NewFakeRecorder(16)
		f := &platformFake{fakeRuntimeServer: newFakeRuntimeServer(), info: capabilityInfo(NodeCapabilities{VMBackend: true})}
		r := newRuntimedWith(f, config(t, rec), nil, nil)
		r.loadHostShares = func(string) (hostshare.Effective, error) { return effective(entries{share(rw, dir, ns)}, nil), nil }
		pod := hostSharePod(dir, dir, false)
		pod.Namespace = ns
		pod.Annotations = map[string]string{boundsStampAnnotation: "v1"}
		class := runtimeclass.Name
		pod.Spec.RuntimeClassName = &class
		err := r.CreatePod(context.Background(), pod)
		if !errors.Is(err, ErrVolumeSourceUnsupported) || errors.Is(err, hostshare.ErrNotShared) {
			t.Fatalf("CreatePod = %v, want ErrVolumeSourceUnsupported and not ErrNotShared", err)
		}
		if _, creates := f.counts(); creates != 0 {
			t.Errorf("CreatePod RPC calls = %d, want 0", creates)
		}
		events := pendingEvents(rec.Events)
		assertOneRefusalEvent(t, events, reasonFailedVolumeSource, "code")
		if all := strings.Join(events, "|"); strings.Contains(all, reasonFailedHostShare) {
			t.Errorf("events %q hold a FailedHostShare", all)
		}
	})
}
