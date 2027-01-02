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
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	k8sruntime "k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/kubernetes/fake"
	k8stesting "k8s.io/client-go/testing"
	"k8s.io/client-go/tools/record"

	netv1 "k3sm.io/apis/net/v1"
	netv1alpha1 "k3sm.io/apis/net/v1alpha1"
	runtimev1 "k3sm.io/apis/runtime/v1"
	"k3sm.io/k3sm/pkg/provider/podlogs"
	"k3sm.io/k3sm/pkg/runtimeclass"
	"k3sm.io/runtimed/pkg/hostshare"
	"k3sm.io/runtimed/pkg/mount"
)

// What a published text must never carry: a path of the node, and a uid on it.
const (
	leakPath = "/var/lib/k3sm/private/state"
	leakUID  = "47011"
)

// errLeak is a node error that names both.
var errLeak = fmt.Errorf("open %s: owned by uid %s: permission denied", leakPath, leakUID)

// leakNetwork is a pod network whose Setup fails with err.
type leakNetwork struct {
	PodNetwork
	err error
}

func (n leakNetwork) Setup(context.Context, string) (string, error) { return "", n.err }
func (n leakNetwork) Teardown(string) error                         { return nil }

// leakResolver is a volume resolver whose ConfigMap read fails with err.
type leakResolver struct {
	mount.Resolver
	err error
}

func (r leakResolver) ConfigMap(context.Context, string, string) (mount.SourceData, error) {
	return mount.SourceData{}, r.err
}

// leakUpdateRuntime is the fake runtime with an UpdatePod that fails with errLeak.
type leakUpdateRuntime struct{ *fakeRuntimeServer }

func (leakUpdateRuntime) UpdatePod(context.Context, *runtimev1.UpdatePodRequest) (*runtimev1.UpdatePodResponse, error) {
	return nil, errLeak
}

// failReads makes cs answer verb on resource with errLeak.
func failReads(cs *fake.Clientset, verb, resource string) {
	cs.PrependReactor(verb, resource, func(k8stesting.Action) (bool, k8sruntime.Object, error) {
		return true, nil, errLeak
	})
}

// published is what a failed call publishes: its error's text, which Virtual Kubelet
// copies into the pod's status and an Event, and the Events the provider recorded.
func published(t *testing.T, err error, events <-chan string) []string {
	t.Helper()
	if err == nil {
		t.Fatal("the call succeeded, want the node's error")
	}
	return append(recordedEvents(events), err.Error())
}

// TestPublishedEventsCarryNoHostPath: a pod's owner reads every Event, pod status message
// and container state message, so an error of the node that names a path and a uid is
// published as a plain sentence, and the node's log has the error. Fails when any of
// these sites publishes the error's own text, or publishes the sentence and logs nothing.
func TestPublishedEventsCarryNoHostPath(t *testing.T) {
	ctx := context.Background()

	// claim creates a pod whose claim does not resolve, on an apiserver arrange set up.
	claim := func(arrange func(*testing.T, *runtimedRuntime, *fake.Clientset)) func(*testing.T, *slog.Logger) []string {
		return func(t *testing.T, log *slog.Logger) []string {
			cs := fake.NewClientset(boundClaim())
			r, _, _, rec := newClaimProvider(t, cs)
			r.log = log
			arrange(t, r, cs)
			if err := r.CreatePod(ctx, claimPod(corev1.RestartPolicyNever)); err != nil {
				t.Fatalf("CreatePod = %v, want the pod held", err)
			}
			return recordedEvents(rec.Events)
		}
	}
	addPV := func(mutate func(*corev1.PersistentVolume)) func(*testing.T, *runtimedRuntime, *fake.Clientset) {
		return func(t *testing.T, r *runtimedRuntime, cs *fake.Clientset) {
			pv := localPV(t, r)
			mutate(pv)
			if _, err := cs.CoreV1().PersistentVolumes().Create(ctx, pv, metav1.CreateOptions{}); err != nil {
				t.Fatal(err)
			}
		}
	}
	// create runs a create that fails on a provider arrange set up.
	create := func(pod *corev1.Pod, arrange func(*runtimedRuntime, *fakeRuntimeServer)) func(*testing.T, *slog.Logger) []string {
		return func(t *testing.T, log *slog.Logger) []string {
			r, f, _, rec := newPullProvider(t)
			r.log = log
			arrange(r, f)
			return published(t, r.CreatePod(ctx, pod.DeepCopy()), rec.Events)
		}
	}
	// after runs call on a pod already created, once arrange has set the failure up.
	after := func(arrange func(*runtimedRuntime, *fakeRuntimeServer), call func(*runtimedRuntime, *corev1.Pod) error) func(*testing.T, *slog.Logger) []string {
		return func(t *testing.T, log *slog.Logger) []string {
			r, f, _, rec := newPullProvider(t)
			r.log = log
			pod := pullPod("published")
			if err := r.CreatePod(ctx, pod.DeepCopy()); err != nil {
				t.Fatalf("CreatePod: %v", err)
			}
			arrange(r, f)
			return published(t, call(r, pod.DeepCopy()), rec.Events)
		}
	}
	update := func(r *runtimedRuntime, pod *corev1.Pod) error { return r.UpdatePod(ctx, pod) }
	remove := func(r *runtimedRuntime, pod *corev1.Pod) error { return r.DeletePod(ctx, pod) }

	envPod := pullPod("env")
	envPod.Spec.Containers[0].EnvFrom = []corev1.EnvFromSource{{
		ConfigMapRef: &corev1.ConfigMapEnvSource{LocalObjectReference: corev1.LocalObjectReference{Name: "settings"}},
	}}
	noLinks := func(r *runtimedRuntime, _ *fakeRuntimeServer) {
		cs := fake.NewClientset()
		failReads(cs, "list", "services")
		r.client = cs
	}
	noAddress := func(r *runtimedRuntime, _ *fakeRuntimeServer) { r.network = leakNetwork{err: errLeak} }

	// refresh is one projected-volume refresh with outcome.
	refresh := func(outcome mount.RefreshOutcome) func(*testing.T, *slog.Logger) []string {
		return func(t *testing.T, log *slog.Logger) []string {
			x := newRefreshFixture(t, nil)
			x.r.log = log
			x.track(runtimedPod("default", "web"))
			x.f.set("uid-web", withVolumes(mount.VolumeRefresh{Name: "cfg", Outcome: outcome, Err: errLeak}), errors.New("refresh failed"))
			x.tick()
			return x.events()
		}
	}
	// restart is a container re-exec the runtime answers with errLeak, through
	// RestartContainer or, for a container that died while the node was down, through
	// StartContainer.
	restart := func(diedWhileDown bool) func(*testing.T, *slog.Logger) []string {
		return func(t *testing.T, log *slog.Logger) []string {
			pod := crashPod("restarted", corev1.RestartPolicyAlways)
			r, f, clk, tr, rec := newCrashFake(t, pod)
			r.log = log
			f.setRestartErr(errLeak)
			if diedWhileDown {
				f.pushStart(startOutcome{err: errLeak})
				tr.restartMu.Lock()
				tr.diedWhileDown = map[string]bool{"c0": true}
				tr.restartMu.Unlock()
			}
			crash := &runtimev1.PodStatus{
				PodId:             string(pod.UID),
				Phase:             runtimev1.PodPhase_POD_PHASE_FAILED,
				ContainerStatuses: []*runtimev1.ContainerStatus{rtTerminated("c0", 1, 0, time.Unix(6000, 0))},
			}
			r.buildStatus(pod.DeepCopy(), tr, crash, nil)
			waitRestart(t, "the back-off timer", clk.HasWaiters)
			clk.Step(11 * time.Second)
			var out []string
			waitRestart(t, "the Failed Event", func() bool {
				out = append(out, recordedEvents(rec.Events)...)
				return containsEvent(out, "Error: restart container c0: ")
			})
			// The next back-off is armed once the cause is on the waiting message.
			waitRestart(t, "the next back-off timer", clk.HasWaiters)
			st := r.buildStatus(pod.DeepCopy(), tr, crash, nil)
			w := st.ContainerStatuses[0].State.Waiting
			if w == nil {
				t.Fatalf("container state = %+v, want it Waiting", st.ContainerStatuses[0].State)
			}
			return append(out, w.Message)
		}
	}
	// attach is an interconnect attach the root helper refuses with errLeak.
	attach := func(fallback netv1alpha1.InterconnectFallback) func(*testing.T, *slog.Logger) []string {
		return func(t *testing.T, log *slog.Logger) []string {
			h := newICHarness(t, desiredValue(t, fallback, nil), true, &fakeAliases{ensureErr: errLeak})
			h.r.log, h.r.interconnect.log = log, log
			pod := icPod("default", "attached")
			err := h.r.CreatePod(ctx, pod)
			if fallback == netv1alpha1.InterconnectFallbackNone {
				return published(t, err, h.rec.Events)
			}
			if err != nil {
				t.Fatalf("CreatePod = %v, want the pod started on the network", err)
			}
			c := h.condition(t, pod)
			if c == nil {
				t.Fatal("the pod has no attach condition")
			}
			return append(recordedEvents(h.rec.Events), c.Message)
		}
	}
	// xcode creates a pod that asks for the toolchain of a node whose developer
	// directory is dir and whose tool copies problem describes.
	xcode := func(dir string, problem func() xcodeCopyProblem) func(*testing.T, *slog.Logger) []string {
		return func(t *testing.T, log *slog.Logger) []string {
			withDeveloperDir(t, dir) // restores xcodebuildCopyProblem too
			xcodebuildCopyProblem = func(context.Context, string, string) xcodeCopyProblem { return problem() }
			r, _, _, rec := newPullProvider(t)
			r.log = log
			pod := pullPod("build")
			pod.Annotations = map[string]string{runtimev1.AnnotationXcodeToolchain: ""}
			if err := r.CreatePod(ctx, pod); err != nil {
				t.Fatalf("CreatePod: %v", err)
			}
			return recordedEvents(rec.Events)
		}
	}

	for _, tc := range []struct {
		name string
		// run makes the site fail with a node error and returns what it published. log is
		// the node's.
		run func(t *testing.T, log *slog.Logger) []string
		// want is in what is published, so a case that never reached its site fails.
		want string
		// uidOnly marks a site whose error names a uid and no path.
		uidOnly bool
	}{
		{name: "FailedMount: a volume at another path", want: reasonFailedMount, run: claim(addPV(func(pv *corev1.PersistentVolume) {
			pv.Spec.Local.Path = filepath.Join(leakPath, leakUID)
		}))},
		{name: "FailedMount: the claim cannot be read", want: reasonFailedMount, run: claim(func(_ *testing.T, _ *runtimedRuntime, cs *fake.Clientset) {
			failReads(cs, "get", "persistentvolumeclaims")
		})},
		{name: "FailedMount: the volume cannot be read", want: reasonFailedMount, run: claim(func(_ *testing.T, _ *runtimedRuntime, cs *fake.Clientset) {
			failReads(cs, "get", "persistentvolumes")
		})},
		{name: "FailedMount: a volume bound to another claim", want: reasonFailedMount, uidOnly: true, run: claim(addPV(func(pv *corev1.PersistentVolume) {
			pv.Spec.ClaimRef.UID = leakUID
		}))},

		{name: "create: the pod's address", want: msgAddressFailedOnNode, run: create(pullPod("address"), noAddress)},
		{name: "create: the service links", want: msgTranslateFailedOnNode, run: create(pullPod("links"), noLinks)},
		{name: "create: a ConfigMap read", want: msgTranslateFailedOnNode, run: create(envPod, func(r *runtimedRuntime, _ *fakeRuntimeServer) {
			r.resolver = leakResolver{err: errLeak}
		})},
		{name: "create: a missing file of the node behind a ConfigMap read", want: msgTranslateFailedOnNode, run: create(envPod, func(r *runtimedRuntime, _ *fakeRuntimeServer) {
			r.resolver = leakResolver{err: &fs.PathError{Op: "open", Path: filepath.Join(leakPath, leakUID), Err: fs.ErrNotExist}}
		})},
		{name: "create: the host-share file", want: reasonFailedHostShare, run: create(hostSharePod("/srv/code", "/srv/code", false), func(r *runtimedRuntime, _ *fakeRuntimeServer) {
			r.hostSharesFile = "/node/host-shares"
			r.loadHostShares = func(string) (hostshare.Effective, error) { return hostshare.Effective{}, errLeak }
		})},
		{name: "create: the exposure grants", want: reasonFailedExposure, run: create(exposePod("apps", "grants", exposeVolume("sockets", nil), true), func(r *runtimedRuntime, _ *fakeRuntimeServer) {
			r.hostSharesFile = "/node/host-shares"
			r.lookupExposeUser = func(string) (uint32, error) { return 47011, nil }
			r.loadExposeGrants = func(string) ([]hostshare.ExposeGrant, error) { return nil, errLeak }
		})},
		{name: "create: the exposure's account", want: reasonFailedExposure, uidOnly: true, run: create(exposePod("apps", "account", exposeVolume("sockets", nil), true), func(r *runtimedRuntime, _ *fakeRuntimeServer) {
			r.lookupExposeUser = func(string) (uint32, error) { return 47011, nil }
			r.exposeAccountName = func(uint32) (string, error) { return "someone", nil }
		})},
		{name: "create: the runtime", want: msgCreateFailedOnNode, run: create(pullPod("rpc"), func(_ *runtimedRuntime, f *fakeRuntimeServer) {
			f.pushCreateErr(errLeak)
		})},

		{name: "update: the pod's address", want: msgAddressFailedOnNode, run: after(noAddress, update)},
		{name: "update: the service links", want: msgTranslateFailedOnNode, run: after(noLinks, update)},
		{name: "update: the runtime", want: msgUpdateFailedOnNode, run: after(func(r *runtimedRuntime, f *fakeRuntimeServer) {
			r.rt = leakUpdateRuntime{f}
		}, update)},
		{name: "delete: the runtime", want: msgDeleteFailedOnNode, run: after(func(_ *runtimedRuntime, f *fakeRuntimeServer) {
			f.pushDeleteErr(errLeak)
		}, remove)},

		{name: "a failed volume refresh", want: reasonProjectedVolumeRefreshFailed, run: refresh(mount.RefreshFailed)},
		{name: "a refresh whose cleanup failed", want: reasonProjectedVolumeRefreshWarning, run: refresh(mount.RefreshUpdatedWithWarnings)},
		{name: "a container restart", want: msgRestartFailedOnNode, run: restart(false)},
		{name: "a start of a container that died while the node was down", want: msgRestartFailedOnNode, run: restart(true)},
		{name: "an interconnect attach that holds the pod", want: ReasonInterconnectFailed, run: attach(netv1alpha1.InterconnectFallbackNone)},
		{name: "an interconnect attach that falls back", want: ReasonInterconnectFailed, run: attach(netv1alpha1.InterconnectFallbackNetwork)},
		{name: "an ungranted toolchain", want: reasonXcodeToolchainUngranted, run: xcode(filepath.Join(leakPath, leakUID), func() xcodeCopyProblem { return xcodeCopyProblem{} })},
		{name: "the Xcode tool copies", want: reasonXcodebuildCopyUnavailable, run: xcode("/Applications/Xcode.app/Contents/Developer", func() xcodeCopyProblem {
			return diagnoseXcodebuildCopy(leakPath, "/Applications/Xcode.app/Contents/Developer", xcodebuildCopyHost{
				readFile: func(string) ([]byte, error) { return nil, errLeak },
			})
		})},
		{name: "a termination message read from the log", want: "Error on reading termination message", run: func(_ *testing.T, log *slog.Logger) []string {
			return []string{podlogs.TerminationMessageFromLogs(ctx, filepath.Join(leakPath, leakUID, "0.log"), log)}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			logs := &lockedLog{}
			out := strings.Join(tc.run(t, slog.New(slog.NewTextHandler(logs, nil))), "\n")
			if !strings.Contains(out, tc.want) {
				t.Fatalf("published %q, want it to contain %q", out, tc.want)
			}
			for _, leak := range []string{leakPath, leakUID} {
				if strings.Contains(out, leak) {
					t.Errorf("published %q, which names %q of the node", out, leak)
				}
			}
			line := logs.line(leakUID)
			if line == "" || (!tc.uidOnly && !strings.Contains(line, leakPath)) {
				t.Errorf("the node's log line %q does not carry the full error", line)
			}
		})
	}
}

// TestHostProcessPublishesNoHostPath is the same rule for the hostprocess runtime, which
// logs through the process's default logger.
func TestHostProcessPublishesNoHostPath(t *testing.T) {
	for _, tc := range []struct {
		name string
		// run returns what is published and the path of the node the error names.
		run func(t *testing.T, pod *corev1.Pod, rec *record.FakeRecorder) (out []string, path string)
	}{
		{name: "a command that does not start", run: func(t *testing.T, pod *corev1.Pod, rec *record.FakeRecorder) ([]string, string) {
			// The owner writes a bare name; the node resolves it to a path of its own.
			bin := t.TempDir()
			if err := os.WriteFile(filepath.Join(bin, "k3sm-not-a-binary"), []byte{0, 1, 2, 3}, 0o755); err != nil {
				t.Fatal(err)
			}
			t.Setenv("PATH", bin)
			pod.Spec.Containers[0].Command = []string{"k3sm-not-a-binary"}
			p := NewHostProcess("n", t.TempDir(), "127.0.0.1", rec)
			if err := p.CreatePod(context.Background(), pod); err != nil {
				t.Fatalf("CreatePod: %v", err)
			}
			st, err := p.GetPodStatus(context.Background(), pod.Namespace, pod.Name)
			if err != nil {
				t.Fatal(err)
			}
			w := st.ContainerStatuses[0].State.Waiting
			if w == nil || w.Reason != "StartError" {
				t.Fatalf("container state = %+v, want Waiting StartError", st.ContainerStatuses[0].State)
			}
			return append(recordedEvents(rec.Events), w.Message), bin
		}},
		{name: "a pod directory that cannot be made", run: func(t *testing.T, pod *corev1.Pod, rec *record.FakeRecorder) ([]string, string) {
			root := filepath.Join(t.TempDir(), "root")
			if err := os.WriteFile(root, nil, 0o600); err != nil {
				t.Fatal(err)
			}
			err := NewHostProcess("n", root, "127.0.0.1", rec).CreatePod(context.Background(), pod)
			return published(t, err, rec.Events), root
		}},
		{name: "a log file that cannot be made", run: func(t *testing.T, pod *corev1.Pod, rec *record.FakeRecorder) ([]string, string) {
			root := t.TempDir()
			if err := os.MkdirAll(filepath.Join(root, string(pod.UID), "c0.log"), 0o755); err != nil {
				t.Fatal(err)
			}
			err := NewHostProcess("n", root, "127.0.0.1", rec).CreatePod(context.Background(), pod)
			return published(t, err, rec.Events), root
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			logs := &lockedLog{}
			prev := slog.Default()
			t.Cleanup(func() { slog.SetDefault(prev) })
			slog.SetDefault(slog.New(slog.NewTextHandler(logs, nil)))

			out, path := tc.run(t, runtimedPod("default", "native"), record.NewFakeRecorder(16))
			if text := strings.Join(out, "\n"); strings.Contains(text, path) {
				t.Errorf("published %q, which names a path of the node", text)
			}
			if logs.line(path) == "" {
				t.Error("the error is not in the node's log")
			}
		})
	}
}

// TestOwnSpecErrorsStayPublished: an error that only repeats the pod's own spec keeps its
// text through a create, so its owner can fix it. Fails when the rule for node errors
// swallows one.
func TestOwnSpecErrorsStayPublished(t *testing.T) {
	envRef := func(pod *corev1.Pod) {
		pod.Spec.Containers[0].EnvFrom = []corev1.EnvFromSource{{
			ConfigMapRef: &corev1.ConfigMapEnvSource{LocalObjectReference: corev1.LocalObjectReference{Name: "settings"}},
		}}
	}
	keyRef := func(pod *corev1.Pod) {
		pod.Spec.Containers[0].Env = []corev1.EnvVar{{Name: "A", ValueFrom: &corev1.EnvVarSource{
			ConfigMapKeyRef: &corev1.ConfigMapKeySelector{LocalObjectReference: corev1.LocalObjectReference{Name: "settings"}, Key: "absent"},
		}}}
	}
	for _, tc := range []struct {
		name        string
		mutate      func(*corev1.Pod)
		resolverErr error
		want        string
	}{
		{"a ConfigMap that does not exist", envRef, os.ErrNotExist, "configMap default/settings"},
		{"a key its ConfigMap does not have", keyRef, nil, `key "absent" not found`},
		{"an rlimit annotation", func(pod *corev1.Pod) {
			pod.Annotations = map[string]string{rlimitAnnotationPrefix + "nofile": "many"}
		}, nil, `limit "many" is not a decimal integer`},
		{"a volume source the node does not model", func(pod *corev1.Pod) {
			pod.Spec.Volumes = []corev1.Volume{{Name: "share", VolumeSource: corev1.VolumeSource{NFS: &corev1.NFSVolumeSource{Server: "nfs.example", Path: "/export"}}}}
			pod.Spec.Containers[0].VolumeMounts = []corev1.VolumeMount{{Name: "share", MountPath: "/share"}}
		}, nil, `volume "share" (nfs)`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r, _, _, _ := newPullProvider(t)
			r.resolver = leakResolver{err: tc.resolverErr}
			pod := pullPod("own-spec")
			tc.mutate(pod)
			err := r.CreatePod(context.Background(), pod)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Errorf("CreatePod = %v, want an error that contains %q", err, tc.want)
			}
		})
	}
}

// TestToPodBoxErrorsAreTheOwnersSpec: buildBox publishes every toPodBox error as it is, so
// none may come from the node. Each row is a spec shape toPodBox refuses; it fails when the
// refusal wraps an *os.PathError or a syscall.Errno.
func TestToPodBoxErrorsAreTheOwnersSpec(t *testing.T) {
	t.Parallel()
	annotated := func(key, value string) *corev1.Pod {
		pod := pullPod("spec")
		pod.Annotations = map[string]string{key: value}
		return pod
	}
	onVM := func(pod *corev1.Pod) *corev1.Pod {
		pod.Spec.RuntimeClassName = ptrTo(runtimeclass.Name)
		return pod
	}
	mounting := func(src corev1.VolumeSource) *corev1.Pod {
		return volumePod("spec", corev1.Volume{Name: "v0", VolumeSource: src}, true)
	}
	unknownClass := pullPod("spec")
	unknownClass.Spec.RuntimeClassName = ptrTo("no-such-class")
	badHostname := onVM(pullPod("spec"))
	badHostname.Spec.HostnameOverride = ptrTo("Bad_Host")
	noNameserver := pullPod("spec")
	noNameserver.Spec.DNSPolicy = corev1.DNSNone

	for _, tc := range []struct {
		name string
		pod  *corev1.Pod
	}{
		{"rlimit that is no number", annotated(rlimitAnnotationPrefix+"nofile", "banana")},
		{"rlimit soft above hard", annotated(rlimitAnnotationPrefix+"nofile", "4096:1024")},
		{"rlimit out of range", annotated(rlimitAnnotationPrefix+"fsize", "9223372036854775808")},
		{"malformed image platform", annotated(runtimev1.AnnotationImagePlatform, "linux")},
		{"unknown RuntimeClass", unknownClass},
		{"invalid vm hostname", badHostname},
		{"dnsPolicy None without a config", noNameserver},
		{"unmodeled volume", mounting(corev1.VolumeSource{NFS: &corev1.NFSVolumeSource{Server: "nfs.example", Path: "/export"}})},
		{"volume with no source", mounting(corev1.VolumeSource{})},
		{"hostPath on a vm pod", onVM(mounting(corev1.VolumeSource{HostPath: &corev1.HostPathVolumeSource{Path: "/srv/code"}}))},
		{"image volume off the cluster registry", mounting(corev1.VolumeSource{Image: &corev1.ImageVolumeSource{Reference: "ghcr.io/acme/qwen3:v1"}})},
		{"image volume that does not parse", mounting(corev1.VolumeSource{Image: &corev1.ImageVolumeSource{Reference: testClusterRegistry + "/Models/UPPER:v1"}})},
		{"exposure without a user", exposePod("default", "spec", exposeVolume("v0", func(c *corev1.CSIVolumeSource) { delete(c.VolumeAttributes, "user") }), true)},
		{"exposure with a bad access", exposePod("default", "spec", exposeVolume("v0", func(c *corev1.CSIVolumeSource) { c.VolumeAttributes["access"] = "write" }), true)},
		{"exposure on a vm pod", onVM(exposePod("default", "spec", exposeVolume("v0", nil), true))},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			_, err := toPodBox(tc.pod, "10.42.0.5", "192.168.1.10", t.TempDir(), "", testClusterRegistry, netv1.DNSConfig{}, "", nil)
			if err == nil {
				t.Fatal("toPodBox = nil error, want the spec refused")
			}
			var (
				pathErr *os.PathError
				errno   syscall.Errno
			)
			if errors.As(err, &pathErr) || errors.As(err, &errno) {
				t.Errorf("toPodBox = %v, which wraps an OS error and would be published", err)
			}
		})
	}
}
