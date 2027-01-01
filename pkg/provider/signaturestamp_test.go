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
	"context"
	"errors"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"testing"

	"google.golang.org/protobuf/proto"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/client-go/tools/record"

	netv1 "k3sm.io/apis/net/v1"
	runtimev1 "k3sm.io/apis/runtime/v1"
	"k3sm.io/k3sm/pkg/provider/vkadapter"
	"k3sm.io/runtimed/pkg/image"
	runtimed "k3sm.io/runtimed/pkg/runtime"
	"k3sm.io/runtimed/pkg/sandbox"
)

func init() { wantSignatureStampHooks = true }

// fakeSignature is a SignatureInspector that reports one fixed signature.
type fakeSignature struct{ signed, adhoc bool }

func (s fakeSignature) Signed(context.Context, string) (bool, error)    { return s.signed, nil }
func (s fakeSignature) AdHoc(context.Context, string) (bool, error)     { return s.adhoc, nil }
func (s fakeSignature) Notarized(context.Context, string) (bool, error) { return false, nil }

// signaturePod is a pod with one container of each kind, all on registry images. A nil
// stamp leaves the pod without the annotation.
func signaturePod(stamp *string) *corev1.Pod {
	pod := runtimedPod("default", "signed")
	pod.Spec.InitContainers = []corev1.Container{{Name: "init", Image: "registry/init:v1", Command: []string{"/init"}}}
	pod.Spec.EphemeralContainers = []corev1.EphemeralContainer{{
		EphemeralContainerCommon: corev1.EphemeralContainerCommon{Name: "debug", Image: "registry/debug:v1", Command: []string{"/debug"}},
	}}
	if stamp != nil {
		pod.Annotations = map[string]string{signaturePolicyAnnotation: *stamp}
	}
	return pod
}

func translateSignaturePod(pod *corev1.Pod) (*runtimev1.PodBox, error) {
	return toPodBox(pod, "10.42.0.5", "192.168.1.10", "/var/lib/k3sm/pods/uid-signed", "", "", netv1.DNSConfig{}, "", nil)
}

// TestSignedStampRefusesAdHocBinary pins the node half of the signature stamp: a stamped
// pod reaches the runtime with a policy its signature gate refuses an ad hoc binary under,
// a stamped pod that policy would not cover is refused, and a pod without the stamp is
// translated as before.
func TestSignedStampRefusesAdHocBinary(t *testing.T) {
	t.Parallel()
	var (
		adhoc     = fakeSignature{signed: true, adhoc: true}
		authority = fakeSignature{signed: true}
		unsigned  = fakeSignature{}
	)

	for _, tc := range []struct {
		name      string
		stamp     *string
		signature fakeSignature
		rejected  bool
	}{
		{"stamped, ad hoc binary", ptr("signed"), adhoc, true},
		{"stamped, unsigned binary", ptr("signed"), unsigned, true},
		{"stamped, binary signed by an authority", ptr("signed"), authority, false},
		{"no stamp, ad hoc binary", nil, adhoc, false},
		{"no stamp, binary signed by an authority", nil, authority, false},
	} {
		t.Run("gate/"+tc.name, func(t *testing.T) {
			t.Parallel()
			box, err := translateSignaturePod(signaturePod(tc.stamp))
			if err != nil {
				t.Fatalf("toPodBox: %v", err)
			}
			err = image.CheckSignaturePolicy(context.Background(), tc.signature, box.GetSignaturePolicy(), "/web")
			if tc.rejected && !errors.Is(err, image.ErrSignatureRejected) {
				t.Errorf("signature gate under %s = %v, want ErrSignatureRejected", box.GetSignaturePolicy(), err)
			}
			if !tc.rejected && err != nil {
				t.Errorf("signature gate under %s = %v, want the binary accepted", box.GetSignaturePolicy(), err)
			}
		})
	}

	const unknownValue = "annotation k3sm.io/signature-policy has an unknown value"
	class := func(name string) func(*corev1.Pod) {
		return func(p *corev1.Pod) { p.Spec.RuntimeClassName = ptr(name) }
	}
	initImage := func(ref string) func(*corev1.Pod) {
		return func(p *corev1.Pod) { p.Spec.InitContainers[0].Image = ref }
	}
	mainImage := func(ref string) func(*corev1.Pod) {
		return func(p *corev1.Pod) { p.Spec.Containers[0].Image = ref }
	}
	refusedHost := func(container string) string {
		return "pod requires signed start programs: container " + container + " uses a host binary image"
	}
	refusedClass := func(name string) string {
		return `pod requires signed start programs: runtimeClassName "` + name + `" is refused`
	}
	for _, tc := range []struct {
		name  string
		stamp string
		edit  func(*corev1.Pod)
		// want is the whole published text; "" means the pod is translated.
		want string
		// plain is true when the same pod without the stamp is translated.
		plain bool
	}{
		{"registry images", "signed", nil, "", true},
		{"empty RuntimeClass", "signed", class(""), "", true},
		{"empty value", "", nil, unknownValue, true},
		{"unknown value", "notarized", nil, unknownValue, true},
		{"value in another case", "Signed", nil, unknownValue, true},
		{"vm RuntimeClass", "signed", class("vm"), refusedClass("vm"), true},
		{"RuntimeClass with no backend", "signed", class("no-such-class"), refusedClass("no-such-class"), false},
		{"container, empty image", "signed", mainImage(""), refusedHost("c0"), true},
		{"container, native image", "signed", mainImage(runtimed.NativeImage), refusedHost("c0"), true},
		{"container, host path image", "signed", mainImage("/bin/sh"), refusedHost("c0"), true},
		{"init container, empty image", "signed", initImage(""), refusedHost("init"), true},
		{"init container, native image", "signed", initImage(runtimed.NativeImage), refusedHost("init"), true},
		{"init container, host path image", "signed", initImage("/bin/sh"), refusedHost("init"), true},
	} {
		t.Run("pod/"+tc.name, func(t *testing.T) {
			t.Parallel()
			build := func(stamp *string) *corev1.Pod {
				pod := signaturePod(stamp)
				if tc.edit != nil {
					tc.edit(pod)
				}
				return pod
			}

			first, firstErr := translateSignaturePod(build(&tc.stamp))
			second, secondErr := translateSignaturePod(build(&tc.stamp))
			if errText(firstErr) != tc.want {
				t.Errorf("toPodBox error = %q, want %q", errText(firstErr), tc.want)
			}
			if errText(firstErr) != errText(secondErr) || !proto.Equal(first, second) {
				t.Errorf("two translations of one pod differ: %v (%v), %v (%v)", first, firstErr, second, secondErr)
			}
			if tc.want == "" {
				if got := first.GetSignaturePolicy(); got != runtimev1.SignaturePolicy_SIGNATURE_POLICY_REQUIRE_SIGNED {
					t.Errorf("stamped pod: SignaturePolicy = %s, want REQUIRE_SIGNED", got)
				}
			}

			// The control: the same pod without the stamp.
			box, err := translateSignaturePod(build(nil))
			if !tc.plain {
				if err == nil {
					t.Error("pod without the stamp was translated, want its RuntimeClass refused")
				}
				return
			}
			if err != nil {
				t.Fatalf("pod without the stamp: %v", err)
			}
			if got := box.GetSignaturePolicy(); got != runtimev1.SignaturePolicy_SIGNATURE_POLICY_ADHOC_OK {
				t.Errorf("pod without the stamp: SignaturePolicy = %s, want ADHOC_OK", got)
			}
		})
	}

	// The refusal reaches the pod's owner as it is worded, and the runtime gets no pod.
	t.Run("create", func(t *testing.T) {
		t.Parallel()
		r, f := newRuntimedFake(t)
		pod := signaturePod(ptr("signed"))
		pod.Spec.Containers[0].Image = "/opt/tools/helper"
		err := r.CreatePod(context.Background(), pod)
		if want := "translate pod default/signed: " + refusedHost("c0"); errText(err) != want {
			t.Errorf("CreatePod error = %q, want %q", errText(err), want)
		}
		f.mu.Lock()
		defer f.mu.Unlock()
		if n := len(f.created); n != 0 {
			t.Errorf("the runtime was sent %d pods, want none", n)
		}
	})
}

// TestSignatureCapableNodeLabel pins that a node which enforces the stamp says so, and
// that one with the hostprocess runtime, which checks no signature, does not.
func TestSignatureCapableNodeLabel(t *testing.T) {
	r, _ := newRuntimedFake(t)
	for _, tc := range []struct {
		name     string
		provider vkadapter.Provider
		want     map[string]string
	}{
		{"runtimed", NewVKProvider(r, "mac-0"), map[string]string{"k3sm.io/signature-policy-capable": "true"}},
		{"hostprocess", NewHostProcess("mac-0", t.TempDir(), "127.0.0.1", record.NewFakeRecorder(1)), nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := addedNodeLabels(t, tc.provider); !maps.Equal(got, tc.want) {
				t.Errorf("the provider added the node labels %v, want %v", got, tc.want)
			}
		})
	}
}

// errText is err's text, or "" for no error.
func errText(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}

// TestSignedStampPinsSeatbelt pins that a stamped pod never lands in a vm guest, whose
// programs are not checked: where the runtime's ladder moves an unstamped pod to the vm
// backend, it refuses the stamped one. The box's backend is fed to the runtime's own choice.
func TestSignedStampPinsSeatbelt(t *testing.T) {
	t.Parallel()
	const (
		none     = runtimev1.SandboxBackend_SANDBOX_BACKEND_UNSPECIFIED
		seatbelt = runtimev1.SandboxBackend_SANDBOX_BACKEND_SEATBELT_INPROC
		vm       = runtimev1.SandboxBackend_SANDBOX_BACKEND_VM
	)
	for _, tc := range []struct {
		name         string
		stamp        *string
		seatbelt, vm bool
		want         runtimev1.SandboxBackend
		wantErr      error
	}{
		{"stamped, Seatbelt available", ptr("signed"), true, true, seatbelt, nil},
		{"stamped, only vm available", ptr("signed"), false, true, none, sandbox.ErrBackendUnavailable},
		{"stamped, nothing available", ptr("signed"), false, false, none, sandbox.ErrBackendUnavailable},
		{"no stamp, Seatbelt available", nil, true, true, seatbelt, nil},
		{"no stamp, only vm available", nil, false, true, vm, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			box, err := translateSignaturePod(signaturePod(tc.stamp))
			if err != nil {
				t.Fatalf("toPodBox: %v", err)
			}
			for _, root := range []bool{false, true} {
				got, err := sandbox.SelectBackend(box.GetSandboxProfile().GetBackend(), root, tc.seatbelt, tc.vm)
				if got != tc.want || !errors.Is(err, tc.wantErr) {
					t.Errorf("SelectBackend(root %t) = %s, %v; want %s, %v", root, got, err, tc.want, tc.wantErr)
				}
			}
		})
	}
}

// TestStampedPodRejectsHostBinaryDebugContainer pins that a host binary ephemeral container
// is refused on that container alone: it is never sent to the runtime, its status says why,
// and the stamped pod keeps running and keeps taking updates.
func TestStampedPodRejectsHostBinaryDebugContainer(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name   string
		stamp  *string
		image  string
		target string
		want   string // the refusal; "" means the container is sent
	}{
		{"stamped, registry image", ptr("signed"), "registry/debug:v1", "", ""},
		{"stamped, empty image", ptr("signed"), "", "", msgEphemeralHostBinary},
		{"stamped, native image", ptr("signed"), runtimed.NativeImage, "", msgEphemeralHostBinary},
		{"stamped, host path image", ptr("signed"), "/bin/sh", "", msgEphemeralHostBinary},
		{"stamped, target container", ptr("signed"), runtimed.NativeImage, "c0", msgEphemeralTargetUnsupported},
		{"no stamp, native image", nil, runtimed.NativeImage, "", ""},
	} {
		t.Run("translate/"+tc.name, func(t *testing.T) {
			t.Parallel()
			pod := signaturePod(tc.stamp)
			pod.Spec.EphemeralContainers[0].Image = tc.image
			pod.Spec.EphemeralContainers[0].TargetContainerName = tc.target
			box, err := translateSignaturePod(pod)
			if err != nil {
				t.Fatalf("toPodBox = %v, want the refusal on the container alone", err)
			}
			wantSent := 0
			if tc.want == "" {
				wantSent = 1
			}
			if n := len(box.GetEphemeralContainers()); n != wantSent {
				t.Errorf("box carries %d ephemeral containers, want %d", n, wantSent)
			}
			got := ""
			for _, rej := range ephemeralRejections(pod) {
				got += rej.message
			}
			if got != tc.want {
				t.Errorf("refusal = %q, want %q", got, tc.want)
			}
		})
	}

	t.Run("update", func(t *testing.T) {
		t.Parallel()
		ctx := context.Background()
		f := &ephemeralUpdateRuntime{fakeRuntimeServer: newFakeRuntimeServer()}
		rec := record.NewFakeRecorder(64)
		r := newRuntimedWith(f, RuntimedConfig{
			NodeName: "n", NodeIP: "192.168.1.10",
			Root: t.TempDir(), PodLogsDir: t.TempDir(),
			Recorder: rec,
		}, nil, nil)
		// restartPolicy Never: an UpdatePod error would make the pod Failed.
		pod := crashPod("signed", corev1.RestartPolicyNever)
		pod.Annotations = map[string]string{signaturePolicyAnnotation: signaturePolicySigned}
		if err := r.CreatePod(ctx, pod); err != nil {
			t.Fatalf("CreatePod: %v", err)
		}
		debugged := pod.DeepCopy()
		debugged.Spec.EphemeralContainers = []corev1.EphemeralContainer{debugContainer("dbg", "")}
		if err := r.UpdatePod(ctx, debugged); err != nil {
			t.Fatalf("UpdatePod = %v, want nil: the refusal is the debug container's", err)
		}
		// The container can never be removed, so a later update carries it too.
		relabeled := debugged.DeepCopy()
		relabeled.Labels = map[string]string{"touched": "yes"}
		if err := r.UpdatePod(ctx, relabeled); err != nil {
			t.Fatalf("UpdatePod (labels) = %v, want nil", err)
		}
		box := f.lastBox()
		if box.GetLabels()["touched"] != "yes" || len(box.GetEphemeralContainers()) != 0 {
			t.Errorf("box sent = labels %v, ephemeral %v; want the new label and no ephemeral container", box.GetLabels(), box.GetEphemeralContainers())
		}
		if got := box.GetSignaturePolicy(); got != runtimev1.SignaturePolicy_SIGNATURE_POLICY_REQUIRE_SIGNED {
			t.Errorf("box sent: SignaturePolicy = %s, want REQUIRE_SIGNED", got)
		}
		st, err := r.GetPodStatus(ctx, "default", "signed")
		if err != nil {
			t.Fatalf("GetPodStatus: %v", err)
		}
		if st.Phase != corev1.PodRunning {
			t.Errorf("phase = %s, want Running", st.Phase)
		}
		cs := ephemeralStatusByName(st, "dbg")
		if cs == nil || cs.State.Waiting == nil || cs.State.Waiting.Reason != reasonCreateContainerConfigError ||
			cs.State.Waiting.Message != msgEphemeralHostBinary {
			t.Errorf("dbg status = %+v, want Waiting CreateContainerConfigError %q", cs, msgEphemeralHostBinary)
		}
		if n := countEvents(recordedEvents(rec.Events), msgEphemeralHostBinary); n != 1 {
			t.Errorf("Events carrying the refusal = %d, want 1", n)
		}
	})
}

// TestHostProcessRefusesStampedPod pins that the hostprocess runtime, which checks no
// signature, refuses a pod with the stamp before it creates or starts anything.
func TestHostProcessRefusesStampedPod(t *testing.T) {
	for _, tc := range []struct {
		name    string
		stamp   *string
		refused bool
	}{
		{"no stamp runs", nil, false},
		{"signed is refused", ptr("signed"), true},
		{"empty value is refused", ptr(""), true},
		{"unknown value is refused", ptr("other"), true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := context.Background()
			podRoot := t.TempDir()
			p := NewHostProcess("test-node", podRoot, "127.0.0.1", record.NewFakeRecorder(32))
			pod := newPod("default", "stamped", "/usr/bin/true")
			if tc.stamp != nil {
				pod.Annotations = map[string]string{signaturePolicyAnnotation: *tc.stamp}
			}
			t.Cleanup(func() { _ = p.DeletePod(ctx, pod) })

			err := p.CreatePod(ctx, pod)

			if !tc.refused {
				if err != nil {
					t.Fatalf("CreatePod: %v", err)
				}
				if n := trackedPods(t, p); n != 1 {
					t.Errorf("GetPods returned %d pods, want 1", n)
				}
				return
			}
			const want = "create pod default/stamped: the hostprocess runtime checks no signature and cannot run a pod that requires one"
			if errText(err) != want {
				t.Errorf("CreatePod error = %q, want %q", errText(err), want)
			}
			if n := trackedPods(t, p); n != 0 {
				t.Errorf("GetPods returned %d pods, want none", n)
			}
			if _, err := os.Stat(filepath.Join(podRoot, string(pod.UID))); !errors.Is(err, fs.ErrNotExist) {
				t.Errorf("the refused pod has a directory (stat error %v)", err)
			}
		})
	}
}
