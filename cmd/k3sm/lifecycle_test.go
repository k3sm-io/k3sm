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
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/kubernetes/fake"
	"k8s.io/client-go/rest"
	k8stesting "k8s.io/client-go/testing"

	"k3sm.io/k3sm/pkg/install"
)

// TestLifecycleVerbsRefuseWithoutRoot pins the named not-root exit code: the
// refusal comes before anything is read or changed.
func TestLifecycleVerbsRefuseWithoutRoot(t *testing.T) {
	orig := lifecycleGeteuid
	lifecycleGeteuid = func() int { return 501 }
	t.Cleanup(func() { lifecycleGeteuid = orig })
	for verb, run := range map[string]func([]string, *bytes.Buffer) int{
		"stop":    func(a []string, w *bytes.Buffer) int { return runStop(a, io.Discard, w) },
		"start":   func(a []string, w *bytes.Buffer) int { return runStart(a, io.Discard, w) },
		"restart": func(a []string, w *bytes.Buffer) int { return runRestart(a, w) },
	} {
		var stderr bytes.Buffer
		if code := run(nil, &stderr); code != exitNeedsRoot {
			t.Errorf("%s without root exited %d, want %d", verb, code, exitNeedsRoot)
		}
		if !strings.Contains(stderr.String(), "sudo k3sm "+verb) {
			t.Errorf("%s refusal does not name the remedy: %q", verb, stderr.String())
		}
		var usage bytes.Buffer
		if code := run([]string{"--no-such-flag"}, &usage); code != exitLifecycleUsage {
			t.Errorf("%s with a bad flag exited %d, want %d", verb, code, exitLifecycleUsage)
		}
	}
}

// TestStopHelpStatesTheTimeBound pins that the help carries the computed
// server stop bound and the exit-code table.
func TestStopHelpStatesTheTimeBound(t *testing.T) {
	help := stopUsage()
	for _, want := range []string{install.StopTimeBound().String(), "32+N", "exit codes"} {
		if !strings.Contains(strings.ToLower(help), strings.ToLower(want)) {
			t.Errorf("stop help lacks %q:\n%s", want, help)
		}
	}
	if got := install.StopTimeBound(); got != 215*time.Second {
		t.Errorf("StopTimeBound = %s; the help text's breakdown (15+80+15+15+10+45+5+30) sums to 215s", got)
	}
}

// TestLifecycleExitMapsLeftovers pins the exit code of a partial stop.
func TestLifecycleExitMapsLeftovers(t *testing.T) {
	var stderr bytes.Buffer
	err := &install.StopIncompleteError{Left: []install.LeftoverItem{
		{Kind: install.LeftoverMesh, Err: errors.New("netd refused")},
		{Kind: install.LeftoverLo0, Err: errors.New("ifconfig failed")},
	}}
	if code := lifecycleExit("stop", err, &stderr); code != install.StopExitLeftoverBase+4+8 {
		t.Errorf("exit = %d, want %d", code, install.StopExitLeftoverBase+4+8)
	}
	// Every class at once stays below the shell's reserved 126 and 127.
	var all []install.LeftoverItem
	for _, k := range []install.Leftover{install.LeftoverNodeDaemon, install.LeftoverPods, install.LeftoverMesh, install.LeftoverLo0, install.LeftoverNetd, install.LeftoverMarker} {
		all = append(all, install.LeftoverItem{Kind: k, Err: errors.New("x")})
	}
	if code := (&install.StopIncompleteError{Left: all}).ExitCode(); code != 95 {
		t.Errorf("every leftover class exits %d, want 95 (never 126 or 127)", code)
	}
	if !strings.Contains(stderr.String(), "mesh") || !strings.Contains(stderr.String(), "lo0-aliases") {
		t.Errorf("stderr does not name the leftovers: %q", stderr.String())
	}
	if code := lifecycleExit("stop", errors.New("boom"), &stderr); code != exitLifecycleFailed {
		t.Errorf("plain failure exit = %d, want %d", code, exitLifecycleFailed)
	}
}

// TestMarkNodeObject pins the cordon contract: a stop cordons and annotates,
// a start undoes only the cordon the stop made, and a start on a node with no
// annotation changes nothing.
func TestMarkNodeObject(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 10, 12, 9, 0, 0, 0, time.UTC)
	get := func(t *testing.T, cs *fake.Clientset) *corev1.Node {
		t.Helper()
		n, err := cs.CoreV1().Nodes().Get(ctx, "k3sm-mac", metav1.GetOptions{})
		if err != nil {
			t.Fatal(err)
		}
		return n
	}
	t.Run("stop then start on a schedulable node", func(t *testing.T) {
		cs := fake.NewClientset(&corev1.Node{ObjectMeta: metav1.ObjectMeta{Name: "k3sm-mac"}})
		if err := markNodeObject(ctx, cs, "k3sm-mac", true, "user", "plane", now); err != nil {
			t.Fatal(err)
		}
		n := get(t, cs)
		var a stopAnnotation
		if err := json.Unmarshal([]byte(n.Annotations[StoppedByUserAnnotation]), &a); err != nil || !n.Spec.Unschedulable || !a.Cordoned || a.Actor != "user" || a.Reason != "plane" {
			t.Fatalf("after stop: unschedulable %v, annotation %+v (%v)", n.Spec.Unschedulable, a, err)
		}
		if err := markNodeObject(ctx, cs, "k3sm-mac", false, "user", "home", now); err != nil {
			t.Fatal(err)
		}
		n = get(t, cs)
		if _, ok := n.Annotations[StoppedByUserAnnotation]; ok || n.Spec.Unschedulable {
			t.Errorf("after start: unschedulable %v, annotations %v", n.Spec.Unschedulable, n.Annotations)
		}
	})
	t.Run("a node an administrator cordoned stays cordoned after start", func(t *testing.T) {
		cs := fake.NewClientset(&corev1.Node{ObjectMeta: metav1.ObjectMeta{Name: "k3sm-mac"}, Spec: corev1.NodeSpec{Unschedulable: true}})
		if err := markNodeObject(ctx, cs, "k3sm-mac", true, "user", "plane", now); err != nil {
			t.Fatal(err)
		}
		if err := markNodeObject(ctx, cs, "k3sm-mac", false, "user", "home", now); err != nil {
			t.Fatal(err)
		}
		if n := get(t, cs); !n.Spec.Unschedulable {
			t.Error("start uncordoned a node the stop did not cordon")
		}
	})
	t.Run("a concurrent writer's 409 re-runs the Get-decide-Patch", func(t *testing.T) {
		stopped, err := json.Marshal(stopAnnotation{Actor: "user", Reason: "plane", At: now, Cordoned: true})
		if err != nil {
			t.Fatal(err)
		}
		cs := fake.NewClientset(&corev1.Node{
			ObjectMeta: metav1.ObjectMeta{Name: "k3sm-mac", ResourceVersion: "7", Annotations: map[string]string{StoppedByUserAnnotation: string(stopped)}},
			Spec:       corev1.NodeSpec{Unschedulable: true},
		})
		var bodies []string
		cs.PrependReactor("patch", "nodes", func(a k8stesting.Action) (bool, runtime.Object, error) {
			bodies = append(bodies, string(a.(k8stesting.PatchAction).GetPatch()))
			if len(bodies) == 1 {
				return true, nil, apierrors.NewConflict(schema.GroupResource{Resource: "nodes"}, "k3sm-mac", errors.New("the object has been modified"))
			}
			return false, nil, nil
		})
		if err := markNodeObject(ctx, cs, "k3sm-mac", false, "user", "home", now); err != nil {
			t.Fatalf("markNodeObject after one conflict: %v", err)
		}
		if len(bodies) != 2 {
			t.Fatalf("patched %d times, want 2 (a 409, then the retry): %q", len(bodies), bodies)
		}
		gets := 0
		for _, a := range cs.Actions() {
			if a.GetVerb() == "get" {
				gets++
			}
		}
		if gets != 2 {
			t.Errorf("read the node %d times, want 2: the retry must decide on a fresh Get", gets)
		}
		for _, b := range bodies {
			if !strings.Contains(b, `"resourceVersion":"7"`) {
				t.Errorf("patch body lacks the resourceVersion the decision was made on: %s", b)
			}
		}
		if n := get(t, cs); n.Spec.Unschedulable {
			t.Error("the node is still cordoned after the retried uncordon")
		}
	})
	t.Run("a 409 whose re-read finds the annotation gone re-decides to a no-op", func(t *testing.T) {
		stopped, err := json.Marshal(stopAnnotation{Actor: "user", Reason: "plane", At: now, Cordoned: true})
		if err != nil {
			t.Fatal(err)
		}
		cs := fake.NewClientset(&corev1.Node{
			ObjectMeta: metav1.ObjectMeta{Name: "k3sm-mac", ResourceVersion: "7", Annotations: map[string]string{StoppedByUserAnnotation: string(stopped)}},
			Spec:       corev1.NodeSpec{Unschedulable: true},
		})
		gets := 0
		cs.PrependReactor("get", "nodes", func(k8stesting.Action) (bool, runtime.Object, error) {
			gets++
			if gets == 1 {
				return false, nil, nil
			}
			// A concurrent writer (an earlier start) already removed the
			// annotation; the node is cordoned for some other reason now.
			return true, &corev1.Node{ObjectMeta: metav1.ObjectMeta{Name: "k3sm-mac", ResourceVersion: "8"}, Spec: corev1.NodeSpec{Unschedulable: true}}, nil
		})
		var bodies []string
		cs.PrependReactor("patch", "nodes", func(a k8stesting.Action) (bool, runtime.Object, error) {
			bodies = append(bodies, string(a.(k8stesting.PatchAction).GetPatch()))
			return true, nil, apierrors.NewConflict(schema.GroupResource{Resource: "nodes"}, "k3sm-mac", errors.New("the object has been modified"))
		})
		if err := markNodeObject(ctx, cs, "k3sm-mac", false, "user", "home", now); err != nil {
			t.Fatalf("markNodeObject: %v", err)
		}
		if gets != 2 {
			t.Errorf("read the node %d times, want 2 (the 409 re-runs the Get)", gets)
		}
		if len(bodies) != 1 {
			t.Fatalf("patched %d times, want 1: the re-read has no annotation, so the retry must not patch: %q", len(bodies), bodies)
		}
		var patch struct {
			Metadata struct {
				ResourceVersion string `json:"resourceVersion"`
			} `json:"metadata"`
		}
		if err := json.Unmarshal([]byte(bodies[0]), &patch); err != nil || patch.Metadata.ResourceVersion != "7" {
			t.Errorf("patch body metadata.resourceVersion = %q (%v), want \"7\": %s", patch.Metadata.ResourceVersion, err, bodies[0])
		}
	})
	t.Run("start with no annotation changes nothing", func(t *testing.T) {
		cs := fake.NewClientset(&corev1.Node{ObjectMeta: metav1.ObjectMeta{Name: "k3sm-mac"}, Spec: corev1.NodeSpec{Unschedulable: true}})
		if err := markNodeObject(ctx, cs, "k3sm-mac", false, "user", "home", now); err != nil {
			t.Fatal(err)
		}
		for _, a := range cs.Actions() {
			if a.GetVerb() == "patch" {
				t.Errorf("start patched a node with no stop annotation: %v", a)
			}
		}
	})
}

// TestServiceCredentialDropsRootGroups pins the RemoveMesh child's identity:
// the service uid and gid, and a supplementary list of only that gid, set
// explicitly so none of root's groups is inherited.
// TestMarkNodeReadsTheKubeconfigOnEveryAttempt pins what a start's retry of a
// 401 rests on: the second attempt sees the token the server wrote after the
// first attempt read the file.
func TestMarkNodeReadsTheKubeconfigOnEveryAttempt(t *testing.T) {
	path := filepath.Join(t.TempDir(), "k3sm.kubeconfig")
	if err := os.WriteFile(path, []byte("old"), 0o600); err != nil {
		t.Fatal(err)
	}
	node := &corev1.Node{ObjectMeta: metav1.ObjectMeta{
		Name:        "n",
		Annotations: map[string]string{StoppedByUserAnnotation: `{"cordoned":true}`},
	}}
	load := func(p string) (kubernetes.Interface, error) {
		token, err := os.ReadFile(p)
		if err != nil {
			return nil, err
		}
		cs := fake.NewClientset(node)
		if string(token) == "old" {
			cs.PrependReactor("get", "nodes", func(k8stesting.Action) (bool, runtime.Object, error) {
				return true, nil, apierrors.NewUnauthorized("Unauthorized")
			})
		}
		return cs, nil
	}
	ctx := context.Background()
	if err := markNodeThroughKubeconfig(ctx, load, path, "n", false, "user", "test"); !apierrors.IsUnauthorized(err) {
		t.Fatalf("attempt with the old token = %v, want the 401", err)
	}
	if err := os.WriteFile(path, []byte("new"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := markNodeThroughKubeconfig(ctx, load, path, "n", false, "user", "test"); err != nil {
		t.Fatalf("attempt after the server rewrote the file: %v", err)
	}
}

func TestServiceCredentialDropsRootGroups(t *testing.T) {
	c := serviceCredential(271, 20)
	if c.Uid != 271 || c.Gid != 20 || c.NoSetGroups || len(c.Groups) != 1 || c.Groups[0] != 20 {
		t.Errorf("credential = %+v, want uid 271, gid 20, Groups [20], NoSetGroups false", c)
	}
	for _, g := range c.Groups {
		if g == 0 {
			t.Errorf("credential carries root's group 0: %+v", c)
		}
	}
}

// TestCountJoinedWorkers counts every Node but the server's own.
func TestCountJoinedWorkers(t *testing.T) {
	cs := fake.NewClientset(
		&corev1.Node{ObjectMeta: metav1.ObjectMeta{Name: "k3sm-summit"}},
		&corev1.Node{ObjectMeta: metav1.ObjectMeta{Name: "k3sm-book"}},
		&corev1.Node{ObjectMeta: metav1.ObjectMeta{Name: "k3sm-mini"}},
	)
	if n, err := countJoinedWorkers(context.Background(), cs, "k3sm-summit"); err != nil || n != 2 {
		t.Errorf("countJoinedWorkers = %d, %v; want 2", n, err)
	}
}

// TestLifecycleContextIsBounded pins that a stop or start runs under a
// deadline of its bound plus the margin.
func TestLifecycleContextIsBounded(t *testing.T) {
	ctx, cancel := lifecycleContext(time.Minute)
	defer cancel()
	dl, ok := ctx.Deadline()
	if !ok {
		t.Fatal("the lifecycle context has no deadline")
	}
	if left := time.Until(dl); left > time.Minute+install.LifecycleMargin || left < time.Minute {
		t.Errorf("deadline in %s, want about %s", left, time.Minute+install.LifecycleMargin)
	}
}

// TestStartPrintTimeBoundMatchesTheStartPath pins `k3sm start
// --print-time-bound`: it prints the cut-off the start path enforces
// (install.StartTimeBound plus install.LifecycleMargin) in whole seconds and
// exits 0, before the root check, so nothing else runs.
func TestStartPrintTimeBoundMatchesTheStartPath(t *testing.T) {
	orig := lifecycleGeteuid
	lifecycleGeteuid = func() int {
		t.Error("--print-time-bound reached the root check; it must return before anything else runs")
		return 501
	}
	t.Cleanup(func() { lifecycleGeteuid = orig })

	var stdout, stderr bytes.Buffer
	if code := runStart([]string{"--print-time-bound"}, &stdout, &stderr); code != 0 {
		t.Fatalf("start --print-time-bound exited %d, want 0 (stderr %q)", code, stderr.String())
	}
	want := install.StartTimeBound() + install.LifecycleMargin
	if want%time.Second != 0 {
		t.Fatalf("the start cut-off %s is not a whole number of seconds", want)
	}
	if got, wantOut := stdout.String(), fmt.Sprintf("%d\n", int64(want/time.Second)); got != wantOut {
		t.Errorf("stdout = %q, want %q", got, wantOut)
	}
	if install.StartCutoff() != want {
		t.Errorf("install.StartCutoff() = %s, want StartTimeBound+LifecycleMargin = %s", install.StartCutoff(), want)
	}
	if stderr.Len() != 0 {
		t.Errorf("stderr = %q, want empty", stderr.String())
	}
	if !strings.Contains(startUsage, "--print-time-bound") || !strings.Contains(startUsage, install.StartCutoff().String()) {
		t.Errorf("start help does not state the flag and the cut-off %s:\n%s", install.StartCutoff(), startUsage)
	}
}

// TestLifecycleExitMarksStillCordoned pins the marker a caller matches: a
// start whose daemons are up but whose node stayed cordoned exits 1 with
// install.StillCordonedMarker on stderr, beside the human sentence.
func TestLifecycleExitMarksStillCordoned(t *testing.T) {
	for _, tc := range []struct {
		name       string
		err        error
		wantMarker bool
	}{
		{"still cordoned", fmt.Errorf("%w (gave up after 3 attempts)", install.ErrNodeStillCordoned), true},
		{"other failure", errors.New("bootstrap netd: refused"), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var stderr bytes.Buffer
			if code := lifecycleExit("start", tc.err, &stderr); code != exitLifecycleFailed {
				t.Errorf("exit = %d, want %d", code, exitLifecycleFailed)
			}
			out := stderr.String()
			if got := strings.Contains(out, install.StillCordonedMarker); got != tc.wantMarker {
				t.Errorf("marker %q present = %v, want %v:\n%s", install.StillCordonedMarker, got, tc.wantMarker, out)
			}
			if tc.wantMarker && !strings.Contains(out, "re-run `sudo k3sm start` to uncordon it") {
				t.Errorf("the human sentence is gone:\n%s", out)
			}
		})
	}
}

// TestLifecycleConfigCarriesStdout pins that `k3sm stop` (and `k3sm start`)
// hand the install package the command's stdout as Config.Out, so the result
// lines a stop prints (each vm pod whose grace the stop bound cut) reach the
// operator rather than io.Discard; the logger keeps stderr.
func TestLifecycleConfigCarriesStdout(t *testing.T) {
	var stdout, stderr bytes.Buffer
	cfg := lifecycleConfig(install.NewDarwinSystem(), &stdout, &stderr)
	if cfg.Out != io.Writer(&stdout) {
		t.Errorf("Config.Out = %v, want the command's stdout", cfg.Out)
	}
	if cfg.Logger == nil {
		t.Error("Config.Logger is nil, want the stderr logger")
	}
	if got := lifecycleConfig(install.NewDarwinSystem(), nil, &stderr).Out; got != nil {
		t.Errorf("a verb with no result lines got Out = %v, want nil (discarded)", got)
	}
}

// TestStopThenStartCommandsStayAwake pins the wiring: every command that stops
// the node daemon and starts it again hands the install package a stay-awake
// seam, and the lifecycle verbs also hand it the API server check.
func TestStopThenStartCommandsStayAwake(t *testing.T) {
	var stderr bytes.Buffer
	cfg := lifecycleConfig(install.NewDarwinSystem(), nil, &stderr)
	if cfg.StayAwake == nil {
		t.Error("the lifecycle verbs carry no StayAwake: this Mac can sleep while the daemon is down")
	}
	if cfg.APIServing == nil {
		t.Error("the lifecycle verbs carry no APIServing: a restart would not check the API server")
	}
	cfg.Verdict(install.ErrServerStillStarting)
	cfg.Verdict(install.ErrNodeStillCordoned)
	for _, marker := range []string{install.StillStartingMarker, install.StillCordonedMarker} {
		if !strings.Contains(stderr.String(), marker) {
			t.Errorf("an early verdict does not print %q:\n%s", marker, stderr.String())
		}
	}
	if (installFlags{}).installConfig("", nil, nil).StayAwake == nil {
		t.Error("k3sm install carries no StayAwake: this Mac can sleep during an upgrade")
	}
	if certificateRestartConfig().StayAwake == nil {
		t.Error("k3sm certificate rotate --restart carries no StayAwake: this Mac can sleep during a rotation")
	}
	for _, perform := range []bool{false, true} {
		awake := &countingStayAwake{}
		held := -1
		err := rotateAwake(context.Background(), newLANFakeSys(), install.Config{StayAwakeOptions: install.StayAwakeOptions{StayAwake: awake}}, perform, func() error {
			held = awake.held
			return nil
		})
		if err != nil {
			t.Fatalf("rotateAwake(perform %t): %v", perform, err)
		}
		want := 0
		if perform {
			want = 1
		}
		if held != want || awake.polls != want || awake.held != 0 {
			t.Errorf("perform %t: %d holds during the rotation, %d polls of the daemon's own, %d holds left; want %d, %d, 0", perform, held, awake.polls, awake.held, want, want)
		}
	}
}

// countingStayAwake is an install.StayAwake whose daemon holds its own assertion
// as soon as it is asked.
type countingStayAwake struct{ held, polls int }

func (a *countingStayAwake) PreventSleep(string) (func() error, error) {
	a.held++
	return func() error { a.held--; return nil }, nil
}

func (a *countingStayAwake) HoldsPreventSleep(int) (bool, error) {
	a.polls++
	return true, nil
}

func (a *countingStayAwake) OnBattery() bool { return false }

// TestAPIServing covers the restart's API server check as production builds it:
// what it asks, and which failures are about this Mac's own CA copy, where
// asking again cannot help.
func TestAPIServing(t *testing.T) {
	t.Run("no root-only CA copy", func(t *testing.T) {
		asRoot(t)
		withClusterAnchor(t, absentFile)
		err := apiServing(newLANFakeSys(), t.TempDir())(context.Background())
		if !errors.Is(err, install.ErrNodeIdentity) || errors.Is(err, install.ErrForeignCA) || !strings.Contains(err.Error(), clusterAnchorRemedy) {
			t.Errorf("err = %v, want ErrNodeIdentity alone, with the remedy", err)
		}
	})
	otherCA := &tls.CertificateVerificationError{Err: x509.UnknownAuthorityError{}}
	expired := &tls.CertificateVerificationError{Err: x509.CertificateInvalidError{Reason: x509.Expired}}
	for _, tc := range []struct {
		name         string
		status       int
		err          error
		wantErr      bool
		wantIdentity bool
	}{
		{name: "ready", status: http.StatusOK},
		{name: "not ready", status: http.StatusInternalServerError, wantErr: true},
		{name: "refused", err: syscall.ECONNREFUSED, wantErr: true},
		{name: "a certificate another CA issued", err: otherCA, wantErr: true, wantIdentity: true},
		{name: "an expired certificate", err: expired, wantErr: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var asked []string
			cs, err := kubernetes.NewForConfig(&rest.Config{
				Host: "https://192.0.2.1:6443",
				Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
					asked = append(asked, r.URL.Path)
					if tc.err != nil {
						return nil, tc.err
					}
					return &http.Response{StatusCode: tc.status, Header: http.Header{}, Body: io.NopCloser(strings.NewReader("")), Request: r}, nil
				}),
			})
			if err != nil {
				t.Fatal(err)
			}
			err = askReadyz(context.Background(), cs)
			if (err != nil) != tc.wantErr || errors.Is(err, install.ErrNodeIdentity) != tc.wantIdentity || errors.Is(err, install.ErrForeignCA) != tc.wantIdentity {
				t.Errorf("err = %v; want an error %t, ErrNodeIdentity and ErrForeignCA %t", err, tc.wantErr, tc.wantIdentity)
			}
			if tc.wantIdentity && !strings.Contains(err.Error(), clusterAnchorRemedy) {
				t.Errorf("err names no remedy: %v", err)
			}
			if len(asked) != 1 || asked[0] != "/readyz" {
				t.Errorf("asked %q, want one /readyz", asked)
			}
		})
	}
}

// TestLifecycleExitMarksStillStarting pins the marker of a restart whose server
// only needs time, and that a recorded failure does not carry it.
func TestLifecycleExitMarksStillStarting(t *testing.T) {
	for _, tc := range []struct {
		err  error
		want bool
	}{
		{fmt.Errorf("restart: %w: %w", install.ErrRestartUnverified, install.ErrServerStillStarting), true},
		{fmt.Errorf("restart: %w: %w", install.ErrRestartUnverified, install.ErrAPINotServing), false},
	} {
		var stderr bytes.Buffer
		if code := lifecycleExit("restart", tc.err, &stderr); code != exitLifecycleFailed {
			t.Errorf("%v: exit = %d, want %d", tc.err, code, exitLifecycleFailed)
		}
		if got := strings.Contains(stderr.String(), install.StillStartingMarker+":"); got != tc.want {
			t.Errorf("%v: marker present = %t, want %t:\n%s", tc.err, got, tc.want, stderr.String())
		}
	}
}
