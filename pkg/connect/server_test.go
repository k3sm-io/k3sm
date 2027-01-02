//go:build k3sm_flag_pod_connect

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

package connect

import (
	"net/http"
	"strings"
	"testing"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	connectv1alpha1 "k3sm.io/apis/connect/v1alpha1"
	"k3sm.io/apis/connect/wire"
	runtimev1 "k3sm.io/apis/runtime/v1"
)

// TestEachRightIsRequired denies one right at a time and asks for each thing that
// needs it. Nothing refused for a right may have changed or opened anything.
func TestEachRightIsRequired(t *testing.T) {
	const forbidden = metav1.StatusReasonForbidden
	for _, tc := range []struct {
		right, method, path, body string
		reason                    metav1.StatusReason
	}{
		{"create podsessions", http.MethodPost, sessionsPath, shellBody, forbidden},
		{"use connectionkinds", http.MethodPost, sessionsPath, shellBody, wire.ReasonKindNotPermitted},
		{"create pods/exec", http.MethodPost, sessionsPath, shellBody, forbidden},
		{"get podsessions", http.MethodGet, shellPath, "", forbidden},
		{"list podsessions", http.MethodGet, sessionsPath, "", forbidden},
		{"list podsessions", http.MethodGet, apiRoot + "/podsessions", "", forbidden},
		{"delete podsessions", http.MethodDelete, shellPath, "", forbidden},
		{"deletecollection podsessions", http.MethodDelete, sessionsPath, "", forbidden},
		{"get connectionkinds", http.MethodGet, apiRoot + "/connectionkinds/terminal", "", forbidden},
		{"list connectionkinds", http.MethodGet, apiRoot + "/connectionkinds", "", forbidden},
		{"create podsessions/attach", http.MethodGet, shellPath + "/attach", "", forbidden},
		{"use connectionkinds", http.MethodGet, shellPath + "/attach", "", wire.ReasonKindNotPermitted},
		{"create pods/exec", http.MethodGet, shellPath + "/attach", "", forbidden},
		{"create podsessions/input", http.MethodGet, shellPath + "/attach?input=true", "", forbidden},
	} {
		t.Run(tc.right+" for "+tc.method+" "+strings.TrimPrefix(tc.path, apiRoot), func(t *testing.T) {
			e := newEnv(t)
			e.open()
			e.authz.deny("bob", tc.right)
			var header http.Header
			if strings.Contains(tc.path, "/attach") {
				header = upgradeHeader
			}
			e.refused(tc.method, tc.path, "bob", tc.body, header, http.StatusForbidden, tc.reason)
			if opened, starts := e.rt.requests(); len(opened) != 1 || len(starts) != 0 {
				t.Fatalf("the runtime saw %d opens and %d attaches, want alice's open alone", len(opened), len(starts))
			}
			if resp := e.do(http.MethodGet, shellPath, "alice", "", nil, nil); resp.StatusCode != http.StatusOK {
				t.Fatalf("the session is gone: %d", resp.StatusCode)
			}
		})
	}
}

// TestRightsNameTheirObjects pins what is asked of the authorizer at an attach
// with input, because RBAC grants by these names.
func TestRightsNameTheirObjects(t *testing.T) {
	e := newEnv(t)
	e.open()
	e.authz.asked = nil
	e.attach("alice", map[string][]string{"input": {"true"}})
	got := map[string]string{}
	e.authz.mu.Lock()
	for _, a := range e.authz.asked {
		got[rightKey(a)] = a.Group + "|" + a.Namespace + "|" + a.Name
	}
	e.authz.mu.Unlock()
	want := map[string]string{
		"create podsessions/attach": "connect.k3sm.io|default|web.main.shell",
		"create podsessions/input":  "connect.k3sm.io|default|web.main.shell",
		"use connectionkinds":       "connect.k3sm.io|default|terminal",
		"create pods/exec":          "|default|web",
	}
	if len(got) != len(want) {
		t.Errorf("asked for %v, want %v", got, want)
	}
	for k, v := range want {
		if got[k] != v {
			t.Errorf("%s is asked for %q, want %q", k, got[k], v)
		}
	}
}

// TestUnansweredCheckDenies holds that an authorizer that fails denies, even one
// that says yes beside its error.
func TestUnansweredCheckDenies(t *testing.T) {
	e := newEnv(t)
	e.open()
	e.authz.broken = status.Error(codes.Unavailable, "apiserver away")
	e.refused(http.MethodGet, shellPath, "alice", "", nil, http.StatusForbidden, metav1.StatusReasonForbidden)
}

// TestUnauthenticatedIsRefused holds that no path answers a client that the
// authenticator does not know, discovery included.
func TestUnauthenticatedIsRefused(t *testing.T) {
	e := newEnv(t)
	for _, path := range []string{"/apis", apiRoot, sessionsPath, shellPath, "/none"} {
		e.refused(http.MethodGet, path, "", "", nil, http.StatusUnauthorized, metav1.StatusReasonUnauthorized)
	}
}

// TestClientStatusIsIgnored sends a whole status with a create. The opener is the
// authenticated user, in the answer and in what the runtime is told.
func TestClientStatusIsIgnored(t *testing.T) {
	e := newEnv(t)
	body := strings.TrimSuffix(shellBody, "}") + `,"status":{"phase":"Ended","nodeName":"evil","attachments":9,` +
		`"openedBy":{"username":"root","uid":"0"},"exit":{"code":1,"finishedAt":null}}}`
	var got connectv1alpha1.PodSession
	if resp := e.do(http.MethodPost, sessionsPath, "alice", body, nil, &got); resp.StatusCode != http.StatusCreated {
		t.Fatalf("create = %d", resp.StatusCode)
	}
	if by := got.Status.OpenedBy; by == nil || by.Username != "alice" || by.UID != "uid-of-alice" {
		t.Errorf("openedBy = %+v, want alice", by)
	}
	if s := got.Status; s.Phase != connectv1alpha1.PodSessionRunning || s.NodeName != "n1" || s.Attachments != 0 || s.Exit != nil {
		t.Errorf("status = %+v, want the node's", s)
	}
	if got.Name != "web.main.shell" || got.Namespace != "default" || got.UID != "uid-shell" || got.Spec.Terminal == nil || got.Spec.Terminal.Command[0] != "zsh" {
		t.Errorf("object = %+v", got)
	}
	opened, _ := e.rt.requests()
	if by := opened[0].GetOpenedBy(); by.GetUsername() != "alice" || by.GetUid() != "uid-of-alice" {
		t.Errorf("the runtime was told %+v, want alice", by)
	}
	if opened[0].GetPodId() != "pod-web" || opened[0].GetName() != "shell" {
		t.Errorf("the runtime was asked for %+v", opened[0])
	}
}

// TestCreateRefused holds that a create the API does not allow opens nothing.
func TestCreateRefused(t *testing.T) {
	spec := func(s string) string { return `{"spec":` + s + `}` }
	const target = `"podName":"web","container":"main"`
	for _, tc := range []struct {
		name, body string
		code       int
		reason     metav1.StatusReason
	}{
		{"unknown kind", spec(`{"kind":"tunnel",` + target + `,"tunnel":{"port":1}}`), 422, wire.ReasonKindNotSupported},
		{"no kind", spec(`{` + target + `}`), 422, metav1.StatusReasonInvalid},
		{"unknown field", spec(`{"kind":"terminal",` + target + `,"terminal":{"command":["a"]},"openedBy":"root"}`), 422, metav1.StatusReasonInvalid},
		{"presence", spec(`{"kind":"terminal",` + target + `,"terminal":{"command":["a"]},"presenceRequired":true}`), 403, wire.ReasonPresenceRequired},
		{"no command", spec(`{"kind":"terminal",` + target + `,"terminal":{"command":[]}}`), 422, metav1.StatusReasonInvalid},
		{"idle too long", spec(`{"kind":"terminal",` + target + `,"terminal":{"command":["a"]},"idleTTL":"169h"}`), 422, metav1.StatusReasonInvalid},
		{"idle never", spec(`{"kind":"terminal",` + target + `,"terminal":{"command":["a"]},"idleTTL":"0s"}`), 422, metav1.StatusReasonInvalid},
		{"replay too large", spec(`{"kind":"terminal",` + target + `,"terminal":{"command":["a"]},"replayBytes":4194305}`), 422, metav1.StatusReasonInvalid},
		{"size out of range", spec(`{"kind":"terminal",` + target + `,"terminal":{"command":["a"],"rows":65536}}`), 422, metav1.StatusReasonInvalid},
		{"no such container", spec(`{"kind":"terminal","podName":"web","container":"side","terminal":{"command":["a"]}}`), 422, metav1.StatusReasonInvalid},
		{"no such pod", spec(`{"kind":"terminal","podName":"gone","container":"main","terminal":{"command":["a"]}}`), 404, metav1.StatusReasonNotFound},
		{"another namespace", strings.Replace(shellBody, `"name":`, `"namespace":"other","name":`, 1), 400, metav1.StatusReasonBadRequest},
		{"another name", strings.Replace(shellBody, "web.main.shell", "db.main.shell", 1), 422, metav1.StatusReasonInvalid},
		{"too large", strings.Repeat(" ", maxBodyBytes+1), 413, metav1.StatusReasonRequestEntityTooLarge},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := newEnv(t)
			e.refused(http.MethodPost, sessionsPath, "alice", tc.body, nil, tc.code, tc.reason)
			if opened, _ := e.rt.requests(); len(opened) != 0 {
				t.Fatalf("the runtime saw %+v, want nothing", opened)
			}
		})
	}
}

// TestCreateAnswersOfTheRuntime holds what the runtime's refusals become.
func TestCreateAnswersOfTheRuntime(t *testing.T) {
	for _, tc := range []struct {
		runtime codes.Code
		code    int
		reason  metav1.StatusReason
	}{
		{codes.Unimplemented, 422, wire.ReasonKindNotSupported},
		{codes.AlreadyExists, 409, metav1.StatusReasonAlreadyExists},
		{codes.ResourceExhausted, 429, metav1.StatusReasonTooManyRequests},
		{codes.Unavailable, 503, wire.ReasonLinkUnavailable},
		{codes.Internal, 500, metav1.StatusReasonInternalError},
	} {
		t.Run(tc.runtime.String(), func(t *testing.T) {
			e := newEnv(t)
			e.rt.setFail(status.Error(tc.runtime, "secret-command"))
			st := e.refused(http.MethodPost, sessionsPath, "alice", shellBody, nil, tc.code, tc.reason)
			if strings.Contains(st.Message, "secret-command") {
				t.Errorf("the message passes the runtime's on: %q", st.Message)
			}
		})
	}
}

// TestRuntimeMessagesStayOnTheServer holds that what a runtime says about its host is in
// the log and never in an answer.
func TestRuntimeMessagesStayOnTheServer(t *testing.T) {
	const secret = "/private/host/path"
	for _, code := range []codes.Code{
		codes.FailedPrecondition, codes.InvalidArgument, codes.OutOfRange, codes.ResourceExhausted, codes.Unavailable, codes.Internal, codes.PermissionDenied,
	} {
		for _, tc := range []struct {
			method, path, body string
			header             http.Header
		}{
			{http.MethodPost, sessionsPath, shellBody, nil},
			{http.MethodGet, shellPath, "", nil},
			{http.MethodDelete, sessionsPath, "", nil},
			{http.MethodGet, shellPath + "/attach", "", upgradeHeader},
		} {
			t.Run(code.String()+" "+tc.method+" "+tc.path, func(t *testing.T) {
				e := newEnv(t)
				e.rt.setFail(status.Error(code, "no "+secret+" for uid 501"))
				var st metav1.Status
				if resp := e.do(tc.method, tc.path, "alice", tc.body, tc.header, &st); resp.StatusCode < 400 {
					t.Errorf("answer = %d, want a refusal", resp.StatusCode)
				}
				if st.Message == "" || strings.Contains(st.Message, secret) || strings.Contains(st.Message, "501") {
					t.Errorf("message = %q, want one that says nothing of the host", st.Message)
				}
				if !strings.Contains(e.logs.String(), secret) {
					t.Errorf("the log lacks the runtime's message: %s", e.logs)
				}
			})
		}
	}
}

// TestCreateWithoutNameOrForReal covers a random name, the warning for metadata
// that is not kept, and a dry run.
func TestCreateWithoutNameOrForReal(t *testing.T) {
	e := newEnv(t)
	body := strings.Replace(shellBody, `"name":"web.main.shell"`, `"labels":{"a":"b"}`, 1)
	var got connectv1alpha1.PodSession
	resp := e.do(http.MethodPost, sessionsPath+"?dryRun=All", "alice", body, nil, &got)
	if opened, _ := e.rt.requests(); resp.StatusCode != http.StatusCreated || len(opened) != 0 {
		t.Fatalf("dry run = %d and opened %d sessions", resp.StatusCode, len(opened))
	}
	resp = e.do(http.MethodPost, sessionsPath, "alice", body, nil, &got)
	if resp.StatusCode != http.StatusCreated || !strings.HasPrefix(got.Name, "web.main.s-") {
		t.Fatalf("create = %d %q, want a random name", resp.StatusCode, got.Name)
	}
	if w := resp.Header.Get("Warning"); !strings.Contains(w, "not kept") || len(got.Labels) != 0 {
		t.Errorf("warning = %q, labels = %v", w, got.Labels)
	}
}

// TestDeleteForgets holds that a session is gone when its delete is answered, and
// that a uid that is not its own protects it.
func TestDeleteForgets(t *testing.T) {
	e := newEnv(t)
	e.open()
	e.refused(http.MethodDelete, shellPath, "alice", `{"preconditions":{"uid":"old"}}`, nil, http.StatusConflict, metav1.StatusReasonConflict)
	var st metav1.Status
	if resp := e.do(http.MethodDelete, shellPath, "alice", "", nil, &st); resp.StatusCode != http.StatusOK || st.Status != metav1.StatusSuccess {
		t.Fatalf("delete = %d %+v", resp.StatusCode, st)
	}
	e.refused(http.MethodGet, shellPath, "alice", "", nil, http.StatusNotFound, metav1.StatusReasonNotFound)
}

// TestDeleteCollection holds that a collection's delete ends the selected sessions of
// its namespace and no others, and that only a node that is away is passed over.
func TestDeleteCollection(t *testing.T) {
	const all = "web.main.a web.main.b far.main.x"
	for _, tc := range []struct {
		name, query, body string
		lost              bool  // the namespace has a pod on a node that is away
		fail              error // of EndSession, on the node that answers
		code              int
		ended, left       string
		message           string // a part of it
	}{
		{"all of a namespace", "", "", false, nil, 200, "web.main.a web.main.b", "far.main.x", ""},
		{"as the namespace controller asks", "", `{"kind":"DeleteOptions","apiVersion":"v1","propagationPolicy":"Background"}`, false, nil, 200, "web.main.a web.main.b", "far.main.x", ""},
		{"one by name", "?fieldSelector=metadata.name%3Dweb.main.b", "", false, nil, 200, "web.main.b", "web.main.a far.main.x", ""},
		{"none by label", "?labelSelector=app%3Dweb", "", false, nil, 200, "", all, ""},
		{"dry run", "?dryRun=All", "", false, nil, 200, "web.main.a web.main.b", all, ""},
		{"preconditions", "", `{"preconditions":{"uid":"u"}}`, false, nil, 400, "", all, "preconditions"},
		{"another wins", "", "", false, status.Error(codes.NotFound, "gone"), 200, "web.main.a web.main.b", all, ""},
		{"a node is away", "", "", true, nil, 504, "", "far.main.x", `do not answer, and their sessions may still be running: "away"`},
		{"the node times out", "", "", false, status.Error(codes.DeadlineExceeded, "late"), 504, "", all, "not ended: web.main.a, web.main.b"},
		{"the node goes away", "", "", true, status.Error(codes.Unavailable, "down"), 504, "", all, `not ended: web.main.a, web.main.b; these nodes do not answer, and their sessions may still be running: "away"`},
		{"the node cannot", "", "", false, status.Error(codes.Internal, "broken"), 500, "", all, "not ended: web.main.a, web.main.b"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var sessions []*fakeSession
			for _, s := range []struct{ pod, name string }{{"pod-web", "a"}, {"pod-web", "b"}, {"pod-far", "x"}} {
				sessions = append(sessions, &fakeSession{uid: "u", req: &runtimev1.OpenSessionRequest{PodId: s.pod, Container: "main", Name: s.name}})
			}
			rt := &fakeRuntime{sessions: sessions, failEnd: tc.fail}
			pods := fakePods{fakePod("default", "web", "good"), fakePod("other", "far", "good")}
			if tc.lost {
				pods = append(pods, fakePod("default", "lost", "away"))
			}
			e := newEnvWith(t, rt, pods, fakeNodes{"good": serveRuntime(t, rt)})
			names := func(items []connectv1alpha1.PodSession) string {
				var out []string
				for _, it := range items {
					out = append(out, it.Name)
				}
				return strings.Join(out, " ")
			}

			var answer struct {
				Message string                       `json:"message"`
				Items   []connectv1alpha1.PodSession `json:"items"`
			}
			resp := e.do(http.MethodDelete, sessionsPath+tc.query, "alice", tc.body, nil, &answer)
			if got := names(answer.Items); resp.StatusCode != tc.code || got != tc.ended {
				t.Errorf("delete = %d %q, want %d %q", resp.StatusCode, got, tc.code, tc.ended)
			}
			if !strings.Contains(answer.Message, tc.message) {
				t.Errorf("message = %q, want it to say %q", answer.Message, tc.message)
			}
			var left connectv1alpha1.PodSessionList
			e.do(http.MethodGet, apiRoot+"/podsessions", "alice", "", nil, &left)
			if got := names(left.Items); got != tc.left {
				t.Errorf("left = %q, want %q", got, tc.left)
			}
		})
	}
}

// TestListAsksEachNodeForItsOwnPods lists over a node that answers, one that does
// not, one whose build has no sessions, and one that claims another's pod.
func TestListAsksEachNodeForItsOwnPods(t *testing.T) {
	session := func(podID, name string) *fakeSession {
		return &fakeSession{uid: "u", req: &runtimev1.OpenSessionRequest{PodId: podID, Container: "main", Name: name}}
	}
	good := &fakeRuntime{sessions: []*fakeSession{session("pod-web", "b"), session("pod-web", "a"), session("pod-far", "x")}}
	liar := &fakeRuntime{sessions: []*fakeSession{session("pod-web", "forged")}}
	e := newEnvWith(t, good, fakePods{
		fakePod("default", "web", "good"), fakePod("other", "far", "good"), fakePod("default", "db", "liar"),
		fakePod("default", "lost", "away"), fakePod("default", "old", "plain"), fakePod("default", "pending", ""),
	}, fakeNodes{
		"good": serveRuntime(t, good), "liar": serveRuntime(t, liar), "plain": serveRuntime(t, runtimev1.UnimplementedRuntimeServer{}),
	})
	for _, tc := range []struct {
		path string
		want string
	}{
		{sessionsPath, "web.main.a web.main.b"},
		{apiRoot + "/podsessions", "web.main.a web.main.b far.main.x"},
		{sessionsPath + "?fieldSelector=metadata.name%3Dweb.main.b", "web.main.b"},
		{sessionsPath + "?labelSelector=app%3Dweb", ""},
	} {
		t.Run(tc.path, func(t *testing.T) {
			var got connectv1alpha1.PodSessionList
			resp := e.do(http.MethodGet, tc.path, "alice", "", nil, &got)
			var names []string
			for _, it := range got.Items {
				names = append(names, it.Name)
			}
			if s := strings.Join(names, " "); resp.StatusCode != http.StatusOK || s != tc.want || got.Items == nil {
				t.Errorf("list = %d %q, want %q", resp.StatusCode, s, tc.want)
			}
			w := strings.Join(resp.Header.Values("Warning"), "\n")
			if !strings.Contains(w, "away") || !strings.Contains(w, "plain") || strings.Contains(w, "good") {
				t.Errorf("warnings = %q, want away and plain", w)
			}
		})
	}
}

// TestNotServed holds that what the API leaves out is answered 405, and a table
// alone 406, on which kubectl and kube-apiserver fall back.
func TestNotServed(t *testing.T) {
	e := newEnv(t)
	e.open()
	const no = metav1.StatusReasonMethodNotAllowed
	e.refused(http.MethodGet, sessionsPath+"?watch=true", "alice", "", nil, 405, no)
	e.refused(http.MethodPut, shellPath, "alice", shellBody, nil, 405, no)
	e.refused(http.MethodPatch, shellPath, "alice", "{}", nil, 405, no)
	e.refused(http.MethodPost, shellPath+"/attach", "alice", "", upgradeHeader, 405, no)
	e.refused(http.MethodPost, shellPath+"/input", "alice", "", nil, 404, metav1.StatusReasonNotFound)
	aggregated := http.Header{"Accept": {"application/json;g=apidiscovery.k8s.io;v=v2;as=APIGroupDiscoveryList"}}
	e.refused(http.MethodGet, "/apis", "alice", "", aggregated, 406, metav1.StatusReasonNotAcceptable)
	table := http.Header{"Accept": {"application/json;as=Table;v=v1;g=meta.k8s.io,application/json"}}
	if resp := e.do(http.MethodGet, sessionsPath, "alice", "", table, nil); resp.StatusCode != http.StatusOK {
		t.Errorf("a client that also takes JSON got %d", resp.StatusCode)
	}
}

// TestKindsAndDiscovery holds that the kinds are the contract's table and that the
// input right is not advertised as a path.
func TestKindsAndDiscovery(t *testing.T) {
	e := newEnv(t)
	var kinds connectv1alpha1.ConnectionKindList
	e.do(http.MethodGet, apiRoot+"/connectionkinds", "alice", "", nil, &kinds)
	if len(kinds.Items) != len(connectv1alpha1.ConnectionKinds()) || kinds.Items[0].Name != wire.KindTerminal {
		t.Errorf("kinds = %+v", kinds.Items)
	}
	e.refused(http.MethodGet, apiRoot+"/connectionkinds/tunnel", "alice", "", nil, 404, metav1.StatusReasonNotFound)

	var resources metav1.APIResourceList
	e.do(http.MethodGet, apiRoot, "alice", "", nil, &resources)
	var names []string
	for _, r := range resources.APIResources {
		names = append(names, r.Name+"="+strings.Join(r.Verbs, ","))
	}
	want := "connectionkinds=get,list podsessions=create,delete,deletecollection,get,list podsessions/attach=create,get"
	if got := strings.Join(names, " "); got != want {
		t.Errorf("resources = %q, want %q", got, want)
	}
}
