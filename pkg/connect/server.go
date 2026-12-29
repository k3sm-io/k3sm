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
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"mime"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/fields"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/apimachinery/pkg/types"
	utilnet "k8s.io/apimachinery/pkg/util/net"
	utilrand "k8s.io/apimachinery/pkg/util/rand"
	"k8s.io/apiserver/pkg/authentication/authenticator"
	"k8s.io/apiserver/pkg/authentication/user"
	"k8s.io/utils/clock"

	connectv1alpha1 "k3sm.io/apis/connect/v1alpha1"
	runtimev1 "k3sm.io/apis/runtime/v1"
)

const (
	// nodeTimeout is how long one node may take to answer a call.
	nodeTimeout = 5 * time.Second
	// openTimeout is how long a node may take to open a session.
	openTimeout = 30 * time.Second
	// maxBodyBytes bounds a request's body.
	maxBodyBytes = 1 << 20
)

// SessionRuntime is the part of a node's runtime that holds sessions. A
// runtimev1.RuntimeClient is one.
type SessionRuntime interface {
	OpenSession(ctx context.Context, in *runtimev1.OpenSessionRequest, opts ...grpc.CallOption) (*runtimev1.OpenSessionResponse, error)
	AttachSession(ctx context.Context, opts ...grpc.CallOption) (grpc.BidiStreamingClient[runtimev1.AttachSessionRequest, runtimev1.AttachSessionResponse], error)
	EndSession(ctx context.Context, in *runtimev1.EndSessionRequest, opts ...grpc.CallOption) (*runtimev1.EndSessionResponse, error)
	ListSessions(ctx context.Context, in *runtimev1.ListSessionsRequest, opts ...grpc.CallOption) (*runtimev1.ListSessionsResponse, error)
}

// Nodes finds the runtime of a node by the node's name.
type Nodes interface {
	Runtime(ctx context.Context, node string) (SessionRuntime, error)
}

// Pods reads pods. Get returns a NotFound status error for a pod that is not
// there, and List returns the pods of every namespace for an empty one.
type Pods interface {
	Get(ctx context.Context, namespace, name string) (*corev1.Pod, error)
	List(ctx context.Context, namespace string) ([]corev1.Pod, error)
}

// Config is what a Server needs. Clock and Log may be nil.
type Config struct {
	Authenticator authenticator.Request
	Authorizer    Authorizer
	Pods          Pods
	Nodes         Nodes
	Clock         clock.WithTicker
	Log           *slog.Logger
}

// Server serves the paths of the connect API group. It keeps no session.
//
// The http.Server around it must speak HTTP/1.1, which a WebSocket needs, and must
// cancel its base context when it stops: that is what ends open attachments.
type Server struct {
	cfg Config
	log *slog.Logger
	mux *http.ServeMux
}

// NewServer returns a Server. It fails when a required part of cfg is missing.
func NewServer(cfg Config) (*Server, error) {
	if cfg.Authenticator == nil || cfg.Authorizer == nil || cfg.Pods == nil || cfg.Nodes == nil {
		return nil, errors.New("connect: a server needs an authenticator, an authorizer, pods and nodes")
	}
	if cfg.Clock == nil {
		cfg.Clock = clock.RealClock{}
	}
	s := &Server{cfg: cfg, log: cfg.Log, mux: http.NewServeMux()}
	if s.log == nil {
		s.log = slog.Default()
	}

	group := "/apis/" + connectv1alpha1.GroupName
	version := "/apis/" + connectv1alpha1.SchemeGroupVersion.String()
	kinds := version + "/" + connectv1alpha1.ResourceConnectionKinds
	sessions := version + "/namespaces/{namespace}/" + connectv1alpha1.ResourcePodSessions
	get := func(e endpoint) map[string]endpoint { return map[string]endpoint{http.MethodGet: e} }

	s.handle("/", nil)
	s.handle("/apis", get(s.serveGroups))
	s.handle(group, get(s.serveGroup))
	s.handle(version, get(s.serveResources))
	s.handle(kinds, get(s.listKinds))
	s.handle(kinds+"/{name}", get(s.getKind))
	s.handle(version+"/"+connectv1alpha1.ResourcePodSessions, get(s.listSessions))
	s.handle(sessions, map[string]endpoint{http.MethodGet: s.listSessions, http.MethodPost: s.createSession})
	s.handle(sessions+"/{name}", map[string]endpoint{http.MethodGet: s.getSession, http.MethodDelete: s.deleteSession})
	s.handle(sessions+"/{name}/"+connectv1alpha1.SubresourceAttach, get(s.attach))
	return s, nil
}

// ServeHTTP serves one request.
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) { s.mux.ServeHTTP(w, r) }

// endpoint answers a request of an authenticated user. It has written nothing when
// it returns an error.
type endpoint func(w http.ResponseWriter, r *http.Request, u user.Info) error

// handle serves the methods of one path pattern, after authentication. No methods
// means that nothing is there.
func (s *Server) handle(pattern string, methods map[string]endpoint) {
	s.mux.HandleFunc(pattern, func(w http.ResponseWriter, r *http.Request) {
		if err := s.serve(w, r, methods); err != nil {
			st := statusOf(err)
			if st.Code >= http.StatusInternalServerError {
				s.log.Error("request failed", "method", r.Method, "path", r.URL.Path, "err", err)
			}
			writeJSON(w, int(st.Code), st)
		}
	})
}

func (s *Server) serve(w http.ResponseWriter, r *http.Request, methods map[string]endpoint) error {
	resp, ok, err := s.cfg.Authenticator.AuthenticateRequest(r)
	if err != nil || !ok || resp.User.GetName() == "" {
		if err != nil {
			s.log.Warn("refused a client that is not the front proxy", "remote", r.RemoteAddr, "err", err)
		}
		return apierrors.NewUnauthorized("the client is not kube-apiserver's front proxy, or names no user")
	}
	if methods == nil {
		return refuse(http.StatusNotFound, metav1.StatusReasonNotFound, "the server could not find the requested resource")
	}
	e, ok := methods[r.Method]
	if !ok {
		return methodNotAllowed(strings.ToLower(r.Method))
	}
	if !acceptsJSON(r.Header.Values("Accept")) {
		return refuse(http.StatusNotAcceptable, metav1.StatusReasonNotAcceptable, "only application/json is served")
	}
	return e(w, r, resp.User)
}

func methodNotAllowed(verb string) error {
	return apierrors.NewMethodNotSupported(connectv1alpha1.Resource(connectv1alpha1.ResourcePodSessions), verb)
}

// acceptsJSON reports whether a client takes plain JSON objects. A media type with
// an "as" parameter asks for another shape, a table or aggregated discovery, and a
// client that takes nothing else must be told so: kube-apiserver falls back to
// plain discovery on that answer.
func acceptsJSON(accept []string) bool {
	named := false
	for _, clause := range strings.Split(strings.Join(accept, ","), ",") {
		if strings.TrimSpace(clause) == "" {
			continue
		}
		named = true
		mediaType, params, err := mime.ParseMediaType(clause)
		if err != nil || params["as"] != "" {
			continue
		}
		switch mediaType {
		case "application/json", "application/*", "*/*":
			return true
		}
	}
	return !named
}

func groupInfo() metav1.APIGroup {
	gv := metav1.GroupVersionForDiscovery{
		GroupVersion: connectv1alpha1.SchemeGroupVersion.String(),
		Version:      connectv1alpha1.SchemeGroupVersion.Version,
	}
	return metav1.APIGroup{
		TypeMeta:         metav1.TypeMeta{APIVersion: "v1", Kind: "APIGroup"},
		Name:             connectv1alpha1.GroupName,
		Versions:         []metav1.GroupVersionForDiscovery{gv},
		PreferredVersion: gv,
	}
}

func (s *Server) serveGroups(w http.ResponseWriter, _ *http.Request, _ user.Info) error {
	writeJSON(w, http.StatusOK, metav1.APIGroupList{
		TypeMeta: metav1.TypeMeta{APIVersion: "v1", Kind: "APIGroupList"},
		Groups:   []metav1.APIGroup{groupInfo()},
	})
	return nil
}

func (s *Server) serveGroup(w http.ResponseWriter, _ *http.Request, _ user.Info) error {
	writeJSON(w, http.StatusOK, groupInfo())
	return nil
}

// serveResources lists what is served. The input right is not a path, so it is not
// among them.
func (s *Server) serveResources(w http.ResponseWriter, _ *http.Request, _ user.Info) error {
	writeJSON(w, http.StatusOK, metav1.APIResourceList{
		TypeMeta:     metav1.TypeMeta{APIVersion: "v1", Kind: "APIResourceList"},
		GroupVersion: connectv1alpha1.SchemeGroupVersion.String(),
		APIResources: []metav1.APIResource{
			{Name: connectv1alpha1.ResourceConnectionKinds, SingularName: "connectionkind", Kind: "ConnectionKind", Verbs: metav1.Verbs{"get", "list"}},
			{Name: connectv1alpha1.ResourcePodSessions, SingularName: "podsession", Namespaced: true, Kind: "PodSession", Verbs: metav1.Verbs{"create", "delete", "get", "list"}},
			{Name: connectv1alpha1.ResourcePodSessions + "/" + connectv1alpha1.SubresourceAttach, Namespaced: true, Kind: "PodSessionAttachOptions", Verbs: metav1.Verbs{"create", "get"}},
		},
	})
	return nil
}

func (s *Server) listKinds(w http.ResponseWriter, r *http.Request, u user.Info) error {
	sel, err := parseListQuery(r)
	if err != nil {
		return err
	}
	if err := s.authorize(r.Context(), u, own("list", connectv1alpha1.ResourceConnectionKinds, "", "", sel.name())); err != nil {
		return err
	}
	out := connectv1alpha1.ConnectionKindList{
		TypeMeta: metav1.TypeMeta{APIVersion: connectv1alpha1.SchemeGroupVersion.String(), Kind: "ConnectionKindList"},
		Items:    []connectv1alpha1.ConnectionKind{},
	}
	for _, k := range connectv1alpha1.ConnectionKinds() {
		if sel.matches("", k.Name) {
			out.Items = append(out.Items, k)
		}
	}
	writeJSON(w, http.StatusOK, out)
	return nil
}

func (s *Server) getKind(w http.ResponseWriter, r *http.Request, u user.Info) error {
	name := r.PathValue("name")
	if err := s.authorize(r.Context(), u, own("get", connectv1alpha1.ResourceConnectionKinds, "", "", name)); err != nil {
		return err
	}
	k, ok := connectv1alpha1.LookupKind(name)
	if !ok {
		return apierrors.NewNotFound(connectv1alpha1.Resource(connectv1alpha1.ResourceConnectionKinds), name)
	}
	writeJSON(w, http.StatusOK, k)
	return nil
}

// createSession opens a session on the node of its pod.
func (s *Server) createSession(w http.ResponseWriter, r *http.Request, u user.Info) error {
	ctx, namespace := r.Context(), r.PathValue("namespace")
	if err := s.authorize(ctx, u, own("create", connectv1alpha1.ResourcePodSessions, "", namespace, "")); err != nil {
		return err
	}
	dryRun, err := parseDryRun(r.URL.Query()["dryRun"])
	if err != nil {
		return err
	}
	if t, _, err := mime.ParseMediaType(r.Header.Get("Content-Type")); r.Header.Get("Content-Type") != "" && (err != nil || t != "application/json") {
		return refuse(http.StatusUnsupportedMediaType, metav1.StatusReasonUnsupportedMediaType, "only application/json is accepted")
	}
	body, err := readBody(w, r)
	if err != nil {
		return err
	}
	obj, err := connectv1alpha1.DecodeCreate(body)
	switch {
	case errors.Is(err, connectv1alpha1.ErrKindNotSupported):
		return kindNotSupported("%v", err)
	case err != nil:
		return invalid("%v", err)
	}
	if (obj.APIVersion != "" && obj.APIVersion != connectv1alpha1.SchemeGroupVersion.String()) || (obj.Kind != "" && obj.Kind != "PodSession") {
		return apierrors.NewBadRequest("the object is not a PodSession of " + connectv1alpha1.SchemeGroupVersion.String())
	}
	if obj.Namespace != "" && obj.Namespace != namespace {
		return apierrors.NewBadRequest("the object's namespace is not the request's")
	}
	kind, ok := connectv1alpha1.LookupKind(obj.Spec.Kind)
	if !ok {
		return kindNotSupported("kind %q", obj.Spec.Kind)
	}
	name, session, err := nameSession(obj)
	if err != nil {
		return err
	}
	if err := checkSpec(&obj.Spec, kind); err != nil {
		return err
	}
	if err := s.authorize(ctx, u, targetRights(kind, namespace, obj.Spec.PodName)...); err != nil {
		return err
	}

	pod, err := s.cfg.Pods.Get(ctx, namespace, obj.Spec.PodName)
	if err != nil {
		return err
	}
	if !hasContainer(pod, obj.Spec.Container) {
		return invalid("spec.container: pod %q has no container %q", pod.Name, obj.Spec.Container)
	}
	node := pod.Spec.NodeName
	if node == "" {
		return apierrors.NewConflict(connectv1alpha1.Resource(connectv1alpha1.ResourcePodSessions), name, errors.New("the pod is not on a node yet"))
	}
	if len(obj.Labels)+len(obj.Annotations)+len(obj.Finalizers)+len(obj.OwnerReferences) > 0 {
		s.warn(w, "labels, annotations, finalizers and owner references of a podsession are not kept")
	}
	if dryRun {
		out := &connectv1alpha1.PodSession{ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: namespace}, Spec: obj.Spec}
		out.TypeMeta = metav1.TypeMeta{APIVersion: connectv1alpha1.SchemeGroupVersion.String(), Kind: "PodSession"}
		out.Status.NodeName = node
		out.Status.OpenedBy = toSubject(subjectOf(u))
		writeJSON(w, http.StatusCreated, out)
		return nil
	}

	rt, err := s.runtime(ctx, node)
	if err != nil {
		return err
	}
	callCtx, cancel := context.WithTimeout(ctx, openTimeout)
	defer cancel()
	resp, err := rt.OpenSession(callCtx, openRequest(&obj.Spec, pod, session, u))
	switch status.Code(err) {
	case codes.OK:
	case codes.Unimplemented:
		return kindNotSupported("node %q does not hold sessions of kind %s", node, kind.Name)
	case codes.AlreadyExists:
		return apierrors.NewAlreadyExists(connectv1alpha1.Resource(connectv1alpha1.ResourcePodSessions), name)
	case codes.FailedPrecondition:
		return apierrors.NewConflict(connectv1alpha1.Resource(connectv1alpha1.ResourcePodSessions), name, errors.New(status.Convert(err).Message()))
	case codes.NotFound:
		return apierrors.NewConflict(connectv1alpha1.Resource(connectv1alpha1.ResourcePodSessions), name, errors.New("the pod or its container is not running on its node"))
	default:
		return s.runtimeError(err, node, name)
	}
	writeJSON(w, http.StatusCreated, toPodSession(resp.GetStatus(), pod, name))
	return nil
}

// nameSession returns the object's name and the session's own. An object without a
// name gets a random one.
func nameSession(obj *connectv1alpha1.PodSession) (name, session string, err error) {
	if obj.Name != "" {
		_, _, session, err := connectv1alpha1.ParseSessionName(obj.Name)
		if err != nil {
			return "", "", invalid("%v", err)
		}
		return obj.Name, session, nil
	}
	if obj.GenerateName != "" {
		return "", "", invalid("metadata.generateName is not supported: leave the name out for a random one")
	}
	session = "s-" + utilrand.String(8)
	name, err = connectv1alpha1.SessionName(obj.Spec.PodName, obj.Spec.Container, session)
	if err != nil {
		return "", "", invalid("%v", err)
	}
	return name, session, nil
}

func hasContainer(pod *corev1.Pod, name string) bool {
	named := func(c corev1.Container) bool { return c.Name == name }
	return slices.ContainsFunc(pod.Spec.Containers, named) || slices.ContainsFunc(pod.Spec.InitContainers, named) ||
		slices.ContainsFunc(pod.Spec.EphemeralContainers, func(c corev1.EphemeralContainer) bool { return c.Name == name })
}

// target is where the session of an object's name lives.
type target struct {
	name    string // the object's
	pod     *corev1.Pod
	session string // the session's own
	// container is the container that holds it.
	container string
	runtime   SessionRuntime
}

// target finds the pod and the node that the name of a session leads to.
func (s *Server) target(ctx context.Context, namespace, name string) (*target, error) {
	podName, container, session, err := connectv1alpha1.ParseSessionName(name)
	if err != nil {
		return nil, notFound(name)
	}
	pod, err := s.cfg.Pods.Get(ctx, namespace, podName)
	if apierrors.IsNotFound(err) || (err == nil && pod.Spec.NodeName == "") {
		return nil, notFound(name)
	}
	if err != nil {
		return nil, err
	}
	rt, err := s.runtime(ctx, pod.Spec.NodeName)
	if err != nil {
		return nil, err
	}
	return &target{name: name, pod: pod, session: session, container: container, runtime: rt}, nil
}

func (s *Server) runtime(ctx context.Context, node string) (SessionRuntime, error) {
	ctx, cancel := context.WithTimeout(ctx, nodeTimeout)
	defer cancel()
	rt, err := s.cfg.Nodes.Runtime(ctx, node)
	if err != nil {
		s.log.Warn("cannot reach a node's runtime", "node", node, "err", err)
		return nil, linkUnavailable(node)
	}
	return rt, nil
}

// find returns the target's session as its node reports it.
func (s *Server) find(ctx context.Context, t *target) (*runtimev1.SessionStatus, error) {
	ctx, cancel := context.WithTimeout(ctx, nodeTimeout)
	defer cancel()
	resp, err := t.runtime.ListSessions(ctx, &runtimev1.ListSessionsRequest{PodId: string(t.pod.UID), Container: t.container})
	if err != nil {
		return nil, s.runtimeError(err, t.pod.Spec.NodeName, t.name)
	}
	for _, st := range resp.GetSessions() {
		if st.GetPodId() == string(t.pod.UID) && st.GetContainer() == t.container && st.GetName() == t.session {
			return st, nil
		}
	}
	return nil, notFound(t.name)
}

func (s *Server) getSession(w http.ResponseWriter, r *http.Request, u user.Info) error {
	ctx, namespace, name := r.Context(), r.PathValue("namespace"), r.PathValue("name")
	if err := s.authorize(ctx, u, own("get", connectv1alpha1.ResourcePodSessions, "", namespace, name)); err != nil {
		return err
	}
	t, err := s.target(ctx, namespace, name)
	if err != nil {
		return err
	}
	st, err := s.find(ctx, t)
	if err != nil {
		return err
	}
	writeJSON(w, http.StatusOK, toPodSession(st, t.pod, name))
	return nil
}

// deleteSession ends a session and forgets it before it answers.
func (s *Server) deleteSession(w http.ResponseWriter, r *http.Request, u user.Info) error {
	ctx, namespace, name := r.Context(), r.PathValue("namespace"), r.PathValue("name")
	if err := s.authorize(ctx, u, own("delete", connectv1alpha1.ResourcePodSessions, "", namespace, name)); err != nil {
		return err
	}
	body, err := readBody(w, r)
	if err != nil {
		return err
	}
	var opts metav1.DeleteOptions
	if len(body) > 0 {
		if err := json.Unmarshal(body, &opts); err != nil {
			return apierrors.NewBadRequest("the body is not DeleteOptions in JSON")
		}
	}
	dryRun, err := parseDryRun(append(opts.DryRun, r.URL.Query()["dryRun"]...))
	if err != nil {
		return err
	}
	t, err := s.target(ctx, namespace, name)
	if err != nil {
		return err
	}
	st, err := s.find(ctx, t)
	if err != nil {
		return err
	}
	conflict := func(why string) error {
		return apierrors.NewConflict(connectv1alpha1.Resource(connectv1alpha1.ResourcePodSessions), name, errors.New(why))
	}
	if p := opts.Preconditions; p != nil {
		if p.UID != nil && string(*p.UID) != st.GetUid() {
			return conflict("the session's uid is not the precondition's")
		}
		if p.ResourceVersion != nil && *p.ResourceVersion != "" {
			return conflict("a podsession has no resource version")
		}
	}
	if !dryRun {
		callCtx, cancel := context.WithTimeout(ctx, nodeTimeout)
		defer cancel()
		_, err := t.runtime.EndSession(callCtx, &runtimev1.EndSessionRequest{
			PodId: string(t.pod.UID), Container: t.container, Name: t.session, Uid: st.GetUid(),
		})
		if status.Code(err) == codes.FailedPrecondition {
			return conflict("the name is another session's now")
		}
		if err != nil {
			return s.runtimeError(err, t.pod.Spec.NodeName, name)
		}
	}
	writeJSON(w, http.StatusOK, metav1.Status{
		TypeMeta: metav1.TypeMeta{APIVersion: "v1", Kind: "Status"},
		Status:   metav1.StatusSuccess,
		Details: &metav1.StatusDetails{
			Name: name, Group: connectv1alpha1.GroupName, Kind: connectv1alpha1.ResourcePodSessions, UID: types.UID(st.GetUid()),
		},
	})
	return nil
}

// listSessions lists the sessions of a namespace, or of all of them. It asks the
// nodes that have pods there all at once, leaves out one that does not answer and
// names it in a warning.
func (s *Server) listSessions(w http.ResponseWriter, r *http.Request, u user.Info) error {
	ctx, namespace := r.Context(), r.PathValue("namespace")
	sel, err := parseListQuery(r)
	if err != nil {
		return err
	}
	if err := s.authorize(ctx, u, own("list", connectv1alpha1.ResourcePodSessions, "", namespace, sel.name())); err != nil {
		return err
	}
	pods, err := s.cfg.Pods.List(ctx, namespace)
	if err != nil {
		return err
	}
	// A node is believed about the pods bound to it and no others.
	byNode := map[string]map[string]*corev1.Pod{}
	for i := range pods {
		p := &pods[i]
		if p.Spec.NodeName == "" {
			continue
		}
		if byNode[p.Spec.NodeName] == nil {
			byNode[p.Spec.NodeName] = map[string]*corev1.Pod{}
		}
		byNode[p.Spec.NodeName][string(p.UID)] = p
	}

	out := connectv1alpha1.PodSessionList{
		TypeMeta: metav1.TypeMeta{APIVersion: connectv1alpha1.SchemeGroupVersion.String(), Kind: "PodSessionList"},
		Items:    []connectv1alpha1.PodSession{},
	}
	var (
		mu       sync.Mutex // guards out.Items and warnings
		warnings []string
		wg       sync.WaitGroup
	)
	for node, podsByID := range byNode {
		wg.Go(func() {
			items, err := s.listNode(ctx, node, podsByID)
			mu.Lock()
			defer mu.Unlock()
			switch {
			case status.Code(err) == codes.Unimplemented:
				warnings = append(warnings, "node "+strconv.Quote(node)+" does not hold sessions")
			case err != nil:
				warnings = append(warnings, "node "+strconv.Quote(node)+" does not answer; its sessions are left out")
			}
			for _, it := range items {
				if sel.matches(it.Namespace, it.Name) {
					out.Items = append(out.Items, it)
				}
			}
		})
	}
	wg.Wait()
	slices.Sort(warnings)
	for _, text := range warnings {
		s.warn(w, text)
	}
	slices.SortFunc(out.Items, func(a, b connectv1alpha1.PodSession) int {
		if c := strings.Compare(a.Namespace, b.Namespace); c != 0 {
			return c
		}
		return strings.Compare(a.Name, b.Name)
	})
	writeJSON(w, http.StatusOK, out)
	return nil
}

// listNode returns the sessions that a node holds in the given pods.
func (s *Server) listNode(ctx context.Context, node string, pods map[string]*corev1.Pod) ([]connectv1alpha1.PodSession, error) {
	ctx, cancel := context.WithTimeout(ctx, nodeTimeout)
	defer cancel()
	rt, err := s.cfg.Nodes.Runtime(ctx, node)
	if err != nil {
		return nil, err
	}
	resp, err := rt.ListSessions(ctx, &runtimev1.ListSessionsRequest{})
	if err != nil {
		return nil, err
	}
	var out []connectv1alpha1.PodSession
	for _, st := range resp.GetSessions() {
		pod := pods[st.GetPodId()]
		if pod == nil {
			continue
		}
		name, err := connectv1alpha1.SessionName(pod.Name, st.GetContainer(), st.GetName())
		if err != nil {
			s.log.Warn("a node holds a session whose name does not follow the API", "node", node, "pod", pod.Name)
			continue
		}
		out = append(out, *toPodSession(st, pod, name))
	}
	return out, nil
}

// warn adds a warning that kubectl prints.
func (s *Server) warn(w http.ResponseWriter, text string) {
	h, err := utilnet.NewWarningHeader(299, "-", text)
	if err != nil {
		s.log.Warn("cannot send a warning", "text", text, "err", err)
		return
	}
	w.Header().Add("Warning", h)
}

// selection is the part of a list a client asked for.
type selection struct {
	labels labels.Selector
	fields fields.Selector
}

// parseListQuery reads the selectors of a list request. No object has a label.
func parseListQuery(r *http.Request) (selection, error) {
	q := r.URL.Query()
	if v := q.Get("watch"); v != "" {
		if watch, err := strconv.ParseBool(v); err != nil || watch {
			return selection{}, methodNotAllowed("watch")
		}
	}
	ls, err := labels.Parse(q.Get("labelSelector"))
	if err != nil {
		return selection{}, apierrors.NewBadRequest("labelSelector: " + err.Error())
	}
	fs, err := fields.ParseSelector(q.Get("fieldSelector"))
	if err != nil {
		return selection{}, apierrors.NewBadRequest("fieldSelector: " + err.Error())
	}
	for _, req := range fs.Requirements() {
		if req.Field != "metadata.name" && req.Field != "metadata.namespace" {
			return selection{}, apierrors.NewBadRequest("fieldSelector: only metadata.name and metadata.namespace are served")
		}
	}
	return selection{ls, fs}, nil
}

// name is the one object name the selection asks for, or "". The list right is
// checked for that name, as kube-apiserver does.
func (s selection) name() string {
	name, _ := s.fields.RequiresExactMatch("metadata.name")
	return name
}

func (s selection) matches(namespace, name string) bool {
	return s.labels.Matches(labels.Set{}) && s.fields.Matches(fields.Set{"metadata.name": name, "metadata.namespace": namespace})
}

func parseDryRun(values []string) (bool, error) {
	for _, v := range values {
		if v != metav1.DryRunAll {
			return false, apierrors.NewBadRequest("dryRun: only All is supported")
		}
	}
	return len(values) > 0, nil
}

func readBody(w http.ResponseWriter, r *http.Request) ([]byte, error) {
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxBodyBytes))
	var tooLarge *http.MaxBytesError
	switch {
	case errors.As(err, &tooLarge):
		return nil, apierrors.NewRequestEntityTooLargeError("the most is " + strconv.Itoa(maxBodyBytes) + " bytes")
	case err != nil:
		return nil, apierrors.NewBadRequest("the body could not be read")
	}
	return body, nil
}
