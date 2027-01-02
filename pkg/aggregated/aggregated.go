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

// Package aggregated is the list of API groups that the k3sm server process
// serves itself, behind kube-apiserver's aggregation layer.
//
// A build decides what is on the list: a package that serves a group adds it from
// an init function, and the binary imports that package. A group that is still in
// development does both from files under its own build tag, so a build without the
// tag has nothing to register, publish or serve, and this package names no group.
package aggregated

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/netip"
	"slices"
	"sync"

	"google.golang.org/grpc"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/kubernetes"
)

// API is one API group that this build serves.
type API struct {
	// Name names the API in logs and errors.
	Name string
	// Group is the API group. A server declares it as served before anything
	// removes the APIServices of groups that are not.
	Group string
	// Service is what kube-apiserver reaches the group through. The server's
	// certificate is for its DNS name.
	Service types.NamespacedName
	// Publish applies what sends the group's requests from kube-apiserver to this
	// server: the APIService, its Service and this server's own EndpointSlice.
	Publish func(context.Context, Apply, Endpoint) error
	// Handler returns the handler of the group's paths.
	Handler func(Host) (http.Handler, error)
}

// Apply creates or updates an object by server-side apply under a field manager.
type Apply func(ctx context.Context, obj runtime.Object, fieldManager string) error

// Endpoint is where one server process answers aggregated requests.
type Endpoint struct {
	// Node is the server's node name.
	Node string
	// Address and Port are where kube-apiserver dials the server. Kubernetes
	// refuses a loopback address in an EndpointSlice.
	Address netip.Addr
	Port    int32
	// CABundle is the PEM of the CA that issued the serving certificate.
	CABundle []byte
}

// ErrNoEndpoint reports an address that no EndpointSlice can carry. A server with
// no other address does not serve an aggregated API.
var ErrNoEndpoint = errors.New("aggregated: the server has no address that a Service can reach")

// Check returns an error unless a Service can point at e.
func (e Endpoint) Check() error {
	a := e.Address
	if !a.IsValid() || a.IsLoopback() || a.IsUnspecified() || a.IsMulticast() || a.IsLinkLocalUnicast() {
		return fmt.Errorf("%w: %s", ErrNoEndpoint, a)
	}
	switch {
	case e.Node == "":
		return errors.New("aggregated: the endpoint has no node name")
	case e.Port < 1 || e.Port > 65535:
		return fmt.Errorf("aggregated: endpoint port %d is out of range", e.Port)
	case len(e.CABundle) == 0:
		return errors.New("aggregated: the endpoint has no CA bundle")
	}
	return nil
}

// Host is what the server process gives an API's handler.
type Host struct {
	// Client is the server's own client of the cluster.
	Client kubernetes.Interface
	// Reviews is a client for SubjectAccessReviews alone. It has a request budget of
	// its own, so that what users ask for cannot delay Client, or the reverse.
	Reviews kubernetes.Interface
	// RequestHeaderCA is the PEM of the CA that issued kube-apiserver's
	// front-proxy client certificate.
	RequestHeaderCA []byte
	// NodeConn returns a connection to the runtime of a node.
	NodeConn func(ctx context.Context, node string) (grpc.ClientConnInterface, error)
	// Log may be nil.
	Log *slog.Logger
}

var (
	mu       sync.Mutex // guards apis and declared
	apis     []API
	declared = map[string]bool{}
)

// Register adds an API to the list. It is called from init functions.
func Register(a API) {
	mu.Lock()
	defer mu.Unlock()
	apis = append(apis, a)
}

// APIs returns the APIs this build serves, in the order they registered.
func APIs() []API {
	mu.Lock()
	defer mu.Unlock()
	return slices.Clone(apis)
}

// Declare returns the group of every API on the list, for the caller to declare as
// served to what removes the registrations of unserved ones, and notes that it did.
func Declare() []string {
	mu.Lock()
	defer mu.Unlock()
	var groups []string
	for _, a := range apis {
		declared[a.Group] = true
		groups = append(groups, a.Group)
	}
	return groups
}

// Declared reports whether Declare has returned group. An API is not published
// before: this server's own clean-up would take it for another build's.
func Declared(group string) bool {
	mu.Lock()
	defer mu.Unlock()
	return declared[group]
}
