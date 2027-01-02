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
	"net/http"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	runtimev1 "k3sm.io/apis/runtime/v1"
)

// NodeClientCN is the CommonName of the client certificate a connect server shows a
// node's kubelet endpoint. The endpoint admits it to NodePaths and to nothing else,
// and admits no other name there: kube-apiserver's own kubelet client would bring
// every user of nodes/proxy past the rights that a Server checks.
//
// The certificate has no Organization, so it is a user without any right at
// kube-apiserver, which trusts the same CA.
const NodeClientCN = "k3sm-connect-node-client"

// NodePaths returns the paths of a node's session routes: the session methods of
// its runtime as gRPC names them, and none of the runtime's other methods.
func NodePaths() []string {
	return []string{
		runtimev1.Runtime_OpenSession_FullMethodName,
		runtimev1.Runtime_AttachSession_FullMethodName,
		runtimev1.Runtime_EndSession_FullMethodName,
		runtimev1.Runtime_ListSessions_FullMethodName,
	}
}

// NodeHandler serves the session routes of a node over rt, the node's runtime, to
// HTTP/2 requests. It checks no identity: the endpoint around it does.
func NodeHandler(rt runtimev1.RuntimeServer) http.Handler {
	s := grpc.NewServer()
	runtimev1.RegisterRuntimeServer(s, nodeSessions{rt: rt})
	return s
}

// nodeSessions is a runtime reduced to its session methods. Every other method is
// unimplemented, so that a route added by mistake still reaches nothing.
type nodeSessions struct {
	runtimev1.UnimplementedRuntimeServer
	rt runtimev1.RuntimeServer
}

// OpenSession refuses a session that needs proof of a person's presence. Nothing on
// this node enforces that, whatever the server that asks for it checks.
func (n nodeSessions) OpenSession(ctx context.Context, req *runtimev1.OpenSessionRequest) (*runtimev1.OpenSessionResponse, error) {
	if req.GetPresenceRequired() {
		return nil, status.Error(codes.FailedPrecondition, "this node cannot require the presence of a person")
	}
	return n.rt.OpenSession(ctx, req)
}

func (n nodeSessions) AttachSession(stream grpc.BidiStreamingServer[runtimev1.AttachSessionRequest, runtimev1.AttachSessionResponse]) error {
	return n.rt.AttachSession(stream)
}

func (n nodeSessions) EndSession(ctx context.Context, req *runtimev1.EndSessionRequest) (*runtimev1.EndSessionResponse, error) {
	return n.rt.EndSession(ctx, req)
}

func (n nodeSessions) ListSessions(ctx context.Context, req *runtimev1.ListSessionsRequest) (*runtimev1.ListSessionsResponse, error) {
	return n.rt.ListSessions(ctx, req)
}
