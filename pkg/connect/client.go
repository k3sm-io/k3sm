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
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"time"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/runtime/serializer"
	"k8s.io/client-go/rest"
	"k8s.io/client-go/transport/websocket"

	connectv1alpha1 "k3sm.io/apis/connect/v1alpha1"
	"k3sm.io/apis/connect/wire"
)

// ErrNotServed reports a cluster whose server does not serve the connect API.
var ErrNotServed = errors.New("the server does not serve the connect API (" + connectv1alpha1.GroupName + ")")

// Client calls the connect API through kube-apiserver, as the user of its config.
type Client struct {
	cfg  *rest.Config
	rest rest.Interface
}

// NewClient returns a Client for the cluster and the user of cfg, which it copies.
func NewClient(cfg *rest.Config) (*Client, error) {
	scheme := runtime.NewScheme()
	if err := connectv1alpha1.AddToScheme(scheme); err != nil {
		return nil, fmt.Errorf("connect: register the API's types: %w", err)
	}
	// A refusal is a Status of the core version.
	metav1.AddToGroupVersion(scheme, schema.GroupVersion{Version: "v1"})
	cfg = rest.CopyConfig(cfg)
	cfg.GroupVersion = &connectv1alpha1.SchemeGroupVersion
	cfg.APIPath = "/apis"
	cfg.NegotiatedSerializer = serializer.NewCodecFactory(scheme).WithoutConversion()
	cfg.ContentType, cfg.AcceptContentTypes = runtime.ContentTypeJSON, runtime.ContentTypeJSON
	c, err := rest.RESTClientFor(cfg)
	if err != nil {
		return nil, fmt.Errorf("connect: build the client: %w", err)
	}
	return &Client{cfg: cfg, rest: c}, nil
}

// Open creates a session and returns it as the server did, with its name.
func (c *Client) Open(ctx context.Context, namespace string, s *connectv1alpha1.PodSession) (*connectv1alpha1.PodSession, error) {
	out := &connectv1alpha1.PodSession{}
	err := c.rest.Post().Namespace(namespace).Resource(connectv1alpha1.ResourcePodSessions).Body(s).Do(ctx).Into(out)
	if err != nil {
		return nil, c.explain(ctx, err)
	}
	return out, nil
}

// List returns the sessions of a namespace, or of every namespace for an empty one.
func (c *Client) List(ctx context.Context, namespace string) (*connectv1alpha1.PodSessionList, error) {
	out := &connectv1alpha1.PodSessionList{}
	err := c.rest.Get().NamespaceIfScoped(namespace, namespace != "").Resource(connectv1alpha1.ResourcePodSessions).Do(ctx).Into(out)
	if err != nil {
		return nil, c.explain(ctx, err)
	}
	return out, nil
}

// End ends a session and forgets it.
func (c *Client) End(ctx context.Context, namespace, name string) error {
	err := c.rest.Delete().Namespace(namespace).Resource(connectv1alpha1.ResourcePodSessions).Name(name).Do(ctx).Error()
	if err != nil {
		return c.explain(ctx, err)
	}
	return nil
}

// explain returns ErrNotServed for the failure of a request to a server that does not
// have the API group at all, and any other err as it is.
func (c *Client) explain(ctx context.Context, err error) error {
	if probe := c.rest.Get().AbsPath("/apis/" + connectv1alpha1.GroupName).Do(ctx).Error(); apierrors.IsNotFound(probe) {
		return ErrNotServed
	}
	return err
}

// MessageConn is a WebSocket connection, message by message. ReadMessage answers the
// server's pings. One reader and one writer may use it at once, and Close ends both.
type MessageConn interface {
	ReadMessage() (messageType int, data []byte, err error)
	WriteMessage(messageType int, data []byte) error
	Close() error
}

// Numbers of WebSocket messages, from RFC 6455.
const (
	binaryMessage = 2
	pongMessage   = 10
)

// pongTimeout bounds the write of the answer to a ping.
const pongTimeout = 5 * time.Second

// Attach attaches to a session and returns the connection, for Stream. The
// connection fails when the server, which pings, has been silent for too long.
func (c *Client) Attach(ctx context.Context, namespace, name string, o *connectv1alpha1.PodSessionAttachOptions) (MessageConn, error) {
	req := c.rest.Get().Namespace(namespace).Resource(connectv1alpha1.ResourcePodSessions).Name(name).SubResource(connectv1alpha1.SubresourceAttach)
	for k, v := range attachQuery(o) {
		req = req.Param(k, v)
	}
	if err := req.Error(); err != nil {
		return nil, fmt.Errorf("connect: attach to %q: %w", name, err)
	}
	r, err := http.NewRequestWithContext(ctx, http.MethodGet, req.URL().String(), nil)
	if err != nil {
		return nil, fmt.Errorf("connect: attach to %q: %w", name, err)
	}
	rt, holder, err := websocket.RoundTripperFor(c.cfg)
	if err != nil {
		return nil, fmt.Errorf("connect: build the WebSocket client: %w", err)
	}
	conn, err := websocket.Negotiate(rt, holder, r, wire.Subprotocol)
	if err != nil {
		return nil, c.explain(ctx, err)
	}
	conn.SetReadLimit(wire.MaxFrameBytes)
	alive := func() error {
		return conn.SetReadDeadline(time.Now().Add(wire.PingInterval * (wire.MaxMissedPings + 1)))
	}
	conn.SetPingHandler(func(data string) error {
		// A pong that cannot be written is the next read's or write's to report.
		_ = conn.WriteControl(pongMessage, []byte(data), time.Now().Add(pongTimeout))
		return alive()
	})
	if err := alive(); err != nil {
		_ = conn.Close() // the deadline's error says more
		return nil, fmt.Errorf("connect: attach to %q: %w", name, err)
	}
	return conn, nil
}

// attachQuery returns the query parameters that say what o does.
func attachQuery(o *connectv1alpha1.PodSessionAttachOptions) map[string]string {
	q := map[string]string{}
	set := func(k, v string) {
		if v != "" {
			q[k] = v
		}
	}
	set("attachmentID", o.AttachmentID)
	set("label", o.Label)
	set("seat", o.Seat)
	set("seatClaim", string(o.SeatClaim))
	set("sessionUID", string(o.SessionUID))
	if o.Input {
		q["input"] = "true"
	}
	if o.ResumeOffset != nil {
		q["resumeOffset"] = strconv.FormatInt(*o.ResumeOffset, 10)
	}
	return q
}
