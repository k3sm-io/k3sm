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
	"encoding/base64"
	"errors"
	"fmt"
	"net/http"

	"google.golang.org/grpc"
	corev1 "k8s.io/api/core/v1"
	discoveryv1 "k8s.io/api/discovery/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/apimachinery/pkg/util/intstr"
	"k8s.io/client-go/kubernetes"
	"k8s.io/utils/ptr"

	connectv1alpha1 "k3sm.io/apis/connect/v1alpha1"
	runtimev1 "k3sm.io/apis/runtime/v1"

	"k3sm.io/k3sm/pkg/addons"
	"k3sm.io/k3sm/pkg/aggregated"
)

const (
	// ServiceName and ServiceNamespace name the Service that kube-apiserver
	// reaches the connect servers through. It has no selector: each server writes
	// its own EndpointSlice.
	ServiceName      = "k3sm-connect"
	ServiceNamespace = "kube-system"

	servicePort     = 443
	servicePortName = "https"
	sliceManager    = "connect.k3sm.io"
)

func init() {
	aggregated.Register(aggregated.API{
		Name:    "connect",
		Group:   connectv1alpha1.GroupName,
		Service: types.NamespacedName{Namespace: ServiceNamespace, Name: ServiceName},
		Publish: publish,
		Handler: handler,
	})
}

// errNotDeclared reports a registration that the server's clean-up of unserved
// APIs would remove.
var errNotDeclared = errors.New("connect: the server has not declared that it serves the API group")

// groupDeclared is aggregated.Declared, but for a test.
var groupDeclared = aggregated.Declared

// publish applies what sends the group's requests to e. The APIService is last, so
// that it never points at a Service that is not there.
func publish(ctx context.Context, apply aggregated.Apply, e aggregated.Endpoint) error {
	if !groupDeclared(connectv1alpha1.GroupName) {
		return errNotDeclared
	}
	objs, err := objects(e)
	if err != nil {
		return err
	}
	for _, obj := range objs {
		if err := apply(ctx, obj, addons.AggregatedAPIFieldManager); err != nil {
			return fmt.Errorf("connect: apply %s: %w", obj.GetObjectKind().GroupVersionKind().Kind, err)
		}
	}
	return nil
}

// objects returns the Service, e's own EndpointSlice and the APIService. There is no
// RBAC among them: a cluster administrator grants the API's rights.
func objects(e aggregated.Endpoint) ([]runtime.Object, error) {
	if err := e.Check(); err != nil {
		return nil, err
	}
	gv := connectv1alpha1.SchemeGroupVersion
	apiService := &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": "apiregistration.k8s.io/v1",
		"kind":       "APIService",
		"metadata":   map[string]any{"name": gv.Version + "." + gv.Group},
		"spec": map[string]any{
			"group":                gv.Group,
			"version":              gv.Version,
			"groupPriorityMinimum": int64(100),
			"versionPriority":      int64(100),
			"caBundle":             base64.StdEncoding.EncodeToString(e.CABundle),
			"service": map[string]any{
				"name":      ServiceName,
				"namespace": ServiceNamespace,
				"port":      int64(servicePort),
			},
		},
	}}
	service := &corev1.Service{
		TypeMeta:   metav1.TypeMeta{APIVersion: "v1", Kind: "Service"},
		ObjectMeta: metav1.ObjectMeta{Name: ServiceName, Namespace: ServiceNamespace},
		Spec: corev1.ServiceSpec{
			Type: corev1.ServiceTypeClusterIP,
			Ports: []corev1.ServicePort{{
				Name:       servicePortName,
				Protocol:   corev1.ProtocolTCP,
				Port:       servicePort,
				TargetPort: intstr.FromInt32(e.Port),
			}},
		},
	}
	family := discoveryv1.AddressTypeIPv4
	if e.Address.Is6() && !e.Address.Is4In6() {
		family = discoveryv1.AddressTypeIPv6
	}
	slice := &discoveryv1.EndpointSlice{
		TypeMeta: metav1.TypeMeta{APIVersion: "discovery.k8s.io/v1", Kind: "EndpointSlice"},
		ObjectMeta: metav1.ObjectMeta{
			Name:      addons.AggregatedAPISliceName(ServiceName, e.Node),
			Namespace: ServiceNamespace,
			Labels: map[string]string{
				discoveryv1.LabelServiceName: ServiceName,
				discoveryv1.LabelManagedBy:   sliceManager,
			},
		},
		AddressType: family,
		Endpoints: []discoveryv1.Endpoint{{
			Addresses:  []string{e.Address.Unmap().String()},
			Conditions: discoveryv1.EndpointConditions{Ready: ptr.To(true)},
			NodeName:   ptr.To(e.Node),
		}},
		Ports: []discoveryv1.EndpointPort{{
			Name:     ptr.To(servicePortName),
			Protocol: ptr.To(corev1.ProtocolTCP),
			Port:     ptr.To(e.Port),
		}},
	}
	return []runtime.Object{service, slice, apiService}, nil
}

// handler returns a Server that reads pods and asks for access reviews with the
// host's clients and reaches runtimes over its node connections.
func handler(h aggregated.Host) (http.Handler, error) {
	if h.Client == nil || h.Reviews == nil || h.NodeConn == nil {
		return nil, errors.New("connect: the host gives no cluster client, no client for access reviews or no node connections")
	}
	authn, err := FrontProxy(h.RequestHeaderCA)
	if err != nil {
		return nil, err
	}
	s, err := NewServer(Config{
		Authenticator: authn,
		Authorizer:    AccessReviews{Client: h.Reviews.AuthorizationV1().SubjectAccessReviews()},
		Pods:          clusterPods{h.Client},
		Nodes:         nodeConns(h.NodeConn),
		Log:           h.Log,
	})
	if err != nil {
		return nil, err
	}
	return s, nil
}

// clusterPods reads pods from the cluster's API.
type clusterPods struct{ client kubernetes.Interface }

func (p clusterPods) Get(ctx context.Context, namespace, name string) (*corev1.Pod, error) {
	return p.client.CoreV1().Pods(namespace).Get(ctx, name, metav1.GetOptions{})
}

func (p clusterPods) List(ctx context.Context, namespace string) ([]corev1.Pod, error) {
	l, err := p.client.CoreV1().Pods(namespace).List(ctx, metav1.ListOptions{})
	if err != nil {
		return nil, err
	}
	return l.Items, nil
}

// nodeConns reaches a node's runtime over a gRPC connection.
type nodeConns func(ctx context.Context, node string) (grpc.ClientConnInterface, error)

func (n nodeConns) Runtime(ctx context.Context, node string) (SessionRuntime, error) {
	conn, err := n(ctx, node)
	if err != nil {
		return nil, err
	}
	return runtimev1.NewRuntimeClient(conn), nil
}
