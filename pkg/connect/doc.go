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

// Package connect serves the connect.k3sm.io API: pod sessions, which are kept in
// a pod while clients come and go, and the kinds of session there are.
//
// It stores nothing. Every answer about a session comes from the runtime of the
// node its pod is bound to, and only that node is asked. kube-apiserver sends the
// group's requests here through its aggregation layer, and a Server believes the
// user it names only behind the front-proxy certificate (FrontProxy).
//
// # Rights
//
// A Server checks each right itself, through an Authorizer:
//
//   - the verb on podsessions or connectionkinds, for the object's life;
//   - create on podsessions/attach, to attach and receive. kube-apiserver has
//     checked get, which is what a WebSocket handshake is to it;
//   - use on the connectionkind, in the session's namespace, to create a session
//     of that kind or attach to one;
//   - the kind's upstream right on the pod (create on pods/exec for a terminal),
//     for the same two;
//   - create on podsessions/input, to send data toward the pod and take a seat.
//
// The rights of an attachment are checked before it opens, when it takes a seat,
// and once a minute while it is open. A check that cannot be answered denies.
//
// # Build tag
//
// Every file of the package carries the build tag of the pod_connect flag, and so
// does the one that imports it into the k3sm binary. A build without the tag holds
// none of it.
package connect
