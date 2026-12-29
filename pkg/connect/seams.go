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

// SEAMS. pkg/addons is about to remove, at every server start, an aggregated API
// that the running build does not serve. These three are where this package has to
// agree with it, and each is replaced by the pkg/addons symbol it names, which this
// tree does not have yet. Until the last one is, publish refuses to run: a
// registration that nobody declared would be removed by the server that made it.

// fieldManager is what the APIService, the Service and the EndpointSlices are
// applied under.
//
// SEAM: replace with addons.AggregatedAPIFieldManager.
const fieldManager = "k3sm-aggregated-api"

// sliceName names a server node's own EndpointSlice of a Service.
//
// SEAM: replace with addons.AggregatedAPISliceName.
var sliceName = func(service, node string) string { return service + "-" + node }

// groupDeclared reports whether the server has declared group as one it serves.
//
// SEAM: replace with the fact that startEmbeddedAddons (cmd/k3sm/serverphases.go)
// called (*addons.Reconciler).WithServedGroups with the Group of each of
// aggregated.APIs(), next to WithNode and before its clean-up goroutine starts.
var groupDeclared = func(group string) bool { return false }
