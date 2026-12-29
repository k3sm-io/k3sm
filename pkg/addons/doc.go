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

// Package addons holds k3sm's two manifest reconcilers, the k3s AddonManager
// analogs: the embedded add-on set (Reconciler, below) and the operator's
// root-owned manifest directory (ManifestDir, § The manifest directory).
//
// On every server start it walks a manifest tree, decodes each YAML document into
// an unstructured object, and server-side-applies it with a stable k3sm field
// manager. The production tree holds one add-on today, metrics-server
// (manifests/metrics-server.yaml: upstream v0.9.0, its RBAC verbatim, the
// Deployment adapted to run k3sm's native darwin/arm64 build of it as a native pod
// on a server node), so a
// server where it can serve issues one apply per object in that file on every start
// (§ Gated add-ons).
//
// # Why the manifests are compiled in, not read from disk
//
// k3s reconciles a server/manifests directory under its data dir with admin
// credentials. The embedded set deliberately does NOT, and the difference is a
// security boundary rather than a packaging preference:
//
//   - every k3sm pod runs as the same _k3sm uid (there is no per-pod uid isolation —
//     see docs/privilege-model.md), so POSIX permissions are no barrier between a pod
//     and the control plane's own work dir; and
//   - what keeps a confined pod out of <work dir>/server is runtimed's Seatbelt
//     profile (sandbox.DaemonTreeSubdirs), which denies it read and write there. That
//     is a profile rule, not a permission, and it names the work dir the profile was
//     generated for, so a node started with a different --work-dir leaves the real
//     tree unguarded and any process running as the service user outside the profile
//     can still write it; and
//   - the reconciler applies what it reads with the system:masters admin kubeconfig.
//
// Composed, an on-disk manifest directory would widen the set of principals that
// reach cluster-admin from {holders of the 0600 admin kubeconfig} to {any process
// running as the service user}, without the change containing a single RBAC object, and
// the one barrier left between that and a pod would be a profile rule. Compiling the
// manifests into the binary via embed.FS removes the ingress rather than guarding it:
// there is no writable path, no new principal, and manifest integrity is inherited
// from the signed binary.
//
// The fs.FS the Reconciler takes is a TEST seam, not an operator-facing one. Do not
// bind it to a directory, a ConfigMap, a URL, or a flag. The operator-drop ingress is
// ManifestDir, which settles each of those questions separately (next section).
//
// # The manifest directory
//
// ManifestDir applies the operator's manifests from install.ManifestDir
// (/var/lib/k3sm/manifests). It is safe where a work-dir directory applied as
// system:masters was not, because of four properties, all load-bearing:
//
//   - Location and ownership. The directory is a root:wheel 0755 sibling of the
//     server work dir under the root-owned data root, never inside the service user's
//     tree. The directory and every file are refused unless root-owned and not
//     group/other-writable, judged on the OPENED file (O_RDONLY|O_NOFOLLOW) so the
//     check covers exactly the bytes read. Symlinks, names starting with "." or "_",
//     and anything but .yaml/.yml/.json are skipped; files are bounded in size and
//     count.
//   - Identity. Applies run as the kube-system/k3sm-manifests ServiceAccount
//     (pkg/rbac.ProvisionManifestApplier: create and patch only, on a fixed list of
//     workload and configuration kinds; no read, no delete, and no RBAC, admission,
//     Secret, ServiceAccount, namespace, CRD or MeshPeer write). The admin client
//     only provisions that identity and mints its token through the TokenRequest
//     API; the token lives in memory and is refreshed before it expires.
//   - Refused kinds. RBAC (rbac.authorization.k8s.io), admission
//     (admissionregistration.k8s.io), Secret and ServiceAccount objects are refused
//     (logged with the file and object, skipped, the rest of the file still applied)
//     before the apiserver is called. A Secret or ServiceAccount is provisioned by
//     kubectl or by k3sm's Go paths, never from this directory: a manifest able to
//     create a service-account-token Secret could mint the token of any existing
//     ServiceAccount. A divergence from k3s, which applies anything; RBAC an add-on
//     needs is provisioned in Go. The remaining ceiling is the standard one for any
//     workload creator: a Pod may run as any existing ServiceAccount in its
//     namespace.
//   - Apply-only. Server-side apply under ManifestFieldManager, never forced (SSA
//     conflicts only with OTHER managers, so an unforced apply takes over nothing an
//     operator set by hand). A conflicting file is parked until its bytes change, and a
//     Warning Event (ConflictEventReason) naming the file and the conflicting managers is
//     recorded on the object, so the conflict is visible to kubectl. A v1 List or a
//     top-level array is applied item by item; the List's own metadata is ignored. Nothing is ever deleted: removing a file leaves its
//     objects (the k3s semantic), and an object dropped from a still-present file
//     also stays (the divergence, until a Get-by-name ownership-record prune lands;
//     never a LIST diff, never keyed on k3sm.io/managed).
//     A mistaken object is removed with kubectl.
//
// HelmCharts: the one indirect path to cluster-admin. The same identity may also
// create, patch and get helm.k3sm.io HelmChart and HelmChartConfig objects, through a
// ClusterRole of its own (pkg/rbac's k3sm-manifest-helm, never merged into the
// bounded list above). A HelmChart dropped here makes the helm controller run a Job
// as a per-chart ServiceAccount bound to cluster-admin, which installs whatever the
// chart holds, RBAC and admission objects included. That is the k3s shape (a file in
// server/manifests already acts as the server). The directory is root-only, so the
// principals that can author such a chart stay {root on the node, the admin
// kubeconfig}; what the chart adds is its Job identity, which any pod in the
// HelmChart's namespace could also run as for the chart's lifetime (docs/user/helm.md
// says to keep untrusted pods out of that namespace). The escalation-prevention bound
// above holds for every kind this reconciler applies EXCEPT what a HelmChart installs.
//
// It sweeps on start, on every fsnotify event (debounced), and every
// ManifestSweepInterval as the backstop. A file whose sha256 matches its last settled
// apply is skipped; the sha256 is also stamped as ManifestChecksumAnnotation on every
// applied object, which is content-derived, so a restart that re-applies an unchanged
// file writes nothing new. A missing directory is the normal case and not an error.
// Every failure is logged and the sweep carries on; a transient one is retried on the
// next sweep, a deterministic one (a refused kind, a decode error, a field conflict)
// waits for the file to change.
//
// The Darwin authoring trap: a stock manifest's Pod template carries neither the
// kubernetes.io/os=darwin nodeSelector nor the k3sm.io/provider toleration, so its
// Deployment applies cleanly while every Pod is rejected by admission or left
// Unschedulable. Such an object is still applied, and a Warning Event
// (DarwinSchedulingEventReason) naming both fields is recorded on it.
//
// # Converge-only: the add-on set is never pruned
//
// Converge and Regate cover the embedded set. (RemoveUnserved is separate and narrower:
// § Aggregated APIs this build does not serve.) The set converges with one verb,
// server-side apply (an apply-type PATCH), at start and, for the gated add-ons only, on Regate's ticks. It never LISTs (the Node read behind
// the gate's posture is the server's, in cmd/k3sm, and can only ever decide nothing
// or a gated withdrawal on positive evidence), and it never prunes. Its one delete is
// the withdrawal of a gated add-on (§ Gated add-ons), which is the safe shape described
// below: objects named by the embedded manifest, resolved by Get-by-name, deleted only
// when managedFields record k3sm's own apply, with a UID precondition.
//
// Both halves are deliberate. A prune keyed on the k3sm.io/managed label would be
// catastrophic — that label is stamped by many other packages, so a label-selector
// prune would delete PersistentVolumes pinning user data, the kube-dns Service, the
// node-datapath ClusterRoleBinding every joined worker needs, the admission policies,
// the default LimitRange, and the vm RuntimeClass. And a LIST may not authorize a
// DELETE here at all: under the pinned kine, ConsistentListFromCache is GA-locked true
// while the watch-progress fix is absent, so a LIST's freshness is unproven BY
// CONSTRUCTION (the same ban pkg/rbac already documents).
//
// The safe form of prune is an ownership record the reconciler itself writes, resolved
// by authoritative Get-by-name — deletion only for an object the embedded set once
// contained and no longer does. That is not built here: the production set is one add-on
// that has never dropped an object, so a persistent ownership record would be unexercised
// machinery. Until it is,
// removing a manifest from the embedded tree leaves its object in the cluster for an
// operator to remove. That is also the k3s semantic for a removed FILE, so the divergence
// is bounded to objects dropped from a still-present file.
//
// # Aggregated APIs this build does not serve
//
// A build can register an aggregated API that another build does not have. After a
// change of build its APIService would stay with nothing behind it, which makes API
// discovery slow or failing for every client and blocks namespace deletion. So at start
// and every RegateInterval, CleanUnserved cleans up after the other build.
//
// It selects by ownership record, never by label: the ban above holds here too. Code
// that registers an aggregated API from Go applies the APIService, its Service and its
// own node's EndpointSlice under one reserved field manager, AggregatedAPIFieldManager,
// which nothing else uses. An APIService whose managedFields record no apply by it is
// never touched, whatever its labels say. For one whose group this build does not
// register, neither in an embedded manifest nor through WithServedGroups, a server:
//
//   - removes its own EndpointSlice of the Service behind it (AggregatedAPISliceName),
//     and never another node's, so a slice left ready by a crashed or replaced build
//     does not keep the API;
//   - then removes the APIService, and after it the Service, only when two consecutive
//     passes, one interval apart, found no ready backend for the same objects (by UID).
//     A ready backend is another server of a mixed-version cluster that may still serve
//     the API. A pass that finds one, a failed read or a changed UID starts the count
//     again, and the count lives in memory, so the pass at start never removes either.
//
// A ready endpoint counts only while the Node it names exists and is Ready, because
// nothing marks the slice of a dead server unready. An endpoint that names no node, or
// whose Node cannot be read, keeps the API. What keeps an API is logged when it changes.
//
// The APIService, the Service and the Nodes are read by name, and every delete carries
// the UID and resourceVersion that were read. Whether another server is ready can only be
// learned from a LIST of EndpointSlices, the one place where a LIST bears on a delete.
// That LIST is repeated immediately before each delete and asks for a quorum-consistent
// read, but the section above says why its freshness is unproven on kine. Stale ones can
// cost an API registration, which holds no data and which its server applies again
// (below).
//
// The field-manager mark is a selection device, not an authorization boundary. Any client
// that may write an APIService can apply under any manager name, so the mark says which
// objects to consider and proves nothing about who wrote them. RBAC decides who may write
// them.
//
// Code that registers an aggregated API from Go must:
//
//   - declare the group with WithServedGroups;
//   - publish its EndpointSlice before the APIService, each endpoint with its nodeName, so
//     that no other server sees the APIService with nothing behind it;
//   - re-apply all three objects periodically, not only at start, so that one removed by
//     mistake comes back;
//   - use a Service name of its own for each group.
//
// This clean-up must ship in a release before the first such registration does, so that
// the release an operator rolls back to has it. After a rollback to a release without it,
// clean up by hand, with the second command for each leftover slice:
//
//	kubectl delete apiservice <name>
//	kubectl -n <namespace> delete endpointslice <name>
//
// Two leftovers are possible. A slice on another node outlives the APIService when that
// node is gone or its endpoint is not ready, and so does a Service whose own delete
// failed or was held back: with no APIService naming them, no later pass finds them.
// Neither affects discovery.
//
// # Gated add-ons
//
// Some add-ons can serve only on some clusters. A gated file is decided before any of
// it is applied, in this order:
//
//   - Ownership guard. metrics-server.yaml's guard is the APIService
//     v1beta1.metrics.k8s.io, read by name. If it exists and its managedFields carry no
//     apply by k3sm, the operator runs metrics: the file is skipped whole, nothing is
//     applied (so a forced apply never adopts the operator's objects) and nothing is
//     withdrawn (so no later posture change can delete them). A failed read also
//     leaves the file untouched.
//   - Undecided posture. If the server could not establish the facts below (a failed
//     read, or a read that shows no Node at all), the file is left untouched.
//   - Requirement. If it fails on positive evidence, the file is skipped and any of its
//     objects k3sm applied earlier are withdrawn, the APIService first, because an
//     APIService with no serving backend breaks aggregated discovery and wedges
//     namespace deletion. An object of the same name that k3sm did not apply is the
//     operator's and is left.
//
// Every skip logs its reason at Info: once in Converge, and in Regate when it changes.
//
// metrics-server's requirement is one fact: the kubelet serving certs chain to the CA
// in kube-root-ca.crt. The server reads it off what it minted: its own node's kubelet
// serving pair, issued by the cluster CA on every topology (single-node included),
// and the cluster-CA apiserver serving pair that makes kube-root-ca.crt that CA. Until
// the node has minted its pair the fact is undecided. The image is native darwin/arm64, so
// no node capability is required. A Node read still guards the decision: zero Nodes
// (the first start of a fresh cluster, or a stale LIST) or a failed read is undecided.
//
// # Re-evaluation after start (Regate)
//
// Converge runs once, at server start, before the server's own node has minted its
// kubelet serving pair and often before any Node has registered. So on every
// topology the server then runs Regate for the life of its process:
// every RegateInterval (2 minutes) it re-reads the posture and re-decides the gated
// files only, applying one as soon as its requirement holds and its guard allows it.
// A fresh cluster therefore gets metrics-server within one interval of its first node
// registering, with no restart. Everything else stays converge-only.
//
//   - A gated file applied in full, at start or by a tick, is done: the loop stops
//     touching it, and returns when no gated file is left.
//   - Regate withdraws only after two consecutive ticks, one interval apart, both read
//     positive evidence, and at most once per process, so a single stale LIST cannot
//     remove a working add-on. Converge at start withdraws on one positive read.
//
// Converge-only additionally makes the reconciler safe under HA with no coordination:
// k3sm has no in-Go leader-election primitive, and an apply-only reconciler on a second
// server converges to the same state instead of racing a peer's prune. The gate keeps
// that property: its facts are cluster facts every HA server reads alike.
//
// # Failure posture: log-and-continue, never fail-closed
//
// A per-object failure (an unmappable GVK, a decode error, an apply rejection) does not
// abort the rest of the set, and Converge's error is advisory: the caller logs it and
// continues bring-up. This matches the sibling boot provisioners (policy.EnsureDarwinAdmission,
// runtimeclass.Provision) and is required, not merely convenient — the launchd job runs with
// KeepAlive true, so a startup-fatal manifest error would be an unbounded respawn loop in
// which the apiserver never stays up long enough to serve the kubectl delete that would fix
// it. Only pkg/rbac is fail-closed, and it is bounded over a fixed in-binary graph.
//
// # Known ceilings
//
//   - Readiness: Converge runs after the executor reports the control plane healthy, not
//     against /readyz. The shipped set is built-in kinds only, which the apiserver accepts
//     as soon as it serves; an add-on that must not race informer sync needs the readiness
//     probe added first. A discovery failure while building the RESTMapper skips the whole
//     set for that boot (logged), and the next server start retries it.
//   - CRDs (the embedded Reconciler only): its RESTMapper is built once from discovery, so
//     a custom resource applied in the same pass as its own CRD will not map. Applying a CRD
//     plus its CRs needs an Established wait and a mapper reset; today the set contains
//     neither. ManifestDir is not affected: it resets its deferred mapper on a no-match and
//     retries the file on the next sweep.
//   - No status wait: an applied object's controller-side readiness is not awaited.
//   - No disable toggle: the manifest directory is always reconciled when it exists.
//     An operator switch to turn it off (the k3s --disable analog) is a follow-up;
//     until then an empty or absent directory is how it is left inert.
package addons
