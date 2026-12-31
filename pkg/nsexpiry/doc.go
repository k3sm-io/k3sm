//go:build k3sm_flag_namespace_expiry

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

// Package nsexpiry deletes a namespace whose declared lifetime lapsed without a
// renewal.
//
// A namespace opts in when it is created, with the annotation
//
//	k3sm.io/expire-after: 2h
//
// whose value is one unsigned Go duration from 10 minutes to 720 hours. A
// namespace without the annotation is never touched. The annotation cannot be
// added or changed later; it can be removed, which cancels the expiry for good.
// The names default, kube-* and k3sm-* cannot opt in.
//
// # Renewing
//
// Whoever wants the namespace to live keeps a Lease (coordination.k8s.io/v1) named
// k3sm-namespace-renewal in the namespace itself, and writes to it more often than
// the lifetime, several times over. The right it needs is get, create and update on
// that Lease in that namespace.
//
// A renewal is a write that changes the Lease's resourceVersion, so it must change a
// field: set renewTime to the current time. The value is logged, and nothing is
// decided from it, so a renewer's clock need not be right. leaseDurationSeconds is
// ignored: the lifetime is the annotation's. Deleting the Lease, or never creating
// one, is not a renewal, and does not expire the namespace at once either.
//
// # When a namespace is deleted
//
// The Reconciler deletes a namespace after it has itself seen the Lease unchanged,
// or absent, for the whole lifetime, measured on its own clock. It starts measuring
// again when the server restarts, when it cannot read the cluster, when a delete
// fails, and when more than two intervals pass between two passes, as they do when
// the Mac sleeps. The lifetime is therefore the earliest moment of deletion, not a
// deadline: a server that restarts more often than the lifetime never deletes the
// namespace.
//
// Admission is what makes the annotation a statement of the namespace's creator, so
// a namespace is deleted only while this package's ValidatingAdmissionPolicy and its
// binding are in place as written here and were never edited, and only if it was
// created at least a minute after both. A policy that was changed, even if it was
// changed back, is replaced rather than edited at the next server start, so that
// namespaces from before then stay out of reach.
//
// # What this does not protect
//
//   - The delete carries the namespace's UID and resourceVersion, but no
//     precondition can cover the Lease: a renewal that lands between the last read
//     of the Lease and the delete is lost.
//   - Anyone who can write Leases in the namespace can keep it alive.
//   - A renewal that cannot reach the apiserver, or that it refuses, is no renewal:
//     a renewer cut off by the network, a lost credential, an admission webhook, or
//     an apiserver that takes no writes until just before the limit.
//   - An apiserver starts to enforce a new policy a moment after it is created, and
//     servers' clocks differ. The minute covers both only while they stay under it.
//   - Everything in the namespace goes with it: Secrets, ConfigMaps, and the volumes
//     of a StorageClass whose reclaim policy is Delete. Volumes that k3sm's own
//     provisioner retains stay on disk, and a claim of the same name in a later
//     namespace of the same name gets the old bytes. Create such namespaces with
//     generateName, so that a name is not used twice.
//   - Finalizers are left to their owners, so a namespace can stay Terminating.
//
// # Build tag
//
// Every file of the package carries the build tag of the namespace_expiry flag, and
// so does the one that adds it to the server's operators. A build without the tag
// holds none of it.
package nsexpiry
