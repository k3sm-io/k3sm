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

// Package keystore is k3sm's in-repo keystore: named, versioned key material
// kept encrypted at rest on a server, rotated without a window in which no
// version is current, and delivered into the cluster as Secrets.
//
// # What it holds
//
// FileStore is the core store: Put, Current, Get, List and Delete, the
// record encoding, the master key and its checks, the store lock and the
// ownership of what a root-run verb writes, Rotate with the pointer sequence
// and the root-owned floor that refuses an older pointer copied back, and
// Rewrap, which re-seals every record under a new master in two resumable
// phases. FileStore satisfies Store. The design is docs/design/keystore.md.
//
// The package covers:
//
//   - named, versioned entries of five kinds: Ed25519 private keys, opaque
//     bytes, and the typed credentials token, SSH key and OAuth pair
//     (pkg/keystore/typed);
//   - encryption at rest, rotation, listing, deletion, and re-wrapping every
//     entry under a new master key;
//   - the system scope, the node's own store, and a user scope per macOS
//     user (UserScope), sealed under its own scope key and reached through
//     the non-root socket (pkg/keystore/socket), with the user-scope floor
//     and the audit log, append-only files every user scope shares;
//   - the operator verbs `sudo k3sm keys
//     put|list|show|rotate|rm|adopt|rewrap|floor|deliver|undeliver|rm-scope|audit`
//     (cmd/k3sm), which never print a value unless asked with --reveal;
//   - a control-plane reconciler (pkg/keystore/deliver), in the style of
//     pkg/addons, that writes one labelled Secret per declared target,
//     refuses delivery while secrets encryption is off unless the operator
//     overrides that explicitly, and modifies only Secrets it created.
//
// Keys that never enter the datastore and KMS v2 envelope encryption of the
// datastore are out of scope here.
//
// # Threat model
//
// The keystore inherits the threat model k3sm already documents: one node is
// one trust domain, and every native Pod runs as the same service user. The
// keystore therefore provides encryption at rest, rotation, and delivery gated
// by RBAC. It does not isolate one native Pod from another, and it does not
// protect key material from root on the host.
//
// # Fixed storage decisions
//
// These are settled:
//
//   - The cryptography is the standard library's: AES-256-GCM, HMAC-SHA256
//     and crypto/rand. Beyond the standard library and k3sm's own modules,
//     the package tree imports golang.org/x/sys and golang.org/x/crypto/ssh,
//     and the reconciler imports client-go, apimachinery and fsnotify.
//   - The master key is a mode 0600 file owned by the service user, with a
//     fingerprint beside it, in a directory separate from the entries, so a
//     copy of the entries alone decrypts nothing. It lives in its own
//     subdirectory of the server's credential directory, and only k3sm mints
//     it: no verb takes a key from the operator.
//   - Every entry version is sealed with AES-256-GCM. The additional data is
//     a length-prefixed encoding of (record-format version, kind, name,
//     version, generation), never a bare concatenation, so a ciphertext moved
//     to another name, version, kind or generation fails to open.
//   - The nonce is 96 bits from crypto/rand, fresh on every seal, Rewrap
//     included, and never derived from the name or the version.
//   - Rotation is crash safe: the new version is written and made durable
//     first, and the pointer to the current version flips last. The pointer
//     is written to a temporary file and renamed into place, with the file and
//     its directory fsynced. The pointer's target version is covered by the
//     same authenticated record, so a writer of the files cannot roll an entry
//     back by editing the pointer alone. The pointer also carries a monotonic
//     sequence, and the store records the highest sequence it has committed in
//     a root-owned file a Pod cannot write, so an older pointer that still
//     authenticates is refused. A crash at any point leaves either the old or
//     the new version current, never neither.
//   - Rewrap is two-phase: the new master key is written beside the old one,
//     every record is re-sealed under it, and then the master flips. A crash
//     leaves a state a rerun completes and nothing unreadable.
//   - A Delete followed by a new Put of the same name at version 1 must not
//     reopen a replayed old record: each record carries a per-entry
//     generation, bound into the additional data.
//   - The master key file is opened with O_NOFOLLOW and checked with fstat on
//     the open descriptor (owner, mode) and against its fingerprint. The
//     fingerprint detects a wrong file, not tampering. `sudo k3sm keys` runs
//     as root against a file owned by the service user, so ownership is
//     checked, never assumed.
//
// # Acceptance
//
// docs/design/keystore.md specifies the acceptance gate, hack/acceptance/
// keystore.sh, one test per requirement.
package keystore
