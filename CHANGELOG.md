# Changelog

User-visible changes, newest first.

Each released section below is the text published as that version's
[GitHub release](https://github.com/k3sm-io/k3sm/releases) notes, with the version heading
dropped and its subsections promoted one level. The
[releases page](https://k3sm.io/releases/) lists every published build with the version to
pin, its date, and the tarball's sha256.

## Unreleased

### Added

- `k3sm version` prints a `build tier:` line under its first line, and `k3sm status -o json` carries the
  same word as `version.buildTier`: `release`, `rc`, `full`, `test` or `unknown`. A binary with a
  development flag compiled in reads `full`, whatever its version says. It is a label for display only. The
  first line of `k3sm version` and `schemaVersion` are unchanged. See
  [versions](docs/user/versions.md#the-version-of-a-build) and [the status JSON](docs/user/status-json.md#the-full-report).
- `k3sm install --from-staging` takes `--allow-non-release`, which installs a build that is not a release
  (`X.Y.Z-rc.0.C`, `X.Y.Z-full.C`, `X.Y.Z-test.C` or `X.Y.Z-dev.<commit>`) without comparing its version with the
  installed one, and logs a warning with both versions. The signature checks still run first and are
  unchanged, an older release still needs `--allow-downgrade`, and developer mode does not turn the flag on.
  See [install](docs/user/install.md#installing-a-build-that-is-not-a-release).
- [Versions](docs/user/versions.md#the-version-of-a-build) explains the version of a build: the forms it can
  have, the build tier of each, and which builds an install and a managed update accept with and without
  `--allow-downgrade` and `--allow-non-release`.
- `sudo k3sm image unpin <reference> --platform <os/arch>` drops one image pin that an older release
  recorded on a node, and keeps the others. Before, no command could remove a pin, so
  `k3sm image prune` kept that image. It deletes no image content itself. A pin recorded with an OS
  version cannot be selected by `--platform` yet. See [the images guide](docs/user/images.md#releasing-an-old-pin-k3sm-image-unpin).
- `k3sm status` tells a control plane that is waiting between slow start attempts on a loaded Mac from
  one that keeps failing: the server row's `wide` gains `crash-loop-phase` (`backing-off` or
  `attempting`) and `crash-loop-next-attempt`, and the alert names the next attempt and
  lists both keys in its evidence. `crash-loop` still reads `restarting`. After `k3sm stop` nothing is
  waiting to start, so neither key is there and the row no longer says it is backing off. See [the status JSON](docs/user/status-json.md#daemon-row-states).

### Changed

- `k3sm install --from-staging` now refuses a build that is not a release or a release candidate, on a first
  install and with `--allow-downgrade` too. Before, such a build was compared as a version and could install.
  Pass `--allow-non-release` to install one of the forms that flag takes; any other build is refused whatever
  the flags. See [install](docs/user/install.md).
- A managed update is now refused, before any node is touched, when a node runs a build that cannot be
  compared with the target, such as a development build. The refusal lists every node that refuses, up to
  eight and a count of the rest. `k3sm update apply --allow-downgrade` (`spec.allowDowngrade`) turns the
  check off for every node. Before, the roll started.
- The target of a managed update must be a release or a release candidate (`vX.Y.Z`, or `vX.Y.Z-rc.N` with N
  from 1). Any other tag is refused, with `--allow-downgrade` too, and also when an update already in
  progress resumes on this version: it ends `Failed`. A node that had already been handed such a target can
  stay cordoned; the update's `Failed` condition names it, and `k3sm update abort` releases it.
- `k3sm update check` and the `update` row of `k3sm status` now show `unknown` for a node or binary whose
  version is a Go pseudo-version (a build of an untagged commit) or an old `-dev.<commit>` build. Before,
  they ranked it `ahead` or `behind`, and called the first an untagged build. Only releases and release
  candidates are compared. See [upgrade](docs/user/upgrade.md#checking-for-an-update).
- A node now refuses a managed update, before it downloads anything, when the build it runs cannot be ordered
  against the release: a development build, a Go pseudo-version, or a build from a modified tree. Pass
  `--allow-downgrade` to `k3sm update apply` to replace such a build. A node also refuses an update to
  anything but a release (`vX.Y.Z`) or a release candidate (`vX.Y.Z-rc.N`, N from 1), and no flag changes that.
- The `mlx-serve` stage clears uv's catalog, mirror and config-file redirects before uv installs or lists a Python, so an inherited value cannot replace the digests built into uv. In the stage Job uv is digest-pinned; on a local run the digests follow the uv supplied.
- An admission policy, `k3sm-guard-registry-namespace`, now reserves the `k3sm-registry` namespace. Only a
  cluster admin (the admin kubeconfig, or a user bound cluster-wide to `cluster-admin`) can create or change
  a Pod, a RoleBinding or a Role there, and the built-in `edit` and `admin` roles no longer let their holder
  request a ServiceAccount token there. Before, such a role in that namespace was enough to push to every
  repository of the cluster registry. A user with the `k3sm:registry-builder-token` Role can still mint push
  tokens, unless another role, such as `edit`, also lets them request a token for any ServiceAccount there.
  What is already there is kept, and the server logs a warning at start that names the Pods, RoleBindings
  and Roles there that k3sm did not create. See [the registry guide](docs/user/registry.md#pushing-from-inside-a-pod).

### Fixed

- A join is now refused for a node named like a Service (`<service>.<namespace>.svc`, with or without a
  domain after it), for any name under `cluster.local` or the server's `--cluster-domain`, and for the cluster
  registry's names `registry-k3sm` and `registry-k3sm.k3sm-registry`. Before, such a node got a certificate
  that clients in the cluster accept for that Service. A node already running under such a name keeps its
  credential. At each start the server logs a warning that names every joined node with a Service or cluster
  domain name. Rejoining under another name does not revoke the old certificate, which stays valid until it
  expires. See [multi-node](docs/user/multi-node.md).
- `k3sm restart`, `k3sm start`, an upgrade with `k3sm install` and `k3sm certificate rotate --restart` now
  hold a Mac on AC power awake until the new node daemon does so itself. Before, a Mac with its lid closed
  could sleep as soon as the old daemon stopped, and the node stayed down until it woke. On battery macOS
  ignores the hold, and the command warns. See [stop and start](docs/user/stop-start.md#when-the-mac-sleeps).
- `k3sm restart` on a server now waits up to 150 seconds for the API server to answer, and exits 1 if it does
  not. When no failure is recorded, stderr carries the line `k3sm: server is still starting: ...`: do not
  restart again. A server that answers before the command ends still counts as restarted. Before, it
  reported success as soon as the daemons had a process. See [restarting](docs/user/stop-start.md#restarting).
- `k3sm install --from-staging` now refuses a build that carries a release version but was built with a
  development flag, or whose build information cannot be read, unless you pass `--allow-non-release`. Before,
  it was installed as a release.
- A build or command that a Pod starts under `time`, `timeout`, `nice`, `nohup`, `script`, `stdbuf` or
  `caffeinate` now keeps the Pod's view of its paths. A node gets the new copies of these tools at its
  next `sudo k3sm install`. See [limitations](docs/user/limitations.md#volume-mounts-resolve-for-native-workloads-and-host-shells).
- A probe (`httpGet` or `tcpSocket`) or an `httpGet` lifecycle hook whose `host` is, or resolves to, a
  loopback, unspecified or link-local address is now refused, and so is one that names a port the Pod
  sandbox denies on the node's own addresses. Before, a Pod could use it to test services on the node
  that its sandbox keeps it away from. The probe or hook fails without connecting, and the Pod
  gets one `ProbeTargetRefused` Warning Event per container. A probe (gRPC included) or hook with no
  `host` still dials the Pod's own address, and is refused only on a port the sandbox denies when the
  Pod shares the node's address. A Pod that sets `host: 127.0.0.1` must drop it or use an `exec` probe.
- The restore steps in [the keys guide](docs/user/keys.md) can no longer be undone with the wrong
  commands: the undo steps now mark an undo as started, and the way back from a stopped restore
  refuses while that mark is there. Before, it would have deleted the only copy of the keystore the
  undo was bringing back. The way back also refuses unless the floor in place is the one saved with
  the backup, so it stops for an undo started from an older copy of the guide, which left no mark,
  unless the keystore held no live system entry. Each block of these steps that moves or removes
  anything is now one `( ... )` group, so a check that fails ends all of it, in a root shell too, and
  leaves the shell open.
- A store directory (`server/keystore`) owned by a user that is neither root nor the service user is
  now to be inspected and moved aside, never deleted, in the server's log and in `k3sm doctor`. The
  message no longer suggests handing it to the service user. It names the command that moves it to
  `keystore.aside` beside it, and how to stop and restart the node for that.
- The repair commands that `k3sm keys floor merge`, `k3sm keys audit --rotate` and
  `k3sm keys floor --rebuild` print for the wrong mode, flag or ACL of `pre-restore.d`, the audit
  archives or `keystore-staging` name the full path, quoted, so they work from any directory. So
  does the one `sudo k3sm install` prints when `keystore-staging` holds what it cannot remove.
- A sharded `MLXModel` whose rank Pod the scheduler cannot place no longer reads as a plain `Pending`
  with nothing to say why. After 30 seconds its `Ready` condition carries the reason
  `RankUnschedulable`, naming the rank and quoting the scheduler's message, unless another rank
  already has a reason of its own, such as crashing, failing an image pull, or downloading, which
  keeps that reason. No rank Pod is deleted or re-placed for it, and `ShardsPlaced` stays `True`.
- A sharded MLX model on the Thunderbolt path whose image's engine fails a startup check (a patched
  `mlx_lm.server` function that has changed) is now restarted as an ordinary failure, not reported
  as a lost Thunderbolt link that moves the model onto the network. The rank exits 1 instead of 2;
  exit 2 still means the rank had no Thunderbolt address. The fix takes effect with the next
  mlx-serve image; a model running an older image still exits 2 on this path.
- A Pod that outlives its `activeDeadlineSeconds` is now stopped and reported `Failed` with reason `DeadlineExceeded` up to about 10 s late, except under `--runtime hostprocess`, which does not enforce it. Its containers get the Pod's `terminationGracePeriodSeconds` to stop, up to 30 s, except that a `vm` Pod's guest counts the Pod's own grace period and can run for up to about 60 s. The Pod is reported `Failed` once the runtime has accepted and finished the stop; until then, and after a stop that failed or timed out, it keeps showing `Running`, and a failed or timed-out stop is retried at the next check.
- A Pod evicted under memory pressure is now reported `Failed` with reason `Evicted` once the runtime has accepted and finished the kill, not before. A failed kill leaves the status unchanged and does not count toward the eviction halt, and a Pod already being stopped by something else is skipped for the next candidate in the same round.
- A Pod evicted under memory pressure while it was still being created no longer runs on for its whole `terminationGracePeriodSeconds` once the create finishes. Its containers get at most 30 s to stop, or about 60 s for a `vm` Pod's guest. A Pod you delete still gets its full grace period.
- A Pod whose eviction failed after the runtime had already let go of it is now evicted again in the next round, instead of showing `Running` with no further attempt.
- A repeated create of a Pod that is still being created no longer makes the node drop the Pod or report it as failed.
- When the runtime cannot create a Pod because of an error on the node, the Pod's status and Event no longer include that error's text, which could name paths on the node. They point to the node's k3sm log, which has the full error.
- More of the node daemon's own errors are now a fixed sentence in the Pod's status and Events, with
  the full error in the node's k3sm log: a volume claim it cannot mount (`FailedMount`), a Pod it
  cannot translate, an address it cannot allocate, a host-share or exposure file it cannot read, a
  failed update, delete or container restart, a failed ConfigMap or Secret refresh, a refused
  interconnect attach, a termination message it cannot read, the Xcode toolchain warnings, and start
  errors under `--runtime hostprocess`. Reasons are unchanged, and an error in the Pod's own spec
  still shows in full. Messages the container runtime writes are not part of this change.
- The `ExposureGranted` Event no longer names the account's uid, and names the host directory only
  when it is under the default `/var/lib/k3sm`. The node's k3sm log has the whole grant.
- A Pod whose previous run left processes alive now waits in `ContainerCreating` until they exit, instead of starting beside them.
- The node daemon and `k3sm install` no longer follow a symlink or read a FIFO or other non-regular
  file in place of the crash-loop record, and both read at most 1 MiB of it. The daemon treats such
  a record as unreadable, the same as a corrupt one. `k3sm install` fails instead of reporting a
  parked daemon as healthy, and it fails the same way on a record it cannot read for any other
  reason, such as a permission or I/O error; only a missing record counts as no record. The error
  names the path, says the new binary is already running, and says that re-running install after
  you fix or remove the record is safe.
- `k3sm status` no longer follows a symlink or reads a FIFO or other non-regular file, or a file
  over 1 MiB, in place of the crash-loop record. The server row then reads `unknown` with a warning
  instead of `running`, as it does when the read fails with an I/O error. Status shows text
  from the crash-loop record, the stop marker and the applied LAN report as data: control
  characters, invisible format characters such as bidirectional text controls and zero-width
  characters, and the line and paragraph separators are stripped from all human output. A repair
  command in the crash-loop record is shown in the remedy only when k3sm itself wrote it, and
  otherwise the general remedy is shown. JSON output is unchanged.
- `k3sm install` and `k3sm start` show text from the crash-loop record as data. An unknown component
  or origin reads `unknown`, control and invisible format characters are stripped, and an agent's
  recorded failure detail is cut at 512 characters.
- `k3sm status top` strips control and invisible format characters from the text it gets from the
  cluster: the cluster error, the metrics condition, and node, namespace and pod names.
- `k3sm status` refuses a symlink, a FIFO or other non-regular file, or a file over 16 MiB where it
  reads a whole file on this Mac, so a planted file cannot hang it or make it read without limit. The
  admin kubeconfig may still be a symlink.
- `k3sm status` reports a bring-up attempt in progress only while the server is running. A server
  stopped in the middle of a slow bring-up streak no longer reads as mid-attempt.
- A control-plane component's log is no longer written, kept or rotated through a symlink or a
  non-regular file. Such a file, or a hard link, at the log path stops that component from starting,
  and the error names the path. In a work dir that others can write, the previous run's log is not
  kept and the server logs a warning.
- `k3sm install` refuses a socket in place of the crash-loop record at once instead of retrying it
  until the join deadline. The repair commands that install prints for an operator-chosen path quote
  the path and end the options with `--`, so a path with a space or a leading dash pastes back whole.
- `k3sm status` and `k3sm status logs` refuse a symlink, a FIFO or other non-regular file in place of a
  daemon log, and read at most the last 64 KiB of one, so a planted log cannot make a root run print
  another file, hang, or read without limit.
- `k3sm status`, `k3sm doctor`, `k3sm network lan` and the server's update check refuse a symlink, a
  FIFO or other non-regular file, or an oversized file in place of the datastore file, the endpoints
  record, the applied LAN report and the update record.
- `k3sm status logs` and the `k3sm network lan` commands strip control and invisible format characters
  from the log lines and the applied LAN report they print. In a log line a tab is shown as four
  spaces.
- A Pod that was deleted, evicted or past its deadline is no longer reported as stopped when the
  container runtime says that a process of it, or a `vm` Pod's guest, may still be running. The Pod
  gets a Warning `PodStopIncomplete` Event and keeps its last status, and its name and address stay
  held until k3sm restarts on that node.
  [Troubleshooting](docs/user/troubleshooting.md#stuck-or-crash-looping-pods) says what to do.
- `hack/release/sign.sh` now refuses a tree in which any binary, an upstream one such as `kubectl` included, was built with a development-flag tag, before it signs anything.

## v0.3.1 — 2026-12-15

The first published v0.3 release. v0.3.0 was tagged but never published: release signing could
not yet produce the signed release index that the app checks before it installs an update. v0.3.1
is v0.3.0 with the fixes below, so every change listed under v0.3.0 ships in it.

### Fixed

- A server now holds a root-owned copy of the cluster CA at `/var/lib/k3sm/keys/cluster-ca.crt`, as a worker
  does. `sudo k3sm install` writes it: on an upgrade before the new binary goes live and before `k3sm-netd`
  restarts, on a first install once the control plane has made its CA. `k3sm-netd`, `sudo k3sm kubectl`,
  `k3sm stop` and `k3sm start` use that copy and the `10.43.0.1` name on a server and on a worker, on either
  role connecting to the address in the kubeconfig. A node whose binary was replaced without an install has no
  copy: privileged binds stay denied, `sudo k3sm kubectl` refuses, and each says to run `sudo k3sm install`.
  `k3sm kubectl` without sudo is not affected. A valid copy that differs from the server's CA is kept and install
  warns, also when the control plane has just made a new CA. To start a new cluster on a node that has a copy, a
  former worker or one whose work dir was removed, run `sudo rm /var/lib/k3sm/keys/cluster-ca.crt` and then
  `sudo k3sm install`; until then its root commands and `k3sm-netd` keep checking the apiserver against the old CA.
  Before writing a server's first copy, install checks that a running apiserver's certificate chains to the CA and
  writes nothing, with a warning, if it does not. A worker's first copy, taken from its node credential, is checked
  the same way against a root-owned join token's CA hash. With nothing to check against, install writes the copy as
  before and logs it as unverified.
- `k3sm netd` as root with a `--kubeconfig` an install did not write now needs `--cluster-ca` naming a root-owned
  CA. Without one it starts no informers, denies privileged binds, and logs what to pass.
- An agent run as root accepts only inline credentials in the kubeconfigs its mesh watcher, MeshPeer list,
  node-local datapath, node client and flat registry lookup read, and so does `k3sm node` run as root. A server run
  as root does the same for its admin client. `sudo k3sm server` and `sudo k3sm agent` are not affected: the
  kubeconfigs k3sm writes are all inline.
- A kubeconfig that a root command loads with the inline-credentials check is also refused when a cluster entry
  sets `proxy-url`.
- `sudo k3sm kubectl`, `sudo k3sm status` and the other root verbs that read a person's kubeconfig use that same list
  for the context they select, so `proxy-url`, `as`, `as-uid`, `as-groups` and `as-user-extra` are refused there too.
  Other contexts in the file are not checked or used.
- `sudo k3sm kubectl --kubeconfig <file>` now reads the file as root and applies the same checks as any other
  kubeconfig root reads: one regular file owned by root or the person who ran sudo, no credential plugin, no token
  file, client certificate file, client key file or CA file, no `proxy-url`, no impersonation fields. Inline
  credentials are accepted. kubectl gets the checked context, not the path. The file keeps its own
  CA, so it may name another cluster. `--kubeconfig` given twice, a path list, `-` and `--kuberc` are refused. To
  use such a file as it stands, run `kubectl` directly without sudo.
- `sudo k3sm kubectl config set-context`, `use-context` and the other `kubectl config` verbs that edit a kubeconfig
  now say they change nothing as root and to run them without sudo, in place of an error about a `/dev/fd` lock
  file. `config view`, `current-context`, `get-contexts`, `get-clusters` and `get-users` keep working.
- A worker's root helper, `sudo k3sm kubectl` and the other root verbs on a worker, and `k3sm stop` and `k3sm start`
  there, verify the apiserver's certificate against the kubernetes Service address, `10.43.0.1`, which
  every apiserver certificate carries and no other certificate of the cluster does. They still connect to the
  address in the kubeconfig. `sudo k3sm kubectl` on a worker also uses the root-held cluster CA for that check.
- A join is refused, with a message naming the name and `--node-name`, for a node named `kubernetes`, a
  `kubernetes.default` form, `localhost`, or a DNS name in the server's `--tls-san`. A node already running
  under such a name keeps its credential across restarts; only a new join under that name is refused. For
  the first three it also logs a warning each start. A worker does not know the server's `--tls-san` names,
  so it logs none for those. A join request listing one of those names as a SAN is refused too, and a joined
  node's kubelet certificate no longer carries `localhost`. Released agents can still join.
- Hardening: as root, k3sm uses only checked, inline kubeconfigs and the installed kubectl, and netd on a
  worker trusts only its own copy of the cluster CA. A refusal says what to do. Under sudo, your kubectl
  plugins and `k3sm kubectl config` writes do not work; run without sudo for those. As root, kubectl keeps
  only locale and terminal settings from your environment, so `kubectl edit` and `kubectl diff` under sudo
  ignore `EDITOR`, `KUBE_EDITOR` and `KUBECTL_EXTERNAL_DIFF`.

## v0.3.0 — 2026-12-10

v0.3.0 was tagged and never published. Its changes ship in v0.3.1.

This release keeps keys on the server in an encrypted keystore, managed with `k3sm keys` and
delivered into the cluster as Secrets. It adds the `stable` and `rc` update channels and a developer
mode for installing builds from source. A node now advertises the GPU as `k3sm.io/gpu`, beside the
unchanged `mlx.k3sm.io` names, `k3sm model import` brings a Hugging Face model into the cluster
registry, and the control plane runs Kubernetes v1.37.3.

### Added

- `sudo k3sm keys put|list|show|rotate|rm|rewrap` keeps key material on a server, encrypted at
  rest under a master key k3sm creates. Names are scope-qualified (`system/<name>`); a value is read
  only from `--in FILE` or a pipe, never from the command line; `rotate --from-version N` rolls back
  by storing version N's bytes as a new version without printing them; `list` exits 1 if any entry
  is corrupt; `show --reveal` prints the stored bytes exactly; and `rewrap` saves its new master key
  to a root-only file you name before it changes anything. See [Keys](docs/user/keys.md). Thanks
  to @zxdev for the keystore design and the store it uses.
- `sudo k3sm keys deliver system/<name> --namespace NS` delivers a keystore entry into the cluster
  as an `Opaque` Secret, and the server keeps that Secret at the entry's current version, so a
  `rotate` reaches it within a minute. The server only updates a Secret it created itself,
  recognised by the object's UID: one that already exists under that name is left alone, and
  nothing is ever listed, so `undeliver` leaves the Secret in place; the only delete re-creates
  an immutable Secret the server created. While secrets encryption is off,
  delivery is refused unless the server is started with `--allow-plaintext-secrets-delivery`. See
  [Keys](docs/user/keys.md#delivering-an-entry-as-a-secret).
- The keystore now has a scope for each login account, `user/<uid>`, beside `system`,
  encrypted under the same master key. This release does not serve the per-user socket, so no
  account can reach its scope yet, and `k3sm doctor`'s `keystore user scope` row says so.
  `sudo k3sm install` creates the append-only floor and audit logs under `keystore-logs/`, and
  `sudo k3sm keys floor --rebuild`, `keys audit --rotate` and `keys rm-scope user/<uid>` maintain
  them. See [Keys](docs/user/keys.md).
- `sudo k3sm keys rm` leaves a deletion record in a root-owned floor, so an old copy of the entry put
  back in `server/keystore` is refused instead of opening, and it deletes the Secrets the server
  delivered for the entry on its next sweep. `sudo k3sm keys floor merge` restores an older
  `keystore/` without bringing deleted entries back, and exits 4 when its report needs reading and 5
  when it must be run again. Nothing is deleted while a merge is pending, for 10 minutes after the
  server starts, or when more than a quarter of the delivered entries disappear at once. A server
  older than this change refuses the delivery state file it leaves, so a rollback needs that file
  removed. See [Keys](docs/user/keys.md).
- `k3sm keys adopt system/<name>` finishes a rotation that stopped between writing the new version
  and making it current: it shows both versions and makes the newer one current after you confirm.
  `put`, `rotate` and `adopt` exit 4 when the change was made and a later step failed. See
  [Keys](docs/user/keys.md).
- `hack/app-bundle.sh push|pull|watch` publishes a signed macOS app to the cluster registry under
  `apps/<name>:<tag>` as an OCI artifact (`application/vnd.k3sm.app.bundle.v1`), fetches one by tag
  or digest, and watches a tag for a new build. Push verifies the code signature and keeps executable
  modes and symlinks; pull hashes the whole layer and replaces its destination atomically, so a
  failed fetch leaves the previous archive. Installing and launching stay with the consumer. See
  [macOS app bundles](docs/user/registry.md#macos-app-bundles).
- New unpinned Pods prefer a node whose Mac is not CPU-busy. Each node reports a `HostCPUBusy`
  condition from the whole Mac's CPU, Pods and every other process, averaged over about two minutes
  (True from 75%, cleared below 50%), and the server puts the
  `k3sm.io/host-cpu-busy:PreferNoSchedule` taint on a node while it is True. Before this, a Mac
  whose own builds held every core still looked empty to the scheduler and kept getting new Pods.
  Pinned Pods and DaemonSets are unaffected and nothing is evicted. See
  [Limitations](docs/user/limitations.md).
- A process in a native Pod can allocate its own pseudo-terminals (`posix_openpt`, `openpty`,
  Python's `pty`), make one its controlling terminal and open `/dev/tty`, so terminal UIs and
  terminal multiplexers run inside a Pod. A Pod can open only the terminals it allocated, never
  another Pod's or the Mac's. Running Pods are recreated on upgrade to pick up the grant. See
  [A Native Pod Can Open Its Own Terminals](docs/user/limitations.md#a-native-pod-can-open-its-own-terminals-and-only-those).
- A native Pod can publish a volume to one host account with an inline CSI volume of driver
  `expose.k3sm.io` (`volumeAttributes.user`, and `access: read` or `read-write`). The node admin
  grants it per account and namespace with `sudo k3sm expose allow --user <name> --namespace <ns>`,
  takes it back with `sudo k3sm expose revoke`, and lists grants with `k3sm expose list`. The volume
  lives at `/var/lib/k3sm/expose/<namespace>/<pod>/<volume>` for the Pod's lifetime, reached by the
  account through an access-control entry; refusals are `FailedExposure` Events. `k3sm install`
  creates `/var/lib/k3sm/expose`. See
  [Exposing a Pod volume to a host user](docs/user/storage.md#exposing-a-pod-volume-to-a-host-user).
- `sudo k3sm network lan on --for <duration>` turns LAN access on for at most 24h, after which the
  node daemon turns it off by itself. See [LAN access](docs/user/install.md#lan-access).
- `sudo k3sm network lan status` lists the sockets on this Mac a LAN peer can reach that LAN access
  does not move: host-network pods, pod processes that bind an explicit address, macOS services, and
  the node daemon's own control-plane ports in a block of their own. See
  [LAN access](docs/user/install.md#lan-access).
- The server publishes the pinned guest kernel and initramfs it verified at start to its own cluster
  registry as `k3sm-system/guest:<pin>` (artifactType `application/vnd.k3sm.guest.v1`, one raw layer
  each, the layer digests the pin's). A re-publish uploads nothing already present and leaves a tag
  that already names the manifest alone; a failed publish is logged and retried with backoff and never
  delays the server's start. See [the `vm` RuntimeClass](docs/user/vm-runtimeclass.md#using-it).
- On the server, an image pull now copies a layer the cluster registry already holds from the
  registry's own store, as a copy-on-write clone on the same volume, instead of fetching it over the
  network. The runtime re-hashes the clone and falls back to the normal pull when the store is on
  another volume, does not hold the layer, or holds a copy whose bytes do not match. Agents fetch as
  before. `k3sm install` creates the runtime's clone staging directory, `/var/lib/k3sm/.local-stage`.
- `k3sm model ls [-o json]` lists the models in the cluster registry with their weight format,
  quantization, parameter size, total size, file count and weight shard count, read from each model's
  manifest and config without fetching its files. `k3sm model push` copies the quantization and
  parameter size from the model's `config.json` when it records them, including MLX's
  `quantization.bits`; a `config.json` over 1 MiB or not a JSON object gives no metadata, and the
  push goes ahead. See [the cluster registry](docs/user/registry.md#models).
- `k3sm model import hf://<org>/<repo>[@<revision>] [<name>[:tag]]` imports a Hugging Face model repository
  into the cluster registry as a ModelPack artifact. The revision is resolved to its commit, every file is
  fetched at that commit, and the manifest records the commit and the source. Each file is verified before
  anything is pushed: an LFS file by the Hub's sha256 and a small file by its git blob id. A broken transfer
  resumes with a range request. Importing the same commit again uploads nothing and gives the same digest.
  Access is anonymous, so a gated repository is refused by name. `--sha256 <path>=<hex>` adds a hash you know
  from elsewhere, and each fetched file prints the `--sha256` that pins it next time. The import refuses before
downloading when the scratch volume cannot hold the model plus a reserve. Its `k3sm-hf-import-*` scratch
directory is removed when the import ends or is interrupted, and a later import sweeps one a killed process
left behind after 24 hours. See [Models in the cluster registry](docs/user/models.md). `k3sm model push` no longer
  re-sends a manifest the tag already names. No RBAC changes.
- A node under disk pressure evicts cached artifacts no pod or pin holds, least recently released first, before unreferenced images.
- `k3sm server --registry-quota <artifactType>=<bytes>`, repeatable, caps the bytes one artifact type
  takes in the cluster registry. A push that would pass it is refused with `403 DENIED`; a layer
  shared between manifests counts once. See the Quotas section of `docs/user/registry.md`.
- A node advertises the GPU under hardware names beside the `mlx.k3sm.io` ones, which do not change: the
  `k3sm.io/gpu` extended resource and the `k3sm.io/gpu.present` and `k3sm.io/gpu-memory-gb` labels on a
  node that can grant a pod the GPU, and the `k3sm.io/chip`, `k3sm.io/chip-family` and `k3sm.io/memory-gb`
  labels on any node with a usable Metal device, including one whose sandbox backend cannot grant it. A
  chip label alone does not mean a pod can have the GPU; request `k3sm.io/gpu` for that. No RBAC changes.
- `k3sm status` names the update channel: the update row carries `wide.channel`, on the rolling row too,
  and on `rc` its `detail` ends in `; channel rc`. A failed check on `rc` also names the last good
  release and when it was checked. A server publishes the channel beside the latest release as the
  `k3sm.io/release-channel` annotation on its own Node, where a worker's row reads it, and a failed
  check publishes neither. A worker's row reads `stable` from a server that publishes no channel. On
  `stable` the row's `detail` does not change. No RBAC changes.
- `k3sm update channel` prints the cluster's update channel, and fails rather than guess when the
  cluster gives no answer. `k3sm update channel stable|rc` sets it and runs a check, and exits 3 when
  the channel was set but the check failed. A channel changes what is offered and never starts a roll.
  Setting it takes cluster-admin, as `k3sm update apply` does, and a write fails with a retry message
  when the server has no `UpdatePolicy` CRD established. The update controller now ensures that CRD,
  and rolls do not wait on it. No RBAC changes.
- A node publishes its budget as the `budget.k3sm.io/status` annotation on its own Node, in a coarse
  form, only when that form changes and at most once a minute at every level. It reads
  `budget.k3sm.io/policy` from the same Node, keeps the last valid policy when one is refused and
  reports that as `rejected`, and reports `clamped` when it clamps a reserve above the measured value
  or a tier-1 timer past its floor. No RBAC changes. Nothing writes the policy annotation yet, and a
  policy's values are held but not yet acted on.
- `k3sm update check` and `k3sm update apply` follow the cluster's update channel: the `UpdatePolicy`
  named `cluster` where the credentials may read it, otherwise the channel a server publishes on its
  Node, and `stable` when neither exists. `check` names the channel on its first line and as `channel`
  in `-o json`, and a server rechecks when the channel changes. `apply` refuses to choose a release on a
  channel it cannot read, and its plan names the channel and whether a release pin is set.
- [Upgrade](docs/user/upgrade.md#update-channels) documents the `stable` and `rc` update channels, how to
  switch with `k3sm update channel`, what going back costs, the way off a bad release candidate (cancel,
  set `stable`, then `k3sm update apply --version <tag> --allow-downgrade`, and an uninstall and fresh
  install when a candidate breaks the updater), what the signature policy checks on an ad-hoc install, and
  how channels differ from k3s.
- [Upgrade](docs/user/upgrade.md#on-each-node) says a node on v0.2.x needs one ordinary install of the first release after v0.2.x before managed updates work, how to do it on a server and a worker, and `k3sm update abort` as the recovery if an update is tried first.
- `k3sm status -o json` carries this node's budget as an optional `budget` object (pressure level,
  admission, each signal against its rungs, and the headroom recommendation), in the schema of
  `NodeBudget.status`. `schemaVersion` stays `1`. [Status JSON](docs/user/status-json.md#budget)
  describes it.
- `k3sm install --developer-mode on` installs a build from source, ad-hoc signed, over any
  install: the signature of the k3sm that runs as root is no longer compared with the installed
  one, and a development build of k3sm.app opens beside it. `--developer-mode off` turns it off,
  and so does installing a signed release. A plain `k3sm install` turns it off when the `k3sm`
  doing the install carries a Developer ID signature, from any team. A k3sm.app update turns it
  off only when every program in it is signed by one Developer ID team, the installed build's
  team if it has one. Uninstall removes it. `k3sm status` shows a
  `developer-mode` row while it is on. [Developer mode](docs/user/install.md#developer-mode)
  describes what is no longer checked.
- A plain `k3sm install` that turns developer mode off checks only its own `k3sm`: the other programs it installs are not checked, and the log line names the team that signed that `k3sm`, which is not a check against the release team. A k3sm.app update's log line names the team every staged program shares. The signature is read from the program's path, and an ad-hoc signed `k3sm` leaves developer mode on.
- A node holds a `PreventSystemSleep` power assertion while it runs, so a Mac on AC power does not
  idle-sleep under its pods, and releases it when the node leaves or stops. When the Mac sleeps
  anyway (on battery, or a forced sleep), the node publishes a `Sleeping` condition and a
  `SystemSleep` Event before it sleeps and a `SystemWake` Event with the sleep length when it wakes,
  so a node that goes NotReady while asleep says why.
- k3sm.app checks for a newer k3sm.app against a signed release index, and can move the cluster
  to the k3sm release the app carries with `k3sm update apply --version <tag> --pin-sha256
  <digest>`, the digest taken from the app's signed record. [Upgrade](docs/user/upgrade.md) describes
  the app path beside the command-line one, and the new [Privacy](docs/user/privacy.md) page lists
  what the check sends and what it still reveals.
- Nodes report a `SoftPressure` condition: an early warning, graded on the node budget's ladder,
  that goes True while any signal (available memory, the memory compressor, swap growth, free
  space on the swap and data volumes, free process IDs) is at its warn rung or above. Its reason
  names the worst signal and its message lists each one with its value and rung. It is advisory:
  nothing taints the node or evicts a Pod on it. The node's pressure sampler now runs once a
  second from the warn rung up, not only past the half-way marks.
- A node under memory pressure refuses a new BestEffort Pod the way the kubelet does: the Pod
  is Failed with reason `Evicted` and the message `Pod was rejected: The node had condition:
  [MemoryPressure].`, and nothing runs for it. Critical Pods and Pods that tolerate
  `node.kubernetes.io/memory-pressure` are still admitted. A Pod annotated
  `budget.k3sm.io/band: batch` is also refused, with reason `NodeBudgetCritical`, while the
  node budget is at its critical level or above.
- The registry store can dedupe a blob held as separate copies across repositories: a pass keeps the
  newest copy, verifies it against its digest, and replaces each older copy with a hard link to it by an
  atomic rename. A copy that fails its hash is logged, counted and replaced by the verified bytes; any
  other failure keeps the copy. The push path does not change. The registry server runs the pass by
  default, with no setting to turn it off: after 60 s with no commit and no live upload, plus up to 60 s
  of jitter, and at most 15 minutes after the first commit it has not yet covered. Below 4 GiB free it
  starts without that wait, but no sooner than 60 s after the last pass ended, and a pass there that merges
  nothing counts toward the limit on passes below. An upload stops a pass between merges, unless the 15 minutes have passed or
  space is low. No pass runs within an hour of start, or before the first garbage collection, and only
  a repository garbage collection has reported is rewritten, so a new repository's copies wait for its
  first sweep, at most 6 hours, and merge about 2 minutes after it. A pass stopped by its limit of
  16 GiB hashed or 1,024 merges is followed by another after the same wait. After three passes in a row
  that hash, fail, leave work or run on low space without merging, a pass no longer follows on its own,
  and the next one, whatever commits arrive, starts no sooner than an hour after the last ended, until a
  pass merges something. So past that point a client with push rights causes at most one pass an hour,
  about 16 GiB of hashing, more only if a single blob is larger than that. Passes that merge are not held
  to this, so a client pushing fresh copies to repositories already reviewed keeps them running a minute
  or more apart. Any other copy a pass leaves waits for the next commit, mount or server start.
  `registry.log` records each merge and each pass, and
  `registry-state.json` gains a `dedupe` object with the last pass's counts. `du -sk` of the registry
  root falls to one copy; `du` of a single repository still shows its full size. A crash during a
  merge can leave a link in the repository's `.temps` directory, which garbage collection removes.
- The registry store has an online garbage collector that runs
  while pushes continue. A blob's age counts from the last mount, link or upload that named it,
  recorded on disk so a restart keeps it, and a sweep re-reads the index and re-checks each
  candidate under the repository lock before deleting. The first sweep over a store only
  reports what it would reap, no sweep runs within one grace period of start, and a sweep that
  would delete more than half of a repository's blobs stops. A first sweep that the brake
  stops still records that it ran, so the next sweep deletes. It also removes upload sessions
  and temporary blob links an interrupted write left behind. The cluster registry's collector runs it
  on a schedule (every 6 hours).

- The registry has its own OCI distribution API server over the on-disk store: manifests, blobs, chunked and monolithic uploads,
  cross-repository mounts that link only from the named source, tag and catalog paging, and
  referrers. It requires an access policy, caps each upload's size and the free space it
  may use, and cuts off request bodies that stall or trickle.
- The registry server has its access policy: reads are anonymous; the local push credential
  may push, tag and delete; the push gate's credential may push but never delete. It checks a
  presented secret against the SHA-256 hash the server writes on every start into
  `<work-dir>/registry-state/serve.json` (mode `0600`), so no htpasswd file and no bcrypt are
  involved, and it answers `401` with a Basic challenge to an anonymous write or a credential that
  does not check out, `403` to a credential without the permission, and `429` to a client address
  that has used up its budget of failed attempts. `push-credential.json` is unchanged.
- A blob HEAD on the k3sm registry server restarts the blob's garbage-collection grace, so a
  client that skips an upload because the blob is already there no longer loses it to a sweep
  before its manifest PUT.
- A manifest HEAD by digest on the k3sm registry server restarts that manifest's
  garbage-collection grace, so a client that skips pushing an index's child manifest because it
  is already there no longer loses the untagged child to a sweep before its index PUT.

- The control-plane node fills each MeshPeer's `status.lastHandshakeTime` from its own
  WireGuard view, so `kubectl get meshpeer -o yaml` shows when the server last completed a
  handshake with that peer.
- Uninstall names a vm helper still running from a k3sm version the install no longer keeps. It
  does not signal that helper, and the error gives its process ID and the command to stop it by
  hand, `sudo kill -TERM -<pid>`, to run if `ps -o pid,command -g <pid>` shows only processes of the path the error names.
- The registry relay logs a warning when all of the connections on one of its listening addresses
  are held, so it accepts no further connection there until one frees, and when it closes a connection from a client already
  holding its share there. The limits and the warnings are per listening address: each warning names
  that address and logs at most once a minute for it, with a count of the lines it dropped in
  between. See [Pulling](docs/user/registry.md#pulling).
- The registry relay applies a rate floor of 8 KiB/s, averaged over 5 minutes, while every
  connection on one of its listening addresses is held and a further connection waits. At most
  once every 5 minutes on that address it cuts the slowest pull below the floor, so a client that
  reads a little at a time can no longer hold a slot for good while others wait. Only time spent
  waiting on the client counts; a connection younger than 5 minutes or a response under 2.4 MB is
  never cut, and nothing is cut while a slot is free. The cut is logged as a warning. The floor
  and its window are fixed values that a later release may change. See
  [Pulling](docs/user/registry.md#pulling).
- A Pod granted the Xcode toolchain (`k3sm.io/xcode-toolchain`) builds a real app with `xcodebuild`
  by default, with its SwiftPM packages, macros and asset catalog: `actool` and `ibtool` find their
  helper, the Pod gets its own `HOME` with a `.gitconfig` that sets `safe.directory=*`, `USER`,
  `LOGNAME` and a default `PATH` (the Pod spec wins), and the nested Xcode and Swift sandboxes, which a
  Pod refuses, are turned off. A required Xcode tool the node has no copy of is refused with a
  message naming `sudo k3sm install`. A Pod with `k3sm.io/xcode-cache: <key>` also starts from a
  private copy-on-write clone of that key's DerivedData and SwiftPM cache, kept per namespace,
  and a Pod that exits 0 publishes its trees as the new snapshot at its deletion. A failed, running or unknown
  Pod publishes nothing. `sudo k3sm install` creates the `xcode-cache` directory. See
  [Building with Xcode](docs/user/xcode.md).
- `sudo k3sm share add|remove` and `k3sm share list` give native Pods access to a host directory or
  Unix socket at its own path, read-write or read-only, from a root-owned list. `sudo k3sm share
  delegate --user <name> <dir>` lets that account add and remove shares under one directory as itself,
  with no sudo, and a share can be limited to namespaces. See
  [Host Shares for Native Pods](docs/user/storage.md#host-shares-for-native-pods).
- The vm pod fit rules say why a Pod on the `vm` RuntimeClass cannot run, or would run wrong: more than
  one image, a host-binary image, `fsGroup`, `hostNetwork`, a volume source the guest does not carry, a
  Memory `emptyDir` mounted at two paths, `subPathExpr`, ephemeral containers and a GPU limit. Each
  refusal names its own shape. They ship as a ValidatingAdmissionPolicy and an audit of stored
  objects; the server does not install the policy in this release.
- A `vm` Pod's guest is sized from its containers' limits: the memory limits are summed into the
  guest's RAM ceiling, and the CPU limits are summed and rounded up to whole vCPUs.
- Models are stored as ModelPack OCI artifacts in the cluster registry, one layer per file, and an
  `MLXModel` serves one from `spec.artifact`. A Pod can mount a stored artifact read-only as an `image`
  volume. `k3sm model push --variant <value>` records each quantization as an entry in one OCI image
  index under the tag. See [Models](docs/user/models.md).
- The keystore's record format has three typed credential kinds beside `opaque` and `ed25519`: a
  token, an SSH key and an OAuth pair. No `k3sm keys` verb creates or reads one yet:
  `keys put --kind` takes `opaque` or `ed25519`. Storing,
  delivering and refreshing typed credentials are planned; see
  [the keystore design](docs/design/keystore.md#typed-credentials).

### Changed

- **The control plane runs Kubernetes v1.37.3**, up from v1.37.1. The `k8s.io` client libraries stay at
  v0.37.1.
- A Pod with `dnsPolicy: None` now resolves through its own `dnsConfig`: its IPv4 nameservers
  (up to three), `searches` and `ndots`, natively and in a `vm` guest, with no fallback to the host
  resolver. It used to resolve through the host and ignore its `dnsConfig`. IPv6 nameservers are
  skipped with a `DNSConfigPartial` Warning Event, and a Pod whose nameservers are all IPv6 does not
  start: its containers wait in `CreateContainerConfigError`. Nameservers beyond three, search
  domains beyond 8 and `ndots: 0` (read as 1) are reported with a `DNSConfigForming` Warning Event.
  Repeated nameservers are merged. See
  [limitations](docs/user/limitations.md#dns-what-resolves-and-on-which-runtime-path).
- `k3sm server` and `k3sm agent` refuse a `--work-dir` that is not named `server` or `agent`
  respectively. Pods are denied `<data root>/server` and `<data root>/agent`, where the data root is
  the work dir's parent, so a work dir under another name, such as `/data/k3sm/srv`, left the
  datastore, the CA keys and the registry store open to pods. The error names the layout to use:
  `--work-dir <data root>/server`. The defaults and installed layouts are unaffected. See
  [limitations](docs/user/limitations.md#--work-dir-must-end-in-server-or-agent).
- The bundled buildx moves from v0.38.0 to v0.38.2, a patch release. The pinned checksums move with it.
- The bundled etcd and etcdutl move from v3.6.15 to v3.6.16, a patch release. The pinned checksums move with it.
- `k3sm image prune --force` frees the layers of the untagged manifests it deleted at once, instead
  of leaving them for the registry's next scheduled garbage collection (every 6 hours). After it
  deletes at least one manifest it asks the registry, with the node's push credential, to sweep
  exactly the repositories it deleted from; the registry's own collector runs that sweep with its
  usual one-hour grace, repository locks and mass-delete brake. The table and the `-o json` document
  (`registry.sweep`) report the blobs and bytes the sweep freed, and any repository the brake
  stopped, that no scheduled sweep has reviewed yet, or whose sweep failed. A sweep that stops or
  cannot run is reported and not retried, and does not change the exit status. A dry run sweeps
  nothing.
- The cluster registry no longer runs or ships a zot child. It is k3sm's own, served by the `k3sm` binary itself as a
  `k3sm registry serve` child process, so a release payload and `k3sm payload` carry no `zot` or `zot.version`, and a build from
  source no longer fetches zot's modules. An install still removes a `zot` an earlier release left in
  the work dir, and images already in the store keep serving. It serves the same address,
  `registry-k3sm:6450`, over HTTPS under the cluster CA, collects its own garbage, and takes writes
  through the same push gate. Images you pushed stay where they are.
- A node refuses a GPU pod with a `FailedGPUFit` Event when the units held under `mlx.k3sm.io/gpu` and
  `k3sm.io/gpu` together, plus the pod's own, pass the node's GPU slot count. This now holds for pods that
  name only `mlx.k3sm.io/gpu`, and on a node whose GPU memory ceiling is unknown: a pod bound past the
  node's slots, for example through `spec.nodeName`, is refused. The scheduler counts the two names
  separately, so it can bind more pods than the node has slots. A refused pod reports `ProviderFailed`
  and is retried on a back-off, so it starts once a slot frees; with `restartPolicy: Never` it stays
  `Failed`.
- A new sharded `MLXModel` is placed only on nodes whose budget report, at most 90 seconds old, says the
  node admits new work and has enough safe additional bytes for the rank. A node that declines or falls
  short is skipped. A node with no report, or a stale one, is judged by the GPU, memory and topology
  checks alone, as before.
- The ingest registry is served by k3sm itself, as a `k3sm registry serve` child process, in place of
  zot. Images already in the registry stay where they are, and zot's `cache.db` and `meta.db` are left
  untouched, so a rollback finds them. A server running as root, as a hand-run `sudo k3sm server`, has
  no ingest registry and reports that in `k3sm status`; an installed server runs as `_k3sm` and is
  unaffected.
- The ingest registry and its push gate now read repository names, tags and digests with one
  validator. A push to a name with a component `index.json` or `oci-layout`, or whose first component
  is `cache.db`, `meta.db`, `config.json`, `htpasswd` or `push-credential.json`, is refused, as a name
  with a `blobs` or dot component already was. A push to a name with a component `manifests` or
  `uploads`, which the gate used to refuse, now works.
- The ingest registry refuses a request path holding a percent escape with `NAME_INVALID`, reads
  included: `a%2fb` and `%61` no longer reach the repositories `a/b` and `a`, and a digest must spell its
  colon as `:`. A query value may still be escaped.
- `k3sm image ls` and `k3sm image df` keep a cache of image descriptions by digest under
  `~/Library/Caches/k3sm/registry`, so a repeat listing of a large registry reads each tag's
  digest and describes only new content.
- `k3sm image prune` reads the cluster registry through the registry's own store code, read-only,
  and checks every manifest it reads against its digest; a repository whose manifests do not match
  is left alone. Deletions still go through the registry's API with the node's push credential.
- When `k3sm uninstall` or a full stop leaves a vm pod helper alone because the version directory
  it runs from cannot be read, the message now says what to check: that the directory and each of its parents are owned by
  root and not writable by group or others (an I/O error means the disk needs checking), and how
  to stop the helper's process group by hand if it is still the helper.
- The default mlx-serve image is now `0.5.0-k3sm.5`. The example `MLXModel` and the spike scripts pin
  its digest. A sharded `MLXModel` pod now checks at start that the engine's run body matches its pin,
  and the entrypoint exits with the engine's status.
- The `mlx-serve` image's `mlx-lm` moves from 0.32.0 to 0.32.2. The next image tag carries it; no other package in the closure moves. Sharded ranks refuse chat requests whose images are not inline `data:` URLs, since mlx-lm 0.32.2 would otherwise fetch any `http(s)` image URL a client names.
- The `mlx-serve` image's interpreter moves from the python-build-standalone 20260929 build of CPython 3.12.14 to the 20261013 build of CPython 3.12.15, the newest build the pinned uv 0.13.1 offers. The next image tag carries it; the package closure does not move.
- The `mlx-serve` image is staged with uv 0.13.5 (was 0.13.1), and its interpreter moves to the python-build-standalone 20261021 build of CPython 3.12.15 (was 20261013), the build uv 0.13.5 offers. The next image tag carries it; the package closure does not move, and `requirements.lock` is regenerated with uv 0.13.5 at the next image build.
- The embedded runtime takes an exclusive lock on its root (`runtimed.lock`). A second runtime
  started on a root already in use waits up to 15 seconds for the lock and is then refused,
  instead of running beside the first.
- The built-in registry answers a manifest GET or HEAD with an invalid tag as 404
  `MANIFEST_UNKNOWN` (it was 400 `MANIFEST_INVALID`), as the OCI conformance suite expects. PUT
  and DELETE still answer 400, and an anonymous request is answered 401 before the reference
  is parsed.
- The node budget's default warn rungs move. Available memory warns at the larger of 1 GiB and 11%
  of memory (was 12%), the memory compressor at 56% of its limit (was 50%), and swap growth at a
  512 MiB rise within 60 s, with admit-stop at 1 GiB and critical at 2 GiB (were 256 MiB, 512 MiB
  and 1 GiB). This does not change when a Pod is evicted: eviction does not read these rungs, and
  the evict-soft and evict-hard rungs stay where they were. `SoftPressure` goes True later, except
  on available memory on an 8 GiB Mac, where the 1 GiB floor still sets the rung, and a Pod
  annotated `budget.k3sm.io/band: batch` is refused for swap growth only from the higher critical
  rung.
- A `readOnly` volume mount is enforced by the Pod's sandbox, as the kubelet does. ConfigMap, Secret,
  downwardAPI and projected volumes are always read-only, and an `emptyDir` is read-only when every
  container that mounts it says so. A writable mount nested under a read-only one stays writable. An
  `emptyDir` that an init container fills stays writable unless every container mounts it read-only.
  Pods with a read-only mount are recreated once when their node upgrades.
- A native Pod can no longer reach the keystore, and cannot tell whether a keystore file exists: every
  operation on a keystore path answers `EPERM`, present or not. A Pod's user and group are also
  checked before it runs: a login uid (501 and up), root, the service user, the keystore owner, a
  host system group and a privileged group are refused, and a Pod with a user and no group drops to
  `nobody`.

### Fixed

- An image or artifact pull reserves its declared layer bytes before it fetches anything. A claim above
  the volume's capacity, or above free space plus what one prune pass could free (planned as a dry run),
  is refused with nothing evicted, as `FailedPrecondition` or `ResourceExhausted`. Before this, a manifest
  declaring more than could ever be freed emptied the unreferenced cache on every attempt and then failed.
  See [A Pull Reserves Its Space](docs/user/images.md#a-pull-reserves-its-space).
- `k3sm install` and the netd helper keep the data root's image store, Pod trees, volumes and
  guest-artifact cache (`blobs`, `unpacked`, `snapshots`, `guest-artifacts`, `pods`, `storage`) and
  the service user's `.kube` at mode `0700`. They were `0750` with group `staff`, every login
  user's group, so a user could hard-link a node file into a read-write host share where a Pod
  could rewrite it. An existing node tightens at its next install or netd helper start. See
  [Install](docs/user/install.md).
- `k3sm image untag --digest` no longer removes a tag that a push re-points between its check and
  its delete. The delete is now conditional at the cluster registry, which deletes a tag only while
  it still names that digest, and a tag that moved is reported as an error with nothing removed. A
  cluster registry from this release onward enforces it. v0.2.3 and earlier ignore the
  condition, so a tag re-pointed between the check and the delete is still removed, and a
  development build from between releases refuses the removal even though the tag has not moved.
  Upgrading the cluster is the fix in both cases.
- `sudo k3sm image prune --force` now stops when it is cancelled (Ctrl+C, SIGTERM, or `--timeout`
  expiring). `manifests` then holds only confirmed deletions, which the registry's garbage
  collection (the sweep) still reclaims within a time limit. Manifests it had not reached are no
  longer reported as failed deletions. The JSON report sets `interrupted` and lists them under
  `unattempted`, along with deletions the cancellation cut off. A deletion the registry refused is
  still listed under `failed`, and the prune is marked `interrupted` either way. A manifest listed
  under `unattempted` was not confirmed deleted, but the registry may have completed a deletion
  after the command gave up, so it may already be gone. Running the prune again is safe; a later
  prune or the registry's scheduled garbage collection reclaims what remains. The interruption is
  noted on stderr. The table keeps its usual lines, and the command exits non-zero. See [Reclaiming
  Space](docs/user/images.md#reclaiming-space-k3sm-image-prune).
- When a node's local registry accepts a connection but never answers, a manifest push through the
  push gate now gets a 502 `UNAVAILABLE` after 15 minutes without response headers, instead of
  waiting until the client gives up. Retry the push. A manifest push gets that long because the
  registry can make it wait behind a garbage-collection sweep of the repository or a re-hash of a
  large layer. Blob uploads get the same 502 after the registry's own 2-hour upload bound, because the
  registry finishes committing a layer before it answers. A pull whose registry sends no response
  headers within 30 seconds ends the same way it always ended when the registry could not be reached:
  the gate closes the connection, and the puller tries its next mirror. A pull that cannot reach the
  local registry is now logged.
- The push gate warns at most once a minute per cause when pulls or authorized pushes cannot reach the local registry.
- A peer that opens a blob GET on the registry relay and stops reading, or declares a request body
  and never sends it, no longer holds one of the relay's limited connections for that client until
  restart (this applies to the relay; the push gate's upload bound is separate). Each write of a response
  and each read of a request body must make progress within 5 minutes, or the relay closes the
  connection and frees the slot. A blob still streams for as long as it takes while it keeps moving:
  there is no flat read or write timeout. A connection cut this way is logged as a warning. See
  [Pulling](docs/user/registry.md#pulling).
- A node's local registry that starts answering a request through the registry gate and then stops
  sending mid-body no longer holds the gate's connection, and the relay slot behind it, until the
  client gives up. If the gate waits 5 minutes for the next byte of the answer, it cuts the connection
  and logs a warning. A slow answer that keeps moving is never cut, and time the gate spends sending
  to a slow client does not count.
- A server whose control plane does not report healthy in time while the Mac is heavily loaded no
  longer parks on the crash-loop breaker after five attempts. It backs off instead, from 30 seconds
  doubling up to 10 minutes, `k3sm status` shows when the next attempt starts and that an attempt
  is running, and it parks only after eight slow attempts in a row. The Mac counts as heavily loaded
  only when both its 1-minute and 5-minute load averages are at least 2 per core, and the crash-loop
  record notes both. Each component's log from the first failed run is kept as
  `<component>.log.1` until the control plane comes up healthy again, with the latest failed run's
  log as `<component>.log.2`, so later restarts do not overwrite the first failure's cause.
  `k3sm uninstall` removes the kept logs. See
  [the crash-loop breaker](docs/user/troubleshooting.md#the-crash-loop-breaker-tripped).
- A single-node server no longer stops its whole control plane when a datastore compaction runs out of
  time under heavy load. kine used to exit when the compaction failed to commit; it now logs
  `Compact failed` and retries on the next interval. Every node re-stages kine on upgrade.
- A datastore compaction whose transaction fails to roll back exits kine again, because a failed
  rollback can leave a database connection holding the write lock; the server restarts cleanly.
- The sandbox now also denies pods the role's own work dir, by the path `k3sm server` or `k3sm agent`
  was started with, beside the data root's `server` and `agent` directories. Pods created before the
  upgrade keep their old profile until they are recreated. On the default paths, and in every layout
  `k3sm server` and `k3sm agent` accept, the profile does not change. `k3sm node` and a second role on
  the same Mac with another data root are not covered; see
  [limitations](docs/user/limitations.md#node-state-the-sandbox-does-not-deny).
- `sudo k3sm install --service-cidr` refuses any range other than the default `10.43.0.0/16`, before it
  changes anything. The flag only ever reached netd: the apiserver, the cluster DNS address and the serving
  certificates always use `10.43.0.0/16`, so another value left netd and the apiserver disagreeing about
  which addresses are Service IPs.
- A Pod with an `image` volume no longer fails with `mkdir /var/lib/k3sm/artifacts: permission denied`.
  `k3sm install` now creates the runtime's artifact views and partial-download directories under the
  data root for the service user, and the directory that keeps the console of a failed vm boot. A
  reinstall over an existing node creates them too, and netd recreates them at start.
- A Pod whose `image` volume the node cannot fetch for want of store space is now kept `Pending` with
  the waiting reason `ArtifactPullBackOff` and retried on the image pull back-off, where it used to fail
  at creation. A volume whose reference the runtime refuses as naming another registry is kept with
  `ArtifactPullRefused` and one Warning Event, and is not retried. An unresolvable `imagePullSecret` for
  an `image` volume records one `Failed` Event and is re-checked quietly until the Secret is fixed,
  instead of retrying with an Event per attempt. Pull-failure Events for an `image` volume now name the
  volume's reference, not the Pod's first container image.
- The registry's garbage collection no longer stops every sweep of a repository that holds only untagged
  manifests when one of them is a referrer, such as a signature, whose subject is gone. Such a referrer is now
  reaped once it is older than the grace period, with its subject's image, as `k3sm image prune` already
  treats it. A referrer whose subject is kept, by a tag, by a kept index or by being younger than the grace,
  keeps its blobs as before. When a tag moves, the old image's signatures are reaped with it after the grace,
  and a referrer pushed before its subject, as when an image is signed and then copied, is protected only by
  the grace period: push the subject within it.
- Registry garbage collection stops a repository's sweep, and deletes nothing in it, when its `index.json`
  holds fewer rows than the registry last wrote, as after a rolled-back or hand-edited `index.json` or a
  backup merged over a live registry. Before, the images whose rows went were deleted at the next sweep.
  The registry records each repository's row count under `<work-dir>/registry-state/rows/`, and the
  sweep's log line names the record to remove once the index is as it should be. A registry from an
  earlier build records its counts at the first sweep and is never stopped by a missing record. The
  registry guide's section on restoring a backup says how to check the rows and clear the stop.
- A push to the registry that would take a repository's `index.json` past 64 MiB, the most the registry
  reads, now fails and changes nothing. With very many tags such a push used to succeed and leave the
  repository unreadable, its tags undeletable included. The refused push answers `403 DENIED` saying the
  repository has too many tags. Deleting tags makes room for the next push.
- A registry image index that names a layer, or any blob over 4 MiB, as one of its manifests no longer stops
  garbage collection of its repository until the index is deleted. A blob that large is no manifest the
  registry stores or serves, so collection keeps it as a blob without reading it, whatever media type the
  index gives it. A manifest over 4 MiB that the repository's index holds a row for still stops the sweep.
- Blobs pushed to a registry repository without any manifest naming them no longer stop its garbage
  collection while a tag stays. Enough of them beside a tagged image used to trip the brake that stops a
  sweep deleting more than half of a repository's blobs, on every sweep. While a repository keeps a
  manifest, the brake now counts only the blobs its manifests are or name, so those blobs are collected
  once past the grace period, and a sweep that would delete more than half of what the images use still
  stops. A repository holding a manifest whose stored bytes no longer match its digest counts every blob,
  as before.
- A managed update no longer stalls on a node when a phase write fails, as it does when the server restarts
  during that node's update. The node used to stop working on the update without saying so, until the update
  controller's 30-minute node timeout failed the roll. It now retries the write for up to 5 minutes of backoff,
  logging each try, and carries on from the step it reached without fetching or installing anything twice. If
  the write still fails, the node keeps the last phase it wrote and tries again from the start of the download,
  and the node timeout remains the limit. No RBAC changes.
- A deleted `Update` no longer leaves its node cordoned. Deleting a failed roll's `Update`, or finding one
  gone when the server starts, left the node `SchedulingDisabled` with its `k3sm.io/update-*` annotations.
  The update controller now clears those annotations when no `Update` accounts for them, and lifts the cordon
  only where it made the cordon: a node you cordoned yourself stays cordoned. It records an
  `UpdateOrphanReleased` Event on the Node when it lifts a cordon, and none when there was none to lift. A live roll is not touched, and a failed roll keeps its node as it
  was until `k3sm update abort` or a delete of the `Update`. A node that finished a roll keeps
  `k3sm.io/update-version`, `-payload` and `-phase` only while its `Update` stands, and no longer keeps the
  signature and signer certificate. No RBAC changes.
- `sudo k3sm start` and `sudo k3sm install --start` on a stopped server no longer fail with `Unauthorized`
  when they reach the apiserver as it comes back, which rolled the install back and left the node cordoned.
  For 30 seconds after the first rejection they retry and read the admin kubeconfig again, within the
  existing 90-second limit for the uncordon. A credential still rejected after that fails as before, and a
  start that restarted nothing, or one on a worker, still fails on the first rejection.
- `sudo k3sm install --start` no longer rolls a good release back when it cannot uncordon the node. With the
  daemons verified up, the install keeps the new release, writes the admin kubeconfig and exits 1 with
  `k3sm: node is still cordoned` on standard error, as `k3sm start` does. Run `sudo k3sm start` to uncordon the
  node.
- A rollback of `sudo k3sm install` no longer leaves `~/.kube/config` getting `Unauthorized`. It puts the
  previous admin token back, so every copy of the kubeconfig keeps working, or, when it cannot, writes the
  kubeconfig with the new token and says to copy it again.
- `k3sm install` with a new `--mesh-ip` on a control-plane node no longer leaves the server refused its new
  address at every start. The install removes the pod range netd recorded when it names another range than
  the new address's, and removes the interconnect aliases of the old range from `bridge0`. A failed removal
  of those aliases is logged and does not stop the install. The old mesh address and the old range's pod
  aliases stay on `lo0` until `k3sm stop`, `k3sm uninstall` or a reboot. A reinstall that keeps its
  `--mesh-ip`, and any worker reinstall, keeps the recorded range.
- A registry garbage collection no longer stops at the half-repository brake, and keeps a removed
  image's blobs, because one blob of that image is newer than the repository's last row change, as a
  blob shared with another repository is when that repository touches it after the delete. When a
  sweep removes every row, it now reaps the blobs older than the last row change and leaves the newer
  ones out; removing rows lets the next sweep reap those too. With no row to remove, a blob left out
  waits for the abandon horizon, and a first push with no manifest yet still reaps nothing.
- On a worker, verbs that reach the cluster no longer use a `k3sm.kubeconfig` left in the server work dir by an earlier server install, which could time out dialling an address that no longer answers. This covers `sudo k3sm image migrate`, `image push`, `load` and `import`, `build --push`, `registry`, `builder`, `interconnect` and `kubectl`. They now use your own kubeconfig. With none, the service user's `kubectl` and `interconnect` use the node's own credential. Run as root, `kubectl`, `interconnect`, `builder` and the verbs that mint a registry push token stop instead, because a node identity may not mint a registry push token or run the build engine. `kubectl`, `interconnect` and `builder` say to copy the admin kubeconfig from the server, set `KUBECONFIG` and run without sudo. The verbs that mint a token say to save the copied admin kubeconfig as `~/.kube/config`, owned by you and not group- or world-writable, and run with sudo. A copy from a worker needs the kubeconfig described in the registry docs. `K3SM_WORK_DIR` still names a work dir explicitly.
- On a worker, `sudo k3sm image migrate` and the other verbs that mint a registry push token now read the invoking user's `~/.kube/config`. Root reads it only if that user owns it, nobody else can write to it, and it carries its CA and credentials inline. Root also uses it only if its cluster has TLS verification on, an `https` server, and exactly the CA in the worker's root-only copy, `/var/lib/k3sm/keys/cluster-ca.crt`, so the file's server address can differ from the node's but its cluster cannot. If that copy is missing, can't be read, or isn't a root-owned file only root can write, the file is refused and the notice names the fix: remove the copy and run `sudo k3sm install --agent --server <server> --token-file <file>`. If it can't be used, the run stops and says why and how to save one. These verbs ignore `$KUBECONFIG` under sudo on a worker, with a one-line notice, and read only that file; `K3SM_WORK_DIR` still names a work dir explicitly.
- `k3sm kubeconfig` on a worker no longer prints or merges a `k3sm.kubeconfig` left in the server work dir, and says to copy the kubeconfig from the server. `K3SM_WORK_DIR` still names a work dir explicitly.
- A worker no longer sends a push to a loopback registry gate because of a registry record left by an earlier server install, and `k3sm image tag`, `untag`, `inspect`, `save` and `prune` no longer use a push credential left the same way. A push or build naming that credential's loopback port no longer sends it there or treats the port as the cluster registry: on a worker, that port is another registry on the Mac. `K3SM_WORK_DIR` or a `--work-dir` naming another directory still reads that directory's.
- `k3sm install --agent` removes `k3sm.kubeconfig`, an admin credential left in the server work dir by an earlier server install. Everything else in that directory stays, and `k3sm uninstall` doesn't remove the file.
- `k3sm image untag` of an image's last tag no longer makes the image unreadable by digest in the
  cluster registry. The manifest stays readable at `repository@sha256:...`, and `k3sm image prune` sees
  it as untagged, until prune or the registry's garbage collection removes it.
- A Pod force-deleted and re-created under the same name before the node synced the delete is now replaced at once: the old Pod stops first, with its preStop hooks and grace period, then the new one starts. Before, the old Pod ran on until the orphan reaper removed it, up to about three minutes, and a new Pod with an identical spec could stay Pending.
- A `vm` image with paths differing only by case now gets a refusal naming both paths and the fix on a case-insensitive data root, and is refused rather than merged when cloned into a case-insensitive pod rootfs.
- A `vm` Pod's probes now end when its delete starts, so none runs during `preStop` or while the guest stops. Its relay now stays up until the guest has stopped, so connections through it can drain and new dials still land during the grace period, then closes once and cannot reopen. It used to close part-way through the grace period and could reopen briefly once the guest had stopped, onto an address macOS may give to another guest. A native Pod's probes are unchanged.
- The registry now checks a caller's access before it reads the digest or upload id in the request, so
  a caller who may not read or write a repository gets the same 401 or 403 for a malformed digest or
  upload id as for a well-formed one, where it used to get a 400 or 404. A mount whose source the
  caller may not read answers the same way. Callers with access see no change.
- Output a `vm` pod's containers print while terminating now reaches their log files instead of being
  lost when the pod is deleted.
- `kubectl logs -f` keeps following a Pod through its delete, on both the vm and native paths, and ends cleanly once the container's output ends and the last line is delivered. It ended with `container "..." in pod "..." is not available` as soon as the delete started. A stream also no longer stays open on a deleted Pod because a new Pod took its name.
- A guest no longer outlives its deleted pod when a create lands around the delete: a second late create of a
  pod whose image was edited while parked, a create inside the orphan reaper's delete, or a create the reaper's
  release overtakes. No RBAC changes.
- The k3sm registry refuses at push any manifest its garbage collector could not read, such as an
  index with no `manifests` array or a body that repeats `config` as null, with `MANIFEST_INVALID`.
  An index that names a blob that is not a manifest as a child no longer stops garbage collection for
  its repository, unless the blob is over the 4 MiB manifest limit or fails its hash. The blob is
  kept, along with every digest its JSON contains, and the sweep follows those digests through the
  blobs the repository holds, so a stored manifest the strict read refuses does not lose its config
  or layers. A manifest of that kind pushed earlier with its own row still stops its repository's
  sweep until you delete it.
- The registry's garbage collector reviews each repository in its own report-only sweep. A repository
  it cannot read or plan no longer keeps every other at report-only, and no longer deletes
  unreviewed once the problem clears. A report-only sweep also lists what the half-repository brake
  holds back. After an upgrade, or for a repository new to the store, the first sweep only reports.
  [Restore a registry backup into an emptied root](docs/user/registry.md#restoring-a-backup-of-the-registry):
  a merge over a live registry can delete what was pushed after the backup.

- An image edit on a running vm Pod is no longer silent. The container stays on its image, as it did, and the Pod now records a `Warning` `ImageEditNotApplied` Event naming the container and both images, and no longer records `Pulling` and `Pulled` for an image nothing fetched. `containerStatuses[].image` keeps naming what runs. The native path is unchanged.
- A vm Pod's container killed by a signal in the guest, including an OOM kill, reports exit code 128 plus the signal, so 137 for an OOM kill, as a native Pod does; it reported 0. Such an init container no longer reports `Initialized=True`, `FallbackToLogsOnError` now applies to it, and a `SIGKILL` nothing in k3sm sent now counts in `kernelKills`.
- An exec on a pulled-image pod now resolves an absolute command inside the image and passes the same signature check as the pod's start. A host path the image lacks still runs the host's copy, and the image's copy wins when it has one. A symlink leaving the root filesystem is refused.
- `k3sm dev up` no longer reports an instance up over a server that has already exited. It used to
  rely on its own record of the exit, which could lag, and on a process check that counts an exited
  but unreaped process as running. `k3sm dev list` and `k3sm dev down` now treat that state as dead too.
- A referrers request on the k3sm registry server stops reading manifests when its client goes away, and gives its build slot back for the next request, which carries on from what was read. A request with a malformed digest and credentials the server refuses answers 401, not 400.
- A delete, the orphan reaper or a refused create that lands beside another call of the same pod no longer leaves the pod's address and references held until the node restarts, and releases them once. An update that arrives after a pod's delete no longer allocates an address nothing owns, and a retry of a pod whose create is parked for its image stops once the delete has begun.
- The built-in registry refuses an OCI artifact manifest whose config or layers are not in the repository,
  with `MANIFEST_BLOB_UNKNOWN`, as it already did for an image manifest. It could store an artifact naming
  a blob garbage collection had already removed. A client that pushes an artifact's manifest before its
  blobs now has to push the blobs first. A descriptor's inline `data` is not honoured: the blob must be in
  the repository, the empty descriptor's included. An index's children and a manifest's subject still need
  not be present; the PUT restarts the garbage collection grace of those that are, on a best-effort basis.
- A pod whose create failed and which was then deleted no longer keeps its address and references until the node restarts. The orphan reaper releases them, and removes the pod's log directory, once the apiserver has stopped holding the pod.
- A pod created under the name of one the node is still finishing a delete for now starts. It could be sent to update the old pod instead, and be left with an address nothing owned or fail for good.
- A create the runtime refuses after a second create of the same pod took over no longer takes that pod's address and log directory while it runs.
- A pod deleted while the runtime is still creating it no longer keeps running with no owner. The node deletes it again once the create lands, and keeps the pod's address until that delete has succeeded, so no new pod can be given it beside the running one. A create of a pod the node has already torn down is ignored.
- The kine that k3sm builds now links `golang.org/x/net` v0.62.0, the version the control-plane binaries and the bundled helm already link, which fixes GO-2026-6860 and GO-2026-6866 in the HTML parser and renderer. It also links the newer `golang.org/x/crypto`, `x/sys`, `x/term`, `x/text` and `x/sync` that x/net version requires. Every node re-stages kine on upgrade.
- `k3sm` and the etcd and kine it builds now link `github.com/klauspost/compress` v1.20.2, which fixes GO-2026-6865, a panic on two-block frames. Every node re-stages kine on upgrade.
- The etcd and kine that k3sm builds, and the control-plane binaries (kube-apiserver, kube-scheduler, kube-controller-manager and kubectl), now link OpenTelemetry v1.47.0, which fixes GO-2026-6975 (unbounded memory use when parsing W3C baggage) and GO-2026-6974 (a span attribute length limit that could be bypassed), and in the control-plane binaries also GO-2026-6505 (trace exporter settings, including the endpoint URL, written to info logs). The etcd also links `github.com/gorilla/websocket` v1.5.4-0.20250319132907-e064f32e3674, which fixes GO-2026-6278 (a weak random source for the WebSocket mask key). The etcd, kine and Kubernetes versions stay v3.6.16, v0.17.2 and v1.37.3. Every node re-stages kine on upgrade.
- Turning Spotlight indexing off for the data volume no longer waits indefinitely on `mdutil`. The
  `.metadata_never_index` marker is what excludes the volume and is written first, so the `mdutil`
  call now has a 15 second limit, after which it is stopped and the mount or migration carries on.

- A refused pod ends holding no address, lo0 alias or reference entry even when an update overlaps its
  admission: the update waits for the admission verdict, and one already under way when the refusal
  lands stops before the runtime call and frees what it took.
- The registry refuses a push with a `k3sm-registry/builder` token valid for more than 24 hours, or
  one whose `iat` and `exp` cannot be read. `k3sm registry token` already stopped at 24 hours, but
  `kubectl create token` issued any lifetime under the same grant. A push with a longer token now
  gets a 401: run `k3sm registry login` again, or mint a new token with `k3sm registry token`. Other
  ServiceAccounts' tokens are not affected.
- The built-in registry pages a tag list that names no `n`: it answers the first 1,000 tags with a
  `Link` to the next page, as the catalog does, instead of every tag in one response. An explicit
  `n` is unchanged.
- The by-hand stop hint printed when an uninstall leaves a vm pod's helper running now names that pod's own
  command-line argument, so a group running the same helper for another pod does not pass the check.
- A pod whose create failed partway and was then refused at admission no longer keeps the address, lo0
  alias, interconnect slot and reference entry the failed create took: the refusal frees them.
- A delete that overlaps an update no longer leaves the pod holding an address with nothing to free it:
  the update stops, and the last call out finishes the release once. A panic while a create is being
  stopped no longer holds every later create and update of the pod.
- `k3sm stop` and `k3sm uninstall` stop a `vm` helper whose path spells its version in a different
  case than the versions directory. It was reported as no longer retained and left running. A
  stray file or symlink named like a version no longer counts as a retained version.
- The sandbox's explicit deny now follows the status records `k3sm status` reports on a node started
  with a non-default `--pod-root`, naming the data root's status directory. A node with
  a non-default pod root recreates its pods once on upgrade, and a node whose status directory is
  reached through a symlink refuses to start, naming the path. A node on the default pod root is unchanged,
  whatever its status directory resolves to, and a status directory behind a symlink logs a warning
  because the sandbox deny does not follow the link.
- `sudo k3sm uninstall` no longer fails with a staging sweep error, on that run and every re-run,
  when a leftover staging tree holds a file or directory with the `uchg`, `uappnd` or `uunlnk` flag,
  or is deeper than the process's open-file limit. The sweep clears those flags inside the tree and
  moves on past the limit. It follows no symlink, and it reports a volume mounted inside the tree
  and leaves it alone. A file with a system flag, or a hard-linked file with a locking flag, is still
  refused and named, and uninstall fails until it is dealt with.
- A sharded `MLXModel` answers HTTP 404 to a request naming any model but `spec.model`, or any
  `draft_model` or `adapters`; before, a model named in a request body made every rank download that
  repository and drop the model it was serving. The fix is in the `mlx-serve` sharded entrypoint, so it ships with the next image tag.
- A single-node `MLXModel` refuses every image, video or audio URL that is not a `data:` URL with
  HTTP 400, before a name is resolved; before, vllm-mlx fetched `http(s)` media URLs from the pod,
  and a name that resolved differently the second time could reach an internal address. Send media
  inline as base64 `data:` URLs. The fix is in the `mlx-serve` entrypoint, so it ships with the next
  image tag: an already published tag does not have it.
- A single-node `MLXModel` no longer downloads and loads a model a request names. `/v1/audio/transcriptions`
  and `/v1/audio/speech` answer HTTP 400, and `/v1/embeddings` answers HTTP 400 unless an operator pins
  a model with `--embedding-model` in `spec.runtime.args`. A media `data:` URL must now be
  `data:image/`, `data:video/` or `data:audio/`. Both fixes are in the `mlx-serve` entrypoint, so they
  ship with the next image tag. The docs now state that the serving port has no API key and who can
  reach it. [MLX quickstart](docs/user/mlx-quickstart.md#things-to-know) has the details.
- The sandbox's explicit denies now follow the CA keys, the datastore and the node password on a node
  started with a non-default `--pod-root`, naming the `server` and `agent` directories at the data
  root. Such a node recreates its pods once on upgrade, and refuses to start, naming the path, when
  the data root or either directory is reached through a symlink, or when `--pod-root` is inside either
  directory. A node on the default paths is unchanged.
- `k3sm status` names the cause of an invalid developer-mode row: when `/` or `/Library` is the
  problem, the detail and remedy name that directory instead of suggesting `sudo rm` of the marker,
  which does not fix it. [Status JSON](docs/user/status-json.md) describes the row.
- `k3sm status` no longer tells you to `sudo rm` a developer-mode marker it could not read. When the
  path cannot be read, for example under a directory the account running it cannot search, the
  `developer-mode` row is `unknown` and says it cannot tell whether the mode is on, with
  `sudo k3sm status` as the remedy. A directory at the marker path gets `sudo rm -r`, which `rm`
  accepts, unless a directory above it is unsound, and the remedy for a bad `/` or `/Library` now
  says removing the marker clears the row but leaves that directory as it is. An install that cannot
  read the marker runs the signature checks, and one that cannot clear an unread marker rolls back,
  because the mode may still be on.
- `k3sm update apply` failed on a node at its first step and left it cordoned, because the daemon
  cannot create `/var/lib/k3sm/updates` under the root-owned data root. `k3sm install`
  now creates that directory for the service user, mode 0700, on both roles, `k3sm-netd` repairs it,
  and uninstall removes it. A node's `Failed` message now names `k3sm update abort` as the recovery.
  A node installed by an earlier release gets the directory from one install of this release by any
  install path, because a managed update cannot bring it; on a release with this fix, `sudo k3sm
  restart` recreates a missing one. See [Upgrade](docs/user/upgrade.md).
- An edit to a Pod's labels, annotations, images or tolerations that reached the node while the
  Pod was being evicted, before its `Failed` status reached the API server, no longer replaces the
  eviction with a `ProviderFailed` status. The node drops the update, since the evicted Pod no
  longer exists in the runtime.
- A component that crashes during start-up on a busy host is now reported with its exit status
  instead of as a health timeout.
- A server or agent installed from a build of main exited at every start with `open runtime root
  lock /var/lib/k3sm/runtimed.lock: permission denied`: the embedded runtime now creates a lock
  file in the data root, which belongs to root. `k3sm install` now creates that one file for the
  service user, mode 0600, and repairs one left owned by root; the data root keeps its mode.
- The server and agent no longer warn about the mesh key on every start under the service user.
- The k3sm registry server holds its clients to more of its limits.
  A `DELETE` by digest that sends `If-Match` answers 412 and removes nothing when any tag names the digest; without `If-Match` it
  still removes the tags too. Each principal is limited to its share of the upload sessions and
  answers 503 past it, so the push gate's writers cannot shut out the local CLI, or the reverse.
  Uploads in flight share one free-space reservation, and a principal may hold at most three
  quarters of it, so past that an upload answers 507, even one that would fit on the volume by
  itself. A blob `GET` whose reader stalls is cut after the response timeout, 2 minutes by default,
  rather than after the time the blob's size allows, and the client resumes with a `Range` request.
- The k3sm registry server answers a manifest whose stored bytes no longer match its digest or
  size with a 500 that sends nothing of the manifest, logged at Error with the digest, instead of
  a 400 `DIGEST_INVALID` that blamed the client. A blob mount from a corrupt source answers the
  same way.
- An install that turns developer mode off but can neither remove the developer-mode marker
  nor hand it to nobody now rolls the install root back to the previous tree, which the marker
  still matches, restarts the daemons on that tree and names the likely blocker, an immutable
  flag (`sudo chflags nouchg`). If that rollback fails, the error says developer mode is still on
  beside the new tree. A first install with such a marker stops before any daemon is started and
  moves its new tree out of `/Library/k3sm` when it can; when it cannot, the error says the tree
  is still there and how to remove it.
- An emergency eviction no longer waits 250 ms for each pod it kills when the budget history
  writer is not running (before it starts, after it stops, or once it has exited): the kill
  intent is written at once. A symlink or a FIFO at the budget history path in the node's work
  dir is refused as unreadable and moved aside, never read through or waited on.
- A sharded MLXModel whose ranks mount a cache now starts. Each rank Pod was bound to its node
  directly, so the scheduler never saw it and its cache claim, which waits for the first consumer,
  was never bound; the ranks sat in `ContainerCreating`. Ranks are now pinned to their placed node
  with a required node affinity on `kubernetes.io/hostname`, and the scheduler binds the claim there.
  A sharded model already stuck waiting on its cache before the upgrade is not replaced on its own;
  delete its rank Pods once with `kubectl delete pod -n <namespace> -l app.kubernetes.io/instance=<model>,k3sm.io/mlx-rank`
  (or delete the model) and the operator recreates them through the scheduler.
- A sharded MLXModel with a pinned `revision` now downloads that revision. Each rank fetches it
  into its own cache volume before the engine starts, as a single-node model does; before, the
  ranks started on empty caches and rank 0 exited on the missing snapshot path. The fetch is in
  the `mlx-serve` image's sharded entrypoint, so it needs an image built from this source: an
  already published tag does not have it.
- A k3sm.app update that finds the installed `k3sm` link broken (pointing at a version
  directory that is gone, or out of `/Library/k3sm`) is still refused, and the refusal now says
  how to repair the install: re-run the install script, `curl -fsSL https://k3sm.io/install.sh | sh`,
  then update again.
- `k3sm install --from-staging` evaluates an existing flat installed `k3sm` once and reads it
  through that path, so an install directory that is itself a symlink is not followed again by
  each check, and a binary that does not sit in that directory once evaluated is refused. A
  missing entry point is still taken as no install, as is one under a dangling directory link.
- The developer-mode marker counts only when `/` and `/Library` are real directories owned by
  root that neither group nor others can write and that carry no ACL, the same checks k3sm.app
  applies, so the installer and the app agree on whether developer mode is on. An install
  that turns developer mode off removes the marker only once the new install root is in
  place, so a failed install leaves developer mode as it was.
- Two creates of one Pod that raced while memory pressure changed between them could run the
  Pod while the API server reported it Failed and rejected. The admission decision and its
  result are now recorded together, so the node and the API server always agree. A create
  that finds the Pod refused or evicted while it ran now stops instead of starting it, and a
  node whose memory monitor is not set up admits every Pod instead of crashing the create.
- A create that stopped because the Pod was refused at admission while it ran no longer keeps
  the Pod's address, its loopback alias, its interconnect slot or its Secret and ConfigMap
  references until the node restarts. A repeat create of a running Pod now also keeps a
  refusal from landing while it is in flight, as a first create does.
- A k3sm version directory a running pod uses is kept even when the pod's path spells the
  version's pre-release in a different case from the directory (`0.3.0-RC1` against
  `0.3.0-rc1` on a case-insensitive volume). A pod path whose version has no directory is
  reported as unresolved, so nothing is pruned on its account.
- The local registry writes its push credential and htpasswd file the way it writes its serve
  config: through a fresh 0600 temp file that is never a leftover or a symlink, synced and
  renamed into a registry directory narrowed to 0700. A symlinked registry directory, or one
  another user owns, is refused.
- `k3sm uninstall` stops a vm pod helper still running from an older k3sm version whose
  directory is kept for it, as it stops every other helper, instead of reporting it as a
  leftover to kill by hand. Only a helper whose version directory is gone is still reported.
- `k3sm uninstall` no longer reports a vm pod helper as running from a version the install no
  longer keeps when its version directory exists but cannot be read (a permission or I/O error).
  It does not signal that helper either; the error names the path that could not be resolved.
- The registry's garbage collector reads, verifies and parses manifests before it takes a
  repository's lock, so a sweep no longer holds pushes to that repository for a time that grows
  with its manifest count. Under the lock it re-checks the index and the manifests it read, and
  plans again when either changed. One repository it cannot read no longer keeps the first,
  report-only sweep from completing for the whole store, while a failure that may pass (an I/O
  error, a repository removed mid-sweep) leaves the next sweep report-only, and so does a first
  sweep over an empty store. The record of that first sweep now names a random store id the
  registry keeps in its root, so a store restored from a backup taken before the id existed,
  even into the same directory, reports only again before it deletes.
- A first push to the k3sm registry that was abandoned before its manifest no longer stops every
  garbage-collection sweep of its repository. Once the repository has no tag and nothing in it
  has been written for 24 grace periods, the half-repository brake no longer applies to it and
  its blobs are reaped as unreferenced. The collector treats any manifest carrying a Docker
  schema1 `fsLayers` field as unreadable, and the server now refuses such a manifest at push
  with `MANIFEST_INVALID`, even at schemaVersion 2, so a client with push access cannot stop
  garbage collection for a repository with one.
- The k3sm registry server forgets a connection's failed-attempt budget when the connection
  closes, so a client that later gets the same local port is no longer answered `429` on a
  valid credential because another client used the budget up. The server now serves at most
  256 connections at once and closes one past that before reading a request.
- The registry's garbage collector stops a repository's sweep, deleting nothing, when a manifest
  there is not an OCI or Docker v2 image manifest, index or manifest list (a Docker schema1
  manifest, for example). It used to read such a manifest as referencing nothing and could reap
  the blobs it still used.
- The launchd `ExitTimeOut` of the server and agent daemons now counts the node's wait for the
  eviction loop to stop, so a worker's shutdown budget no longer undercounts by 10 seconds.
- An install from a k3sm.app staging directory resolves the installed `k3sm` once and reads its
  signature and its version from that one file, so the two checks cannot judge different binaries
  when the installed `k3sm` is a link into a version directory. A link that leads anywhere else
  refuses the install, in developer mode too.
- A HEAD on the k3sm registry server bounds the write it makes to restart an object's
  garbage-collection grace: it writes at most once per half-grace per object, never on a tagged
  manifest, and takes the repository lock only for that write, so repeated HEADs no longer queue
  behind pushes and sweeps. A touch that fails on a read-only or degraded store is logged once
  and the HEAD still answers `200`; that object is not touched again for half the grace. The
  server now requires the garbage collector's grace in its configuration. A HEAD keeps the object
  for at least half the grace and at most one grace after it, so a manifest PUT that comes later
  can still find the object reaped. A HEAD is a read but it writes: a credential that may only
  pull keeps an object it can name alive, in every repository that links the same content.

- `k3sm stop` and `k3sm uninstall` recognise a vm pod's `k3sm-vmhost` helper when it runs from
  a versioned install directory or through a symlinked install path, not only from the flat
  `/Library/k3sm/k3sm-vmhost`, so such a helper is still stopped instead of reported as unknown.
- `k3sm image tag`, `untag`, `inspect` and `save` now refuse `--socket`, as `ls` and `df` do,
  instead of silently ignoring a flag they never use.
- An `MLXModel` with a pinned `revision` now starts on a fresh cache volume: the mlx-serve image
  fetches that revision into the cache before the engine loads it, so the weights no longer have
  to be staged by hand first. A branch or tag name in `revision` is refused at start.
- The cluster registry's push gate accepts the `origin` parameter crane, ko and other
  go-containerregistry clients add to a cross-repository blob mount, which it refused. The
  parameter grants nothing and is dropped; the mount is authorized on both repositories as
  before.
- `k3sm image prune --force` re-plans each repository from its current state immediately before
  every DELETE, so a manifest a push tagged since the plan is skipped, and so is an untagged
  child or referrer of an index or manifest that a push tagged since the plan. Each skip is
  listed under the kept manifests with its reason, and a planned manifest something else
  already deleted is reported as gone, not as a deletion. A push that lands in the request
  round-trip between that re-check and the DELETE is still not seen and can lose a tag or a
  child; closing that window needs a delete the registry makes conditional on the manifest's
  state.
- `k3sm image prune --force` makes each DELETE conditional on the repository state its re-check
  read, sent as `If-Match`. The k3sm registry server compares it under the lock the delete takes
  and refuses the delete when a push changed the repository in between, so that push keeps its
  tag, child or referrer; the manifest is listed under the kept manifests as "repository changed
  at delete", not as a failure. A repository
  deleted since the plan is now reported as gone, no longer as unreadable; one whose directory
  is still there but damaged stays unreadable. An `If-Match` that is empty or malformed is
  refused with 412 and deletes nothing.
- A rank of a sharded `MLXModel` serving under `spec.model` refuses to start when the engine's
  `run` is not the body the name alias copies, rather than serving through a stale copy of it.
  This needs an `mlx-serve` image that carries the updated sharded entrypoint.
- **A pinned sharded `MLXModel` answers to its `spec.model` name too.** Sharded serving listed the snapshot path on `/v1/models`, and a request naming `spec.model` made every rank load the model again. Each rank now serves the model it loaded under `spec.model`, pinned or not. This needs `ghcr.io/k3sm-io/mlx-serve:0.5.0-k3sm.3` or later, which carries the updated sharded entrypoint.
- The registry's catalog answers 1,000 repositories per page when the request names no `n`, caps
  `n` at 10,000, and stops reading the store once the page is full or, for a caller denied on
  most repositories, once it has visited `max(4n, 1000)` of them, ending the page at a name the
  caller can read, with a `Link` header to the next page. A walk that would visit more than 64
  times that many, or more than 64,000 repositories, answers 503 with no `Link`, and a walk
  stops when its client goes away. The referrers list comes from a per-repository view rebuilt
  only when the repository's index changes, reading each manifest once (one whose blob was
  missing or damaged is read again after the index changes) and at most 4,096 manifests or 64
  MiB of manifest bytes per request. A repository within that is read by its first request; a
  larger one is read over several requests the first time, each answering 429 with `Retry-After`
  until the view is built. It is paged by digest with a `Link` header and takes at most 8
  `artifactType` filters.

- When a directory stands where the install's lock file belongs, the refusal now says what is
  there and gives a remedy that works on a directory (`sudo rmdir`, or `sudo rm -rf` if it is not
  empty). It used to give no remedy, and the `sudo rm` the lock file message suggests fails on a
  directory. A directory, a hard-linked file and any other non-regular entry are still refused.

- A pod's address is no longer released from under a new create of the pod when the create that was
  held for its volume claims is refused. The new create now waits for the release, then allocates its
  own address. Before, the pod could run with no address reserved for it.

- A native image layer whose symlink points outside the image is now refused at pull. Absolute
  targets were already refused; a relative target that climbs with `..` after a named component
  (`a/../../etc`) is now refused too, and a leading run of `..` is checked against the real depth
  of the link's directory, following the directory links earlier entries made, so a link inside a
  linked directory cannot climb past the image root. `vm` images keep their absolute links, which
  resolve inside the guest.

- The `codesign` and `spctl` checks run on a pulled image now have deadlines: about 30 seconds per
  check and about 120 seconds per signed file. A check that hangs, as it does while the system
  policy daemon is down, is stopped and fails closed: the pull or the container start fails with a
  retryable image pull error, never as unsigned, where it used to hang for minutes.

- A native container whose image and Pod spec set no `PATH` now gets the standard default,
  `/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin`. It used to start with no `PATH`
  at all, so a program that ran a tool by name, such as `swift build` running `codesign`, failed. A
  `PATH` from the image or the spec is kept, and a Pod granted the Xcode toolchain keeps its own.
- `sudo k3sm install` no longer fails with `EXDEV` on macOS 26 while it clones `/bin` and `/usr/bin`
  into the staging directory on another volume: it clones where it can and copies the bytes
  where it cannot, refusing a symlink planted at the destination.
- A first `sudo k3sm install` on a stock Mac with no `/usr/local` or `/usr/local/bin` creates the
  missing directories (`0755`, `root:wheel`) and links `k3sm` there, instead of refusing the link
  directory. It still refuses a non-symlink already at the link path.
- A container's `$(NAME)` references in `env` values are expanded in declaration order, as the
  kubelet does: against the service variables, `envFrom` keys and the entries above it, `valueFrom`
  ones included. A forward or undefined reference stays as written, and an expansion that would grow
  past 1 MiB is refused. Declare `status.podIP` first to use it in a later value.
- A native Pod's `127.0.0.1:<port>` reaches the Pod's own listeners. They are bound to the Pod address,
  so a dial to loopback never found them; a loopback connect to a port the Pod holds now goes to the
  Pod address, and every other loopback dial is unchanged.
- A native Pod gets its own Darwin user temp and cache directories and its own Foundation replacement
  directory, so the default `swift build` and `swift test` complete in a Pod without a grant on the
  shared `/var/folders` trees or the volume's `.TemporaryItems`. A Pod with GPU access keeps the
  shared per-user cache directory, because on macOS 27.2 Metal's shader compiler runs in a separate
  system service that cannot write a per-Pod one, so the GPU Pods on a node share one Metal shader cache.
- `git`, `xcrun` and an Xcode pod's bundled `python3` run in a native Pod. `git` and `xcrun` failed
  when the Pod's `HOME` was a volume mount reached through a link (`git` exited 128), and Xcode's
  `python3` failed with `Operation not permitted`. A `.gitconfig` on that volume is still not read
  by the platform `git`; set `GIT_CONFIG_GLOBAL` to the path inside the Pod.
- A native Pod's process that called `setsid` and outlived its parent is stopped when the Pod is deleted
  or recreated. It kept running under launchd and could hold the Pod's volume lock into the next Pod.
- A failed init container's last lines of output are in the error and the Pod's Event, as
  `init container X exited N: output: "..."`, so the reason a Pod was rejected is visible without
  the node's logs.
- A layer pull cut part way resumes with a `Range` request instead of starting again. The partial
  downloads live in a node-private `image-partial` directory, capped at 5 GiB, and any older than 24
  hours is swept at start and with each reclaim pass.
- A registry credential reaches only the registry it belongs to. A layer or manifest request
  redirected to another host, or to the same host on another port, carries no credential, and that
  host's authentication challenge is not answered with a token request. A redirect from https to
  http is refused unless the registry itself is http.

## v0.2.3 — 2026-10-29

### Added

- `k3sm image ls -o ndjson` streams the list as it is read: a start line, progress lines, one
  line per image as it is described, and an end line. The app's Images tab uses it to fill in
  as the registry is read.

### Changed

- Images `k3sm build` produces store their layers gzip-compressed, so pulls to other nodes move
  about a third of the bytes. A rebuild of unchanged content gets new layer digests once.
- The bundled helm is v4.3.1. It waits for a chart's CRDs to be established before going on
  when the hook-only wait strategy is used.

### Fixed

- Pulling or pushing a large image layer through the cluster registry over a slow link no
  longer fails after 60 seconds. The registry now lets a transfer take as long as it needs.
- An MLXModel whose serving container is crash-looping or cannot pull its image now reports `Crashing` or `ImagePullFailed`, naming the replica, the exit code and the error, instead of `Downloading`.
- `k3sm image push` accepts an image `k3sm build` recorded in the cluster registry.
- `k3sm image ls` reads a large registry faster. It read each repository's tag list in turn,
  described four tags at a time and re-read manifests and configs that tags share; it now reads
  the tag lists and up to 16 tags at once, reuses connections, and reads each shared manifest
  and config once. On a registry with about 1,150 tags the listing went from about 62 to 37
  seconds. The output is unchanged.
- A `vm` pod booting on a loaded host is no longer failed at 30 seconds while the guest is still
  starting: the wait follows the guest console's output, up to 120 seconds. A boot whose agent
  never answers is retried once, and the failed boot's console is kept under the work-dir and
  quoted in the pod's error.
- A `vm` pod now reports its image ID, also after a daemon restart, so `k3sm image ls` and
  `k3sm image prune` count the `vm` pods that use an image.
- `k3sm uninstall --purge --user` refuses a home that is, or contains, the data root on a Mac
  where the data root does not exist yet. It resolved the data root's symlinks only when the
  whole path existed.
- `k3sm image migrate --report` run without `sudo` on a server no longer reports a finished
  migration as incomplete with zero images. It prints the summary `k3sm status` shows and says
  the per-image report needs `sudo`; `-o json` asks for `sudo` instead of printing an empty journal.

## v0.2.2 — 2026-10-28

The first published v0.2 release. v0.2.0 and v0.2.1 were tagged but never published: Go
announced the two advisories below while v0.2.0 was being signed, and release signing could
not yet ship the control-plane version marker when v0.2.1 was. v0.2.2 is v0.2.0 with both
fixes, so every change listed under v0.2.0 ships in it.

### Security

- The control-plane binaries and the bundled helm are built against golang.org/x/net v0.62.0,
  which fixes GO-2026-6860 and GO-2026-6866 in the HTML parser and renderer.

## v0.2.0 — 2026-10-26

### Breaking

- **Upgrade the server before the agents.** An agent on this release needs the datapath identity
  certificate, which only a server on this release issues; an agent upgraded before its server logs
  that and retries every half minute until the server is upgraded. Later releases roll workers first
  again, as `k3sm update apply` does.
- **`k3sm status -o json` is versioned.** The report carries `schemaVersion: 1`, and the keys under `version` are now lowerCamel. `k3sm doctor --json` carries the same field. See [status JSON](https://k3sm.io/docs/status-json/).
- **HA servers move to a request-header CA for the aggregation layer.** The join bundle a server hands to another server changes shape, so upgrade the server installed with `--cluster-init` first and then each joined server, one at a time. Workers restart in any order. See [high availability](https://k3sm.io/docs/ha/).
- **`admissionregistration.k8s.io/v1beta1` is no longer served.** The apiserver drops the flags that kept it on, so the whole group returns 404: MutatingAdmissionPolicy, ValidatingAdmissionPolicy and their bindings. kubectl scripts, GitOps manifests and Helm charts that pin `apiVersion: admissionregistration.k8s.io/v1beta1` must move to `v1`, which is served by default; k3sm's own DaemonSet toleration policy already uses `v1`, and stored objects need no migration. The minimum version for this upgrade is this release, the first that writes that policy as `v1`. Upgrade servers one at a time, waiting for each to be Ready with its etcd member healthy before the next, and the control-plane Mac last; when a release also asks for the server installed with `--cluster-init` first, that order wins. Workers restart in any order. Once any server runs this release, rolling a server back to a release before this one is not supported. After the roll, `kubectl get --raw /apis/admissionregistration.k8s.io/v1beta1` returns 404 on every server and `kubectl get mutatingadmissionpolicies` lists the DaemonSet toleration policy. A server rolled back below this release that cannot write the policy logs `provision daemonset-toleration mutating policy` with an error at start and leaves DaemonSet pods Unschedulable on that node; nothing else fails loudly.

### Added

- **One image store.** The server's registry, `registry-k3sm:6450`, serves HTTPS with a cluster-CA certificate and is the cluster's single image store. `k3sm build`, `k3sm image load` and `import` record there, each node keeps a pull cache, and `k3sm image migrate` moves a node's existing images in once. A Pod can push with its ServiceAccount token from a namespace labelled `k3sm.io/registry-push` with its own name. See [the cluster registry](https://k3sm.io/docs/registry/) and [images](https://k3sm.io/docs/images/).
- **`k3sm build cancel`, `rm`, `logs` and `prune`.** `cancel <id>` stops a running build: on the build engine it interrupts buildx, which cancels the job in BuildKit, and the build is recorded `cancelled`; a finished build is refused. `rm <id>` removes a finished build and its log from the history. `logs <id>` prints the build's stored output, which every build now keeps beside its record (capped at 16 MiB) as plain text with terminal control sequences removed, and `-f` follows it until the build finishes. In a terminal the engine's interactive progress view still draws: buildx runs on a pseudo-terminal of the terminal's size, resized with the window, and the log records each redraw. `prune` reclaims the engine's cache: a dry run by default, `--force` prunes and prints the bytes reclaimed, `--all` also removes BuildKit's internal, frontend and shared records. See [images](https://k3sm.io/docs/images/) and [building images](https://k3sm.io/docs/builder/).
- **`cancel`, `rm`, `logs` and `prune` as the first argument of `k3sm build` are subcommands.** As with `ls`, a build names `--tag` before its context, so only the bare spelling changes meaning; `./logs` still builds a directory named `logs`.
- **`k3sm status top`.** A live, top-like view of the cluster: each node's CPU and memory used against allocatable, with percentages, its pod count and the sample's age, then the pods sorted by CPU and then memory, with their node and restarts. `--sort cpu|memory`, `-n <namespace>` and `--limit N` (default 20) shape the pod table, `-o json` prints the same rows, and `--watch[=2s]` re-renders in place while reading the metrics API at most every 5 seconds. A node without a sample says `no metrics yet`; when the metrics API is unavailable, the first line gives the APIService's reason and message and the tables list nodes and pods without usage. See [troubleshooting](https://k3sm.io/docs/troubleshooting/).
- **`k3sm datavol status -o json` has a pinned shape.** The `record`, `mounted`, `statfs` and `preVolume` keys are held by golden files, so the k3sm app and scripts can rely on them. See [storage](https://k3sm.io/docs/storage/).
- **`k3sm status` asks the cluster DNS.** A new `dns` row sends one query for `kubernetes.default.svc.cluster.local` over UDP to the node's DNS address with a 3 second timeout, on servers and workers and without `sudo`. A resolver that does not answer makes the verdict `degraded`; when it still answers over TCP, `wide.tcp` says so and the remedy restarts the node daemon. See [status JSON](https://k3sm.io/docs/status-json/).
- **`k3sm update check`.** It finds the latest k3sm release the way the install script does and lists every node with its version, `current`, `behind` or `ahead`, plus the Kubernetes version the release ships; `-o json` prints the same report. A server runs the check at most once an hour, and `k3sm status` gains an `update` row: `ok` when every node runs the latest release, `behind` naming the nodes on an older release, `ahead` when a node runs a newer one, `unknown` when GitHub was unreachable or the last check is more than a day old. The row never makes the verdict `degraded`, and `k3sm status` itself never contacts GitHub. See [upgrade](https://k3sm.io/docs/upgrade/).
- **`k3sm update apply`, `status`, `cancel` and `abort`.** `apply` prints the plan (the nodes in roll order with their versions, the target, drain, the signature policy), asks for confirmation unless `--yes`, and starts the update; `--version`, `--drain`, `--allow-downgrade` and `--signature if-signed|required` shape it. It refuses while an update is in progress and replaces a finished one. `status` shows the phase, the resolved release, each node's progress and the conditions, and `--watch` follows it until it finishes; `-o json` prints the same. `cancel` stops the roll after the current node. `abort` recovers from a failed step: it marks the update Cancelled, clears the `k3sm.io/update-*` node annotations and lifts only the cordons the update controller set. While an update is in progress, the `update` row of `k3sm status` is `rolling`, with the phase and the node being updated (`wide.phase`, `wide.node`); the server refreshes it every 30 seconds. See [upgrade](https://k3sm.io/docs/upgrade/) and [status JSON](https://k3sm.io/docs/status-json/).
- **The server rolls the cluster to a release named by an `Update`.** Create the `updates.k3sm.io/v1alpha1` `Update` named `current` with the release tag in `spec.version`, and the server updates one node at a time, workers first and itself last: it cordons each node, drains it when `spec.strategy.drain` is set (PodDisruptionBudgets hold, pods with no controller stop the roll instead of being deleted, and the server itself is not drained), hands it the release archive and its sha256 from the release's checksums, waits for the node to report the new version and stay Ready for a minute, and uncordons it. A node that fails stops the roll and stays cordoned; `spec.cancel` stops it after the current node. `kubectl get update current -o yaml` shows each node's progress.
- **The server signs every managed update, and a node installs only what it signed.** The server mints a one-day update-signing certificate from the cluster CA, in memory, renews it before it has less than 12 hours left, and signs the payload it hands each node (`k3sm.io/update-payload-sig`, `k3sm.io/update-signer`). The node checks the signature before it downloads anything, and its `k3sm-netd` helper checks it again against the cluster CA (`--cluster-ca`, the server's own or a worker's root-owned copy written by `sudo k3sm install`) before it unpacks or runs anything, so a node or a local process cannot authorise its own update. A worker installed before this release needs one more `sudo k3sm install --agent --server <server>` before it takes managed updates. See [upgrade](https://k3sm.io/docs/upgrade/).
- **Nodes apply a managed update.** Each node daemon installs the release its Node is asked for: it downloads the archive from GitHub over HTTPS, checks its sha256, refuses a downgrade unless allowed, and hands it to the `k3sm-netd` helper, which unpacks only the build set and installs it, reporting each step in the `k3sm.io/update-phase` annotation. See [upgrade](https://k3sm.io/docs/upgrade/).
- **`k3sm install --from-staging --require-team-signature`** refuses the install unless every binary in the staging directory carries a Developer ID team signature, whatever the installed build is signed with.
- **`k3sm install --from-staging <dir>` updates in place.** Without `--agent`, `--server-join` or `--token-file` it reads the installed role and keeps the server a worker joined and every configured argument; with nothing installed and no `--user` it refuses. See [install](https://k3sm.io/docs/install/).
- **`k3sm version --short`** prints the release version alone. `k3sm install --from-staging` reads the installed version this way, so a release build made with `-trimpath` is compared by its real version rather than by its module pseudo-version.
- **`k3sm install --update-release-base <url>`** points the managed update and `k3sm update check` at a mirror or a lab's own release index instead of GitHub: `https`, or `http` only on a loopback address (plain `http` on a LAN would let any host on the path choose the digest the server signs). Nodes also fetch from that host, and the archive's sha256 is still verified. It is recorded and kept by later installs. See [upgrade](https://k3sm.io/docs/upgrade/).
- **`--from-staging` signatures follow the installed build.** An install signed by a Developer ID team takes only that team's signature on every binary, never an ad-hoc signed build; an ad-hoc signed install takes an ad-hoc signed build or a team-signed one. A first install still needs a Developer ID team signature. See [install](https://k3sm.io/docs/install/).
- **Nodes report their images in `status.images`.** Each node lists the images its store holds, with every tag and digest reference and the size, the 50 largest first, as a kubelet does. `kubectl get node <name> -o json` shows them.
- **`sudo k3sm stop`, `start` and `restart`.** `stop` takes the node down fully, Pods included, and the node stays stopped across a reboot and across `sudo k3sm install` until you run `start` or `install --start`. `restart` restarts the daemons and keeps Pods running. `--reason` records why in the logs, and `k3sm status` shows who stopped the node (`stoppedBy` in the JSON). See [stopping and starting](https://k3sm.io/docs/stop-start/).
- **`k3sm start --print-time-bound`, and a fixed marker for a still-cordoned start.** The flag prints how long `sudo k3sm start` may run before it is cut off, in whole seconds (570 today), and exits 0 without root. A start that exits 1 because the node is still cordoned writes the token `k3sm: node is still cordoned` to stderr, so a script can tell it from a failure. See [stopping and starting](https://k3sm.io/docs/stop-start/).
- **`kubectl top node` has figures.** Each node reports host-wide CPU and memory in its stats summary and on `/metrics/resource`, so the figures include processes k3sm did not start. See [limitations](https://k3sm.io/docs/limitations/).
- **metrics-server ships as an add-on.** Every server applies it once its own Node has registered and minted its kubelet serving certificate, so `kubectl top pod` and `kubectl top node` work there. It runs k3sm's native darwin/arm64 build of upstream metrics-server as a native Pod on server nodes, so it scrapes every node, workers included. The node's metrics endpoints admit metrics-server's ServiceAccount token, and only on those two read-only routes.
- **Servers carry `node-role.kubernetes.io/control-plane=true`.** Each server sets the label on its own Node at start, as k3s does, so `k3sm status` reports every server as `server`. Workers never carry it.
- **The aggregation layer is on.** The apiserver trusts a request-header CA, so extension apiservers such as metrics-server can serve through it.
- **LoadBalancer Services are hosted on every node.** The server picks the hosting nodes from node labels (`svclb.k3sm.io/enablelb`, `svclb.k3sm.io/lbpool` and per-pool labels, mapped one to one from k3s), and a Service that no node could bind gets a `NoEligibleNodes` or `HostNotBound` Warning Event. See [multi-node](https://k3sm.io/docs/multi-node/).
- **`--nodeport-addresses` on `k3sm install`, `server` and `agent`.** It binds NodePorts to a list of IPv4 CIDRs, or to `local` (loopback and the node's own address). Empty keeps every interface.
- **`k3sm install --kubeconfig-name`.** Merges the admin context into your kubeconfig under a name of your choice instead of `k3sm`.
- **Scheduled etcd snapshots and restore on HA servers.** A server on embedded etcd snapshots its own member every 12 hours and keeps 5 by default (`--etcd-snapshot-schedule-cron`, `--etcd-snapshot-retention`, `--etcd-disable-snapshots`), and `k3sm snapshot restore` puts a snapshot back as a new single-member cluster. See [backup and restore](https://k3sm.io/docs/backup-restore/).
- **`k3sm status` checks the Service proxy.** On a server, the `services` row compares the backends the proxy routes each Service port to with the cluster's Ready endpoints and names any Service whose sets differ. Run it with `sudo`. See [status JSON](https://k3sm.io/docs/status-json/).
- **`k3sm status daemons -o json`** reads launchd only, never the apiserver, so it is cheap to poll. `k3sm status` also gains a `heartbeat` row for the node's last status post and Lease renewal.
- **`HOSTNAME` is set in `vm` Pods.** Every container sees the Pod's hostname in `HOSTNAME`, and a value from the image or the Pod spec still wins. See [limitations](https://k3sm.io/docs/limitations/).
- **Pods report `PodReadyToStartContainers`**, and pod-level `resources` count toward a Pod's QoS class.
- **`sudo k3sm network lan on|off` and `k3sm network lan status`.** One switch decides whether the NodePort, LoadBalancer and ingress listeners answer on the networks this Mac is attached to, or only on this Mac and the cluster mesh. It applies live without restarting Pods, checks the listening sockets itself, and restores the previous setting if the change cannot be made. `sudo k3sm install --lan on|off` sets it at install time. See [install](https://k3sm.io/docs/install/).
- **`k3sm snapshot save --compress`** writes the snapshot as a zip archive holding one file, the format k3s uses for compressed snapshots, checked before it is compressed and read back before it takes its name. See [backup and restore](https://k3sm.io/docs/backup-restore/).
- **`k3sm install --from-staging` and `--allow-downgrade`.** The macOS app installs through `--from-staging`, which runs only from a root-owned staging folder whose files are all root-owned and signed by one Developer ID team, and which refuses an older version unless `--allow-downgrade` is given. See [install](https://k3sm.io/docs/install/).
- **`k3sm build ls [-o json]`** lists your recent builds, newest first: status, tag, platform, engine, timing, and the image digest or the error. `k3sm build` records each build in `~/.k3sm/builds` and keeps the newest 200. See [images](https://k3sm.io/docs/images/).
- **`ls` as the first argument of `k3sm build` is now the listing subcommand.** A build names `--tag` before its context, so `k3sm build --tag app:v1 ls` still builds a directory named `ls` (as does `./ls`); only the bare `k3sm build ls`, which needed a tag before, now lists builds.
- **`k3sm uninstall --purge --user <name>`** names whose `~/.kube/config` the purge cleans when there is no `sudo` environment.
- **`k3sm status` without `sudo` reads what your account can.** The datastore row reads the apiserver's readiness check, the serving certificate row reads the certificate the apiserver presents, the `mesh-claims` and `services` rows read copies the server writes to `/var/lib/k3sm/status/`, and a worker whose node credential you cannot read uses the `k3sm` context of your kubeconfig. A check only root can run, such as the runtime socket, reports the new row state `needs-admin` with `sudo k3sm status` as its remedy, and never changes the verdict. See [status JSON](https://k3sm.io/docs/status-json/).
- **`k3sm status -o json` reports joined workers and the join target.** A server lists every other node with the version its kubelet reports (`workers`), and an agent reports the server it joined (`joinTarget`). The LAN access setting appears as `network`, also in `k3sm status daemons -o json`, and an unusable setting record is reported as such instead of being left out. See [status JSON](https://k3sm.io/docs/status-json/).
- **`vm` Pods keep running across a node daemon restart.** A restart of the node daemon (`launchctl kickstart`, a `kill -9`, a `bootout`) no longer stops them: the node re-attaches each running `vm` Pod, with its address, at the next start, only when the helper holding the guest is provably the one this build started. Anything else is stopped as before, so an upgrade recreates `vm` Pods once, and a reboot, an uninstall and a rollback still do too. See [the vm RuntimeClass](https://k3sm.io/docs/vm-runtimeclass/).
- **A stop that must end a `vm` guest early tells the guest the shorter grace.** When `k3sm stop` or an uninstall cannot wait out a Pod's whole grace, each guest is asked to start its shutdown with the grace the time left allows, so it syncs its disks instead of being cut partway through, and the command prints each cut. A helper from an older build falls back to the plain stop. See [stopping and starting](https://k3sm.io/docs/stop-start/).
- **The guest logs each container's pid and signal when it stops.** A `vm` Pod's guest console now has one line per container it signals, with the name, pid and signal, so a workload that never shut down on TERM leaves a trace. This ships in a new guest initramfs.
- **The menu bar app opens with its window hidden.** After `k3sm install` (server or agent), `k3sm start` and `k3sm restart --start`, k3sm opens the app for the logged-in user so its menu bar icon appears at once. It does so only when `/Applications/k3sm.app` is installed, passes the signature checks and is not already running, and skips it when nobody is logged in or the install keeps a stopped node stopped. The launch is best effort, bounded at 15 seconds, and never fails the command. See [install](https://k3sm.io/docs/install/).
- **`k3sm status --watch -o json` streams NDJSON on a pipe.** It writes one frame per line, `report`, `error` or `closing`, with the first report at once and later ones only when the verdict or a row changes. A refused credential writes an `auth-refused` frame and exits 7. The one-shot report gains `capabilities: ["watch-json"]` so a consumer can detect the mode. See [status JSON](https://k3sm.io/docs/status-json/).
- **The `kubeconfig` row of `k3sm status` reports a refused credential.** The row proves the credential with one authenticated request and reports a `401` as `refused` with a remedy for a server, a worker on your kubeconfig and a worker on its node credential. A `403` is not refused. See [status JSON](https://k3sm.io/docs/status-json/).

### Experimental

- **Thunderbolt interconnect (alpha).** `k3sm interconnect enable` arms a Thunderbolt cable between Macs as an opt-in network. Pods opt in with the `k3sm.io/interconnects` annotation, and a sharded `MLXModel` can place its ranks on it with `spec.distributed.interconnect`. `k3sm doctor` gains interconnect rows and `k3sm status` an interconnect row. Sharded models no longer read the `DirectLink` graph. See [interconnects](https://k3sm.io/docs/interconnects/).

### Changed

- **`MLXModel` KV sizing can follow the model's own geometry.** `pkg/mlx` reads a staged model snapshot's `config.json` (`num_hidden_layers`, `num_key_value_heads`, `head_dim`, with the usual fallbacks and a multimodal `text_config`) and sizes `--max-kv-size` from the fp16 cost per token, 2 x 2 bytes x layers x KV heads x head dimension, instead of the fixed 0.15 MiB measured on a 3B model. The rendered serving pod still uses the fixed figure, because its weights are downloaded inside the pod after the pin is set; a large model should raise `memory` or set `--max-kv-size` in `runtime.args`. See [MLX quickstart](https://k3sm.io/docs/mlx-quickstart/). Thanks to @robertcprice.
- **The MLX fleet's staged Dynamo images move to 1.5.1.** The operator, frontend and planner entries are 1.5.1 while the chart stays at 1.5.0, because upstream publishes no 1.5.1 OCI chart. The 1.5.0 chart takes the image tags as values, and its CRDs and operator cluster role are identical to the 1.5.1 chart's.
- **Larger hosts evict earlier when the swap volume runs short of space.** The swap trigger of `MemoryPressure` (swap in use and growing while the swap volume is short of free space) now uses a floor of a quarter of the Mac's memory, at least 8 GiB, instead of a flat 8 GiB. A Mac with 32 GiB of memory or less is unchanged; a 64 GiB Mac starts evicting at 16 GiB free on the swap volume and a 128 GiB Mac at 32 GiB. The condition's message and the eviction message now name `swapfs.available` and say disk space on the swap volume is the limiting resource, instead of reporting it as memory. When the swap volume is in a different APFS container from the data root, `DiskPressure` also goes True below that floor. See [limitations](https://k3sm.io/docs/limitations/).
- **`--help` on a `k3sm status` view exits 0.** `k3sm status daemons --help`, `cluster --help`, `logs --help` and `top --help` print the usage to stdout and exit 0, as `k3sm status --help` already did; they used to exit 2. `--help` after an unknown view still exits 2.
- **Workers enforce NetworkPolicy.** A worker's datapath now watches NetworkPolicies, Namespaces and every node's Pods under its own identity, so policies selecting Pods on a worker apply there, as they already did on the server. See [limitations](https://k3sm.io/docs/limitations/).
- **The control plane runs Kubernetes v1.37.1**, and the `k8s.io` client libraries are v0.37.1.
- **kine, etcd and etcdutl ship in the release payload**, and the node runs those copies instead of building them at boot. The bundled kine is v0.17.2 and the bundled buildx is v0.38.0.
- **The bundled registry is zot v2.1.22.** It is built from the pinned module and ships in the release payload. Upstream now makes blob `HEAD` and ranged reads repository-local by default; pushes and pulls by image name are unaffected.
- **New installs start with LAN access off**, so a NodePort or LoadBalancer on a fresh install answers on this Mac and the cluster mesh only. An existing install keeps LAN access on across an upgrade. Turn it on with `sudo k3sm network lan on`.
- **A single-node server's apiserver certificate is signed by the cluster CA**, as a server with `--mesh-ip` already was. The admin kubeconfig pins the cluster CA and never skips verification, every namespace's `kube-root-ca.crt` becomes the cluster CA, and `--tls-san` works without `--mesh-ip`. The certificate also names the node. A first install waits up to two minutes for the control plane to create the cluster CA and exits non-zero, writing no kubeconfig, if it does not. `k3sm status` gains a `serving-cert` row, and run as root an `admin-kubeconfig` row that checks the kubeconfig install recorded against the cluster CA. See [certificates](https://k3sm.io/docs/certificates/).
- **The install swap folder moved to `/Library/k3sm.swap`**, so it never shares a path with the macOS app's staging folder, `/Library/k3sm.staging`.

### Security

- **`k3sm registry token` caps `--duration` at 24 hours.** The cluster sets no service-account
  token maximum, so the command enforces the ceiling itself beside the 10 minute floor, and a
  longer lifetime is refused before any token is requested.
- **The release binaries are built with Go 1.27.3**, which distrusts the compromised intermediate certificates that earlier toolchains kept trusting in `crypto/x509` (GO-2026-6809).
- **Each node's datapath runs as its own identity.** The Service proxy, the cluster DNS resolver and the NetworkPolicy watcher authenticate as `k3sm:netserve:<node>` in the `k3sm:netservers` group, which the `k3sm:netserve` ClusterRole lets get, list and watch Services, EndpointSlices, Namespaces, NetworkPolicies and Pods and nothing else, instead of as the node or, on the server, as the admin. It can read every Pod spec in the cluster, never a Secret or ConfigMap value, and has no write, log or exec access. An agent receives the certificate at join; one already joined fetches it from the server at start with its node certificate, and a running node renews it in place before it expires. As in k3s, an issued certificate is cut off only by rotating the cluster CA. See [multi-node](https://k3sm.io/docs/multi-node/).
- **The kubelet API binds the node's own address only**, not every interface, so port 10250 is no longer reachable from the LAN. A joined agent under `--network none` holds no mesh address and now refuses to start.
- **Control-plane downloads are checked against their pinned digests** on the boot path, and a Developer ID-signed k3sm verifies its control-plane binaries in place and never re-signs them.
- **The kine, etcd and registry builds pin Go's module verification settings**, so an ambient `GOSUMDB=off` or similar no longer weakens them.
- **`k3sm status` strips control characters** from cluster-supplied text on a terminal.
- **helm and the image registry ship in the release payload and are verified, never re-signed**, on a release install, like every other bundled binary.
- **Example and lab images are pinned by digest**, and the spike and lab downloads are checked against pinned digests before use.

### Fixed

- **A pinned `MLXModel` answers to its `spec.model` name.** With `spec.revision` set, the engine was started on the snapshot path inside the cache volume and listed that path as the only model, so the request the quickstart shows, naming `spec.model`, was refused as a model that does not exist. The engine is now told to serve the model under `spec.model`, pinned or not.
- **A build of an untagged commit compares with the latest release.** `k3sm update check` and the `update` row of `k3sm status` called a node or binary built from an untagged commit (a Go pseudo-version such as `v0.1.8-0.20261025152241-96fbff948562`) `unknown`. It now ranks by the release it leads up to, `ahead` of v0.1.7 and `behind` v0.1.8, and is named an untagged build, for example `ahead, untagged build of 0.1.8`. A build from a modified tree and a development build stay `unknown`, and a managed update still moves only to a tagged release. See [upgrade](https://k3sm.io/docs/upgrade/).
- **The `update` row is right after an in-place upgrade.** The row replayed the verdict the last check recorded, so until the next hourly check it described the binary and nodes from before the upgrade. It now takes only the latest release from the record and compares it with the binary and nodes running when you run `k3sm status`.
- **`k3sm update check` without `sudo` says why it did not record its result.** It printed the path of a temporary file it could not create; it now says `writing the record needs root; run with sudo to record it`.
- **The bundled registry did not start after install.** `k3sm install` did not stage the zot version marker beside the zot binary, so the server could not take the shipped zot and tried to build one with a Go toolchain that the node daemon does not have. The registry logged `ingest registry disabled` and never started. Install now stages the marker, on a fresh install, an in-place upgrade and a managed update.
- **The `update` row of `k3sm status` names the latest release during a managed update and on workers.** While an update rolls, the row now carries `wide.latest` beside `wide.target`. A worker's report gains a read-only `update` row: each server publishes the latest release it found on its own Node, and the worker compares every node with it. When the worker cannot list nodes, or no server has published a check, the row is `unknown` and says why. See [status JSON](https://k3sm.io/docs/status-json/).
- **A modified build of an untagged commit reads as untagged.** A node whose version is a Go pseudo-version with a dirty suffix was compared as a tagged pre-release, so the `update` row could call it `behind` or `ahead`. It is now `unknown`, like a development build.
- **`sudo k3sm status top` works on a worker.** Run as root, it read with the worker's node credential, which may read only its own node, so it exited 6 with `nodes is forbidden`. Under `sudo` it now reads with your own `~/.kube/config` and the installed k3sm context when that can list nodes, and falls back to the credential it used before otherwise. It refuses the file, and says so, if you do not own it, if others can write it, or if it runs a credential plugin or reads its credential from another file. When no credential can list nodes, the error says to run the view without `sudo`.
- **`k3sm builder up`, `down`, `delete` and `status` and `k3sm build prune` run without `sudo`.** They read the control plane's admin kubeconfig, which an ordinary user cannot read, so they failed unless run as root. They now pick a kubeconfig the way `k3sm kubectl` does: the work dir's admin kubeconfig when it is readable, else your `$KUBECONFIG` or `~/.kube/config` with the installed k3sm context; `--work-dir` or `K3SM_WORK_DIR` still names the admin kubeconfig with no fallback. When neither is usable, the error names both paths and says to run with `sudo` or to run `sudo k3sm kubeconfig --write`. See [building images](https://k3sm.io/docs/builder/).
- **Cluster DNS over UDP recovers when its socket stops receiving.** macOS can hand the node's resolver a DNS socket that is bound but can no longer receive. The resolver read nothing from it in a loop that used several CPU cores and kept growing in memory, and pods got no UDP answers while TCP still worked, until the server was restarted. The resolver now refuses such a socket when it receives it and asks for another, replaces a socket that stops receiving later, and logs a warning each time. It also caps the queries it handles at once and drops the rest, which clients retry.
- **Cluster DNS keeps running when its TCP listener fails.** An error accepting a TCP connection on the node's DNS address stopped the whole resolver, so pods got no DNS answers over UDP or TCP until the server was restarted. The resolver now retries an error about a single connection, and when the listener fails for good it logs a warning, binds a new TCP listener and keeps answering over UDP throughout.
- **`k3sm kubectl` becomes kubectl instead of running it as a child.** A signal sent to `k3sm kubectl`, such as Ctrl-C or a timeout that kills it, now reaches kubectl, and the exit status is kubectl's own. Before, killing the wrapper left kubectl running until it next wrote output.
- **A container restart the node refuses is visible.** Every refused attempt records a Warning `Failed` Event, `Error: restart container <name>: <cause>`, and the cause follows the `CrashLoopBackOff` message in the container status. A `vm` Pod whose guest cannot restart one container says so and names the remedy: delete the Pod, and its replacement boots a guest that can. Before, such a container sat in `CrashLoopBackOff` with a restart count of 0 and no explanation.
- **An in-place `sudo k3sm install` no longer rolls back over a bring-up the old daemon was cut short in.** The install counts a daemon's bring-up failures only from the moment it bootstrapped that daemon, and a daemon stopped during its bring-up no longer records the bring-up the stop cancelled as a failure.
- **DaemonSets schedule on k3sm nodes without a hand-added toleration.** The DaemonSet controller picks nodes from the Pod template, and every k3sm node carries the `k3sm.io/provider:NoSchedule` taint, so a DaemonSet that did not tolerate it reported `desiredNumberScheduled: 0` and created no Pods. A mutating admission policy now adds the provider toleration to the template on create and update, and leaves a template that already tolerates the taint unchanged. It never adds a `nodeSelector`; the DaemonSet's own placement still decides where it runs. An existing DaemonSet picks the toleration up on its next update.
- **`sudo k3sm start` no longer leaves a node cordoned when the apiserver answers late.** The uncordon is retried for up to 90 seconds, which covers a worker whose mesh comes up after its node daemon and a server whose control plane starts cold. If it still cannot land, `start` exits 1 saying the node is still cordoned, and running `sudo k3sm start` again uncordons it.
- **The single-node datastore's write-ahead log is checkpointed again.** kine held a read transaction open from its start, so SQLite could never checkpoint, and `state.db-wal` grew by gigabytes a day until the data volume filled. The first boot after the upgrade folds the old log into `state.db`, which takes longer in proportion to its size and needs room for the database to grow; see [upgrade](https://k3sm.io/docs/upgrade/). Rolling back to an earlier release brings the growth back.
- **A finished Pod's logs are readable after a node-daemon restart.** Before, `kubectl logs` answered that the Pod did not exist and the log tree could be removed as an orphan.
- **A worker on lossy Wi-Fi keeps posting its status and Lease.** Those writes now use their own connection with a short timeout and a health check, so a connection that went half-open after a roam is replaced.
- **An HA server no longer counts a lost leader lease as a crash.** A controller manager or scheduler that exits on losing its lease restarts the daemon without moving toward the crash-loop park; a lease that keeps being lost still parks the server, with a reason that names it.
- **Rewriting a signed binary no longer kills new Pods.** Every binary k3sm stages or signs is written to a new file and renamed into place, because macOS kills a process that maps a signed file rewritten in place.
- **The log directories are repaired when the root network helper starts**, so a macOS upgrade that removes `/var/log/pods` no longer keeps the node from starting.
- **Sharded MLX placement counts GPU slots other Pods hold**, and reports `InsufficientGPU` instead of restarting the gang on a full node.
- **`kubectl top` and metrics-server work on a single-node install.** The kubelet's serving certificate is now signed by the cluster CA, as on a multi-node cluster, so metrics-server's verified scrape no longer fails with an unknown-authority error. An in-place `sudo k3sm install` mints the new certificate; the CA itself does not change.
- **A server killed with `kill -9` starts again by itself.** The next start stops the control-plane processes the previous run left behind (the datastore, apiserver, scheduler, controller manager and registry) instead of failing on the held datastore port and parking on the crash-loop breaker. A process it cannot prove is its own keeps the old refusal.
- **A re-attached `vm` Pod keeps its containers' `startedAt`.** After a node daemon restart the time no longer resets to the re-attach time.
- **A LoadBalancer on a port below 1024 re-binds after `k3sm network lan off` and `on`.** A Service whose port is not in the listed ports failed with `address already in use` after the switch; the bind now goes through the root network helper. The macOS host-service ports 22, 53, 88, 445, 548 and 631 are reserved, so a LoadBalancer cannot take them.
- **`k3sm build` with `RUN` steps or a Linux target, and `k3sm builder buildx`, work from an ordinary account on a root install.** The build engine's files and credentials belonged to root, so these commands failed for the user who ran them. They now run as that user.
- **The MLX serving image keeps a rotating KV cache's attention sinks after a long prompt.** mlx-lm's `RotatingKVCache` keeps the first four tokens of a sequence as attention sinks, but once a chunked prefill had trimmed the cache its prefill mask hid them, so a model could lose facts inside its window while still answering normally. `ghcr.io/k3sm-io/mlx-serve:0.5.0-k3sm.2` patches the mask to keep the sinks attended, as proposed upstream in [ml-explore/mlx-lm#1978](https://github.com/ml-explore/mlx-lm/pull/1978). In this image the cache with sinks is the one multimodal models use (thanks to @robertcprice).
- **The MLX serving image refuses an over-length request on `/v1/messages` and `/v1/responses`.** The context-window check that answered HTTP 400 on `/v1/completions` and `/v1/chat/completions` now covers the Anthropic Messages and OpenAI Responses endpoints too, streaming or not, and a streaming request is refused before any event is sent. An omitted `max_tokens` runs as the rest of the window, as on the other endpoints (thanks to @robertcprice).
- **The MLX serving image lowers `--max-kv-size` for a model whose KV cache costs more per token than k3sm sized it for.** k3sm sizes the cache from a fixed 157286 bytes per token measured on a 3B model, while a larger model costs 4 x layers x KV heads x head dimension (262144 for Qwen2.5-32B, 327680 for Llama-3.3-70B), so its serving pod could outgrow its memory and be killed. At start the image reads the model's `config.json` and scales `--max-kv-size` down to fit the memory it was sized for, never below 1024 tokens, logging the change; a config it cannot read leaves the value as given, and `K3SM_KV_GEOMETRY_CLAMP=off` turns it off (thanks to @robertcprice).

### Upgrade Notes

- Upgrade with `sudo k3sm install`, never by replacing the binary alone.
- Before upgrading a single-node server, back up its PKI directories, which a rollback to the previous release relies on: `sudo cp -a /var/lib/k3sm/server/tls /var/lib/k3sm/server/apiserver-certs <backup-dir>`.
- On a single-node server, upgrade with `sudo k3sm install`, not a bare restart of the daemon: the apiserver now presents a certificate signed by the cluster CA, and install rewrites the admin kubeconfig to trust it. Until then the old kubeconfig fails with "unknown authority".
- Every namespace's `kube-root-ca.crt` becomes the cluster CA. A Pod that read its `ca.crt` at start fails with "unknown authority" against the apiserver until it is restarted.
- Rolling back by reinstalling the previous release publishes its self-signed certificate in `kube-root-ca.crt` again and rewrites the admin kubeconfig, so a Pod that read the cluster CA fails with "unknown authority" until it is restarted.
- Copy every kubeconfig you took off the node again after the upgrade, for example with `kubectl config view --minify --flatten --context k3sm --raw`.
- On a multi-node cluster, upgrade the server first and then the agents. An agent upgraded in place fetches its datapath identity from the server on its first start and needs no new token; under a server that does not issue it yet, the agent does not start and retries every half minute until the server is upgraded. Upgrade one node at a time. An agent older than its server hosts no LoadBalancer Service until it is upgraded.
- ClusterRoleBindings added by hand to give the `system:nodes` group the datapath's reads are no longer needed, and k3sm leaves them in place. Remove them with `kubectl delete clusterrolebinding <name>`.
- A node stopped with `k3sm stop` stays stopped across an upgrade; pass `--start` to start it.
- A node built from source needs the registry in its payload: restage with `k3sm payload` before `sudo k3sm install`.

## v0.1.7 — 2026-10-05

`vm` Pods answer on their own pod IP from anywhere in the cluster, and two Macs can run the control plane together as an experimental feature.

### Added

- **`vm` Pods answer on their pod IP from every node.** The node a `vm` Pod runs on holds its pod IP and relays each TCP connection to the guest, so another node, a native Pod on the same node and the node itself reach the Pod at the address `kubectl get pods -o wide` shows, and Services reach `vm` Pods across nodes. The relay covers the ports the Pod declares as a `containerPort` and the ports an EndpointSlice targets at that Pod. Other ports, and UDP to a `vm` Pod's IP, are not relayed. The root network helper binds ports below 1024 on that address only for those same ports, decided from its own reads of the cluster.

### Experimental

- **Two Macs can share the control plane.** `sudo k3sm install --cluster-init` forms an embedded etcd control plane on the first server and `sudo k3sm install --server-join` adds a second. Each server's pod range is the /24 its `--mesh-ip` names. A join whose range is already held is refused before anything is added to etcd, and a server's name stays bound to its Mac. Two servers tolerate no failures: losing either one stops writes until it returns or the survivor runs `k3sm server --cluster-reset`. Workers stay attached to the server they joined through. A controller manager or scheduler that loses its leader lease when quorum is lost is counted as a crash, so repeated quorum loss can park a server. See [high availability](https://k3sm.io/docs/ha/).

## v0.1.6 — 2026-10-05

Hosts survive heavy pod-network traffic, shell tools see mounted paths everywhere, and Pods get curl, TLS, eviction, logs on disk and re-attach across a daemon restart.

### Breaking

- **Runtime proto: `PodBox.rootfs_path` is removed.** Anyone building against the runtime gRPC contract must stop sending the field and regenerate. The daemon now derives the root filesystem path itself and ignores a caller-supplied one. Nothing changes for a Pod author or for the shipped `k3sm` binary.
- **External-datastore HA is removed, and a multi-server control plane is not available in this release.** The `k3sm server` flags `--datastore-endpoint` and `--datastore-endpoint-file`, and their environment variable, are gone, and an old argument list now exits on an unknown flag instead of quietly falling back to SQLite. There is no conversion from an external database to the new HA datastore. Single-node installs are unchanged and keep the SQLite-backed datastore.

### Added

- **A defence against the host kernel panic seen on the pod network.** Every pod address is a loopback alias, and a connection that outlived its alias could re-route onto the mesh interface and trip a macOS kernel panic from an ordinary send. TCP connections on the pod network now have their segment size lowered after connect, and a torn-down pod's address is blackholed so an open connection fails cleanly instead of re-routing.
- **Shell tools see mounted paths.** The re-signed shadow set now covers `tar` and the usual coreutils, and the path shim also rebases directory and metadata calls (`mkdir`, `rmdir`, `rm`, `mv`, `chmod`, `ln`, `touch`, `cp`) and recursive walks (`rm -r`, `ls -R`, `chmod -R`, `find`, `cp -R`). `kubectl cp` into and out of a mounted path works. `sudo k3sm install` lays the set down.
- **curl and TLS clients work in native Pods.** Pods may read the system TLS configuration, so the stock `curl` and anything linked against the system SSL library no longer abort at startup before they dial.
- **Node identity under the Node authorizer.** The server's in-process node now runs as `system:node:<name>` instead of the admin identity, so a node bug can no longer act as cluster admin. The set of RBAC objects k3sm creates is pinned by a golden test.
- **Node-pressure eviction.** When memory runs low the node marks `MemoryPressure` and evicts one Pod at a time, ranked as the kubelet ranks them, with the usual `Evicted` Event and `DisruptionTarget` condition. After three evictions in five minutes it halts and says so on the node.
- **`k3sm install --data-volume`.** Puts the data root on a dedicated, size-capped APFS volume instead of a plain directory on the boot disk. It creates a case-sensitive volume in the boot container (or adopts one you already declared in `/etc/fstab`), mounts it at `/var/lib/k3sm` hidden from Finder, Spotlight and Time Machine, and migrates any existing data root onto it, verifying the copy before the old tree is renamed aside. `--data-volume-size` sets the quota (100 GiB by default, a floor of 32 GiB), and `--data-volume-encrypt` protects it with a random passphrase kept in the System keychain.
- **`k3sm datavol mount|status|delete`.** `mount` is what the new `io.k3sm.datavol` LaunchDaemon runs at boot and is safe to run by hand; `status` reports the volume, its quota, its usage and any leftover pre-migration copy with no privilege needed; `delete --yes` destroys the volume and every declaration of it.
- **`k3sm status` reports the data volume and more.** The data-root row names the volume, its quota and its usage, and warns once usage passes 90% of the quota. A `datavol` row tracks the boot mount daemon, and a `pre-volume` row appears while a migration's pre-migration copy is still on disk. Status also flags Pods stuck terminating, prints the escape, reports a worker's agent daemon and its credential, reports drift in the shadow set, and renders `k3sm doctor` on the status record with `--report`. A worker no longer shows control-plane rows.
- **Container logs on disk.** The runtime writes container logs under `/var/log/pods` in the CRI format, and `kubectl logs` reads them as the kubelet does, with rotation and cleanup. A vm container's status names its log file.
- **A resident shim keeps container output and exit status.** Native containers keep stdio and exit status in a small resident process, so output written just before exit reaches the log. Exec and teardown work on Pods that run under it.
- **Pods survive a node-daemon restart.** A restarted daemon re-attaches live Pods instead of recreating them, and restarts a single container of a re-attached Pod in place.
- **Image pull failures read like the kubelet's.** A failed pull shows as a retryable waiting state (`ErrImagePull`, `ImagePullBackOff`) instead of a failed container.
- **Per-container stop and ephemeral containers.** A single container can be stopped terminally, and ephemeral containers and the Pod-level `runAsNonRoot` are mapped.
- **Projected volumes refresh.** ConfigMap, Secret and projected volumes update at the kubelet's cadence with an atomic swap, so a running Pod sees new content.
- **Helm charts.** `HelmChart` and `HelmChartConfig` objects in `helm.k3sm.io/v1` install and uninstall charts, with the same fields as k3s.
- **Operator manifests.** Manifests placed in a root-owned directory are applied to the cluster automatically.
- **Secrets encryption at rest.** `sudo k3sm install --secrets-encryption` generates a key on the Mac and encrypts Secrets in the datastore of a new cluster. It is opt-in.
- **`sudo k3sm uninstall --purge --yes`.** Removes what a plain uninstall keeps: the cluster data, the service user, the data volume and the kubeconfig context.
- **Worker lifecycle.** A joining Mac gets its own agent LaunchDaemon, reuses its stored node credential on restart, and deregisters from the cluster on uninstall. `--mesh-ip` lets the installer own the server's mesh address.
- **Ingress, load balancers and service policy.** The ingress binds through the network helper and publishes its endpoints. `loadBalancerSourceRanges` is enforced on LoadBalancer traffic. A Service published on a port the node keeps private is rejected. Pods get namespace service links in their environment.
- **MLX scheduling.** `MLXModel` derives GPU slots and a cumulative memory fit from the ceiling and reports replica counts in status.
- **Faster proxy paths.** The UDP relay and the Service proxy pick routes without locks, and the per-query and per-connection allocation counts dropped.

### Experimental

- **Groundwork for Thunderbolt direct links between Macs.** The contracts (`MeshPeer` endpoint candidates, the `net.k3sm.io/v1alpha1` `DirectLink` type, the derived link addresses) and the networking library and root-helper verbs landed; nothing is wired into the node in this release, so no link is enumerated or used yet and no `DirectLink` object appears. The API is alpha.
- **Sharded MLX models (alpha, trusted tenancy only).** An `MLXModel` may set `spec.distributed` (`ranks`, `backend`, `parallelism`); the operator places the ranks as gang-scheduled rank Pods with per-rank DNS and reports placement and link health in status. In this release the `ring` backend places over the existing mesh, because direct links are not yet wired into the node; the `jaccl` backend needs RDMA-capable direct links and reports `ShardsPlaced=False` until they exist. Not yet run on hardware.

### Changed

- **Native Pods refuse `emptyDir` medium `Memory`.** A native Pod that asks for a memory-backed emptyDir is refused with a clear error instead of silently getting a disk-backed one.
- **Workers do not enforce NetworkPolicy.** A joined worker resolves policy against its own Pods only and enforces nothing for traffic it cannot attribute. Policies are enforced for Pods on the server node. The limitations page lists the ceiling.
- **A mid-install failure leaves the old install intact.** The install root is staged and swapped in atomically, and the staged inputs are verified before anything is written.
- **The data-root refusal message** now names `sudo k3sm datavol mount` as the remedy for a declared but unmounted data root.


### Fixed

- **Credentials and logs are locked down.** The admin token and the datastore connection string no longer appear on the server's command line, the mesh keys live under a root-owned state root, and the daemon log directory is restricted to root and admin.
- **Installs refuse unsafe paths.** The installer refuses a symlink where it would change ownership, an untrusted launcher directory and a join to the control plane's own node name, and says how to fix each.
- **Worker joins are sturdier.** A join waits for the network helper and for a recovered start before judging failure, preflights the join endpoint and its CA, releases a mesh allocation when the join fails, and issues the node certificate for the assigned mesh address. Anonymous join requests and attempts per token are bounded.
- **Mesh teardown and resume.** The mesh is torn down on exit, a busy join listener is retried, a resumed peer seed advances correctly, and MeshPeer events coalesce into one reconcile.
- **A control plane that fails to come up says why.** A component that dies before it is marked supervised is reported, bring-up failures are recorded on the crash-loop breaker with secrets redacted from the log tail, and a toolchain-less control-plane build parks on first failure.
- **Clean exit.** The node stops the runtime, its Linux VMs and the control plane together when it exits.
- **Linux guests and vm Pods.** Probes dial a vm Pod at the guest's live address, PodReady waits for its transport, and guest networking waits for carrier and retransmits its address request.
- **Sandbox hardening.** Pod profiles refuse a per-IP host in a network filter, refuse symlinked path components on every vm path, deny the daemon's private trees and loopback dials to the node's private ports, and are swept when stale.
- **Pod bookkeeping.** Same-name Pods are told apart deterministically, force-deleted Pods are reaped after a partition heals, a postStart hook failure under `restartPolicy: Never` kills the container, and `spec.serviceAccountName` resolves from the downward API.
- **A bare exec command resolves on the Pod's `PATH`.**

## v0.1.4 — 2026-09-06

One command that says what is running, and daemons that refuse to write into an unmounted data
root.

### Added

- **`k3sm status`.** One screen that answers "is my cluster up, and if not, which piece is down
  and why": a one-line verdict first, then one row per component — install, netd, server,
  apiserver, node, workloads, data root, datastore, kubeconfig — each with its state, a detail,
  and the command that fixes it. `k3sm status daemons` shows the launchd view (state, pid, runs,
  last exit, plist, log); `k3sm status cluster` the apiserver, node, Pods by phase, control-plane
  children and Linux guest hosts; `k3sm status logs [netd|server]` tails the daemon logs. `-o json`
  emits the same report for scripts, `--wait` blocks until the cluster is running, `--watch`
  re-renders in a terminal. The exit code is the verdict: 0 running, 3 stopped, 4 degraded, 5 not
  installed, 6 unknown (`k3sm status --help` is the reference). Colour and glyphs follow `NO_COLOR`
  and whether stdout is a terminal; the text is never the only signal.
- **Data-root guard.** A data root kept on its own volume is declared in `/etc/fstab`; when that
  volume is not mounted, the netd helper, the server and `sudo k3sm install` now refuse to start
  or install rather than writing a shadow directory into the empty mountpoint — the message names
  the mount command. On a plain-directory data root, the netd helper realigns a root-owned data
  root to the service user on every start, so a wrong owner is repaired by restarting it.

### Fixed

- A data root that was not mounted at boot no longer leaves the server crash-looping on
  `permission denied` behind a root-owned shadow directory, and can no longer receive a fresh,
  empty datastore over the real one. `k3sm status` names the state and the fix.

## v0.1.3 — 2026-09-05

The k3sm command is on PATH after install, and `k3sm kubectl` works without sudo.

### Added

- **A `k3sm` launcher on PATH** — `sudo k3sm install` links `/usr/local/bin/k3sm` to the installed
  binary, so every new terminal finds `k3sm` with no profile edits. The link is a symlink, never a
  copy, so it always runs the same binary the daemons do. The installer refuses to replace a
  non-symlink already at that path and refuses to link into a directory that is not root-owned or
  is group/other-writable, naming the fix in each case; `sudo k3sm uninstall` removes only the link
  it created.

### Fixed

- **`k3sm kubectl` and `k3sm kubeconfig` work as you, not just as root.** Both verbs looked only in
  the control plane's private work directory for the admin kubeconfig and the bundled kubectl, so
  after a normal install they failed for the user who ran it. They now use the `k3sm` context that
  install merges into your `~/.kube/config` (or `$KUBECONFIG`) and the kubectl installed alongside
  k3sm; a user-supplied `--context` still wins, and `K3SM_WORK_DIR` still pins a non-default server
  work directory.
- The installer's closing hint now tells the truth for the current shell: when `k3sm` is not yet on
  PATH it names the launcher and the two ways to reach it (a new terminal, or adding
  `/usr/local/bin` to PATH) instead of suggesting a command that could not work. The pre-escalation
  banner lists the symlink alongside everything else the install lays down.

## v0.1.2 — 2026-09-03

One-command in-cluster image builds, one cluster address for the node registry, and
self-recovering daemons.

### Added

- **One-command builds** — `k3sm build` builds any Dockerfile: a copy-only recipe packages natively
  in about a second, and a recipe with `RUN` steps builds on the cluster's build engine, which
  starts automatically on first use. The image is recorded in the node's image store under its tag
  either way, ready for a Pod to name; `--output` additionally writes a portable artifact.
- **Build and push in one step** — `k3sm build --push` publishes the built image after the store
  recording; a bare tag publishes to the node's own registry, a full reference pushes as written.
- **Linux images as a first-class build target** — `k3sm build --platform linux/arm64` builds a
  Linux image even from a copy-only Dockerfile; multi-platform builds export and push a full OCI
  index.
- **A raw buildx surface for the engine** — `k3sm builder buildx` drives the build engine with the
  bundled, digest-verified buildx; `k3sm builder delete` fully resets the engine, cache included.
- **One cluster address for the node registry** — each node publishes a `registry-<node>` Service
  backed by its relay address, so in-pod tools — Linux guests included — reach the registry at one
  name, and the registry hosting ConfigMap now carries `hostFromClusterNetwork`.
- **Bare image names** — a Pod naming `app:v1` resolves from the node's registry first, then from
  cluster peers, before Docker Hub; no registry prefix required for images you built or pushed
  locally.

### Fixed

- `sudo k3sm install` over a running node now sequences the daemon restart around launchd's
  asynchronous teardown, retries transient bootstrap failures, and verifies both daemons serve
  before reporting success — the in-place upgrade path is exercised by the release suite on every
  cut.
- The installer refuses a `k3sm-vmhost` helper that lacks the virtualization entitlement, naming
  the exact fix, instead of installing it and leaving every `vm` Pod Pending on an opaque
  scheduling message.
- The netd helper exits and restarts cleanly if its control socket is removed or replaced; the
  cluster-DNS listener retries its bind indefinitely instead of giving up; a failed Service-watch
  start no longer leaks a stale retry loop.
- The build engine's output no longer prints a Docker Desktop deep link.

## v0.1.1 — 2026-09-02

Interactive Linux workloads, a node-local image registry, and in-cluster image builds.

### Added

- **Interactive terminals for Linux (`vm`) Pods.** `kubectl exec -it` into a Pod running under the
  `vm` RuntimeClass allocates a real pseudo-terminal in the guest — it was refused outright before.
  Job control, line editing and `stty size` work, resizing your terminal delivers `SIGWINCH`, and
  `tty` names a device that exists **inside** the container, because the terminal is allocated from
  the container's own `devpts` instance rather than the guest's. Exec without a terminal is
  unchanged.
- **A minimal standard `/dev` in every `vm` container.** A container's root filesystem comes from an
  OCI image, whose `/dev` is empty by construction, so a `vm` container previously had no `/dev` at
  all: `echo x > /dev/null` wrote an ordinary file that grew forever, and `/dev/urandom` was missing
  under every language runtime that seeds from it. Each container now gets the OCI runtime-spec
  default character devices (`null`, `zero`, `full`, `random`, `urandom`, `tty`), its own `devpts`
  instance with a `/dev/ptmx` symlink into it, and a private `/dev/shm` bounded at 64 MiB. The set is
  enumerated rather than filtered, and a Pod volume mounted at one of those paths replaces the
  default instead of stacking underneath it — a `Memory` `emptyDir` at `/dev/shm` is how you ask for
  a larger one.
- **`kubectl attach` for `vm` Pods.** A container declaring `tty: true` is started on its own
  terminal (sized 24x80 until a client resizes it, and its session's controlling terminal), and one
  declaring `stdin: true` keeps a writable stdin — so attach has a running process to connect to.
  Detaching never signals the container or closes its stdin, reattaching resumes, and concurrent
  attaches are allowed. Because a terminal merges the two output streams before either leaves the
  container, `kubectl logs` shows one merged stream for a `tty` container, as `docker run -t` does.
  Guests advertise which verbs they can serve, so a Pod booted from an out-of-date guest image
  answers with a message naming the fix rather than a bare "not implemented".
- **A node-local image registry.** `k3sm server --registry-port <port>` runs a small OCI registry on
  the node's loopback interface; `k3sm dev` enables one automatically. Push a locally built image
  with `k3sm image push` (or any OCI tool) and Pods pull `localhost:<port>/name:tag` through the
  ordinary Kubernetes image path — so `imagePullPolicy: Always`, the digest index and real pull
  failures all behave the way they would against a remote registry, which `k3sm image load` cannot
  reproduce. Pulls are anonymous and pushes require a credential regenerated on every server start;
  the listener binds the loopback address and a non-loopback bind is rejected at startup. The
  standard `local-registry-hosting` ConfigMap is published in `kube-public` so tools can discover the
  port. Off unless you ask for it.

- **Image commands work on a stock install.** The server now serves the daemon's control
  socket, so `k3sm image ls`, `df`, `prune`, `load`, and `import` no longer need a separately
  started daemon. The socket is owner-only; the pod sandbox denies it to workloads.
- **The rest of the image verb set.** `k3sm image pull` (warm/pin an image through the same
  verified path a Pod pull takes), `tag` and `untag` (names are edges over digest-pinned
  content — untag removes a name, never bytes; bytes are reclaimed only by reachability-driven
  prune), `inspect`, `save` (verified OCI-layout export), and `push` straight out of the
  node's store.
- **Images travel across the cluster.** A node with the registry enabled advertises it to the
  cluster; when another node's Pod names a `localhost:<port>/...` image it doesn't have, the
  pull falls back to the advertising peers over the encrypted node mesh — content still
  digest-verified on arrival, pushes still credential-gated. Nodes read the advertisements
  through a purpose-made namespace with the narrowest possible grant.
- **Linux-guest Pods can reach the node registry.** The registry is relayed onto the node's
  guest-network gateway address, so a Pod running under the Linux RuntimeClass can pull from —
  and, with the push credential, push to — the node's own registry. This is what lets an
  in-cluster build Pod publish its result without any external registry.

### Known Limitations

- `stdinOnce` is accepted but **not honored** — a container that sets it behaves as though it were
  `false`.
- `kubectl attach` replays a bounded buffer (64 KiB, 4096 writes) before following live, and drops
  bytes for a client too slow to keep up rather than blocking the workload on its own `stdout`.
  Either can leave a full-screen program's first screen garbled; redraw with `Ctrl-L`.
- A Pod under the `vm` RuntimeClass **cannot pull from the node-local registry**: the guest has its
  own loopback, and the registry listens only on the node's. Use a registry the guest can reach, or
  load the image into the node's store directly.
- `kubectl attach` on the **default native path** remains output-only; `-i` / `-t` there is reported
  `Unimplemented`. `kubectl exec -it` works on both paths.

## v0.1.0 — 2026-09-02

The first release of k3sm — a macOS-native Kubernetes distribution for Apple Silicon. Pods run as
native Darwin processes; an experimental `vm` RuntimeClass boots `linux/arm64` images in per-pod
micro-VMs against digest-pinned guest artifacts, verified on every boot.

The archive contains the k3sm binary, the exec shim, both DYLD shims, the entitled `k3sm-vmhost`
helper, and the pre-staged control-plane payload — everything `sudo k3sm install` requires. Ad-hoc
signed, not notarized; the Homebrew tap and notarized package arrive with a later release.
