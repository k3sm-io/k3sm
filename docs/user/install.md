# Install

How k3sm installs, and why it needs admin rights only once.

## One-Time Admin Step

k3sm runs **without per-command `sudo`**. A single privileged install creates the accounts and
daemons that everything after it runs under:

```sh
sudo k3sm install
```

The install script cannot pass extra flags, so if you want the data root on its own size-capped
APFS volume, run `sudo k3sm install --data-volume` after the script, or in place of it if you
already have the binary. See [The Data Volume](storage.md#the-data-volume).

That step:

- creates the dedicated unprivileged **`_k3sm`** user,
- installs the minimal root networking helper (`k3sm-netd`, the `io.k3sm.netd` LaunchDaemon) and
  the `_k3sm` LaunchDaemon that runs the node: `io.k3sm.server` on the control-plane Mac, or
  `io.k3sm.agent` on a worker installed with `--agent` (`RunAtLoad` / `KeepAlive`, boot-surviving),
- with `--data-volume`, installs the root `io.k3sm.datavol` LaunchDaemon, which mounts the data
  volume at boot,
- links **`/usr/local/bin/k3sm`** so `k3sm` is a command your shell can find,
- writes an **admin kubeconfig** to the invoking user's home directory.

After install, `k3sm kubectl …` and Pod lifecycle run as you / `_k3sm` with **no `sudo`**.
[The privilege model](../privilege-model.md) documents the full trust model. It is the same
privileged-helper pattern the desktop container tools and Linux VM managers use, applied to k3sm,
and one residual limitation remains (no per-pod uid isolation).

## What Gets Installed Where

- The `k3sm` binary in **`/Library/k3sm`** (`root:wheel`), whichever channel delivered it (with the
  script, pin `K3SM_INSTALL_VERSION` to reinstall a prior release, since the assets stay on GitHub
  Releases).
- The launcher, a symlink **`/usr/local/bin/k3sm` → `/Library/k3sm/k3sm`**. `/usr/local/bin` is
  the first entry in `/etc/paths`, so every terminal opened after the install finds `k3sm` with no
  profile edit; a terminal that was already open may need `hash -r` or simply a new window. Because
  it is a symlink rather than a copy, the daemons and your shell always run the same binary. If
  something other than a symlink already sits at that path, install refuses to replace it and says so.
  The directory holding the launcher must be owned by `root` and not writable by anyone else,
  because root's PATH searches it: anyone who can write there could leave a `k3sm` of their own for
  a later `sudo k3sm …` to run. A Mac whose Homebrew uses the x86_64 `/usr/local` prefix usually has a `/usr/local/bin`
  owned by the user who installed Homebrew, so install stops before writing anything and prints the
  exact `chown`/`chmod` to run (`sudo chown root:wheel /usr/local/bin && sudo chmod 755 /usr/local/bin`).
- LaunchDaemons under the `io.k3sm.*` reverse-DNS labels. The control plane's plist is `0600`
  (root-only), since the arguments it carries can include a credential in a flag you added.
- The cluster admin token in **`/var/lib/k3sm/server/token`**, mode `0600` and owned by the
  `_k3sm` service account. The daemon is told where its token is, never what it is, so the token
  does not appear in the plist, in `ps`, or in `launchctl print`. `k3sm uninstall` removes it.
  Because that plist is `0600`, `k3sm status` run without `sudo` reports the server's launchd
  arguments row as unreadable as this user, which never changes the verdict, and `sudo k3sm status`
  shows it.
- A root-owned copy of the cluster CA at **`/var/lib/k3sm/keys/cluster-ca.crt`**, mode `0644`, which
  `sudo k3sm install` writes on a server and on a worker. The root helper, `sudo k3sm kubectl`,
  `k3sm stop` and `k3sm start` check the apiserver against it. A plain `k3sm uninstall` keeps it and
  `--purge` removes it.
- The kine/SQLite datastore under the server work directory (see [Backup & restore](backup-restore.md)).
- The managed update's working directory, **`/var/lib/k3sm/updates`**, owned by `_k3sm`, mode `0700`,
  on both roles (see [Upgrade](upgrade.md#on-each-node)).
- An empty auto-deploy manifest directory, **`/var/lib/k3sm/manifests`**, owned by `root:wheel`,
  mode `0755` (see below).
- The directories the daemons write under `/var/lib/k3sm` (`pods`, `storage`, the image store in
  `blobs`, `unpacked` and `snapshots`, `guest-artifacts`, and the service account's own `.kube`),
  owned by `_k3sm`, mode `0700`. The group is `staff`, but it grants nothing: every ordinary
  account is in `staff`, and a directory it could search is one whose files it could hard-link
  elsewhere. Only `status` (`0755`, records any account may read) and the runtime's `artifacts`
  views root (`0711`) are open to other accounts. Installing over an older release, or restarting
  the netd helper, tightens directories an older release left at `0750`.

## Auto-Deploy Manifests

Like k3s's `server/manifests`, the server applies every manifest you drop into
**`/var/lib/k3sm/manifests`**, on start and whenever the directory changes (with a sweep every
60 seconds as a backstop). Unlike k3s, the directory sits outside the server's work directory and
belongs to root, because every pod on a k3sm node runs as the same service user and could otherwise
write into it.

- **Ownership.** The directory and every file in it must be owned by `root` and must not be
  writable by group or others. Anything else is skipped with a log line. Write files with `sudo`,
  for example `sudo install -m 0644 addon.yaml /var/lib/k3sm/manifests/`.
- **What is read.** Files ending in `.yaml`, `.yml` or `.json`. A name starting with `.` or `_` is
  ignored, which is how you park a file without deleting it. Symlinks are ignored. Several
  documents in one file are fine, and a `kind: List` or a top-level JSON array is applied item by
  item (the List's own metadata is ignored).
- **Apply-only.** Objects are applied with server-side apply under the field manager
  `k3sm-manifest-dir`, never forced. When a field in the file is owned by another manager (for
  example, one you changed with `kubectl edit`), that object is not applied and the server records
  a Warning Event with reason `ManifestFieldConflict` on it, naming the file and the other manager.
  The file is not retried until you change it. Nothing is ever deleted: removing a file, or removing an object from a file, leaves the
  object in the cluster until you delete it with `kubectl`.
- **Refused kinds.** RBAC objects (`rbac.authorization.k8s.io`: Roles, ClusterRoles, bindings),
  admission objects (`admissionregistration.k8s.io`: webhooks, admission policies), Secrets and
  ServiceAccounts are refused and logged; the rest of the file still applies. Create Secrets and
  ServiceAccounts with `kubectl`. The server applies manifests as the `kube-system/k3sm-manifests`
  ServiceAccount, which may only create and patch common workload and configuration kinds
  (Deployments, DaemonSets, StatefulSets, Jobs, CronJobs, Pods, Services, ConfigMaps, PVCs,
  Ingresses, NetworkPolicies, StorageClasses, HPAs, PDBs, MLXModels), plus HelmCharts and
  HelmChartConfigs through a separate ClusterRole (see [Helm charts](helm.md)). A Pod may run as any existing
  ServiceAccount in its namespace, the standard ceiling for anything that can create workloads. It
  cannot create namespaces, so create one first with `kubectl`. Nothing is ever deleted, so remove
  a mistaken object with `kubectl`.
- **Change tracking.** Every applied object carries the annotation `manifests.k3sm.io/sha256`, the
  checksum of the file it came from. An unchanged file is not applied again.
- **Adapt stock manifests.** A manifest written for Linux has no `kubernetes.io/os: darwin`
  nodeSelector and no toleration for the `k3sm.io/provider` taint. It still applies, but its pods
  are refused or never scheduled. The server records a Warning Event with reason
  `ManifestNeedsDarwinScheduling` on such an object, naming both fields; add them to the pod
  template.

`k3sm uninstall` keeps the directory and its contents with the rest of your cluster data.

## Install Channels

k3sm ships through two channels:

1. **The install script:**

   ```sh
   curl -fsSL https://k3sm.io/install.sh | sh
   ```

   The script preflights (Apple silicon, macOS 26+), downloads the release tarball and its
   checksums from GitHub Releases, verifies the sha256, prints exactly what it is about to do,
   and then runs `sudo k3sm install`. The verification checks **same-origin integrity**, meaning
   the tarball matches the checksums published beside it. The script does not check publisher
   identity, but the programs in the tarball are Developer ID signed and notarized, and
   `codesign --verify --strict /Library/k3sm/k3sm` checks that after install. Environment variables set the
   options. `K3SM_INSTALL_VERSION` pins a release, and it is also the repair path, since an
   unpinned re-run jumps to latest. The variable must reach `sh`, so it goes after the pipe:
   `curl -fsSL https://k3sm.io/install.sh | K3SM_INSTALL_VERSION=v0.3.1 sh` (v0.3.1 is the release you are on
   today, so a repair pins the newest tag and never an older one; the [releases page](https://k3sm.io/releases/) lists every version you can pin).
   `K3SM_INSTALL_DOWNLOAD_ONLY=1` downloads and verifies into
   the current directory without ever running `sudo`, so you can inspect first. Re-running the
   one-liner upgrades in place, and both daemons restart briefly (see [Upgrade](upgrade.md)).

2. **The k3sm app,** a signed, notarized download from k3sm.io (see [Installing From k3sm.app](#installing-from-k3smapp)).

Both channels manage the same `/Library/k3sm`. Run
`sudo k3sm install` after switching from one to the other so the daemons run the newly delivered binary, or run
`sudo k3sm uninstall` first for a clean cutover.

### Installing From k3sm.app

k3sm.app is built from its own public repository, [k3sm-io/app](https://github.com/k3sm-io/app),
a separate SwiftPM package. The command-line install needs nothing from the app. The app runs the
same `k3sm install` with the same defaults as `install.sh`, adding `--from-staging` and `--user`
(and, to join a cluster, `--agent`, `--server` and `--token-file`), and it installs the release it carries, which can be older than the newest release the
script picks.

When the app is installed in `/Applications`, `k3sm install`, `k3sm start` and
`k3sm restart --start` open it for the user logged in at the screen once the node is up, with its
window hidden, so its menu bar icon appears at once. They skip it when nobody is logged in at the
screen, when it already runs, or when its signature does not match the running `k3sm`.

The k3sm app installs, updates and uninstalls with the same `/Library/k3sm`. Each of those
actions asks for an administrator password once. That step copies the app's bundled files into a
root-owned staging folder, checks the copy, and then runs the install from that copy. It never runs k3sm
from its own bundle as root: it copies the bundle into a new directory under
`/Library/k3sm.staging`, checks the copy's signature, and runs
`k3sm install --from-staging <dir>` from that copy. The install refuses to run unless:

- the directory sits directly inside `/Library/k3sm.staging`, both are owned by `root:wheel` with
  mode `0700`, and no part of the path is a symlink;
- every file in the directory is owned by `root`, writable by nobody else, and none is a symlink,
  a special file, or setuid or setgid;
- the running `k3sm` and every file it installs come from that directory;
- a `--token-file` sits directly inside the directory, owned by `root` with mode `600` and one
  link (it is removed as soon as it is read);
- the version is a release (`X.Y.Z`) or a release candidate (`X.Y.Z-rc.N`, N from 1), and the
  installed k3sm, if there is one, is a release or release candidate that is no newer;
- the programs in the directory are signed the way the installed `k3sm` allows:
  - a first install needs every program signed with a Developer ID Application certificate from one
    team;
  - an install signed by a Developer ID team takes only programs signed by that same team, never
    ad-hoc signed ones;
  - an ad-hoc signed install takes programs signed by one Developer ID team, or programs that are all
    ad-hoc signed.

A build with a release or release candidate version that was made with a development flag, or whose build
information cannot be read, is not a release either: it also needs `--allow-non-release`, and its version
is then not compared with the installed one.

Pass `--allow-downgrade` to install an older release on purpose (or over an install whose version
cannot be read or compared). It never admits a build that is not a release. Pass
`--require-team-signature` to refuse any program without a Developer ID team signature, whatever the
installed `k3sm` is signed with.

A build that is not a release is refused unless you pass `--allow-non-release`. See
[Installing a Build That Is Not a Release](#installing-a-build-that-is-not-a-release).

Without `--agent`, `--server-join` or `--token-file`, `k3sm install --from-staging <dir>` updates
whatever is installed, in place. It reads the role from the installed daemon and keeps every
argument it was configured with. A worker keeps the server it joined and rejoins with its stored
node credential. A server rewrites the admin kubeconfig for `--user`, or without it for the owner of
the kubeconfig the last install wrote. With nothing installed and no `--user`, it refuses: there is
nothing to update in place. A plain `sudo k3sm install` makes none of these checks and is unchanged.

The app checks the signed release index for a newer k3sm.app and tells you; a new app version is
a new download, and the app does not replace itself. It can also move the cluster to the k3sm
release it carries, bound to that release's checksum with `--pin-sha256`.
[Upgrade](upgrade.md#updating-from-k3smapp) describes both beside the command-line path, which is
unchanged, and [Privacy](privacy.md) lists what the check sends.

To remove an install made from the app, run `sudo k3sm uninstall`, or use **Uninstall k3sm…** in the
app's Settings > Advanced, which keeps the cluster's data unless you tick **Also delete k3sm's
data**. Dragging the app to the Trash does not remove k3sm: the cluster keeps running.

### Installing a Build That Is Not a Release

`k3sm install --from-staging` refuses a build that is not a release or a release candidate, on a first
install and with `--allow-downgrade` too. `--allow-non-release` admits these forms, which
[Versions](versions.md#the-version-of-a-build) explains:

- `X.Y.Z-rc.0.C`, from an unmodified source tree only;
- `X.Y.Z-full.C`, `X.Y.Z-test.C` and the older `X.Y.Z-dev.<commit>`, from a modified source tree too
  (the version then ends in `.dirty`).

```sh
sudo /Library/k3sm.staging/<dir>/k3sm install --from-staging /Library/k3sm.staging/<dir> --allow-non-release
```

Any other version is refused whatever the flags: a build with no version (`dev`), a snapshot, a Go
pseudo-version, `X.Y.Z-rc.0`, or a release or release candidate with a commit after it, such as
`0.4.0+2eda966a1b2c`.

A build the flag admits has no order against a release, so its version is not compared with the
installed one. The install logs a warning that names both versions, with `none` for the installed one
on a first install and `unknown` when it cannot be read.

The flag relaxes the version check only. The directory and signature checks above run first and are
unchanged, so an ad-hoc signed build still needs [developer mode](#developer-mode) on a first install or
over a team-signed k3sm. An older release still needs `--allow-downgrade`.

The flag applies to that one run and is never recorded, and developer mode does not turn it on. Without
`--from-staging` it is refused, because a plain `sudo k3sm install` does not check the version. A managed
update never passes it.

To go back to a release with `--from-staging` or `k3sm update apply`, pass `--allow-downgrade`, even when
the release has a higher number, because the installed build cannot be compared with it. A plain
`sudo k3sm install` of the release needs no flag.

## Developer mode

Developer mode is for a build from source. It turns the signature checks off on this Mac, so a
build you made yourself can be installed, and so a developer build of k3sm.app can install,
update, stop and start it.

- **Contributors.** Run `sudo <tree>/k3sm install --developer-mode on` with the binary you built.
  An ad-hoc signed build may then replace a team-signed one, and a developer build of the app can
  install, update, stop and start that k3sm. With
  `--from-staging` the version rules still apply: `--allow-downgrade` for an older release, and
  `--allow-non-release` for a build that is not one. The app passes neither, so install such a build
  from the command line.
- **Turned on by mistake.** Run `sudo <tree>/k3sm install --developer-mode off` from any tree,
  or install a Developer ID signed k3sm, which turns developer mode off:
  - a plain `sudo k3sm install` turns it off when the `k3sm` doing the install carries a
    Developer ID Application signature of any team, not only the team that signs k3sm releases.
    The team is not compared with the installed one, and the other programs the install lays
    down are not checked. The log line names the Developer ID team that signed the `k3sm` doing
    the install, not a check against the release team. The signature is read from that
    program's path, not from the bytes later copied into the install root, so a swap of the
    program between the check and the copy is not seen; a wrong reading can only turn
    developer mode off, or leave it on with the reason logged. This check only turns developer mode off, which turns the
    signature checks back on. A plain install turns it off only when the marker exists, valid or
    not (an invalid marker is removed too). An ad-hoc signed build from source, or one signed for
    Apple Development, leaves it on, because neither is a Developer ID signature;
  - an update through k3sm.app turns it off only when every program in the update carries a
    Developer ID Application signature of one team, and that team is the installed k3sm's when
    the installed k3sm has one. That is the same team the signature checks require of an update
    when the mode is off. The log line names the Developer ID team every staged program shares.

  An install that leaves the mode on says why.
- **Auditing a Mac.** The record is the marker `/Library/k3sm.developer-mode`: a root-owned file,
  and its presence is the whole record. `k3sm status` shows a `developer-mode` row at severity
  `warn` while it is there, with the state `on` for a valid marker and `invalid` for anything else
  at that path (a symlink, a file that is not root-owned, a file others can write, or one with an
  ACL), or for a marker under a `/` or `/Library` that is not a root-owned real directory that
  neither group nor others can write, with no ACL.
  An invalid marker is ignored and the checks stay on. The row's `detail` says whether the marker
  file or a directory above it is the cause and names the directory. Removing the marker clears the
  row either way, and in the second case leaves that directory as it is. The state is `unknown` when
  the path cannot be read: the report cannot say whether the mode is on, and when the account running
  `k3sm status` is the reason, `sudo k3sm status` reads it. `--developer-mode off` removes the marker once the install root's swap has
  committed, and if the install is then rolled back, a valid marker it removed is put back. The status `verdict` stays `ok`
  while the mode is on, and only the `developer-mode` row warns, so automation that audits a Mac reads
  that row rather than the verdict. A release build of the app never uses the mode.
  `k3sm uninstall` removes the marker.
- **How long it lasts.** The marker sits outside the install root, so it survives reboots and
  ordinary updates. `--developer-mode on` writes it before anything else the install changes, and
  an install that fails after that leaves it in place, so the checks stay off.
- **Given up while it is on.** The signature of the k3sm that runs as root is not compared with the
  installed one. A corrupt copy is still refused, as are the staging directory checks and
  `--require-team-signature`.
- Without the flag, the mode stays as it is, except for the signed installs described above.
  `--developer-mode` is accepted on every install shape. If the marker changes while an install
  is running, the install refuses and asks to be run again.

See [Status JSON](status-json.md) for the row.

## Secrets Encryption at Rest

Secrets are stored unencrypted in the datastore by default. To encrypt them at rest, ask for it
on the install that creates the cluster:

```sh
sudo k3sm install --secrets-encryption
```

The install generates a random 32-byte key on this Mac and writes two files before the control
plane first starts, both owned by `_k3sm` with mode `0600` in a `0700` directory:

- `/var/lib/k3sm/server/cred/encryption-config.yaml`, the API server's encryption configuration,
  which holds the key,
- `/var/lib/k3sm/server/cred/encryption-config.sha256`, a fingerprint of that key.

The API server then encrypts every Secret it writes with the `secretbox` provider
(XSalsa20-Poly1305). k3s offers `secretbox` too; its default is `aescbc`, which the Kubernetes
documentation no longer recommends. The configuration lists no plaintext (`identity`) provider, so
the API server does not read or write unencrypted Secrets. Other resources, such as ConfigMaps, are
not encrypted.

Check the state at any time:

```sh
sudo k3sm secrets-encrypt status
```

It prints `enabled`, `disabled`, or `refused` with the reason, the provider, the configuration
path and its mode. It never prints the key. It exits non-zero when the files are in a state that
stops the control plane from starting.

**Back up the key with the datastore.** Copy `/var/lib/k3sm/server/cred` every time you back up
`state.db` or take a snapshot, and keep the two copies together.

- Losing the key makes every Secret unreadable, including node passwords and bootstrap tokens.
- A snapshot does not contain the key.
- Restoring a snapshot taken under another key, or before encryption was enabled, leaves Secrets
  unreadable.

**There is no way back.** An older k3sm, or this one with the files removed, cannot read the
encrypted Secrets. This release has no key rotation and no command to decrypt the datastore.

**Refusals.** The install stops, before it changes anything, when:

- this data root already holds a datastore (an existing cluster cannot be switched over in this
  release; encryption is for a fresh install only),
- the server's carried arguments include `--cluster-init` or `--server-join` (every server would
  need the same key, and k3sm does not distribute one),
- the install is a worker (`--agent`).

A later `sudo k3sm install` without the option keeps the key and the encryption. Passing the
option again once the cluster has started is refused. To enable encryption on a cluster that has
never held workloads, remove the data root and reinstall with the option. The `.bak` copies k3sm
keeps beside `state.db` hold encrypted Secrets and are useless without the key. The control
plane refuses to start, and stays parked until the files are fixed, when the configuration is
present without its fingerprint, when the fingerprint is present without the configuration, or
when the two do not match. Restore both files from the backup taken with `state.db`. `k3sm
uninstall` keeps both files with the rest of your cluster data.

## Network Exposure

Every listener a node opens, and the addresses it binds:

| Listener | Port | Binds |
|---|---|---|
| kubelet API (logs, exec, metrics) | `10250` (`--kubelet-port` on a server) | the node's own address only: its mesh address once joined, its pod-range address on a single node, `127.0.0.1` on a single node under `--network none` |
| NodePort Services | `30000-32767` | follows LAN access: every interface (or the `--nodeport-addresses` set) when on, `127.0.0.1` and the node's own address when off |
| LoadBalancer Services | each Service's `port` | follows LAN access: every interface when on, `127.0.0.1` and the node's own address when off |
| Ingress host (server) | `80`, `443` (`--ingress-http-port`, `--ingress-https-port`) | follows LAN access: every interface when on, the node's own address when off |
| wireguard mesh | `51820/udp` | every interface; it answers only peers holding a cluster key |
| apiserver (server) | `6444` (`--api-port`) | `127.0.0.1` on a single server; the mesh address only on a server with `--mesh-ip` |
| worker join (server with `--mesh-ip`) | `9345` | every interface, because a joining worker has no mesh yet; every request needs the cluster join token |
| embedded etcd peer (HA servers) | `--etcd-peer-port` | the `--etcd-peer-ip` address you name; peers need a peer certificate |
| image registry (on by default; `--registry-port`, 0 turns it off) | 6450, or the chosen port | `127.0.0.1`, plus an HTTPS relay on the mesh address and the `vm` NAT gateway |
| cluster DNS and ClusterIP Services | Service ports | their virtual IPs, aliased on `lo0` |
| datastore, scheduler, controller-manager (server) | their own ports | `127.0.0.1` |

The kubelet API binds exactly the address the node registers as its `InternalIP`, never every
interface. If that address is missing when the node starts (a joined worker under `--network
none`, for example), the node refuses to start and names the address. The standalone `k3sm node`
command is the exception: its `--listen` address is the operator's choice and may still be the
wildcard.

### LAN access

One switch decides whether the workload listeners (NodePort, LoadBalancer and the ingress host)
answer on the networks this Mac is attached to:

```sh
sudo k3sm network lan off      # only this Mac and the cluster mesh
sudo k3sm network lan on       # every network this Mac is on
sudo k3sm network lan on --for 30m   # on for 30 minutes, then off by itself
k3sm network lan status        # the setting, what it covers, what it does not
```

With LAN access off, those listeners bind `127.0.0.1` and the node's own address (its mesh address
once joined, its pod-range address on a single node), so other nodes reach them over the mesh and
nothing on your Wi-Fi or Ethernet does. With it on, they bind every interface.

- `--for <duration>` (for example `30m` or `2h`, more than zero and at most `24h`) turns LAN access
  on until that time, after which the node daemon turns it off by itself. It checks about every 30
  seconds, so the change lands within that after the expiry, or soon after the Mac wakes if it slept
  through it. A later `lan on` without `--for`, or `lan off`, replaces it. `k3sm network lan status`
  shows "on until <time> (in 12m)" while it is in force and says when it expired after.
- New installs start with LAN access off. An existing install keeps LAN access on across an upgrade,
  so nothing it serves stops answering. `sudo k3sm install --lan on` or `--lan off` sets it at
  install time.
- The change applies live, without restarting pods (a restart of the daemon itself keeps pods running, `vm` pods included, and only a binary upgrade recreates them; see [what survives a restart](limitations.md#what-survives-a-node-daemon-restart)): the node daemon binds the new addresses first
  and only then closes the old ones. Connections already open finish; new connections from the LAN
  are refused. The command then checks the node daemon's listening sockets itself (with `lsof`, as
  root) rather than taking the daemon's word for it. If any listener cannot move, or the sockets do
  not match, the previous setting is restored and checked the same way, and the command says why. If
  even the restore fails, it says so and exits `4`. If the node daemon does not apply it live, the
  command restarts the daemon in place instead (pods keep running, `vm` pods included, and a binary upgrade recreates every pod, see [what survives a restart](limitations.md#what-survives-a-node-daemon-restart)) and says so.
- `k3sm network lan status` and `k3sm status` show the recorded setting and, run as root, the state
  the node daemon reports serving, and say when the two differ. With no setting recorded they say
  that LAN access is on because nothing is recorded.
- Run as root, `k3sm network lan status` also lists what LAN access does not move: every TCP
  listening socket and bound UDP socket on this Mac whose address is not loopback, not in the
  cluster pod and mesh range, not in the Service range and not on the vm NAT segment. A pod on the
  host network, or a pod process that binds an explicit address, can listen on your Wi-Fi this way
  even with LAN access off. The sockets of the node daemon, of the root network helper `k3sm netd`,
  and of their child processes (chosen by process id, never by name), such as the join port `9345`
  on a server and the wireguard port `51820`, are listed under
  "k3sm control-plane ports (not moved by LAN access):". Everything else, macOS services such as
  AirPlay included, is listed under "Listening on a LAN-reachable address (not moved by LAN
  access):", each with its pid, command, protocol and address. As a user it says the check needs
  root. If `lsof` fails, or prints anything the check does not recognise, it prints one line saying
  the check failed instead of a list.
- The record must be a regular file owned by root and writable by no one else. Anything else is
  treated as unusable, and the node daemon serves LAN access off until it is set again.
- On a stopped node the setting is recorded and applies at `sudo k3sm start`.
- Every LoadBalancer listener below 1024 binds through the root network helper. With LAN access on,
  every node serves such a port on every interface, whether or not it is listed. With LAN access
  off, it is served on the node's own address and on `127.0.0.1` only when it is in the node's
  `--lb-privileged-ports` list, a `k3sm server` and `k3sm agent` flag recorded with the install
  arguments that defaults to `80,443`; an unlisted port is not served until LAN access is back on.
  The list decides only those node-address binds. The ingress host still serves `80` and `443` on
  the node's own address, but not on `127.0.0.1`.
- The ingress host's ports belong to it: a LoadBalancer Service on one of them is not served on any
  node while the ingress host declares the port, with LAN access on or off. The default list
  therefore serves a LoadBalancer on `80` or `443` only where the ingress host is disabled or moved
  to other ports.
- A listed port's `127.0.0.1` socket is held by the root network helper on the node daemon's
  behalf, so any local process can connect to it, the same as to the node's own address.
- A LoadBalancer bound on a port before the node has seen the ingress host's Service declare it is
  taken down at the next reconcile, within one resync.
- The helper serves a listed port only on the node's own address, `127.0.0.1` and the addresses of
  the Mac's `en` interfaces, so a node address on a Thunderbolt bridge is not served below 1024.
- The switch does not cover the apiserver (loopback, or the mesh address), the wireguard mesh port
  (it answers only cluster peers) or the worker join port. A new worker joins over the LAN, so the
  join port stays reachable with LAN access off, and every request to it needs the cluster join
  token.
- The setting is kept in `/Library/Preferences/io.k3sm.network.json`, beside the other install
  arguments, and survives a reinstall and an uninstall. `k3sm status` shows it, and `k3sm status -o
  json` carries it as `network` (see [Status JSON](status-json.md#network)).

### NodePort addresses

With LAN access on, NodePorts follow upstream and bind every interface unless
`--nodeport-addresses` narrows them. With LAN access off, NodePorts bind `127.0.0.1` and the node's
own address whatever `--nodeport-addresses` says.

```sh
sudo k3sm install --nodeport-addresses local
sudo k3sm install --agent --server <control-plane> --token-file <file> --nodeport-addresses local
```

`local` is loopback (`127.0.0.1`) plus the node's own address, the same set LAN access off uses.
The value can also be a comma-separated list of IPv4 CIDRs, the kube-proxy `--nodeport-addresses`
shape, mixed with `local` if you like (`local,10.0.0.0/8`). Each NodePort then binds every matching
address of this Mac, or none of them if any bind fails. See [Limitations](limitations.md) for the
reserved ports and the other networking caveats.

- The setting is IPv4 only. An IPv6 range is refused.
- It needs the node datapath. A non-empty value beside `--network none` is refused, on `k3sm
  install`, `k3sm server` and `k3sm agent` alike.
- It is resolved when the daemon starts and again at every LAN access change, against the addresses
  this Mac has then. A value that matches no address refuses the start. An address that appears
  later (a new network) is used after the next restart or LAN access change.
- It is recorded with the other install arguments and kept across a reinstall and an uninstall.
  Surrounding spaces are ignored. `sudo k3sm install --nodeport-addresses ""` (or a value of only
  spaces) returns to every interface.
- `k3sm server` and `k3sm agent` take the same flag directly.

### Fixed NodePorts

A Service that leaves `nodePort` unset gets one from the apiserver, anywhere in `30000-32767`. A
Service that must answer on a port you can write down (a URL in a config file, a health check, a
bookmark) sets `nodePort` itself. Fixed nodePorts belong in the **static band**, the bottom
**86 ports, `30000-30085`**:

```yaml
spec:
  type: NodePort
  ports:
    - port: 8080
      nodePort: 30048   # in 30000-30085
```

The apiserver keeps automatic allocation out of that band. It takes the size of the range divided
by 32, at least 16 and at most 128, and reserves that many ports at the bottom (KEP-3668, which
every Kubernetes release since 1.29 applies, including the one k3sm ships). For k3sm's 2768 ports
that is 86. A Service without a `nodePort` is given a port from `30086-32767`, and from the
band only once that upper part is full. A fixed port above `30085` is still accepted, but nothing
keeps it for you: if a Service without a `nodePort` was given that port before yours is applied (on a
rebuilt cluster, or after someone else's install), your Service is refused.

The convention has three parts:

- A Service whose port is published somewhere sets `nodePort` in `30000-30085`.
- Every other Service leaves `nodePort` unset.
- k3sm takes nothing in the band itself. Its one fixed nodePort, the registry's opt-in
  `--registry-node-port`, is yours to choose; pick it from the band too (see
  [Reaching It From Another Mac](registry.md#reaching-it-from-another-mac)).

Before choosing one, list the nodePorts already taken in the band. A LoadBalancer Service with
`externalTrafficPolicy: Local` also holds a `healthCheckNodePort`, so the command lists those too:

```sh
kubectl get svc -A -o jsonpath='{range .items[*]}{range .spec.ports[*]}{.nodePort}{"\n"}{end}{.spec.healthCheckNodePort}{"\n"}{end}' \
  | awk '$1 >= 30000 && $1 <= 30085' | sort -n
```

The apiserver is the source of truth. A nodePort is unique across the whole cluster, and every
node listens on it, so a Service that asks for one already held is refused when you apply it:

```
spec.ports[0].nodePort: Invalid value: 30048: provided port is already allocated
```

The refusal is atomic, so two tools that both found a port free cannot both get it. A tool that picks ports should take a free one from the listing, apply, and on that error
pick the next free one, rather than keep a list of its own. 86 ports is too few to pick by hashing a
name without collisions, so allocate from the listing.

The listing sees only Services, and the empty lines it prints for ports without a nodePort are
dropped by the `awk` filter. A NodePort also needs the port on every Mac in the cluster: with LAN
access on it binds the wildcard address, and a process of your own already listening on the same
port can keep it from binding on that Mac (whether one does depends on the address and the address
family it holds). Check a Mac with `lsof -nP -iTCP:30048 -sTCP:LISTEN`, which prints nothing when no
process listens there, and pick another port if it prints anything.

## Uninstalling

```sh
sudo k3sm uninstall
```

It stops and removes the k3sm LaunchDaemons (the data-volume daemon too, when there is one), removes `/Library/k3sm`, and removes the
`/usr/local/bin/k3sm` launcher, but only that link, and only while it still points at
`/Library/k3sm/k3sm`. A file you put there yourself, or a link you re-pointed at something else, is
left exactly as it is. It also flushes the pf anchor an older release loaded for the mesh (k3sm itself
loads no pf rule). Your cluster data, the `_k3sm` user, and your kubeconfig are kept, so a
reinstall picks up where you left off; to remove those too, see
[Remove Everything](#remove-everything). The server's admin token is removed, because a reinstall
mints a new one, and so are the records the node writes for `k3sm status` (in the server's work directory
and in `/var/lib/k3sm/status/`), because they describe a node that no longer runs. The managed update's working directory
`/var/lib/k3sm/updates` goes too, with any download a failed update left in it. The command prints the full list of what it kept. If you
installed a data volume, it stays mounted and declared; the command prints `sudo k3sm install
--data-volume` to reinstall onto it and `sudo k3sm datavol delete --yes` to remove it for good.

Uninstall also removes the developer-mode marker `/Library/k3sm.developer-mode`, if there is one (see
[Developer mode](#developer-mode)).

Uninstall also removes `/Library/k3sm.staging`, the directory the k3sm app copies itself into, and
refuses to run while the app is in the middle of an install.
If an upgrade by an older version of k3sm was interrupted, it can leave a `/Library/k3sm.staging`
directory behind. Install never uses or removes it; `sudo k3sm uninstall` (no `--purge` needed)
clears it, and a reinstall afterwards keeps your cluster data.

### Server Flags Across A Reinstall

Any flag you added to the server daemon yourself, such as `--mesh-ip` or `--registry-port`, is
carried into the plist every install renders. Install reads them from the installed daemon, and
records them in `/Library/Preferences/io.k3sm.server-args.json`, so they survive an uninstall too.
That file is root-owned and root-readable only, because a flag can carry a credential. `k3sm status`
shows what the installed server is running with, on the `server-args` row.

`--tls-san`, the extra names for the apiserver certificate, is recorded
the same way. Passing it on an install replaces the recorded list, and leaving it off keeps that
list. See [Multi-node](multi-node.md#extra-names-for-the-apiserver-certificate).

The record is written at install time. A flag you edit directly into the daemon's plist is picked up
by the next `sudo k3sm install`, and until then it exists only in the plist, so an uninstall before
that install loses it. Running `sudo k3sm install` after an edit is what makes it durable.

The installed daemon wins while it is there, so a reset means clearing both sources:

```sh
sudo k3sm uninstall                                          # removes the daemon and its flags
sudo rm /Library/Preferences/io.k3sm.server-args.json        # discards the recorded ones
sudo k3sm install                                            # renders the stock template
```

That discards the flags the file lists, and nothing else. Your cluster data is untouched. An
install refuses a carried `--datastore-endpoint` or `--datastore-endpoint-file`, because v0.1.6
removed external-datastore HA. The experimental two-server control plane uses embedded etcd
instead; see [High availability](ha.md).

Install warns when it finds neither source on a data root that already holds cluster state, which is
what a Mac uninstalled by an older version looks like. The flags are gone on such a Mac, and install
says so rather than starting single-node in silence.

### Remove Everything

```sh
sudo k3sm uninstall --purge --yes
```

This runs the uninstall above and then removes what it keeps:

- the cluster data in `/var/lib/k3sm`: the datastore, images, and volumes
- the data volume, if you installed one, together with its keychain item, its `/etc/fstab` line,
  and `/Library/Preferences/io.k3sm.datavol.json`
- the daemon logs in `/var/log/k3sm`
- the recorded arguments in `/Library/Preferences/io.k3sm.server-args.json` or
  `io.k3sm.agent-args.json`
- the `k3sm` context in your `~/.kube/config`, and the cluster and user entries only that context
  used; every other entry in the file is kept
- the `_k3sm` user, if macOS allows it (see below)

macOS asks a person at the screen to approve deleting a user account, so the purge may not be able
to delete `_k3sm` by itself. It removes everything else first, then leaves the account disabled
(hidden, no login shell, no home directory) and prints the command that finishes the job: run
`sudo dscl . -delete Users/_k3sm` in Terminal and click Allow when macOS asks to administer your
computer. A leftover account is harmless, and running the purge again tries the deletion again.

It cannot be undone. Without `--yes` the command changes nothing and lists what it would delete.
k3s's `k3s-uninstall.sh` removes everything with no prompt; k3sm asks for `--yes` on purpose,
because this deletes a user account and the cluster's datastore.

The purge learns whose `~/.kube/config` to clean from `sudo`. When there is no `sudo` environment, name the account with `--user <name>`; it wins over `sudo`'s own record, and root, system and service accounts are refused.

Run it before removing the `k3sm` binary: the binary is what performs the purge.

Before deleting anything it checks that the data directories are the ones install created, and it
stops without removing anything if a check fails. Install marks each directory with a
`.k3sm-dataroot` file; a Mac installed by an older version has no marker, so run
`sudo k3sm install` once (it writes the markers) and then the purge. It never deletes into a
mounted filesystem, and it stops if any k3sm daemon or `_k3sm` process is still running after it
tries to stop them.

Copies outside these paths, such as Time Machine backups or APFS snapshots, are not touched.

## Verifying

```sh
k3sm version        # prints the k3sm version + the Kubernetes control-plane pin (see the Version Support page)
k3sm status         # what is running: daemons, apiserver, node, workloads, data root
k3sm kubectl get nodes
```

## Next

- [Stopping and starting](stop-start.md) covers `k3sm stop` and `start`, and how a reinstall treats a stopped node.
- [Quickstart](quickstart.md) runs your first Pod.
- [kubectl access](kubectl-access.md) covers kubeconfig details.
- [Upgrade](upgrade.md) explains how upgrades restart the daemon.
- Read [Limitations](limitations.md) before relying on k3sm.
