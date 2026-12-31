# Upgrade

Moving a k3sm node or cluster to a new release.

## Checking for an Update

```sh
k3sm update check          # or: k3sm update check -o json
```

`k3sm update check` finds the latest release the way the install script does: the newest stable
release, or, before the first stable release exists, the newest release of any kind. It prints the
release tag, when it was published, the Kubernetes version it ships when its release notes say, the
version of the `k3sm` binary you ran, and every node of the cluster with the version its kubelet
reports, marked `current`, `behind`, or `ahead` (newer than the latest release, such as a build of
a tag not yet published). Only releases and release candidates are compared. Everything else is
`unknown`, such as a node whose kubelet reports no k3sm version, a build that is
[not a release](versions.md#the-version-of-a-build), a build from a modified tree, and a build of an
untagged commit, whose version is a Go pseudo-version such as `v0.2.1-0.20261101120000-96fbff948562`.
It only reads; it downloads and installs nothing. It exits 0 when the check finished and 1 when it
could not (GitHub unreachable, for example), with the reason on stderr.

The same check feeds the `update` row of `k3sm status` on a server. The server runs it at most once
an hour and records the latest release it found; `k3sm status` reads that record and never contacts
GitHub itself. It compares that release with the `k3sm` binary and the nodes running when you run
it, so the row is right straight after an in-place upgrade, before the next check.
The row is `ok` when every node runs the latest release, `behind` (severity `warn`) naming each node
on an older one, `ahead` when a node runs a newer one and none is behind, and `unknown` when the last
check could not reach GitHub, when no check is recorded, or when the record is more than 24 hours
old. An update never makes the verdict `degraded`.

The row is a convenience signal, not an attestation. Each node's version is what that node reports
of itself in `status.nodeInfo.kubeletVersion`, so a node can claim any version; use it to see what
needs upgrading, never as proof of what a node runs.

The record is `/var/lib/k3sm/status/update.json`, mode 0644, so `k3sm status` reads it without
`sudo`. Run `sudo k3sm update check` to refresh it on demand: the directory belongs to the k3sm
service user, so a check run without `sudo` prints its result but cannot record it.

## Managed Update

A server can roll the whole cluster to a release for you, one node at a time, workers first and
the server last. Five subcommands drive it, and a sixth, `channel`, sets which releases it offers; every one but `check` reaches the cluster with the
credentials `k3sm status` uses (the server's admin kubeconfig under `sudo`, the `k3sm` context of
`~/.kube/config` otherwise), so run them on a server or from a Mac with the cluster's admin
kubeconfig. A worker's own node credential may not create an update.

```sh
k3sm update check                       # what is behind
k3sm update apply                       # plan, confirm, start
k3sm update status --watch              # follow it
k3sm update cancel                      # stop after the current node
k3sm update abort                       # recover from a failed step
k3sm update channel [stable|rc]         # the releases offered; see Update Channels
```

`k3sm update apply [--version <tag>] [--drain] [--allow-downgrade] [--signature if-signed|required] [--yes] [--pin-sha256 <digest>]`
moves the cluster to the latest release, or to the tag `--version` names. It prints the plan
first: the nodes in the order they will be updated with the version each runs, the target, whether
nodes are drained, and the signature policy. It then asks for confirmation; `--yes` skips the
question, and without `--yes` a stdin that is not a terminal is refused (exit 2). Confirmed, it
creates the `Update` named `current` that the server's update controller rolls.

- `--drain` evicts each node's pods before that node is updated, through the eviction API, so
  PodDisruptionBudgets hold. The server is never drained, and a one-node cluster cannot drain.
- `--allow-downgrade` permits a release older than a node runs; without it such an update is
  refused before any node is touched. A node whose running build cannot be ordered against the target
  needs the flag too, even when the target is newer. That is every build that is not a release or a
  release candidate, and every build from a modified source tree (see
  [Versions](versions.md#the-version-of-a-build)). If a roll has already failed on such a node, run
  `k3sm update abort` first, then apply again with the flag. The flag applies to every node in the
  roll, so a node on a newer release moves down as well: read the versions in the plan before you
  confirm. The target must be a release (`vX.Y.Z`) or a release candidate (`vX.Y.Z-rc.N`, N from 1).
  An update to any other version ends `Failed` before any node is touched, a node refuses one too, and
  no flag overrides that.
- `--signature if-signed` (the default) holds the release to the installed build's signer: a
  Developer ID build accepts only the same team's signature, an ad-hoc build accepts an ad-hoc
  or a team-signed release. `required` refuses any release without a Developer ID signature. The release's
  checksum is verified under either policy.

- `--pin-sha256 <digest>` binds the roll to one darwin/arm64 archive checksum. It needs
  `--version` and must run as root. The pin is written to the server before the Update is created,
  and the update controller refuses the release, before any node is cordoned, unless its checksums
  file carries exactly this digest.
- `k3sm update apply --clear-pin` removes that pin and exits. It takes no other flag (except
  `--yes`) and must run as root.

Without `--allow-downgrade`, a node that reports no k3sm version stops a managed update before any node is
touched: wait for k3sm to register it, or remove it, then apply again. Do not pass the flag to get past
this: it skips the check, and the roll fails on that node if k3sm there cannot apply it.

While an update is in progress, `apply` refuses and names its phase. A finished update
(`Succeeded`, `Failed` or `Cancelled`) is removed and replaced, so a retry is a new update.

`k3sm update status [-o text|json] [--watch]` prints the update's phase, the release it resolved
(tag and digest), one row per node (name, from, to, phase, message, and the time of its last
progress) and the conditions. `--watch` prints again on every change and returns when the update
finishes. With no update it prints `no managed update` and exits 0; `-o json` then prints
`{"phase":"","version":"","resolved":null,"nodes":[],"conditions":[]}`. While an update is in
progress the `update` row of `k3sm status` is `rolling`, naming the phase and the node being
updated, so `k3sm status` alone shows a roll started from any Mac.
When a server's update could not keep its stored admin token and minted a new one, its row is
followed by an `admin credential re-minted` line (and `-o json` sets `"adminTokenRotated": true` on
that node), also on an update that was cancelled or aborted: every copy of the admin kubeconfig
taken before the update is refused, so copy it again with `k3sm kubeconfig` on the server to every
other Mac and tool that uses it.

`k3sm update cancel` stops the roll: the node being updated finishes its update, the nodes not yet
started are left on the release they run, and the update ends `Cancelled`. A cancel is not a
rollback; nodes already moved stay on the new release.

A failed step stops the roll and leaves its node as it was: cordoned, with its `k3sm.io/update-*`
annotations. `k3sm update abort` is the recovery. It marks the update `Cancelled`, then on every
node removes the `k3sm.io/update-*` annotations and lifts the cordon only where the update
controller set it; a node you cordoned yourself stays cordoned. It prints each step. Run `k3sm
update status` to see which node failed and why before you abort, and fix that node before the
next `apply`.

The k3sm app offers the same updates; see [Updating From k3sm.app](#updating-from-k3smapp).

## Update Channels

A cluster follows one update channel, `stable` or `rc`. The channel decides which release `k3sm update
check` offers, and so which release `k3sm update apply` targets when you give no `--version`. It never
starts a roll: nothing moves until someone runs `k3sm update apply`, and `apply --version <tag>` works on
either channel.

- `stable` is the default, and what a cluster follows when no channel is set. It offers the newest stable
  release, the way [Checking for an Update](#checking-for-an-update) describes. It adds no waiting period:
  the newest published final is offered at once.
- `rc` offers the highest release of any kind, finals and release candidates together, by version
  precedence and never by publication date. A release candidate is a tag such as `vX.Y.Z-rc.1`. A final
  outranks its own candidates, so a cluster on `rc` moves from `vX.Y.Z-rc.2` to `vX.Y.Z` when it publishes.
  A candidate is a build to try before the final, and may change or be withdrawn.

While no release candidate is newer than the newest stable release, a cluster on `rc` is offered that
stable release.

```sh
k3sm update channel          # print the cluster's channel
sudo k3sm update channel rc  # set it, then run a check
k3sm update channel stable
```

`k3sm update channel` with no argument prints the channel, and fails rather than guess when the cluster
gives no answer: with no reachable cluster it exits 1 with "cannot reach the cluster". On a worker it prints
the channel its server published and says so on stderr. With `stable` or `rc` it sets the channel, which
takes cluster-admin as `k3sm update apply` does, then runs a check. The write needs the `UpdatePolicy` CRD
the server's update controller ensures; when the server has not established it yet, the command waits 15
seconds and then says to retry. It exits 0 when the channel was set and checked, 1 when the write was
refused, and 3 when the channel was set but the check failed; run `k3sm update check` again.

The channel is one `UpdatePolicy` object named `cluster`, so `kubectl edit updatepolicy cluster` sets it too.
A server reads it on each check, and a check that finds a different channel from the recorded one runs at
once instead of waiting out the hour. A cluster with no such object follows `stable`. Any value other than
`stable` or `rc` fails the check by name on a server, and reads as `stable` on a worker with a note.

The channel is named where you look for it:

- `k3sm update check` prints `channel  stable` or `channel  rc` as its first line, and `-o json` carries a
  `channel` field. `latest` means the newest release on that channel.
- The `update` row of `k3sm status` carries `wide.channel`. On `rc` its `detail` ends in `; channel rc`; on
  `stable` it does not change. See [Status JSON](status-json.md).
- The `apply` plan prints `channel` beside the target, and writes `(release candidate)` after a candidate
  target.

On `rc`, only a server lists releases. A worker's `k3sm update check` reads the pair of channel and latest
release its server published on its own Node, so several Macs behind one address do not each spend GitHub's
unauthenticated limit. A failed listing on the server keeps the last good pair published, and the row names
the failure and when that pair was checked.

### Leaving a Release Candidate

Setting the channel back to `stable` moves nothing. A node that runs a candidate, or any release newer than
the newest stable, reads `ahead`, and nothing is offered in the CLI or the app until a higher final
publishes. If the cluster is on `vX.Y.Z-rc.2` and the newest stable is the release before `vX.Y.Z`, setting `stable` leaves
every node on `vX.Y.Z-rc.2`, `ahead`. When `vX.Y.Z` publishes the row reads `behind` and it is offered. Moving
from a candidate to its final is an ordinary forward update on either channel.

A cluster only moves down when you say so. Nothing offers a lower release, and `k3sm update apply` refuses a
target older than a node runs unless you pass `--allow-downgrade`. A build that is not a release or a
release candidate has no order against the target, so a node that runs one also stops the update without that
flag. The rule also holds after a candidate is withdrawn: a node on `rc.2` does not fall back to
`rc.1` by itself. A cluster partly moved, say one node on a candidate and one on the older stable, reads `behind` with the detail `newer than the latest release`, and
the roll is refused for the newer node until downgrade is allowed.

The way off a bad candidate, under the update chain as it is today:

1. If a roll is in progress, run `k3sm update cancel`. The node being updated finishes, nodes not yet started
   stay where they are, and the update ends `Cancelled`. If a step failed, run `k3sm update status` to see
   why, then `k3sm update abort`. A withdrawn candidate fails the download on every node not yet moved, so a
   cluster rolling to one can be left mixed until you cancel.
2. Set the channel back so nothing else is offered: `sudo k3sm update channel stable`.
3. Roll back to a named older release. Pick a stable tag from the [releases page](https://k3sm.io/releases/),
   take a snapshot, and run
   `k3sm update apply --version <older-stable-tag> --allow-downgrade`. `--pin-sha256` binds it to one archive.

What going back costs:

- Every node moves down one at a time, and each node's Pods are recreated, `vm` Pods included, whose guests
  stop without their grace period. See [Rollback](#rollback) and
  [what survives a restart](limitations.md#what-survives-a-node-daemon-restart).
- A candidate that changed the datastore engine has already migrated the database in place. Reverting the
  binary is then half the job: restore the backup the upgrade left, or your own snapshot, as
  [Rollback](#rollback) shows. Take the snapshot before you opt in.
- A downgrade needs the server to be able to run the update. A candidate that breaks the updater itself cannot
  be left by updating. The recovery is by hand on each Mac: `sudo k3sm uninstall`, then a fresh install of the
  stable release with `K3SM_INSTALL_VERSION=<tag>`, as [Install](install.md) describes. Without `--purge`, uninstall keeps your cluster data.
- On a node installed from a Developer ID build, the downgrade must be to a release signed by that same team.

### Signatures on a Channel

A channel changes which release is offered. Every node verifies the same
chain on either channel, described in [Chain of Trust](#chain-of-trust): the archive digest comes from the
release's checksums file over TLS, the server signs the payload, and the node's root helper checks the
signature policy before it unpacks anything. The `latest` redirect and the release listing are not signed,
and can hide a newer release from a cluster but cannot change what a node accepts.

The default `--signature if-signed` policy holds a release to the installed build's signer. On an install
from a build signed by a Developer ID team, a release must carry that team on every program. On an ad-hoc
build, which has no team, the policy accepts a tree with no team or one signed throughout by a single team.
It does not require a team signature, so on an ad-hoc install the release host and its checksums file are
what vouch for the bytes, on `stable` as on `rc`. For a candidate that matters more, pass
`--signature required` to refuse any release without a Developer ID signature, and `--pin-sha256 <digest>`
with `--version` to bind the roll to one archive. `k3sm update apply` prints the signature policy beside the
target, and says so when a candidate roll carries no pin.

### How This Differs From k3s

The idea of named channels is the same. These parts are different:

| | k3s | k3sm |
|---|---|---|
| `stable` | releases held back for a period of community testing | the newest published final, with no hold; k3s's `latest` is the nearer match |
| Candidates | a `testing` channel in its channel server | `rc`, the highest of finals and candidates |
| What a channel does | system-upgrade-controller polls it and starts the upgrade itself | offers only; nothing rolls without `k3sm update apply` |
| Scope | a field on each `Plan`, and `INSTALL_K3S_CHANNEL` on one install | one setting for the cluster; the install script has no channel, and `K3SM_INSTALL_VERSION` installs a named tag |
| Build suffix | `+k3s1`, `-rc2+k3s1` | no build suffix; `vX.Y.Z-rc.N` |

## Updating From k3sm.app

The command-line path above is unchanged and needs nothing from the app. The app adds a second
path with two parts: it checks for a newer app, and it moves k3sm to the release it carries.

**The app's own release.** A release build of the app checks for a newer k3sm.app about a minute
after it starts and then about once a day (half as often under Low power). A check also runs when you choose
Check for Updates in the app menu or Check Now in Settings > Updates. The check reads one signed
release index from GitHub. The app verifies the signature and refuses an index older than one it has
already accepted, so a replayed index is not an offer. A newer release raises a notification, once
per release while "Notify me when an update is available" is on, and shows in Settings > Updates. A release that needs a newer macOS
than yours is shown and not offered. A development build never checks. Settings > Updates holds
**Check for app updates automatically**, on by default; with it off, only Check for Updates and
Check Now send the request. What the request sends is on [Privacy](privacy.md).

**The cluster, pinned to the app's payload.** Each app bundle carries one k3sm release and a signed
record of that release's archive checksum. When the app carries a newer k3sm than the server runs and
the cluster has workers, the menu and Settings > Updates offer **Update the Cluster to <tag>**. The app
asks for an administrator password once. It copies its own bundle into a root-owned stage, checks the
copy's signature, reads the checksum from the copy, and runs

```sh
k3sm update apply --yes --version <tag> --pin-sha256 <digest>
```

so the roll is bound to the bytes the app carries rather than to whatever the release host serves.
The update controller refuses the release, before any node is cordoned, unless the release's
checksums file carries exactly that digest. Workers update first and the server last, as for any
managed update. The app refuses to start the roll when a node is not Ready, when the node list could
not be read, when a node already runs a newer release, when the installed `k3sm` or the running
controller does not know the release pin, or when the server runs a release more than one minor
version older than the app's.

The same flags are on the command line. `--pin-sha256 <digest>` needs `--version` and root, and
`k3sm update apply --clear-pin` (root, no other flag) removes the pin; both are described under
[Managed Update](#managed-update). The app does not clear the pin for you.

On a one-node server, and on a worker, the app instead installs the release it carries over this
Mac's k3sm, with `k3sm install --from-staging`.

## Single Node

For script installs, re-run the one-liner:

```sh
curl -fsSL https://k3sm.io/install.sh | sh
```

An unpinned re-run installs the **latest** release. Pin `K3SM_INSTALL_VERSION=vX.Y.Z` to
re-install the version you are already on (repair without upgrading), and pin an older version
to downgrade. That pin-and-re-run is the script channel's rollback path.

The re-run replaces the binary and restarts the k3sm LaunchDaemons (the `io.k3sm.netd` root
helper and the `_k3sm` server/agent jobs) onto the new version, through the `sudo k3sm install`
it performs. The new binary **replaces** the old one, with no side-by-side window and no flag to
switch back, so the node is momentarily unavailable while the daemons restart.

The node daemon's open-file limit (`NumberOfFiles` in its plist) binds only when launchd boots the
job out and bootstraps it again, which `k3sm install` does. `launchctl kickstart -k` alone keeps the
old limit, so reinstall rather than kickstart after an upgrade that changes it; the install log says
when it did.

The kernel also allocates a process at most `kern.maxfilesperproc` file descriptors, whatever limit
launchd grants it, and that ceiling scales with installed RAM (measured on macOS 26: 245760 on a 64 GB
Mac, 10240 on an 8 GB one). When it is below the limit k3sm requests, the install logs a warning and
the node's UDP Service flow capacity drops toward its floor. `sudo sysctl -w kern.maxfiles=131072
kern.maxfilesperproc=131072` raises it until the next reboot.

Replacing the binary by hand without `sudo k3sm install` leaves a server with no root-owned copy of
the cluster CA. Privileged binds are then denied and `sudo k3sm kubectl` refuses, and each tells you
to run `sudo k3sm install`.

> **The k3sm app** is a second upgrade channel: a signed, notarized download from k3sm.io. It checks the signed release index and tells you when a newer app exists; it does not replace itself, so a new app version is a new download from the release page.

## Multi-Node Rolling Upgrade

A cluster upgrades **one node at a time**, not all at once. Restarting each node's daemon via `launchctl
kickstart` creates a short **binary-version-skew window** where old and new nodes coexist; k3sm releases
are designed so adjacent versions interoperate across that window. Upgrade agents first and the
control-plane Mac last unless a release note says otherwise. The upgrade to v0.2 from a v0.1 release
is such an exception: upgrade the server first. An agent on v0.2 needs the datapath identity
certificate that only a v0.2 server issues; an agent upgraded before its server logs that and retries
every half minute until the server is upgraded (see [Multi-node](multi-node.md#the-datapath-identity)). An HA cluster has its own order, mint-authority server first; see [HA](ha.md#upgrading-an-ha-cluster-to-the-aggregation-layer). See [Multi-node](multi-node.md) and
[HA](ha.md).

## How a Managed Update Runs

A managed update moves the whole cluster to one release through an `Update` object
(`updates.k3sm.io`), node by node, without a re-run of the installer on each Mac.

### Chain of Trust

The server authorises every update, and a node cannot authorise its own. At every start the server
mints an update-signing certificate from the cluster CA (`CN=k3sm:update-signer`,
`O=k3sm:update-signers`, code signing only, held in memory and never written to disk). When it hands
a node a release, it signs the payload naming that release: the tag, the archive URL, the archive's
sha256 from the release checksums, the signature policy and the downgrade permission. The node's
annotations carry the payload (`k3sm.io/update-payload`), the signature
(`k3sm.io/update-payload-sig`) and the signer certificate (`k3sm.io/update-signer`).

A node can write its own annotations, so the annotations alone prove nothing. The `k3sm-netd` root
helper, which installs the release as root, checks that the signer chains to the cluster CA it was
started with (`--cluster-ca`). That CA is the root-owned copy at `/var/lib/k3sm/keys/cluster-ca.crt`
on every node. `sudo k3sm install` writes it, on a server from the control plane's cluster CA and on a
worker from the CA the join token pins. A node whose binary was replaced without `sudo k3sm install`
has no copy, so its helper refuses managed updates and privileged binds until you run that command. The helper
also checks the subject and the signature over the exact payload bytes, and that the archive matches
the signed sha256, before it unpacks or runs anything. Only the holder of the cluster CA key, the
server, can produce a payload a node will install. The signer is valid for a day, and the server
issues a fresh one before the one it holds has less than 12 hours left, so a signed payload that
leaks stops authorising anything within a day.

What this does not protect against: the server's service user (`_k3sm`) holds the cluster CA key,
so a compromise of that user on the server can mint signers for every node. On a node installed
from an ad-hoc signed build that is root on the node; on one installed from a build signed by a
Developer ID team it is limited to a signed rollback to a genuine, team-signed older release. This
is the k3s posture, in which the control plane is root-equivalent for the cluster: protect the
server as you would its root account.

One residual for workers that joined before this release. A worker installed without
`--token-file` has no token to pin its cluster CA, so its first install on this release takes the
root-only copy once from the node credential the service user wrote. Pass `--token-file` once
(`sudo k3sm install --agent --server <server> --token-file <file>`, with a fresh token from
`k3sm token create`) to pin the copy to the CA the token names.

### On Each Node

Every node daemon, server and agent alike, watches its own Node. When the update reaches it, the
node:

1. Checks the payload's signature against the cluster CA it pins, and refuses an unsigned payload,
   one signed by any other CA, or one naming another release than the Node asks for, before it
   downloads anything. It refuses a version that is not a release or release candidate tag, with no
   override. It also refuses a release older than the build it runs, or one that cannot be ordered
   against that build, unless the update allows a downgrade.
2. Writes the phase `Downloading` and fetches the release archive over HTTPS from `github.com`
   (following redirects only to `objects.githubusercontent.com` and
   `release-assets.githubusercontent.com`, each one checked), at most 512 MiB and within 10
   minutes, into a fresh directory under `/var/lib/k3sm/updates` that only the `_k3sm` user can
   read. `k3sm install` creates `/var/lib/k3sm/updates` on both roles; the daemon cannot, because
   the data root belongs to root. A node installed with `--update-release-base` also accepts that base's own host (below).
3. Writes `Verifying` and checks the archive's sha256 against the signed payload.
4. Writes `Installing` and hands the archive, the payload, its signature and the signer to the
   `k3sm-netd` root helper. The helper verifies them again (above), unpacks only the build set
   (`k3sm`, `k3sm-execshim`, `k3sm-vmhost`, the two shim dylibs and `cp-payload/`) as regular
   files, applies the code-signing policy and the downgrade rule, and only then runs the new
   `k3sm install --from-staging`. That install updates the node in place: it keeps the node's role,
   the server a worker joined and every argument the node was installed with. On a server it normally
   also keeps the admin credential, so a copy of the admin kubeconfig on another Mac still works
   after the server's turn; if the server's stored admin token is missing or corrupt, the update
   mints a new one and says so, and every copy must be refreshed.
5. The signatures follow the installed build. A node installed from a build signed by a
   Developer ID team takes only a release signed by that same team. A node installed from an
   ad-hoc signed build takes an ad-hoc signed release or a team-signed one. Under the `required`
   signature policy every binary must carry a Developer ID team signature, whatever the node runs.
6. Writes `Restarting` while the installer restarts the daemons. The restarted daemon writes
   `Done` once it runs the new release and its pod runtime answers, and the node's kubelet
   version reports it.

The node never runs a downloaded binary itself. A refusal or a failed install writes `Failed`
with the reason and names `k3sm update abort` as the recovery
(`kubectl get node <name> -o jsonpath='{.metadata.annotations.k3sm\.io/update-phase}'`),
and the download directory stays for diagnosis until the next update attempt or the next daemon
start removes it. A node without the `k3sm-netd` helper, such as a standalone `k3sm node`, does not
take part. A worker that joined before this release has no root-owned CA copy until it is
installed again (`sudo k3sm install --agent --server <server>`), and until then its helper refuses
every managed update.

A node on v0.2.x cannot take a managed update to a published release. Those builds did not lay down
`/var/lib/k3sm/updates`, the daemon cannot make it (the data root belongs to root), and the managed
update cannot bring the fix to the node it fails on. The node needs one ordinary install of a release
that has the directory, the first release after v0.2.x or a later one, after which managed updates
work. To check a node, run `ls -ld /var/lib/k3sm/updates`: it needs nothing if that shows `drwx------`
and the `_k3sm` user.

- **A server.** Run `curl -fsSL https://k3sm.io/install.sh | sh` or `sudo k3sm install`. Either mints
  a new admin token, so copy the admin kubeconfig again with `k3sm kubeconfig` to every other Mac and
  tool that uses it. The k3sm app's install of the release it carries on a one-node server runs
  `k3sm install --from-staging`, which keeps the stored admin token unless that token is missing or
  corrupt.
- **A worker.** Run `sudo k3sm install --agent --server <server>`. It needs no token, because a joined
  worker resumes from its stored credential. `install.sh` runs a bare install, which is not a worker
  install, so download only: `curl -fsSL https://k3sm.io/install.sh | K3SM_INSTALL_DOWNLOAD_ONLY=1 sh`
  leaves the verified archive in the current directory. Unpack it with `tar -xzf` and run
  `sudo ./k3sm install --agent --server <server>` from the unpacked directory.

Either way the install restarts the node's daemons and recreates its Pods, as any upgrade does.

If you start a managed update anyway, the first step on that node fails. Its phase reads `Failed`
with the reason, which names `k3sm update abort` as the recovery (see
[On Each Node](#on-each-node)), and the roll stops there. Run `k3sm update status` to see which node
failed, then `k3sm update abort`: it marks the update `Cancelled` and clears the `k3sm.io/update-*`
annotations, and lifts the cordon where the update controller set it. Install on the node as above
before the next `apply`.

On a node that already runs such a release, a missing directory needs no install: `k3sm-netd`
recreates it when it starts, so `sudo k3sm restart` is enough.

### Release Base for a Mirror or a Lab

By default the server resolves a release, and each node downloads it, from GitHub. A mirror, or a
lab that serves its own builds, sets another release index at install:

```sh
sudo k3sm install --update-release-base https://mirror.example.com/k3sm/releases
sudo k3sm install --agent --server <server> --update-release-base https://mirror.example.com/k3sm/releases
```

The index must have GitHub's layout: `<base>/download/<tag>/k3sm_<version>_darwin_arm64.tar.gz` and
`<base>/download/<tag>/k3sm_<version>_checksums.txt`. The server reads the release, its checksum and
the update check from it. Each node downloads the archive from it, from the base's own host and port
and from GitHub's hosts, and still verifies the archive's sha256. The base must be `https`. Plain
`http` is accepted only on a loopback address (an index served on the server itself) and refused
on any other host, a private LAN address included: the server signs the checksum it reads from the
index, so over plain `http` any host on the network path could choose the release digest every
node then installs. A lab serving its own builds on the LAN serves them over `https`. Set it on every node of the cluster, the server and each worker. The setting is
recorded with the other install arguments, so later installs, managed updates included, keep it;
install again with another `--update-release-base` to change it.

## Before You Upgrade

- Back up the datastore with `sudo k3sm snapshot save --out <somewhere off this node>`. It is safe to
  run while the cluster is serving, and it verifies the copy before it reports success. The file-level
  fallback (stop the daemon, `PRAGMA wal_checkpoint(TRUNCATE)`, copy, verify the copy) is in
  [Backup & restore](backup-restore.md). k3sm also takes an automatic pre-migration backup when a
  release changes the datastore engine (below), but that copy lives on the same disk as the cluster it
  protects, so it is not a substitute for yours.
- Know your rollback path. On the script channel, prior releases stay downloadable, so rollback is
  `K3SM_INSTALL_VERSION=<prior-tag>` and a re-run. If you follow `rc`, read
  [Leaving a Release Candidate](#leaving-a-release-candidate) first.
- Check the version skew. Confirm the target Kubernetes pin with `k3sm version`; see
  [Versions](versions.md).
- Plan for `vm` Pods. Every upgrade, every rollback, and the first upgrade to a release in which `vm`
  Pods survive a daemon restart, recreates each running `vm` Pod: its guest is stopped without its
  grace period and booted again, because a Pod is only re-attached by the exact build that started
  it. If that matters for a workload (a database, for example), drain or scale down its `vm` Pods
  before you upgrade or roll back. Native Pods are recreated the same way. See
  [what survives a restart](limitations.md#what-survives-a-node-daemon-restart).
- Relabel registry push namespaces. A namespace whose `k3sm.io/registry-push` value is not its own
  name can no longer push from a Pod; run `kubectl label namespace <ns> k3sm.io/registry-push=<ns> --overwrite`.
  See [the cluster registry](registry.md#pushing-from-inside-a-pod).

## Upgrading Across a Datastore-Engine Change

Some releases move to a newer **kine** (the etcd-shim over SQLite). A newer kine re-runs its schema
migrations against your existing `state.db`, and that is **one-way**. The migrated database is not
converted back if you reinstall the older k3sm.

You do not have to do anything for this, but you should know what it does.

- **Before** the new version opens the database, the server takes a verified backup at
  `db/state.db.pre-<kine-version>.bak` and preserves the old kine binary beside it as
  `kine.pre-<kine-version>`. The mechanics (the WAL drain, the integrity check, the write-once
  rule) are in [Backup & restore](backup-restore.md).
- It **refuses to start** if the volume does not have twice the database size free, rather than
  writing a partial backup. Free space and start it again; nothing was changed.
- The first boot on the new engine is slower than usual (the checkpoint + the copy). Later boots are not.
- Keep the `.bak` until you are satisfied with the new release, then delete it. It is a full copy
  of the database.

A server started with `--cluster-init` keeps its state in an embedded etcd member instead, and none
of this applies there. See [HA](ha.md) for the experimental two-server control plane.

## Upgrading Into the Checkpointing kine

Earlier releases ran a kine that never let SQLite checkpoint its write-ahead log, so on a single-node
server `db/state.db-wal` grew by gigabytes a day. The kine in this release fixes that. Nothing about
the database's schema or encoding changes, and no backup is taken for it.

- **The first boot folds the old log into the database.** kine does this before it starts serving,
  so that boot is slower in proportion to the size of `state.db-wal`. On an Apple-silicon SSD a 2 GB
  log took about 3 seconds, and the server waits up to 15 seconds per GiB on top of its usual wait.
  The server log says when it is recovering a large log, with its size.
- **It needs room for the database to grow.** The checkpoint copies the newest version of every page
  in the log into `state.db`, which grows by that much before the log is truncated. The server reads
  the size it will need from the log itself, and if the volume cannot take it the server refuses to
  start, says how much space it needs, and changes nothing. Free space and start it again.
- **Upgrade with `sudo k3sm install`**, not by replacing the binary alone. The kine is shipped in the
  release's payload, and a server whose binary was swapped without that payload stops on its first
  start and asks you to re-run the install.
- **Rolling back brings the old behaviour back.** A server returned to an earlier release runs the
  old kine again, and the log starts growing again from that boot.

## Upgrading Into the Reserved-Port Policy

The release that moved LoadBalancer listeners to the wildcard also provisions a
`ValidatingAdmissionPolicy` that **rejects** a `type: LoadBalancer` Service declaring a port k3sm's own
listeners own, either the NodePort range `30000-32767` or the kubelet API port `10250`. A later
release adds the macOS host-service ports `22`, `53`, `88`, `445`, `548` and `631`. It matches on
CREATE **and** UPDATE, and it does **not** ratchet on `oldObject`.

That means a cluster **already carrying** such a Service is not grandfathered in. The object stays in
the datastore and keeps working, but **every subsequent write to it is denied**, not just a port
change. A `kubectl label`, an annotation added by an unrelated controller, any `kubectl apply` of the
same manifest: all rejected, with a message naming the port.

Check before you upgrade:

```sh
kubectl get svc -A -o json | jq -r '
  .items[] | select(.spec.type=="LoadBalancer")
  | select(.spec.ports[]? | .port==10250 or (.port>=30000 and .port<=32767)
      or ([.port] | inside([22,53,88,445,548,631])))
  | "\(.metadata.namespace)/\(.metadata.name)"'
```

Anything listed has two escape hatches, both a single write **before** the upgrade (or from a
still-permitted path after it):

- Change the port to one outside the reserved set. This is the intended fix, since the Service could
  never have had a working listener on a port k3sm already holds.
- Patch `type` away from `LoadBalancer` (e.g. to `ClusterIP` or `NodePort`); the policy is scoped to
  LoadBalancer Services only, so the object becomes writable again immediately.

There is no `--force` and no exemption. A policy that tolerated a pre-existing offender would leave
the collision silently in place, along with the `kubectl logs`/`exec` outage it can cause.

## Upgrading Into the Denied-Local-Port Policy

Every pod's sandbox denies `connect()` to the node's datastore (kine) listener port. The deny is by
port **number**, whatever address the pod dials, so a Service published on that port is unreachable
from pods no matter its type. The release that added the deny also provisions a
`ValidatingAdmissionPolicy` that **rejects** such a Service, so you meet the problem at
`kubectl apply` rather than inside a pod.

Two things it does differently from the reserved-port policy above:

- **No type scope.** ClusterIP, NodePort, LoadBalancer and headless are all rejected. A headless
  Service is not an exception: its clients dial a pod IP, which the deny covers too.
- **Only `spec.ports[].port` is matched.** A `targetPort` on the datastore port is fine (that is the
  port a pod listens on, not one another pod dials), and so is an allocated `nodePort`.

Like the reserved-port policy, it matches CREATE **and** UPDATE and does **not** ratchet on
`oldObject`, so an existing Service on that port is not grandfathered: it keeps working as an object,
and every subsequent write to it is denied.

Check before you upgrade. `2379` is the default datastore port; use your `--kine-port` value if you
moved it:

```sh
kubectl get svc -A -o json | jq -r '
  .items[] | select(.spec.ports[]? | .port==2379)
  | "\(.metadata.namespace)/\(.metadata.name)"'
```

Anything listed has two ways out:

- Publish it on a different `spec.ports[].port`. This is the intended fix, since no pod can reach the
  Service on the current one.
- Start the server with a different `--kine-port`, which moves the denied number. That is a server
  restart, and it changes the port anything else of yours uses to reach the datastore.

One limit: the policy is a single cluster-scoped object carrying the ports of the server that
provisioned it, while `--kine-port` is per server. A control plane whose servers used different
datastore ports would have a policy that names one of them, and a Service on another server's port
would be admitted by the API and still unreachable from the pods on that server's node. That case
needs more than one server (see [HA](ha.md)).

## Upgrading Into the One Image Store

From this release the cluster registry is the one place images are stored. `k3sm build`,
`k3sm image load` and `k3sm image import` record there, and each node's own image store is a pull
cache. Images you built or loaded under an earlier release are still in that node's store, so the
upgrade copies them into the registry once.

The server does this by itself on its first start after the upgrade, in the background, as soon as
its registry is up. It writes to its own registry with the server's own push credential. A worker
never copies anything on its own: run the copy there by hand, with `sudo`, on that worker. Run it by
hand on the server too to retry:

```sh
sudo k3sm image migrate            # copy, then print the report
sudo k3sm image migrate --report   # print the last report without running
sudo k3sm image migrate -o json    # the report as JSON
```

`sudo` is needed because the copy reads the node's image store through the runtime's socket, which
only root and the k3sm service user can open, as for `k3sm image prune`. `--report` needs it too,
since the journal it prints is readable by root only. Without `sudo`, on a server `--report` prints
the summary `k3sm status` shows (the state and the counts) and says the per-image report needs
`sudo`, and `-o json` stops and says so; on a worker the command stops and says so. A copy you run pushes the
way `k3sm build --push` does: through the push gate, with a builder token minted from your
kubeconfig, to the server's loopback gate on the server and to the server's cluster address on a
worker. So on a worker you need the kubeconfig described in
[Registry: on a worker](registry.md#on-a-worker). Progress is journalled on the node the copy ran on,
and `k3sm status` shows it on that node without `sudo`.

What it does with each image in the node store:

- **migrated**: pushed to the registry as `registry-k3sm:6450/<repository>:<tag>`. An image you
  built as `app:dev` lands at `registry-k3sm:6450/app:dev`; a reference that names another registry
  keeps its repository path (`ghcr.io/org/tool:1.0` lands at `registry-k3sm:6450/org/tool:1.0`).
- **present**: the registry already held that digest at that tag, so nothing was pushed.
- **renamed**: the registry already held the tag at a different digest, for example from a build
  since the upgrade. The registry's image keeps the tag and this node's older image is pushed as
  `<tag>-k3sm-migrated-<first 12 hex of its digest>`. The report names both.
- **cache entries left**: the registry the reference names still serves that exact digest (a public
  image a Pod pulled), so it stays a cache entry and is not copied. A registry that cannot be
  reached counts as not serving it, and the image is copied.
- **held (unexportable)**: the node store could not export it. It stays in the node store and keeps
  running Pods there until you load it again.

The migration never deletes anything from a node store and never changes its records, so rolling
back to the previous release finds every image where it was. It is resumable: progress is journalled
under the work dir (`/var/lib/k3sm/server/image-migration/journal.json` by default) after each image, a re-run skips images the
registry already holds at their digest, and an interrupted run continues where it stopped. A digest-only
reference (`repo@sha256:...`) has no tag to keep and lands as `<repository>:k3sm-migrated-<12 hex>`.

## Rollback

Rollback means reverting to the previous binary, plus the daemon restart that comes with it. There is
no runtime flag to flip. That is `K3SM_INSTALL_VERSION=<prior-tag>` and a re-run.

Like an upgrade, a rollback recreates every running Pod, `vm` Pods included, and an earlier release
in which `vm` Pods did not survive a restart stops their guests as it starts. Drain `vm` Pods first if
a hard stop of their guests matters.

If the release you are leaving changed the **datastore engine**, reverting the binary is only half of
it, because the database has already been migrated in place. Restore the
`db/state.db.pre-<kine-version>.bak` the upgrade left behind (or your own pre-upgrade snapshot) with
the daemon stopped:

```sh
sudo launchctl bootout system/io.k3sm.server
sudo k3sm snapshot restore /var/lib/k3sm/server/db/state.db.pre-<kine-version>.bak
sudo launchctl bootstrap system /Library/LaunchDaemons/io.k3sm.server.plist
```

`k3sm snapshot restore` refuses while the daemon is running, verifies the backup before it touches
anything, and prints the verification step you must then run; see
[Backup & restore](backup-restore.md). Rolling the binary back without restoring the backup leaves an
older k3sm pointed at a database a newer engine has migrated.

An older release refuses a keystore floor (`/var/lib/k3sm/keystore-floor.json`) that records deleted
entries, and its only way past that, removing the floor, discards those records, so a copy of a
deleted entry put back is accepted again.

### Rolling Back Past the Aggregation Layer

A release without the aggregation layer ignores the new request-header CA files, but the apiserver
keeps the CA it published in `kube-system/extension-apiserver-authentication`. After rolling back,
delete that ConfigMap once, and the older apiserver recreates it with only the client CA:

```sh
kubectl -n kube-system delete configmap extension-apiserver-authentication
```

The scheduler and controller manager watch it and see a short client-CA gap, so delete it once and do
not repeat it. Check that no `requestheader-` key remains:

```sh
kubectl -n kube-system get configmap extension-apiserver-authentication -o jsonpath='{.data}'
```

The output must not contain `requestheader-`. On an HA
cluster, roll back the mint-authority server last and delete the ConfigMap only after the last server
runs the older release, because a running new apiserver adds the CA back. A joined server that will
not restart on the older release is recovered with `sudo k3sm server --cluster-reset` on the server
that keeps the cluster, then the others join again as new members; see [HA](ha.md). No join token,
node certificate or kubeconfig is affected in either direction.

### Mesh Keys After Rolling Back Past the Key Directory Move

The release that made `/var/lib/k3sm` root-owned also moved each node's mesh keys and pod address
record from `/var/lib/k3sm/run/keys` to `/var/lib/k3sm/keys`. `sudo k3sm install` makes that move
once and removes the old copy, and the move is one-way: an older binary looks only in the old
directory, finds nothing, and gives the node a new mesh identity that no peer knows. Before you
downgrade, copy the files back by hand:

```sh
sudo mkdir -p -m 0700 /var/lib/k3sm/run/keys
sudo cp -p /var/lib/k3sm/keys/server.key /var/lib/k3sm/keys/node.key /var/lib/k3sm/keys/node-pod-cidr /var/lib/k3sm/run/keys/
```

A node has only the key for its own role, so `cp` reports the missing one; that is expected. The
older binary's installer also rebuilds its key copy from the node's own work-dir copy, so this step
is a second safeguard rather than the only one.

### Durable State After Rolling Back Past the LoadBalancer Bind Change

The release that moved LoadBalancer/Ingress listeners to the wildcard also changed **what k3sm writes
into the cluster**, and the older binary has no code to clean either of those up. Reverting the binary
does **not** revert them; you have to.

1. **Stale `EXTERNAL-IP` entries.** The new server advertises the node's derived InternalIP (e.g.
   `100.64.0.1`). The old server only ever retracted the address it was configured with, the loopback
   default, so it will **never** remove a derived entry. A rolled-back cluster keeps advertising an
   address its listeners are no longer on. Retract them by hand:

   ```sh
   kubectl get svc -A -o jsonpath='{range .items[?(@.spec.type=="LoadBalancer")]}{.metadata.namespace}{" "}{.metadata.name}{"\n"}{end}'
   kubectl patch svc <name> -n <ns> --subresource=status --type=merge -p '{"status":{"loadBalancer":{}}}'
   ```

   Do the same for any `Ingress` of the `k3sm` class (`kubectl patch ingress … --subresource=status`).

2. **The reserved-port Deny policy.** The new server provisions the
   `k3sm-reject-loadbalancer-reserved-port` ValidatingAdmissionPolicy, which lives in the datastore and
   **survives the downgrade**. The old binary neither knows about it nor deletes it, so a
   `type: LoadBalancer` Service on a NodePort-range port or on `10250` stays rejected at
   `kubectl apply`. If you want the old (unguarded) behaviour back, delete both objects:

   ```sh
   kubectl delete validatingadmissionpolicybinding k3sm-reject-loadbalancer-reserved-port-binding
   kubectl delete validatingadmissionpolicy        k3sm-reject-loadbalancer-reserved-port
   ```

   Leaving them in place is also a valid choice, because the policy reflects a real collision on the
   old binary too.

3. **The denied-local-port Deny policy.** The same release provisions
   `k3sm-reject-service-denied-local-port`, which also lives in the datastore and **survives the
   downgrade**, so a Service published on the datastore port stays rejected at `kubectl apply`. Delete
   both objects if you want the old behaviour back:

   ```sh
   kubectl delete validatingadmissionpolicybinding k3sm-reject-service-denied-local-port-binding
   kubectl delete validatingadmissionpolicy        k3sm-reject-service-denied-local-port
   ```

   Check what you are getting back first. If the binary you rolled back to still denies that port in
   every pod sandbox, deleting the policy only hides the problem: the Service is created, its endpoints
   go Ready, and no pod can reach it.

An upgrade leaves a stopped node stopped. To start it from a script, see
[starting a stopped node from a script](stop-start.md#starting-a-stopped-node-from-a-script).

## Next

- [Stopping and starting](stop-start.md) explains why an upgrade leaves a stopped node stopped, and `--start`.
- [Backup & restore](backup-restore.md) covers backing up before an upgrade, and the automatic
  pre-migration copy.
- [Versions](versions.md) describes the version you are moving to.
- [Troubleshooting](troubleshooting.md) is where to go if the daemon does not restart.
