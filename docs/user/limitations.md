# Limitations

k3sm runs Kubernetes Pods as **native Darwin processes** on Apple Silicon. That design buys a
zero-Linux, zero-VM developer experience, but it also means several standard Kubernetes behaviors
**diverge by design** or are **not yet wired**. This page is the full inventory.

## Conformance Profile

The public statement of what k3sm cannot conform to and why is the
[**Conformance profile**](../conformance-profile.md), the self-assessment that maps targeted feature
classes to a k3sm-authored test **or** a documented ceiling. It wins wherever this page disagrees with
it. The summaries below restate the user-visible consequences so this page stands on its own; they
are **not** more optimistic than the profile.

## Headline Divergences

- Pods are native Darwin processes. There are **no Linux containers, cgroups, CNI, or network
  namespaces**, and no device-plugins or hugepages. Anything that assumes those substrates does not
  apply.
- The resource model is best-effort. There is **no CFS millicore CPU enforcement** on the native
  path, so CPU `limits` are not enforced. `HPA` on CPU is **served but advisory**: the
  usage-to-request ratio it scales on is not millicore-faithful, because no CPU quota holds a Pod to
  its request. Memory is sampled
  (`proc_pid_rusage`) and can drive OOMKill, but this is best-effort, not cgroup enforcement. Under
  node memory pressure k3sm evicts one Pod at a time, ranked as the kubelet ranks them (see
  [Memory Pressure and Eviction](#memory-pressure-and-eviction)).
  The **`vm` RuntimeClass differs**. A guest is a real Linux kernel, so each container gets a cgroup2
  leaf, and a `vm` Pod's CPU and memory figures come from it. A `vm` Pod's memory ceiling is still the
  guest's whole-VM size rather than a per-container limit. See [`vm` RuntimeClass](vm-runtimeclass.md).
- `kubectl top` reads the `metrics.k8s.io` API, which metrics-server serves. k3sm ships
  metrics-server as an add-on, built natively for darwin/arm64, and applies it on every server,
  single-node included. Its scrape verifies each node's kubelet certificate against the cluster CA,
  which issues that certificate on every node: a worker receives it when it joins, and a server signs
  its own at every start. A native Pod's figures are the CPU time and memory footprint its processes used, read with
  `proc_pid_rusage`. These are usage figures, and k3sm enforces no CPU quota against them.
  `kubectl top node` has a row for every Ready node, workers included. The figures are host-wide, so
  they include processes k3sm did not start and can exceed the node's allocatable. If a
  metrics-server you installed yourself already serves the API, k3sm leaves it alone.
- metrics-server runs as a native Pod, and only on server nodes: its Deployment requires the
  `node-role.kubernetes.io/control-plane=true` label, which each server sets on its own Node. This is
  a stated exception to the rule that untrusted workloads go in the `vm` RuntimeClass. Native Pods on
  one node share a trust domain, and metrics-server's ServiceAccount token can list and watch every
  Node and Pod in the cluster and read each node's resource metrics (`nodes/metrics`). The Seatbelt
  profile keeps other Pods from reading the token file, and pinning to server nodes keeps the token
  off workers. Run untrusted workloads on a server node in the `vm` RuntimeClass.
- metrics-server's data crosses two TLS connections. It scrapes each node's kubelet port at the
  Node's `InternalIP`, which is the mesh address on a joined node. It verifies the kubelet
  certificate against the cluster CA, and it authenticates with its token, which the node checks
  with a TokenReview and a `nodes/metrics` access review. The apiserver reaches metrics-server
  through its Service, and the APIService keeps upstream's `insecureSkipTLSVerify: true`, so the
  apiserver does not verify metrics-server's certificate on that connection. The apiserver does
  authenticate itself to metrics-server with its proxy client certificate.
- Workloads must be adapted. A raw upstream `[Conformance]` Pod, one that assumes a Linux image,
  bind mounts, or Linux-only fields, is rejected at admission or stranded. Images are the k3sm native
  image model (see [Images](images.md)), not arbitrary OCI Linux images.
- k3sm cannot pass the CNCF `[Conformance]` suite. That suite assumes Linux containers, cgroups,
  CNI, and netns; k3sm has none of them, and k3sm does not claim a
  Certified-Kubernetes badge. See [Conformance profile](../conformance-profile.md).

## Gaps Matrix

### No Per-Pod uid Isolation

All Pods on a node run as the **same unprivileged `_k3sm` OS user**, Seatbelt-confined. There is **no
per-pod uid isolation**, so same-node Pods share a single OS trust domain. Untrusted or multi-tenant
workloads must use the **`vm` RuntimeClass** (Virtualization.framework), which gives an isolation
boundary. See [`vm` RuntimeClass](vm-runtimeclass.md) for how to opt in. The same framing appears in
[Concepts](concepts.md).

On the **`k3sm dev --datapath` tier only**, it is worse than that. `--datapath` runs the server as
root, and a Pod that declares no `securityContext.runAsUser` keeps the daemon's identity, so those
Pods run as **uid 0**. They are still Seatbelt-confined, and no installed cluster behaves this way
(the LaunchDaemon runs as `_k3sm`). Do not run untrusted workloads on `--datapath`; it is a
disposable dev tier, and `k3sm dev up --datapath` says the same thing in its banner.

### `fsGroup` Does Not Reach Every File in a Native Pod

A native Pod with `securityContext.fsGroup` gets its data volume walked once, when the Pod is created: each
directory and file gets the group, the owner's permissions copied to the group, and directories get setgid.
The node daemon does this in a tree the Pod's own processes can rearrange, so it changes only what it can
open and identify, and leaves the rest with the group and mode it had:

- **Files with more than one hard link.** The other link could be a file outside the Pod, and the daemon
  cannot tell. Image layers ship hard links (several names for one program), so those files keep their
  group and mode.
- **Sockets and device nodes.** A socket cannot be opened, and opening a device can act on it.
- **Directories on another device** (a mount point inside the volume), and everything below them.
- **Files the daemon cannot read**, which only happens when the node runs unprivileged.
- **Entries another user owns.** Only entries owned by a user the Pod's containers run as, or by the node
  daemon, are changed. On a node whose daemon runs as root and whose Pod drops to another user, a
  root-owned entry gets only its mode changed, and only if it already carries the Pod's `fsGroup`. Every
  entry the daemon creates in the Pod's tree carries it, because the tree's top directory is given the
  group before anything is placed in it. A root-owned file renamed in from a share keeps its group and
  mode, unless it already carried that group.

Setuid and setgid files are changed, but they lose those bits first: the daemon clears setuid and setgid,
then gives the file the group and copies the owner's permissions to the group, as for any other file. A
setuid program in the volume therefore no longer runs as its owner, and if the owner could write it, so can
the group. Secret, ConfigMap and projected volumes inside the tree are walked the same way, so on a node
whose daemon runs as root their files become group-writable to every container in the Pod, not group
read-only as kubelet makes them.

A symlink gets the group on the link itself, and the walk does not follow it, so a PersistentVolumeClaim's
data, which is mounted through a link, does not get the group either.

What was left alone is written to the node daemon's log when the Pod is created, with a count for each
reason and a few example paths. It is not on the Pod as an Event. If a container that runs as a non-root
user with an `fsGroup` cannot read a file it expected to, check that log line first, and give the file its
group and mode in the image or in an init step.

The walk also has limits, since the tree is the Pod's to shape: 1024 directory levels and about eight
million entries. A volume past either fails the Pod's creation with an `fsGroup` set.

The `fsGroup` itself must be a group ID no account or group on the node uses, from 1000 up, unless the node
admits that ID. Group membership on macOS is a privilege for most of the groups below 1000 (`staff`,
`admin`, `everyone`, `_developer` and others), and a Pod is made a member of its `fsGroup`. A Pod with any
other `fsGroup` fails to be created. Today the admission policy only admits an `fsGroup` equal to the node's
own uid, which is below 1000, so on a default node no Pod with an `fsGroup` can be created at all. Pods
sharing one uid, which is every Pod on a default node, are one trust domain: the `fsGroup` walk cannot keep
one of them out of another's files.

### Keychain Reads Return Nothing, and Report Success

A Pod reaching the keychain gets an **empty result with a zero exit status**, not an error. The
`security` command talks to the keychain over the `com.apple.SecurityServer` mach service, which the
default-deny Seatbelt profile does not grant, and the framework treats the unreachable service as an
empty search rather than a failure. On a host whose System keychain holds certificates, asking
`security` to list every certificate in it prints them outside a Pod and prints nothing inside one;
both exit `0`. A workload that branches on "did I find a certificate" therefore takes the wrong
branch silently.

Anything built on the keychain inherits this. **Notarization** is out on two counts at once: the
`notarytool` binary lives inside the Xcode application bundle, which the profile does not read, and
its stored credentials live in the keychain. Signing with a Developer ID identity has the same
keychain dependency. Sign and notarize on the host. A `vm` Pod runs Linux, so it cannot run this
tooling either. Network is not the obstacle: every native Pod may open outbound connections on the
host network stack, and k3sm does not filter them (see "NetworkPolicy Is a Policy Hint, Not a
Security Boundary" below).

### POSIX Named Semaphores Are Per-Pod, and the Host Pool Is Shared

A native Pod can create and use POSIX named semaphores (`sem_open`), which is what Python
`multiprocessing` pools, `concurrent.futures.ProcessPoolExecutor` and `compileall -j 0` need. macOS
keeps these semaphores in **one namespace for the whole host**, where Linux gives each container its
own. So k3sm confines each Pod to a name prefix derived from its Pod UID: the Seatbelt profile refuses
every other name with `EPERM`, and a Pod cannot open, post, wait on or remove another Pod's semaphore.
The one exception is a prefix collision: the prefix is a 32-bit hash of the Pod's UID, which the
apiserver assigns, so two Pods whose prefixes collide (a 1 in 2^32 chance per pair) share semaphore
names. The runtime moves a workload's own names under that prefix, so programs need no change.

- The rename happens in the library k3sm injects into native processes. A process that does not load
  it keeps its own names and gets `EPERM`: a platform binary under `/usr/bin` or `/bin` outside the
  node's re-signed set (`/usr/bin/python3` is one), or a container that sets its own
  `DYLD_INSERT_LIBRARIES`. A Python the image or the Pod installs loads it.
- macOS caps a semaphore name at 30 bytes and the prefix takes 15, so a longer name is replaced by a
  hash of it. Two processes that open the same name still reach the same semaphore.
- A Pod can tell whether a semaphore name exists on the host (a foreign name that exists fails with
  `EPERM`, a missing one with `ENOENT`). It cannot use one.
- The semaphore limit (`kern.posix.sem.max`) is **shared by every Pod on the node**, with no per-Pod
  cap, so a Pod that leaks semaphores can exhaust it for its neighbours.
- Upgrading the node to a release with this grant changes every running Pod's profile, so the daemon
  recreates those Pods instead of re-attaching them, and they come back with the grant.
- POSIX shared memory (`shm_open`, Python `multiprocessing.shared_memory`) stays denied.
- Untrusted or multi-tenant work belongs on the **`vm` RuntimeClass**, where the Linux guest has its
  own IPC namespace (see [`vm` RuntimeClass](vm-runtimeclass.md)).

### System V IPC Is Not Available in a Native Pod

A native Pod cannot use System V shared memory, semaphores or message queues. `shmget`, `semget` and
`msgget` fail with `ENOSYS` ("function not implemented"), the error a kernel built without System V
IPC gives, so a program that can fall back does, and one that cannot fails at once with a clear
message. macOS keeps these objects in one table for the whole host, keyed by numbers any process can
guess, and the sandbox has no way to give each Pod its own part of it. Every Pod also runs as the same
OS user (see "No Per-Pod uid Isolation" above), so allowing System V IPC would let one Pod read and
write another Pod's shared memory.

- **Stock PostgreSQL does not run natively.** It creates a small System V shared-memory segment at
  every start, and on macOS it uses System V semaphores by default. It stops with `could not create
  shared memory segment: Function not implemented`. Run it on the `vm` RuntimeClass, or use a build
  that avoids System V IPC entirely: `PREFERRED_SEMAPHORES=NAMED_POSIX` replaces the semaphores, but
  the start-up segment needs a source change.
- The refusal comes from the library k3sm injects into native processes. A process that does not
  load it (a platform binary, a container that sets its own `DYLD_INSERT_LIBRARIES`, or a program
  that makes the system call directly instead of through the C library) can still create an object,
  but the sandbox refuses every use of it, its removal included. Until something removes it, it
  counts against the host's limit, which is small for shared memory (`kern.sysv.shmmni`, 32
  segments), so a Pod that creates objects in a loop can exhaust it for every process on the Mac.
- An installed node removes such shared-memory segments and semaphore sets itself. About every
  minute it deletes one that the k3sm service account both owns and created, that was never used,
  that no process is waiting on, that has stood unchanged for two minutes and, for a segment, whose
  creator is not a live process outside a Pod. Any other process running as the service account
  loses an object it leaves in that state. An object created without read permission for its owner
  (mode `0000` or `0200`) cannot be inspected, so the node leaves it alone; remove it with `ipcrm`.
- The node never removes a message queue, because nothing records who made one or who is waiting on
  it. It logs each unused queue the service account owns once, and you remove it with `ipcrm -q
  <id>` after checking that nothing uses it.
- A node whose daemon runs as root or as a person (`k3sm dev`) removes nothing, because there the
  Pods' objects cannot be told apart from yours. On such a node a leaked object stays until you
  remove it with `ipcrm`.
- POSIX shared memory (`shm_open`) stays denied, as above. POSIX named semaphores and anonymous
  shared `mmap` work.

### A Native Pod Signals Its Own Process Group

A process in a native Pod can signal its own children and every process in its own process group, so
a shell can kill a job, a Python `multiprocessing` pool can stop its workers, and an in-Pod supervisor
can stop what it started. Each Pod is its own session and process group, so it cannot signal another
Pod, the node daemons or a host process, not even with signal 0. Linux lets the processes of one
container signal each other freely; the native path is narrower:

- A process can still signal a direct child that moved to a new session or group (`setsid`,
  `setpgid`), but not a grandchild that did, including one whose parent exited and left it to
  `launchd`. Such a process gets `EPERM`.
- A process whose parent exited, so that `launchd` adopted it, can still be signalled as long as it
  stayed in the Pod's process group.
- Pod teardown signals the Pod's process group from outside the sandbox, so this limit does not
  affect it: teardown still reaches the group.
- Pod teardown also reaches a process that left the group or session (`setsid`) and was adopted by
  `launchd`. The node daemon recognises a Pod's processes by the sandbox policy they inherited, and
  stops them on delete and on recreate. At its own start, the daemon also stops such leftovers of
  every Pod it knew before and did not re-attach, whether or not the Pod still exists, so a process
  you meant to outlive its Pod will not.
- One case may not be reached, and has not been measured: a process that put a further sandbox on
  itself that denies the Pod's own directory (a nested `sandbox-exec`, as some command-line agents
  use) may not be recognised, and a `setsid` descendant of it could then outlive the Pod. Stop
  such processes from inside the Pod before it exits.

This filters only who a Pod can signal. Pods on one node still share one trust domain: they run as
the same user with no PID namespace, and the other surfaces that user can reach are not filtered this
way (see "No Per-Pod uid Isolation" above). Untrusted work belongs on the **`vm` RuntimeClass** (see
[`vm` RuntimeClass](vm-runtimeclass.md)).

### A Native Pod Can Open Its Own Terminals, and Only Those

A process in a native Pod can allocate pseudo-terminals with `posix_openpt`, `openpty` or Python's
`pty` module, make one its controlling terminal, and run a full-screen program (an editor, a pager, a
coding agent's terminal UI) on it. The Seatbelt profile allows `/dev/ptmx`, and allows a slave
`/dev/ttysNNN` only to the Pod that allocated it: macOS tags each new terminal for the sandbox that
created it, and the tag does not outlive the terminal. Pods run as the same user, so the file
permissions would let one Pod open another's terminal; the profile is what refuses it. A Pod gets
`EPERM` opening another Pod's terminal, a terminal of the Mac's own (Terminal windows, SSH sessions,
`/dev/console`), the legacy BSD terminals `/dev/ttys0` to `/dev/ttysf`, or a terminal number it used
to hold once the Mac has reused it.

- `/dev/tty` opens the caller's own controlling terminal, as on Linux, so pagers and password
  prompts that read the terminal directly work, in a Pod's own terminal and in `kubectl exec -it`.
  Every container and every `kubectl exec` session starts in a new session with no terminal, even
  when the node daemon was started from a Terminal window, so a process with no terminal of its own
  gets `ENXIO`.
- The `TIOCSTI` and `TIOCCONS` requests (pushing input into a terminal, taking over console output)
  are refused, also for a Pod that runs as root.
- Nothing else under `/dev` is opened up. The profile does not let a Pod list `/dev`, so
  `ttyname(3)`, the `tty` command and Python's `os.ttyname` fail with `ERANGE`; `ptsname(3)` names a
  terminal the Pod allocated.
- The host's terminal pool (`kern.tty.ptmx_max`, 511 by default) is **shared by every Pod and the
  Mac's own sessions**, with no per-Pod cap, so a Pod that leaks terminals can leave none for its
  neighbours or for a new Terminal window.
- Programs that are setuid (`top`, `ps`) do not run in a native Pod at all, on a terminal or not.
- `kubectl exec -t` is unchanged: the node daemon still allocates that terminal outside the sandbox
  and hands it in.
- Upgrading the node to a release with this grant changes every running Pod's profile, so the daemon
  recreates those Pods instead of re-attaching them, and they come back with the grant.

### SwiftPM and `xcodebuild` Builds in a Pod

A Pod compiles. `clang` and `swiftc` build C, Objective-C and Swift against an installed SDK into the
Pod's own data volume, and the binary they produce runs. Ad-hoc signing works as well:
`codesign -f -s -` succeeds on a file named by a relative or an absolute path.

`swift build` and `swift test` complete in a Pod with the default build system (Swift Build), on
a node running a release that gives each Pod its own replacement directory (below):

```sh
export PATH="$DEVELOPER_DIR/usr/bin:$PATH"     # Command Line Tools
# or, under the k3sm.io/xcode-toolchain annotation:
export PATH="$DEVELOPER_DIR/Toolchains/XcodeDefault.xctoolchain/usr/bin:$PATH"
swift build --disable-sandbox
swift test --disable-sandbox
```

- `--disable-sandbox` is required. SwiftPM runs its compiler and its manifest under a Seatbelt
  profile of its own, and macOS refuses a nested sandbox inside the Pod's.
- The toolchain's own `bin` must come before `/usr/bin` on `PATH`, or `swift-build` and
  `swift-test` must be named by absolute path. `/usr/bin/swift` is Apple's `xcrun` shim, a platform
  binary, and starting the build through it loses what keeps Swift Build's link step in the Pod's
  own temp directory (below). Through the shim the link stops with `couldNotFindTmpDir`.

Why it works. Foundation, `swift-driver` and clang find their temp and cache directories through
`confstr(_CS_DARWIN_USER_TEMP_DIR)` and `confstr(_CS_DARWIN_USER_CACHE_DIR)`, which **ignore
`TMPDIR`** and name the `_k3sm` user's directories under `/var/folders`. Every Pod on the node runs as
that user, so those directories are shared, and the profile does not grant them. Instead k3sm gives
each Pod its own pair. It sets `DIRHELPER_USER_DIR_SUFFIX` in every container and `kubectl exec`
session, which makes `confstr` name `<temp dir>/k3sm.<pod uid>` and `<cache dir>/k3sm.<pod uid>`, and
makes those two paths links into the Pod's data volume (`tmp/darwin-user-temp` and
`tmp/darwin-user-cache`). The profile lets the Pod resolve its own two links and nothing else in the
shared directories, so everything written through them lands in the Pod's data volume and is
removed with the Pod. Swift Build runs its link step with almost no environment, so the path-rebase
shim carries the variable into child processes that dropped it. The variable is set by k3sm; a
value in the Pod spec is replaced.

The temp directories are not the only shared place. On a node, `/var/lib/k3sm` is its own APFS
volume, and for a file on a volume other than the temp directory's, Foundation stages an atomic
write (`Data.write(options: .atomic)`, `FileManager.url(for: .itemReplacementDirectory)`, and so
SwiftPM's own manifest and build-description writes) in
`<volume root>/.TemporaryItems/folders.<uid>`. That directory is one per user, so every Pod on the
node would share it. Earlier releases did not grant it, and `swift build` in a Pod on a node stopped
with `You don't have permission to save the file` (Cocoa error 513) although this page said it
worked. The profile now denies that directory outright, and the path-rebase shim, which k3sm loads
in every container once it has read the volume's mount point at start, points the path at the Pod's
own data volume, where it does not exist. Foundation then stages the write beside the file, in the
Pod's data volume, and the rename stays on one volume.

`xcodebuild` builds a project, a workspace or a package in a Pod that carries the
`k3sm.io/xcode-toolchain` annotation, on a node whose Xcode is `/Applications/Xcode.app`.
[Building with Xcode in k3sm Pods](xcode.md) is the how-to: a working Pod and Job, caching,
and a troubleshooting table. The annotation sets the Pod up for Xcode by itself:

```sh
xcodebuild -project App.xcodeproj -scheme App -configuration Debug CODE_SIGNING_ALLOWED=NO build
```

- k3sm gives the Pod a home in its data volume and points `HOME` and `CFFIXED_USER_HOME` at it,
  so the default DerivedData, `~/Library/Developer/Xcode/DerivedData`, is writable. Xcode ignores
  `$HOME`; `CFFIXED_USER_HOME` is the variable it honours. A `-derivedDataPath` of your own goes
  under `$K3SM_ROOTFS`, never under a volume's mount path such as `/work`, which k3sm rewrites
  and where the build database fails with `unable to attach DB`.
- When the container sets no `PATH`, k3sm sets one with `$DEVELOPER_DIR/usr/bin` first. If you
  set your own, put `$DEVELOPER_DIR/usr/bin` before `/usr/bin`, or name
  `$DEVELOPER_DIR/usr/bin/xcodebuild`. `/usr/bin/xcodebuild` is the system's developer-tool
  trampoline, a platform binary, and through it `xcodebuild` starts without k3sm's copy.
- SwiftPM works inside `xcodebuild` with no flags of yours. Manifests, package plug-ins and Swift
  macros each start a nested sandbox, which macOS refuses inside the Pod's, so k3sm's copy of
  `xcodebuild` is started with `-IDEPackageSupportDisableManifestSandbox=YES`,
  `-IDEPackageSupportDisablePluginExecutionSandbox=YES` and `SWIFTC_DISABLE_SANDBOX=YES`. A
  dependency's manifest, plug-ins and macros then run with the Pod's own reach, the same as
  `swift build --disable-sandbox`, still inside the Pod's sandbox. Passing any of them as `NO`
  yourself wins.
- Sign ad hoc (`CODE_SIGN_IDENTITY=-`, or `CODE_SIGN_STYLE = Manual` with an identity of `-` in the
  project). A Developer ID or Apple Development identity needs the keychain (below).
- Simulators, devices, `xcodebuild test` against a destination other than `platform=macOS`, and
  anything that talks to a running Xcode are not available: the Pod reaches none of the services they
  use.
- `xcodebuild`, `xcrun`, `actool`, `ibtool` and `ibtoold` run as k3sm's re-signed copies. Apple
  signs `xcodebuild` with private entitlements, ships `xcrun` as a platform binary, and signs the
  asset and Interface Builder compilers with library validation, and macOS ignores
  `DIRHELPER_USER_DIR_SUFFIX` and the path-rebase shim for all of them. `sudo k3sm install` copies each into the node's shadow
  directory, re-signs it ad hoc without the entitlements, and k3sm runs the copy wherever a Pod
  execs `/usr/bin/xcrun` or Xcode's own tool. A shell or tool that execs Xcode's `xcodebuild`,
  `actool`, `ibtool` or `ibtoold` on a node with no usable copy fails at once with a message
  naming `sudo k3sm install`. The copies use the
  Pod's own temp and cache directories, so `xcrun` caches its lookups instead of starting
  `xcodebuild` for each one. A copy has no entitlements and no hardened runtime, so it honours
  `DYLD_*` variables from the Pod's environment; that runs code inside the Pod's own sandbox and
  gains it nothing. `sudo k3sm install` makes the `xcodebuild` copy only when Xcode and every
  directory above it are owned by root and writable by no one but root and the admin group (which
  can already install software), and only from a binary Apple signed. After an Xcode update, run
  `sudo k3sm install` again: `k3sm status` reports the copy as drifted until you do, and a copy
  older than the Xcode it loads its frameworks from may fail to start.
- The read grant for Xcode now includes `Contents/PlugIns`, the IDE plug-ins a build loads, without
  their helper apps, app extensions and XPC services. The profile grants no Mach service and no
  launchd job. The builds k3sm measured (a macOS app target and Swift packages) finish without
  either. Asset catalogs and app icons compile through the `actool` and `ibtoold` copies. A build
  step that needs a system service fails in the Pod and is worth reporting.

- SwiftPM resolves a package's dependencies in the Pod with Xcode's own `git`: the grant reads its
  configuration and helpers. A dependency over `https` that needs credentials fails, since the Pod
  reaches no keychain.

What this does not cover:

- **File-system event streams.** A Pod reaches no `fseventsd`, so `FSEvents` watchers never fire.
- **The developer tools in `/usr/bin`** (`/usr/bin/git`, `/usr/bin/clang` and the rest) are
  Apple's trampolines, platform binaries that keep the shared temp directory. They work, but print
  `couldn't create cache file` on every run. Call the tool from `$DEVELOPER_DIR/usr/bin` (first on
  `PATH`) instead.
- **A node whose Xcode lives elsewhere** (`Xcode-beta.app`, a versioned name). It gets no
  `xcodebuild` copy, and `xcodebuild` in its Pods still fails as before. `swift build` is unaffected.
- **Platform and hardened-runtime binaries** outside the shadow set ignore the variable, so they
  keep the shared directory and fail with `Operation not permitted` when they write there, as before. They do not load the
  path-rebase shim either, so an atomic Foundation write they make into the Pod's data volume fails
  the same way. So does a container that sets its own `DYLD_INSERT_LIBRARIES`, which k3sm then
  leaves without the shim.
- **A volume on another disk.** A persistent volume or host path on a volume other than the node's
  `/var/lib/k3sm` stages its atomic writes in that volume's own `.TemporaryItems`, which k3sm neither
  redirects nor grants, so those writes fail with `Operation not permitted`.
- **A container that runs as another uid** (`runAsUser`) gets that user's directories, where k3sm
  makes no links.
- **A link the OS removes while a process runs.** macOS empties the temp directory at boot. k3sm
  makes the links again before every container start and every `kubectl exec`, not while a process
  is running.
- **Isolation between Pods.** The directories are per Pod, but every Pod still runs as the same user
  (see "No Per-Pod uid Isolation" above).

A native container whose image and Pod spec set no `PATH` gets the default
`/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin`, so `swift build` finds `codesign`.
A `PATH` in the image or the container's `env` wins. To put the toolchain's `bin` first, set `PATH`
yourself, for example `/Library/Developer/CommandLineTools/usr/bin:/usr/bin:/bin:/usr/sbin:/sbin`.

One message on the way is not a failure, and it is worth recognising. On a node installed before
k3sm shipped its `xcrun` copy, or one without Xcode, `xcrun` resolves its lookup cache in the shared
`/var/folders` tree, which the profile does not grant. Invocations then print
`couldn't create cache file … Operation not permitted` on **stderr** and succeed on stdout, slowly,
because nothing is cached. The
clang module cache resolves the same way, and that one would have broken compilation, so k3sm gives
every Pod its own by pointing `CLANG_MODULE_CACHE_PATH` into the Pod's data volume, for every Pod,
with no annotation required.

Signing with a Developer ID identity is a different limit, and it stands. That needs the keychain,
which a Pod cannot read (above). A `vm` Pod is no help for any of this, because it runs Linux and
builds Linux binaries, not Mac ones.

### `k3sm.io/xcode-toolchain` Grants One Node Class, and Says Nothing About the Others

A Pod that carries the `k3sm.io/xcode-toolchain` annotation asks its node for **read** access to the
node's Xcode toolchain, meaning the compilers, linker and SDKs inside the developer directory. The
Pod cannot name the directory; it can only ask for whichever one the node has. Read access is all it
is. The Pod still runs as the same `_k3sm` user with the same sandbox everywhere else.

What the annotation grants depends on what the node has selected, and only one of the three cases is
a grant:

- **A full Xcode developer directory** (`/Applications/Xcode.app/Contents/Developer`) is granted.
  This is the case the annotation exists for.
- **Command Line Tools only** (`/Library/Developer/CommandLineTools`) grants nothing, **and nothing
  needs to be granted**. That tree is already readable from inside a Pod under the default profile,
  so a Pod that wants `clang` or `swiftc` from the Command Line Tools does not need the annotation at
  all. The annotation is accepted and ignored.
- **No developer directory at all** grants nothing either. A Mac with no toolchain is still a normal
  k3sm node; a Pod asking for one is not rejected.

Two things follow that are easy to trip over. The node's developer directory is read **once, when the
node daemon starts**, so running `sudo xcode-select -s …` changes nothing for a running node until
the daemon restarts. And a Pod whose request is not granted **starts and reports healthy**, building
against whatever it can already reach. To see which case a node is in, run
`k3sm doctor` on it and read the `toolchain` row, whose fix is repeated under `Next:` when it warns;
a Pod that asked and got nothing also carries a
`XcodeToolchainUngranted` warning Event in `kubectl describe pod`.

Whichever case you are in, every `xcrun` invocation inside a Pod prints
`couldn't create cache file '/var/folders/…/xcrun_db-…'` on stderr first. It is the lookup-cache
message described above, it is not a failure, and the compile that follows it succeeds. It cannot be
silenced from inside the Pod. `xcrun`'s documented `xcrun_nocache=1` and `--no-cache` both *refresh*
the cache entry rather than skip it, so the write happens anyway, and so does the message.

A tool in `/usr/bin` (`python3`, `git`, `clang` and the other developer-tool shims) run with no
`DEVELOPER_DIR` set prints `xcode-select: error: unable to read data link at
'/var/db/xcode_select_link'` on stderr, with `Operation not permitted`. The sandbox denies that link
on purpose. The tool usually still runs, but `xcrun --find …` and other lookups routed through
`xcrun` fail with exit code 1. Two remedies work: call the Command Line Tools binary by path, for
example `/Library/Developer/CommandLineTools/usr/bin/python3`, which prints nothing extra, or set
`DEVELOPER_DIR=/Library/Developer/CommandLineTools` in the container's `env`, which makes the shims
and `xcrun` work. `DEVELOPER_DIR` only picks which toolchain runs. It changes nothing in the
sandbox profile: the data link and the `xcrun` cache stay denied.

### Volume Mounts Resolve for Native Workloads and Host Shells

k3sm pods run at host paths with **no chroot / mount namespace**, so a volume mounted at an
absolute container path (e.g. `/etc/nats`) is materialized under the pod data volume and made to
resolve there by a **`DYLD_INSERT_LIBRARIES` path-rebase shim** that rewrites the mounted prefixes.
The shim loads into ordinary **native workloads** (Go/C binaries such as your app, `nats`, or
`postgres`), so their absolute volume mounts work as expected.

macOS strips `DYLD_INSERT_LIBRARIES` from a **SIP platform binary**, so on an installed node the
runtime runs re-signed copies that `sudo k3sm install` makes under `/Library/k3sm/shadow` in place of
the host binaries. The set covers the shells (`/bin/sh`, `bash`, `zsh`, `dash`, `env`), `tar`,
the common file utilities: `cat`, `cp`, `mv`, `ls`, `mkdir`, `rm`, `chmod`, `ln`, `sed`, `grep`,
`awk`, `head`, `tail`, `find`, `xargs`, `sort`, `gzip` and the rest of the usual set, and the launcher
tools: `time`, `timeout`, `nice`, `nohup`, `script`, `stdbuf` and `caffeinate`. A build or command
started under one of these launchers keeps the pod's view of its paths; `timeout` exists only on
macOS 27 and later, and `arch` is not covered. `caffeinate` runs its command in a pod but does not
keep the Mac awake, because a pod cannot hold a power assertion. The re-signed copies
keep the path-rebase and DNS shims, so a script's `cat /mnt/x` sees the mounted file, `kubectl cp`
into or out of a mounted path works, and so does any binary from your image that the script execs.

The shim rebases opens (including C stdio `fopen`), file status, directory listings, `cd` and exec,
and the directory and metadata calls: `mkdir`, `rmdir`, `rm` of a file, `mv`, `chmod`, `ln` and
`ln -s`, `readlink`, `touch`, and `cp` including the APFS clone path. Recursive walks work too,
because the walker's own opens are rebased: `rm -r`, `ls` and `ls -R` of a mounted directory,
`chmod -R`, `find` and `cp -R`. These work on an absolute mount path from the shadow set.

What still does not work, with the workaround:

- `chown -R` and `chgrp -R` on a mounted tree. Each entry is changed through a call the shim does not
  rebase, so use relative paths from inside the mount.
- A platform utility outside the shadow set, such as `du`. It loses the shim when it starts, so give
  it a relative path from inside the mount.
- `mkdir -p` of a path whose parent directories above the mount point do not exist on the host. The
  mount point itself always exists, so create directories under it.
- `readlink -f` and `realpath`.
- A symlink whose target is an absolute mount path. The kernel follows it on the host, so use
  relative targets inside a mount.
- A path that climbs above its mount with `..`. It is treated as a host path.

The shadow set is a compatibility aid and adds no isolation. Pods on one node stay one trust domain;
untrusted tenants belong on the `vm` RuntimeClass.

A **platform binary outside the set** that a Pod's process spawns is a ceiling, for example
`/usr/bin/diff`, `/usr/bin/zip` or `/usr/bin/openssl` run from a shell script. macOS strips the shim
from it, so absolute volume-mount paths resolve to the unmounted host path in such a child (and in
anything it runs in turn), and it also loses per-namespace DNS precedence and the bind/connect
discipline. Workarounds, in order of preference:

- Use a binary from the set, or a shell built-in, which runs inside the shell and keeps the shim:
  `read`, `echo`, `$(<file)` in bash, and redirections such as `while read l; do ...; done < /mnt/x`.
- Use a relative path. When the container sets no `workingDir` (and its image sets none), its
  working directory is the Pod data volume, where a volume mounted at `/P` is materialized at `./P`,
  so `cat ./mnt/sec/key` resolves without the shim.
- Ship the binary in the image. A binary from the image is not a platform binary and keeps the shim.

When the Pod mounts volumes, the runtime notices such a child exec and the Pod gets one
`ShimInactive` Warning Event naming the child binary. The Event is advisory, because the report
comes from inside the Pod. This covers SIP-protected system binaries. A
hardened-runtime third-party child is not detected, and neither is anything a platform binary
itself spawns.

The remaining ceiling is any other restricted or hardened main process, such as the system
`python3`, `perl` or `swift`. dyld still strips the shim from those, so their absolute mount paths
resolve to the unmounted host path, and the Pod gets a `ShimInactive` Warning Event saying so. We
still prefer an entrypoint that runs your compiled binary directly when a Pod reads mounted files,
but a shell-driven image now works too.

Absolute volume-mount paths resolve **only on the root tier**. The path-rebase shim is
**euid-gated**. It must be staged under `/Library` to sit inside the pod Seatbelt read baseline, and
only euid 0 can write there, so an unprivileged (rootless) `k3sm server` never stages it, and a
rootless pod expecting an absolute mount path sees the unmounted host path instead. This is why a
ladder that depends on absolute volume mounts (e.g. the MLX acceptance gate's cache PVC) is a
root-tier run. Rootless stops at mount resolution.

### Absolute Paths Into the Image Resolve on the Host

A native Pod has no chroot, so an absolute path that names a file in the **image** (not a volume
mount) is a host path: `PYTHONPATH=/app`, `/python/lib/...` or `--config /etc/app.toml` reads the
Mac's `/app`, not the image's. So does the image's `WORKDIR`: an image with `WORKDIR /app` runs in the
Mac's `/app`. Only the container's volume-mount prefixes are rebased (above). The image's own
entrypoint is the exception: k3sm resolves `ENTRYPOINT` and `command[0]` inside the image.

Every container of a native Pod that runs a pulled image gets the image root in
**`K3SM_IMAGE_ROOT`**: the host directory k3sm materializes the Pod's images in. It is the Pod's data
volume, shared by every container of the Pod, and the working directory when neither the container
nor the image sets one. Build absolute image paths from it, for example `"$K3SM_IMAGE_ROOT/app"` in a
launcher script or `os.environ["K3SM_IMAGE_ROOT"]` in code, or use paths relative to the executable
(a Python `.pth` file next to `site-packages`, `@loader_path` install names). The runtime sets the
value, and a value in the Pod spec is replaced. A host-binary container gets none: `image: native`,
or an image that is a host path and sets no `command` or `args`.

Kubernetes `$(VAR)` references cannot name it. `$(VAR)` in `command` and `args` is expanded before
the runtime adds the variable, so `$(K3SM_IMAGE_ROOT)/app/run` stays as written, and `env` values are
not expanded at all. Read the variable at run time instead, through a shell or the program itself.
`K3SM_IMAGE_ROOT` is a location, not isolation. Seatbelt confines the Pod at host paths, and the
`vm` RuntimeClass is the place for real filesystem isolation.

### Unsupported Volume Kinds Are Refused When Mounted

`hostPath` is **not modeled on the `vm` path**, and on the native path only for a host share the
node admin listed (see [Host Shares](storage.md#host-shares-for-native-pods)). Neither are `nfs`, `csi`, generic
`ephemeral` volumes, `gitRepo` or the other in-tree network and cloud-disk kinds. A native Pod is a
Darwin process with no mount namespace, so k3sm has nothing to bind such a volume into. Admission
does not stop these Pods: k3sm ships PodSecurity `enforce = privileged`, so a `hostPath` Pod is
*admitted* with only a PSA **warning**. What happens next depends only on whether a container mounts
the volume.

- If a container mounts it, the Pod is **refused at creation**. A Warning Event with reason
  `FailedVolumeSource` names the volume and its kind, and the Pod never starts.
- If nothing mounts it, the volume is ignored and the Pod runs as if it were not declared. No Event
  reports it, because nothing in the Pod can reach the volume.

Use a PVC instead of a `hostPath`, or, for a native Pod that has to work on a host directory in
place, ask the node admin for a host share. A native Pod that mounts a `hostPath` the node does not
share is refused at creation with a Warning Event whose reason is `FailedHostShare`.

An `image` volume is supported, and its reference must name the cluster registry
(`registry-k3sm:6450/<repository>`). A mounted `image` volume that names any other registry is
refused at creation with a Warning Event whose reason is `ArtifactPullRefused`, so a Pod cannot make
the node fetch from a host of its choosing.

When the node cannot fetch a mounted `image` volume, the Pod is kept `Pending` instead of failed, and
the reason it reports says what happens next:

- A transfer or registry failure reads `ErrImagePull`, then `ImagePullBackOff`, and is retried on the
  image pull back-off (10s, doubling to a 300s ceiling), with a `Failed` Warning Event per attempt.
- A store that would drop below its free-space floor reads `ArtifactPullBackOff` and is retried on the
  same back-off, with a `Failed` Warning Event per attempt. Free space on the node and the next attempt
  creates the Pod.
- An `imagePullSecret` that cannot be resolved reads `ErrImagePull` and records one `Failed` Warning
  Event. It is not retried on a back-off: the node re-checks it quietly, so fixing the Secret starts
  the Pod within about 20s.
- A reference the runtime refuses because it names another registry reads `ArtifactPullRefused`,
  records one Warning Event with that reason, and is never retried. Fix the reference and recreate the
  Pod.

### `emptyDir` with `medium: Memory` Is Refused, Not Silently Disk-Backed

On the default (native) runtime, a Pod that declares an `emptyDir` with a non-empty `medium` is
**refused at creation**, with a Warning Event whose reason is `FailedEmptyDirMedium` and whose
message names the volume and the medium. Native Pods are ordinary Darwin processes with no mount
namespace and no `tmpfs`, so a `medium: Memory` volume could only ever be an ordinary directory on
disk, and a workload has no way to tell that it got one.

- `medium: Memory`, `medium: HugePages`, and `medium: HugePages-<size>` are all refused. The empty
  (default) medium is the only one this path serves.
- Two ways out: remove the `medium` field and take an ordinary disk-backed directory, or schedule
  the Pod with `runtimeClassName: vm`, whose Linux guest honors `medium: Memory` as a real `tmpfs`
  (see [the `vm` RuntimeClass](vm-runtimeclass.md)).
- `sizeLimit` is **not enforced** on any native `emptyDir`. The directory is disk-backed with no
  quota, so nothing stops a Pod from writing past what it asked for.
- The `hostprocess` opt-out runtime has no volume handling at all, so neither `emptyDir` nor this
  refusal applies there.

### ConfigMap, Secret and Token Volumes Refresh About Once a Minute

On the default (native) runtime, a running Pod's `configMap`, `secret`, `downwardAPI` and `projected`
volumes are re-read from the API server about once a minute, the kubelet's own cadence. Edit a
ConfigMap and a Pod that mounts it sees the new value within roughly a minute, without a restart.

- **Atomic swap.** Each refresh writes a complete new copy of the volume beside the old one and
  switches the volume's `..data` symlink to it in one rename, the kubelet's layout. A reader sees the
  whole old set or the whole new set, never a mix, and a file already open keeps its old contents.
- **`subPath` mounts are never refreshed.** A key mounted with `subPath` keeps the value it had when
  the Pod started. This matches Kubernetes.
- **Environment variables are never updated.** `env` and `envFrom` values are fixed when the
  container starts, as in Kubernetes. Restart the Pod to pick up a changed value.
- **Immutable ConfigMaps and Secrets are not re-read.** A volume whose every source is marked
  `immutable: true` is skipped after its first read, because its data cannot change. Deleting and
  recreating the object under the same name does not reach a running Pod; recreate the Pod.
- **ServiceAccount tokens are re-minted at 80% of their lifetime.** A projected token is replaced
  once less than a fifth of its `expirationSeconds` remains. After a node daemon restart every token
  is re-minted on the first refresh.
- **`vm` Pods are not refreshed.** Their volumes are staged into the guest once, at start. Recreate
  a `vm` Pod to pick up a changed ConfigMap, Secret, or `kube-root-ca.crt`.
- **A failed refresh keeps the old contents.** If a source cannot be read (a ConfigMap deleted
  underneath a running Pod, a permission error), the volume keeps its last good copy and the Pod
  gets a `ProjectedVolumeRefreshFailed` Warning Event naming the volume. If the new contents went
  live but the cleanup after the swap failed, the Pod reads the new data and gets a
  `ProjectedVolumeRefreshWarning` Warning Event naming the volume and the kind of failure instead.
  The error itself is in the node's k3sm log.
  Each Event is recorded once per volume per kind of failure, and again if the volume recovers and
  then fails.
- **`clusterTrustBundle` and `podCertificate` sources are refused.** On every runtime, a Pod whose
  `projected` volume uses either source is not started and gets a `FailedProjectedSource` Warning
  Event naming the volume.

### NetworkPolicy Is a Policy Hint, Not a Security Boundary

NetworkPolicy is enforced **only on ingress that passes through the userspace proxy**: Service-VIP
traffic, with per-pod source fidelity for same-node clients, and a direct dial of a `vm` Pod's pod
IP, which the node relays (see
[`vm` Pods: Services and Direct Pod IPs](#vm-pods-services-and-direct-pod-ips)). A direct
connection to a native Pod's pod IP, including **all headless-Service and StatefulSet traffic** to
native Pods, bypasses it completely. **Egress rules and `ipBlock` are never enforced**, and
policies against `kube-dns` or the `kubernetes` VIP are unenforceable because those VIPs bypass the
proxy. It is a policy hint, NOT a security boundary. Isolate untrusted workloads with the
[`vm` RuntimeClass](vm-runtimeclass.md).

In a multi-node cluster:

- Every node, server and worker, enforces policies for its own Pods, under its
  [datapath identity](multi-node.md#the-datapath-identity).
- A `from` rule with a `podSelector` or `namespaceSelector` cannot match a Pod on another node.
  Traffic arriving from a peer node's mesh address is always allowed.

The `k3sm.io/internet-egress` annotation is the same kind of control. It records that a Pod needs to
reach networks beyond the cluster, and admission surfaces a hand-set one, but leaving it off does not
stop a native Pod from reaching the internet. k3sm does not manage the host's packet filter, and the
sandbox cannot restrict network access by destination address, so nothing filters a connection a
Pod opens on the shared host network stack. Treat egress restriction on the default runtime as
cooperative, and run workloads you do not trust on the [`vm` RuntimeClass](vm-runtimeclass.md).

### Which Addresses Your Services Answer On

Today at `main`, per port class:

- **NodePort** binds the **wildcard** `*:30000-32767` in-process while LAN access is on. Every
  interface on the Mac answers, including `127.0.0.1` and your LAN address; it is what NodePort means
  upstream. With LAN access off (the default for a new install) it binds `127.0.0.1` and the node's
  own address only. See [LAN access](install.md#lan-access).
- **LoadBalancer / Ingress** binds the **wildcard** `*:<port>` while LAN access is on, matching k3s
  and the desktop container tools, which publish LoadBalancer ports on all interfaces. With LAN
  access off it binds the node's own address and `127.0.0.1` (the ingress host binds `127.0.0.1`
  only from port 1024 up), and a LoadBalancer port below 1024 is served only when it is in the
  node's `--lb-privileged-ports` list (`80,443` by default). A LoadBalancer port below 1024 binds
  through the root network helper in both states, so with LAN access on an unlisted one is served on
  every interface of every node too; the list decides only the node-address binds. A LoadBalancer
  port is not served on any node while the ingress host declares the port, so the default list
  serves `80` and `443` only where the ingress host is disabled or moved.

  **The bind address and the advertised address are different.** Read them separately.
  With LAN access on, the **port** is reachable on every interface the Mac has, including its LAN
  address, so treat a LoadBalancer Service as publishing to the local network rather than to the
  host alone. The
  **advertised `EXTERNAL-IP`** is the node's InternalIP, an RFC-6598 (`100.64.0.0/10`) alias on
  `lo0`. It is reachable from this Mac, from local pods, and from mesh peers over WireGuard, but
  **not routable from your LAN**. A LAN client has no route to `100.64/10`, so `curl <EXTERNAL-IP>`
  from your laptop **hangs until timeout** rather than failing fast. Dial the Mac's own LAN address
  and the Service port instead. This differs from both analogs. k3s advertises the node's LAN
  address, and the desktop container tools advertise the literal hostname `localhost`. If you need a
  LAN-usable value in `status.loadBalancer.ingress`, that is not what k3sm publishes today.

  If the derived InternalIP cannot be worked out, k3sm advertises **nothing**, because an unreachable
  `EXTERNAL-IP` is worse than none. The Service stays `<pending>` while the listeners still serve.
  See [Troubleshooting](troubleshooting.md#loadbalancer-stuck-pending).

- Same-node Pods get separate per-IP port spaces for ordinary ports. Each Pod is assigned its own
  `100.64.0.0/10` loopback address, and on the default runtime a Pod's wildcard `bind()` on an
  unprivileged port (**1024 and above, both TCP and UDP**) is transparently rewritten onto that
  address. So two same-node Pods can both hold `:8080`, and a Pod binding `0.0.0.0:8080` no longer
  collides with a LoadBalancer or NodePort wildcard listener on the same port. This heals the
  previous `EADDRINUSE` collision, where a second `:8080` Pod would crash-loop. It is a **correctness
  convenience, not a security boundary**, because the rewrite only redirects a Pod's *own* wildcard
  bind. The scope is narrow, and the residuals are named:

  - Ports below 1024 still share one wildcard port space. On macOS a wildcard bind needs no
    privilege at any port, but a *specific-address* bind below 1024 returns `EACCES` for a non-root
    process, and Pods never run as root, so rewriting a low-port bind would turn a working workload
    into a permission error. A Pod binding `:80` keeps today's shared behaviour and can still collide.
  - A container that sets its own `DYLD_INSERT_LIBRARIES` opts out. Its value replaces the one that
    carries the rewrite shim, so that container binds wildcard.
  - A native host-binary Pod binds wildcard. A Pod that runs an absolute host path (rather than a
    pulled image) is executed in place and is never re-signed; a hardened-runtime binary then silently
    drops the injected shim, so the rewrite does not apply and the Pod binds the wildcard address. A
    same-node `EADDRINUSE` here will name whichever Pod bound second, not the offender.
  - Platform and statically linked binaries that the dynamic loader will not inject into also bind
    wildcard.
  - An explicit bind to another Pod's address still works. The rewrite touches only wildcard binds,
    and the trust domain is unchanged. Same-node Pods share one `_k3sm` OS trust domain, and the `vm`
    RuntimeClass is the intended boundary for untrusted workloads (see below).
  - A grandchild process that outlives Pod teardown can keep a socket on the address after it is
    freed. That behaviour is inherited rather than introduced here, and it is the same leak the old
    shared wildcard had.

  A Pod reaches its own listeners on `127.0.0.1`. Loopback is one address range shared by every Pod
  and the host, so it cannot be given to each Pod. Instead, the same shim moves a Pod's dial to
  `127.0.0.0/8` or `::1` onto the Pod's own address when, and only when, the Pod has a socket of the
  same kind (TCP or UDP) bound to that address and port. So an app, a sidecar or an exec probe that
  dials `localhost:<port>` reaches the Pod's own server, as it would in a Linux Pod. The rules:

  - When the Pod holds the port, its own listener wins, even if a host service also listens on
    `127.0.0.1` at the same port. "Holds" means that some socket is bound to the Pod's address and
    port, and the shim cannot tell whose it is. Same-node Pods share one OS user, so another Pod
    that binds this Pod's address receives the dials this moves (see "No Per-Pod uid Isolation"
    above). Untrusted neighbours belong on the `vm` RuntimeClass.
  - A moved dial arrives from the Pod's address, not from `127.0.0.1`.
  - When the Pod does not hold the port, the dial goes to the host's loopback exactly as before.
    The change never makes a host loopback service reachable that was not, and the sandbox's
    per-port denies still apply to the moved dial.
  - A Pod listener bound explicitly to `127.0.0.1` is still reached through loopback, and ports
    below 1024 are left alone, because the bind rewrite never moved them.
  - `connect()` and `sendto()` are covered. `sendmsg()` is not, and a UDP client that sends with
    `sendto()` and checks the reply's source address sees the Pod's address instead of `127.0.0.1`.
  - A process without the shim keeps the old behaviour: a platform or statically linked binary, or a
    container that sets its own `DYLD_INSERT_LIBRARIES`.

  An Apple platform binary run inside a native pod (for example `/usr/bin/nc`, or the system `python3`
  or `ruby`) ignores `DYLD_INSERT_LIBRARIES`, so the per-pod bind shim never loads and a listener it opens
  binds every address on the node rather than the pod's own. Because every native pod shares the node's
  loopback /24, that listener answers connections meant for other pods, including a later pod that reuses
  the address. The shim is a correctness discipline, not a boundary. Ship the server binary in the image
  instead of calling a platform binary, or use the `vm` RuntimeClass for a workload that needs a real
  network boundary.

  Pods using the `vm` RuntimeClass have their own network stack behind VZNAT, unaffected by all of the
  above. See [`vm` RuntimeClass](vm-runtimeclass.md). What a guest can reach was measured rather than
  assumed:

  | from a `vm` Pod's guest to | result |
  |---|---|
  | another `vm` Pod's guest on the same node | **blocked** (TCP refused, ICMP 100% loss) |
  | a ClusterIP Service, including the cluster DNS VIP | reachable (TCP and UDP) |
  | the internet, through the NAT gateway | reachable |
  | another machine on the host's LAN | **blocked** |

  Two consequences follow. Guest-to-guest isolation is **stronger** than a shared L2 segment would
  give, because a `vm` Pod cannot address its neighbour's guest directly, so same-node `vm` traffic
  cannot bypass Services. And a guest reaches the internet but not the host's LAN, so a `vm` Pod is
  not a route onto your local network. Both are properties of the platform's NAT rather than of a
  k3sm policy engine. They are what was measured here, not a guarantee k3sm enforces, and they are
  not a substitute for NetworkPolicy.

- k3sm reserves some ports, and rejects LoadBalancer Services that claim them. The NodePort range
  `30000-32767` and the kubelet API port `10250` are k3sm's own listeners (see
  [Network exposure](install.md#network-exposure) for the addresses they bind), and a LoadBalancer
  listener on the same port would either fail or split the port with them. The macOS host-service
  ports `22` (Remote Login), `53` (the Internet Sharing DNS proxy), `88` (Kerberos), `445` (SMB),
  `548` (AFP) and `631` (printer sharing) are reserved too, so a LoadBalancer taken while a service
  is off cannot keep it from starting later. A `type: LoadBalancer`
  Service declaring one of those ports is **rejected at `kubectl apply`** with a message naming the
  port, and every node additionally refuses to bind it. Plain NodePort Services are unaffected,
  because the apiserver allocates their `nodePort` out of that very range. A Service that pins its
  own `nodePort` should pick it from the static band, `30000-30085`; see
  [Fixed NodePorts](install.md#fixed-nodeports). Ordinary duplicate
  LoadBalancer ports are **not** arbitrated. Two Services on `8080` that land on the same node are
  first-come there, and the loser is left out of its status on that node (a `HostNotBound` Warning
  Event names the node). Node pools can keep them apart; see [Multi-node](multi-node.md#node-pools).

- A LoadBalancer Service on 80 or 443 can race the ingress host. Those are legitimate LoadBalancer
  ports, so they are **not** reserved. The ingress listeners are started *before* the server's
  own LoadBalancer listeners, so the ingress host wins in practice, but that is start ordering, not a
  guarantee. If a Service claims 80/443 and wins, the ingress host burns its bounded bind retry
  (~155 s) and then logs `ingress bind retries exhausted`, leaving Ingress disabled until the daemon
  restarts.

`spec.loadBalancerSourceRanges` is enforced on LoadBalancer traffic only, the k3s behaviour. The
field wins; when it is empty the legacy `service.beta.kubernetes.io/load-balancer-source-ranges`
annotation applies; when both are empty every client is allowed. It covers the LoadBalancer
listeners and the ingress listeners (through the ranges on `kube-system/k3sm-ingress`). A Service's
nodePort stays unrestricted, as it does under kube-proxy and klipper-lb. Entries are trimmed of
spaces, and one entry that does not parse fails the whole set. On a new Service that means no
listener is opened, it stays `<pending>`, and a `SourceRangesInvalid` Warning Event is recorded on
it. On an edit to a Service that is already serving, the last valid ranges stay in force and the
same Event is recorded. Deleting `kube-system/k3sm-ingress` recreates it with the default spec,
which lifts its ranges; the last ranges stay in force until the recreated Service arrives, and a
`SourceRangesReset` Warning Event on it says they must be set again. The check is an authorization at the accept path, not a firewall: the TCP
handshake still completes (so the port answers a scan and a denial arrives as a closed connection,
not a timeout), it matches the immediate peer address so a relay or NAT presents the relay's
address, it applies to TCP only, and loopback is not exempt. Like NetworkPolicy below, it is a hint
rather than tenant isolation, because every pod runs under one `_k3sm` uid on a shared `lo0`, so an
on-node pod can dial the backend directly and bypass it.

`spec.loadBalancerClass` is honoured. k3sm claims a `type: LoadBalancer` Service only when the field
is unset (the API's "default implementation" case) and ignores a Service that names another class
entirely, neither binding its ports nor writing its status. k3sm publishes no class of its own, so
there is no value to opt into. `spec.allocateLoadBalancerNodePorts` needs nothing from k3sm, because
the apiserver owns allocation and k3sm's listeners key off whether a nodePort was assigned.
Setting it to `false` does not deallocate an already-assigned nodePort, which is upstream
behaviour rather than a k3sm limitation. A Service's nodePort stays reachable regardless of its
class, which is also upstream behaviour.

The LB/Ingress datapath has two further consequences. The userspace splice **discards the client
address** when it dials the backend, so a NetworkPolicy denying a pod does **not** filter traffic
that arrives via that pod's LoadBalancer or Ingress. That client-address gap is a separate tracked
item. Upstream behaves similarly for `externalTrafficPolicy: Cluster`, which SNATs the client, so
only `Local` would preserve the address, and k3sm does not narrow a `Local` Service to nodes with a
local endpoint either. A failed listener bind shows in `kubectl describe service` as a `HostNotBound`
Warning Event naming the node; the exact cause (the port holder) is in that node's daemon log.

All of this assumes one operator's Mac with trusted namespaces, which is what k3sm supports. Any
principal who can create a Service can claim a host port, and k3sm does not restrict which ports.
That is an accepted risk of the ServiceLB model k3s also ships.

### Per-Pod IP Is Addressing and Identity, Not Isolation

A pod's per-pod IP is **addressing/identity only**. Binds are port-scoped on shared interfaces, and
Seatbelt cannot express per-IP network filters on macOS 26. A per-pod IP is therefore **never
network isolation**, and any same-node process can dial any pod IP. Untrusted workloads need the
`vm` RuntimeClass, same as above.

### Ingress TLS Keys and Secrets at Rest

Ingress TLS private keys are held **in-memory by the server process**. By default, Secrets are
**plaintext-at-rest in the kine SQLite datastore** (file mode 0600, unreachable from pods), so treat
read access to the host disk as read access to every Secret. Encryption at rest is opt-in on the
install that creates a new cluster (`sudo k3sm install --secrets-encryption`), with a key generated
on the Mac and kept under `/var/lib/k3sm/server/cred`. There is no KMS/envelope encryption, no key rotation, and no
way to switch an existing cluster over. See
[Secrets Encryption at Rest](install.md#secrets-encryption-at-rest).

### Certificate Rotation Does Not Revoke

`k3sm certificate rotate` re-issues the control plane's CA-signed leaf certificates (by restarting
the control plane, which re-issues them anyway) and verifies that the two CAs came through unchanged.
It is **renewal hygiene, not a compromise response**. k3sm publishes no CRL and no OCSP responder,
and `--client-ca-file` trust is CA-wide, so a superseded certificate stays valid until it expires.
There is no way to invalidate a single leaf, no CA-replacement flow, and worker/agent node certs are
out of scope (they re-issue on agent restart, which needs a fresh join token). See
[Certificates](certificates.md).

### DNS: What Resolves, and on Which Runtime Path

k3sm does **not** run CoreDNS. Each node serves an in-process, authoritative cluster resolver on the
DNS VIP and forwards everything else to the host's upstream resolver. What a Pod gets
depends on the runtime path it runs on (see the `restartPolicy` section below for the two paths).

**What the resolver answers on every path (this is the server side):**

- **A records** for `<svc>.<ns>.svc.<domain>`, including `kubernetes.default.svc` → the apiserver VIP.
- **Headless Services** get the all-backends A set for the bare Service name.
- **Per-endpoint identity A records**, `<hostname>.<svc>.<ns>.svc.<domain>` for StatefulSet Pods and
  the dashed-IP form otherwise, plus stateless pod A names under `<ns>.pod.<domain>`.
- **SRV** records per named port, under the `_<port>._<proto>` owner names.
- **PTR** records, because the reverse zone for the cluster pod and Service CIDRs is authoritative: a
  name inside either answers locally (a hit or `NXDOMAIN`) and is never forwarded upstream.
- **`ExternalName`** Services resolve, flattened CNAME→A. The one gap is an `ExternalName` whose
  target is itself inside the cluster domain, which is `NXDOMAIN` (not re-resolved in-cluster).
- **AAAA is never answered**, because k3sm's CIDRs are IPv4.

**Every process on an installed node resolves cluster FQDNs.** `k3sm netd` registers one supplemental
DNS entry in the macOS resolver configuration: `svc` and the cluster domain are routed to the DNS VIP,
and nothing else is. mDNSResponder applies it to every process on the Mac, platform binaries
included, the way a Linux container inherits its `resolv.conf`. So any process, in a Pod or on the
host, resolves `<svc>.<ns>.svc.<domain>` and the partial `<svc>.<ns>.svc` (the node resolver
completes it server-side). The entry adds no search domains: host processes do not start completing
bare names, and `/etc/resolv.conf` is unchanged. `scutil --dns` lists it while k3sm is installed;
`k3sm uninstall` removes it, and the `node-resolver` row of `k3sm status` says whether it is there.

While the node DNS is down (the node daemon stopped or restarting), the entry still routes `svc` and
the cluster domain to the DNS VIP. A host lookup of a cluster-shaped name then waits about 5 seconds
and returns the cached answer, or fails. Names outside `svc` and the cluster domain are unaffected.
We measured this on 2026-09-26 on a Mac with the agent stopped.

**Single-label names and per-namespace precedence need the `getaddrinfo` shim.** A Pod on a
cluster-first `dnsPolicy` (`ClusterFirst`, `ClusterFirstWithHostNet`, or unset) gets the cluster DNS
configuration injected into every container, and the shim applies the Pod's search list and ndots, so
a bare `postgres` resolves in the Pod's own namespace first. The node resolver does not do this. A
process without the shim resolves the fully qualified name and `<svc>.<ns>.svc`, but not
`<svc>.<ns>`, `<svc>.svc` or `<svc>` alone. That matches k3s, where a process on the host resolves
no cluster names at all. The shim also carries the
bind/connect discipline that gives a Pod its own source address and port space. What to know:

- **Host shells and the common utilities keep the shim.** macOS strips `DYLD_INSERT_LIBRARIES` from a
  SIP platform binary, so `sudo k3sm install` makes re-signed copies of the shells, `tar` and the
  common file utilities under `/Library/k3sm/shadow` (the set is listed under volume mounts above), and
  the runtime runs those in their place: a `/bin/sh -c` entrypoint, a script whose shebang names one of
  them, and one exec'd from inside the Pod. A macOS update replaces
  the host binaries and the copies then lag behind. The `shadow-shells` row of `k3sm status` reports
  the drift, and running `sudo k3sm install` again makes a fresh set.
- **Any other restricted main process loses the shim**, for example `/usr/bin/python3` or a
  hardened-runtime binary. The runtime reads the process's code-signing flags after it starts and the
  Pod gets a `ShimInactive` Warning Event naming what is unavailable. Such a process still resolves
  FQDNs and `<svc>.<ns>.svc` through the node resolver. Use fully qualified names, or a compiled
  binary as the entrypoint. The same holds for a platform binary outside the re-signed set that a
  Pod's shell script spawns, as described under volume mounts above.
- **`dnsPolicy: Default` injects nothing**, so the Pod uses the host resolver, which answers
  cluster-shaped names (`*.svc`, `*.<domain>`) from the node resolver entry.
- **`dnsPolicy: None` is honored.** The Pod resolves only through its own `dnsConfig.nameservers`,
  with its own `searches` and `ndots`, natively and in a `vm` guest, and never falls back to the
  host resolver, with these exceptions and limits:
  - Numeric addresses, `localhost` and `*.localhost` resolve without a nameserver.
  - Only IPv4 nameservers are used. IPv6 ones are skipped and the Pod gets a `DNSConfigPartial`
    Warning Event. A Pod whose nameservers are all IPv6 does not start: its containers wait in
    `CreateContainerConfigError`.
  - Up to three nameservers and 8 search domains are used; upstream allows 32 search domains. The
    rest are dropped with a `DNSConfigForming` Warning Event naming them.
  - `ndots: 0` is read as `ndots: 1`, with a `DNSConfigForming` Warning Event.
  - Options other than `ndots` reach a `vm` guest's `/etc/resolv.conf` only.
  - A process that loses the shim (above) resolves through the host.
  - After a downgrade to a release without this, a `None` Pod resolves through the host until it
    is recreated.
- **Under `ClusterFirst`, `dnsConfig` is merged additively**, so extra `searches` are appended and
  `ndots` is overridden. Not yet honored are `dnsConfig.nameservers`, an explicit `ndots: 0`, and
  options other than `ndots`.

**On `--runtime hostprocess`, in-pod cluster DNS is not wired.** There is no shim and no cluster DNS
configuration, so every lookup from inside a Pod goes to the host resolver.

**On the `vm` RuntimeClass, in-pod cluster DNS works.** The guest brings up its interface, leases an
address on the node's NAT segment, and installs a default route; `/etc/resolv.conf` is written by the
guest with the cluster resolver and search list, and lookups reach the cluster DNS VIP. Resolving a
service FQDN and connecting to the returned ClusterIP both work.

Two caveats remain. A guest's musl resolver may ignore `options ndots`, so prefer a **fully qualified**
service name (`svc.ns.svc.cluster.local`) from inside a `vm` Pod rather than relying on the search
list to complete a short name. And a guest's link MTU is 1500 and the link will not lower it, so
traffic a guest sends straight to an address on another node is not claimed. Connections from another
node to a `vm` Pod's pod IP go through a relay on its node; see
[`vm` Pods: Services and Direct Pod IPs](#vm-pods-services-and-direct-pod-ips).

### Pod Hostname: Set in `vm` Pods, the Mac's Name on the Native Path

A `vm` Pod's kernel hostname follows the kubelet rules: `spec.hostnameOverride` when present, else
`spec.hostname`, else the Pod name, with `spec.subdomain` and `setHostnameAsFQDN` shaping the name
when `hostnameOverride` is unset. Every container in the Pod reads it from `/etc/hostname` and from
`hostname`. `HOSTNAME` is set to the same name in every container's environment, beneath the image's
own environment, so a value from the image or from the Pod spec wins. `container-vm` is a planned
RuntimeClass that no release includes yet.

The guest `/etc/hosts` does not list the Pod's own name yet, so a lookup of that name from inside a
`vm` Pod goes to the cluster DNS, which has no record for a bare Pod name. The next guest image adds
the line, with two differences from the kubelet's file. The line maps the name to the guest's own
address on the node's NAT segment, not to the Pod IP the cluster DNS returns, and keeps that address
if the guest's lease ever changes. And for a Pod with `spec.subdomain` (and no `hostnameOverride`),
the FQDN `<hostname>.<subdomain>.<namespace>.svc.<cluster domain>` is listed before the short name,
as the kubelet lists it. The 63-character truncation of a long name, and the refusal of a Pod whose
name would exceed 64 characters, apply to `vm` Pods only.

A native Pod is a host process, and macOS has no per-process hostname. Inside a native Pod,
`hostname`, `uname -n` and `$HOSTNAME` return the Mac's own name, whatever the Pod spec says, and
`spec.hostnameOverride`, `spec.hostname` and `setHostnameAsFQDN` change nothing a process can see.
The Pod's DNS records are not affected: those come from the cluster resolver, not from the
process. If a workload needs its own hostname, run it in the `vm` RuntimeClass.

### `externalTrafficPolicy: Local` Is Not Honored

The userspace Service proxy splices each connection, so the client's source address does not survive
to the backend and the node cannot tell a local endpoint apart from a remote one. A Service that sets
`externalTrafficPolicy: Local` is admitted with a warning and then behaves as `Cluster`.

### UDP Services: ClusterIP Only

**UDP ClusterIP Services work on ports 1024 and above.** The Service proxy relays each client flow to
one backend and keeps it there until the flow goes idle, including to a `vm` Pod backend on the
client's own node. A UDP ClusterIP Service on a port below 1024 fails to bind, because the proxy runs
unprivileged and the root network helper opens privileged ports for TCP only. Cluster DNS on `:53` is
the exception, because the DNS VIP binds 53 directly. A `vm` Pod backend on another node is not
reachable over UDP, because the node holding its pod IP relays TCP only.

**NodePort UDP is not implemented.** A reply sent from a wildcard socket on a Mac with more than one
address can leave from the wrong source address, and the client drops it.

### `restartPolicy` Is Honored on the Default Runtime, Not on the `hostprocess` Opt-Out

k3sm has **two pod runtimes**, and this is the first place the difference is user-visible. The
default is the **image runtime** (`k3sm server` / `k3sm node` with no `--runtime` flag), which every
installed cluster uses; `--runtime hostprocess` is an explicit rootless-dev opt-out that runs bare
native processes with no image handling. Pods using the [`vm` RuntimeClass](vm-runtimeclass.md) run
on the default runtime too, so they inherit its behavior here.

**On the default runtime, `restartPolicy` is honored.** The container is restarted **in place**, and
`kubectl` shows the restart count and a `CrashLoopBackOff` waiting reason exactly as upstream does:

- `Always` restarts on any exit, including a clean exit 0; `OnFailure` restarts on a non-zero exit
  code or a non-zero terminating signal (so an OOM kill counts); `Never` does not restart.
- A **native sidecar** (an init container with `restartPolicy: Always`) is restarted under an
  effective `Always` regardless of the Pod's own policy, per upstream sidecar semantics.
- The backoff schedule matches the upstream kubelet: a 10 s base, doubling, capped at 300 s, reset
  once the container has stayed up past the stabilization window. A committed liveness-probe failure
  and a failed `postStart` hook restart the container through the same path.
- Under `Never`, a failed `postStart` hook stops the container, which stays `Terminated`, and the
  Pod goes `Failed`, as upstream. Its `preStop` hook does not run before that stop.
- On a `vm` Pod that stop is not available: the container is held NotReady and keeps running.

**Plain init containers are not restarted**, and that is the one remaining gap on the default
runtime. A regular (non-sidecar) init container that fails under `Always` / `OnFailure` is not re-run
in place, the Pod does not proceed, and a controller replacing the Pod is what unsticks it.

**On `--runtime hostprocess`, `restartPolicy` is not honored at all.** An exited container is reaped
once and never respawned, whatever the Pod or container policy says. If you are on that opt-out, a
process that exits stays exited until a `Deployment`/`Job` controller replaces the Pod.

**An image edit on a running Pod does not restart its container, as it does upstream.** The container stays on its image and `containerStatuses[].image` keeps naming it until the Pod is recreated: a `vm` Pod records a `Warning` `ImageEditNotApplied` Event, while a native Pod on the default runtime records no warning and can report `Pulling` and `Pulled` for the new image though nothing runs it. A `vm` Pod parked on an image failure takes the edit at its next retry.

### A Probe or Hook Cannot Name a Node-Local `host`

The node daemon runs `httpGet` and `tcpSocket` probes and `httpGet` lifecycle hooks itself, so a `host`
in one is dialed from the node. A `host` that is, or resolves to, a loopback, unspecified or link-local
address is refused, and so is a port the Pod sandbox denies on any of the node's own addresses. The
probe or hook fails without connecting, and the Pod gets one `ProbeTargetRefused` Warning Event per
container. This differs from upstream, where a `hostNetwork` Pod often sets `host: 127.0.0.1`: leave
`host` out to reach the Pod's own address, or use an `exec` probe.
A probe (gRPC included) or hook with no `host` is refused only on a denied port, and only when the Pod
shares the node's address, as a `hostNetwork` Pod does and every Pod does under `--network none`.

### `activeDeadlineSeconds` Is Enforced on the Default Runtime, Not on `hostprocess`

A Pod that runs past its `activeDeadlineSeconds` is marked `Failed` with reason `DeadlineExceeded`. The check runs every 10 s, so this can happen up to about 10 s after the deadline. The Pod's IP address stays reserved until you delete the Pod. Its containers get the Pod's `terminationGracePeriodSeconds` to stop, but never less than 2 s and, on a native Pod, never more than 30 s. A `vm` Pod is the exception: its guest counts the Pod's own grace period, so with one longer than 30 s its containers can run for up to about 60 s. Upstream Kubernetes has no such maximum. k3sm sets one because a native Pod's memory limit is not enforced while the stop runs, and the Pod cannot be evicted then. The maximum applies to this stop and to a Pod evicted while it was still being created ([Memory Pressure and Eviction](#memory-pressure-and-eviction)): a Pod you delete before its deadline still gets its full grace period. `preStop` hooks do not run.

The Pod is marked `Failed` once the node's runtime has accepted and finished the stop request. In rare cases a process, or a `vm` Pod's guest, can outlive the stop. The Pod is then not marked `Failed` and gets a Warning `PodStopIncomplete` Event, and [Stuck or Crash-Looping Pods](troubleshooting.md#stuck-or-crash-looping-pods) says what to do. While the stop runs, and after a stop that failed or timed out until the retry, the Pod keeps showing its last live status, `Running`. Each stop attempt is bounded by the time its containers get to stop plus 30 s, so by 60 s at most, when the runtime kills what is left, and a failed or timed-out attempt is retried at the next 10 s check. A `vm` Pod's guest counts the Pod's own grace period, so one longer than 30 s can keep the guest running up to that 60 s bound, where it is cut off. With `--runtime hostprocess` the deadline is not enforced and the Pod keeps running, so delete it yourself or use the default runtime.

### What Survives a Node-Daemon Restart

A Pod's processes outlive the node daemon, on the default runtime and in the `vm` RuntimeClass
alike. When the daemon restarts (`sudo launchctl kickstart
-k system/io.k3sm.server`, or `io.k3sm.agent` on a worker, a crash, an upgrade), the new daemon reads
the Pods bound to its node from the API server and re-attaches to every running Pod whose processes
are still alive, instead of killing them and creating the Pod again. A re-attached Pod keeps its Pod
IP, its listeners and its `restartCount`, and records one `PodReattached` Warning Event. Each
container runs under its own resident shim, which holds the container's output and exit status
across the restart: the container log continues with no gap, exit codes stay real, and
`kubectl exec` works on a re-attached Pod.

A `vm` Pod's helper process, which runs its Linux virtual machine, keeps running through the
restart too, so the guest and its containers never stop and nothing inside them is restarted. The
new daemon re-attaches it only when the helper is provably the one the previous daemon started:
the same k3sm build, the same boot of the Mac, the same helper binary and process, and a helper that
answers on its control socket. A helper that fails any of those checks is stopped and the Pod is
created again. The container log continues from where it stopped.

What a re-attached Pod does not get back:

- CPU usage restarts from zero at the re-attachment.
- A container whose shim died reports terminated with reason `ExitStatusUnknown` and exit code `-1`
  when it exits, never `0`. Its later output is not logged, `kubectl exec` into it is refused, and
  the Pod carries the `k3sm.io/log-stream-lost` condition with reason `ShimCrashed`. Delete the Pod
  (or let its controller replace it) to get it back.
- A `vm` Pod's containers report a new container ID after the re-attachment, although the
  containers themselves kept running.

Some Pods are created again rather than re-attached: Pods that were still running an init
container, Pods whose processes all exited, a `vm` Pod whose helper fails the checks above, and every
Pod after the daemon binary itself changed (an upgrade), because a Pod is only supervised by the
exact build that started it. That includes `vm` Pods, so the upgrade to the first release in which
they survive a restart recreates them once. A reboot of the Mac recreates every Pod.

A change to a runtimed flag that shapes the sandbox profile (work dir, home, resolver or apiserver
VIP, pod logs dir, shadow bin dir) makes the next daemon start recreate every Pod instead of
re-attaching.

`sudo k3sm uninstall` and `sudo k3sm stop` stop every recorded Pod process group (SIGTERM, then
SIGKILL after 10 s) once the daemons are gone, and every `vm` Pod's helper (SIGTERM, then SIGKILL
after the Pod's termination grace plus 8 s, at most 45 s), so nothing k3sm started keeps running and
a reinstall starts every Pod fresh. A
group whose original leader process has already exited is left alone and logged, because nothing
proves it still belongs to the Pod.

### Memory Pressure and Eviction

When the node runs low on memory, k3sm evicts Pods itself, one at a time, the way the kubelet does.
The node's `MemoryPressure` condition and the eviction decision come from the same sample, so they
always agree.

- **Hard and memory-only.** There are no soft thresholds, no disk or PID eviction, and no
  `--eviction-hard` override. The thresholds are fixed.
- **New Pods are refused under pressure.** While `MemoryPressure` is True, a new BestEffort Pod is
  refused the way the kubelet refuses it: phase `Failed`, reason `Evicted`, message
  `Pod was rejected: The node had condition: [MemoryPressure].`, and nothing runs. Pods at
  system-critical priority and Pods that tolerate `node.kubernetes.io/memory-pressure` are still
  admitted.
- **Batch Pods are refused at the critical level.** While the node budget is at `critical` or
  `evicting`, a new Pod annotated `budget.k3sm.io/band: batch` is refused with reason
  `NodeBudgetCritical`. Like any refused Pod it counts as a failed Pod, and its controller
  replaces it.
- **Only memory refuses Pods.** `DiskPressure` and `PIDPressure` are reported on the node but
  refuse nothing, where the kubelet refuses every new Pod that is not critical.
- **Admission starts with eviction.** A Pod created before the node's eviction manager starts,
  shortly after the node turns Ready, is admitted without the check. A Pod is checked once, when
  it is first created on the node.
- **`PIDPressure` has a second trigger.** Besides 90% of the machine's process table
  (`kern.maxproc`), it goes True above 90% of the per-user process limit (`kern.maxprocperuid`)
  that the Pods' service user meets. Upstream Kubernetes has no such trigger. The count is a lower
  bound: a process that leaves its Pod's process group is not counted, so it can fire later than the
  real limit. The condition's message names the trigger that fired.
- **Ranked like the kubelet.** Pods using more memory than they request go first, then lower
  `priority`, then the largest usage over request. A BestEffort Pod requests nothing, so it ranks
  first. Pods at `system-cluster-critical` or `system-node-critical` priority are never evicted.
- **Three signals.** `MemoryPressure` goes True when available memory drops below 100Mi (the
  kubelet's default), when the memory compressor reaches 80% of either of its kernel limits, or
  when swap is in use (1 GiB or more) and still growing while the volume that holds swap has less
  free space than its floor. The floor is a quarter of the Mac's memory, and at least 8 GiB: 8 GiB
  up to a 32 GiB Mac, 16 GiB on 64 GiB, 32 GiB on 128 GiB. The condition's message names the one
  that fired, for example `kubelet has insufficient memory available: compressor 83% of limit`.
  When the swap signal fires, the message names `swapfs.available` and says disk space on the swap
  volume is the limiting resource: evicting a Pod stops swap from growing, but freeing disk space
  is what ends the pressure. macOS starts killing processes itself at 98% of a compressor limit, so
  k3sm acts first.
- **`DiskPressure` watches the swap volume when it is separate.** On a standard Mac the swap
  volume and the data root share one APFS container, so they share free space and the data-root
  trigger covers both. When the data root is on another disk, `DiskPressure` also goes True while
  the swap volume has less free space than the floor above, and clears at one and a half times the
  floor. Its message names the swap volume.
- **`SoftPressure` is advisory.** It goes True while any budget signal is at its warn rung or
  above, well before `MemoryPressure`, and its message names each signal with its value and rung.
  No taint, eviction or admission decision follows from it. A raised level stays published for
  5 minutes after the last sample that saw it, the kubelet's default pressure transition period.
  The rungs are held in memory: after a node-daemon restart the first sample starts with no hold,
  and swap growth reads unset until a second sample exists. The rung values for swap growth and
  swap-volume free space are provisional.
- **`HostCPUBusy` steers new Pods away from a busy Mac.** The scheduler scores a node by the CPU
  its Pods request, so a Mac whose own apps and builds hold every core still looks empty to it. The
  node measures the whole Mac's CPU, Pods and every other process, averaged over about two minutes,
  and reports `HostCPUBusy=True` from 75% until the average falls below 50%. While it is True the
  server puts the `k3sm.io/host-cpu-busy:PreferNoSchedule` taint on the node, and takes it off when
  the condition clears. The taint only lowers the node's score: a Pod still lands there when it is
  pinned to that node, is a DaemonSet Pod, tolerates the taint, or has no other node to go to.
  The lowering is large: it outweighs the resource and spreading scores, so while one Mac is busy
  the unpinned Pods created then, replicas of one Deployment included, all go to the other Macs.
  Nothing running is moved or evicted. A node that reports no condition (its daemon has just
  restarted, its CPU reading keeps failing, or it runs a release without this condition) keeps a
  taint it already had for 3 minutes, then loses it. After a rollback of the servers to a release
  without this change nothing removes the taint; remove it with
  `kubectl taint node <node> k3sm.io/host-cpu-busy:PreferNoSchedule-`.
- **One Pod per round.** After each eviction k3sm waits for that Pod to stop and for a fresh
  sample, and evicts again only if pressure is not falling. After 3 evictions in 5 minutes it stops
  for the rest of that pressure episode, logs an error, and records an `EvictionCascadeHalted`
  Event on the node. A kill that fails changes no status and does not count toward that halt: the Pod
  stays `Running` and may be picked again. If the chosen Pod is already being stopped by something
  else, k3sm tries the next candidate in the same round.
- **What an evicted Pod shows.** Phase `Failed`, reason `Evicted`, the kubelet's message, an
  `Evicted` Event, and the `DisruptionTarget` condition. The Event is recorded just before the kill;
  the status, with its phase, reason and condition, is reported once the node's runtime has accepted
  and finished the kill. In rare cases a process, or a `vm` Pod's guest, can outlive that.
  [Stuck or Crash-Looping Pods](troubleshooting.md#stuck-or-crash-looping-pods) says how to find it.
  Its containers are killed at once, with no `preStop` hook, and exit 137. The exception is a Pod
  evicted while it was still being created: containers that start after the eviction are stopped as
  soon as the create finishes, with the Pod's `terminationGracePeriodSeconds` but never more than
  30 s on a native Pod, or about 60 s for a `vm` Pod's guest. The Pod object stays until
  it is deleted, so its controller replaces it as it would on a kubelet, and this node never starts
  it again.
- **Two differences from the kubelet.** Eviction sends SIGKILL at once, with no SIGTERM grace
  window (the kubelet gives about 2 s), and the `EvictionThresholdMet` Event is recorded once per
  pressure episode.

If a Pod fills memory faster than k3sm can react, macOS's own out-of-swap kill takes over. k3sm
marks every Pod process so that kill picks a Pod before the control plane. The mark has limits:

- A Pod's child processes (anything it forks or spawns) are unmarked. A single-process Pod is
  fully covered.
- An unmarked process holding more than half of all compressed memory is killed first, whatever
  the marks say.
- macOS picks its victim by how much compressed memory it holds. Total footprint does not count.
- A `vm` Pod's guest memory is not covered by the mark. Eviction still covers `vm` Pods.
- A kernel kill shows as a plain SIGKILL exit: exit code 137 with reason `Error`. It is never
  reported as `OOMKilled`.
- The mark is not an isolation control: a Pod can clear its own. Run untrusted workloads on the
  [`vm` RuntimeClass](vm-runtimeclass.md).

Runbook:

- To tell an eviction from a kernel kill: an evicted Pod is `Failed` with reason `Evicted` and has
  an `Evicted` Event. A Pod that still shows `Running` has not been evicted yet: its kill is still
  running or failed, and the status is published once the runtime has finished it. A kernel kill leaves
  a container that exited 137 with no such Event, and a kernel log line you can find with
  `log show --predicate 'sender == "kernel"' --last 1h | grep -i "paging space"`.
- After upgrading k3sm, recreate long-running Pods. A Pod started by an older version is not marked
  until it is recreated.

### `vm` RuntimeClass, Multi-Node, and HA Status

- The **`vm` RuntimeClass** (running Linux images in a per-Pod micro-VM) boots and runs a Pod.
  Create-to-Running restarts measure a 165 ms median (the figures
  below), and one idle Pod with a 512 MiB guest costs about **46 MB of host memory**,
  because the hypervisor allocates guest RAM lazily rather than reserving it. The guest kernel and
  initramfs are digest-pinned and verified on every node start. What is measured is single-node,
  and a multi-image Pod is not supported, because every container in a
  `vm` Pod shares one root filesystem, so a Pod naming two different images runs the second
  container's command against the first container's image. It ships
  **`linux/arm64` only** (`linux/amd64` needs in-guest translation and is held for a later
  release), and it passes against the release build. See
  [`vm` RuntimeClass](vm-runtimeclass.md).
- **Multi-node** ships as documented **EXPERIMENTAL** until it graduates in a
  later release. See [Multi-node](multi-node.md).
- **A two-server (HA) control plane is experimental, from v0.1.7.** `sudo k3sm install
  --cluster-init` forms an embedded etcd control plane on the first server and
  `sudo k3sm install --server-join` adds a second. Two servers tolerate no failure: losing either one
  stops writes until it returns. External-datastore HA and its flags were removed in v0.1.6, and there
  is no conversion from an existing single-node SQLite cluster to etcd. See [HA](ha.md).

### `vm` Pods: Node Selection and Security-Context Admission

Two admission facts trip people up on the `vm` path specifically.

**The node is still darwin, so select it as one.** A `vm` Pod runs a Linux guest, but the *node* it
schedules onto is a Mac, not a Linux node. The natural reflex, reaching for
`kubernetes.io/os: linux` because the container image is Linux, schedules nowhere, because no node
ever carries that label. Write both keys together:

```yaml
spec:
  runtimeClassName: vm
  nodeSelector:
    kubernetes.io/os: darwin   # the node's OS: always darwin, guest or not
```

See [`vm` RuntimeClass](vm-runtimeclass.md) for the full selector shape, including the
`k3sm.io/virtualization` capability the RuntimeClass merges in for you.

**A foreign `runAsUser` or `fsGroup` is rejected at admission, `vm` Pods included.** The cluster-wide
policy that pins every Pod's `securityContext.runAsUser`/`fsGroup` to the node's own identity exists
because the native host-process path has no way to honor a different uid, and there is no per-pod uid
isolation to grant it (see [above](#no-per-pod-uid-isolation)). A Linux guest *can* run as an
arbitrary uid, so carving out an exemption for `vm` Pods is a reasonable target, but it has not
shipped. Today the policy applies uniformly, before the runtime is even consulted. Applying a `vm`
Pod that sets a foreign `runAsUser` or `fsGroup` is refused outright (a `422` at `kubectl apply`),
not silently downgraded. Until an exemption ships, either drop the field and accept the node's own
identity inside the guest, or keep that workload on the native path where the same restriction
already applies.

### `vm` Pods: A Container Restart Recreates the Whole VM

There is no in-guest process supervisor on this path. A `vm` Pod's container **is** the guest, so
`restartPolicy` acting on it means tearing the micro-VM down and creating a new one, not restarting a
process inside a surviving one. That recreate is fast. Cold boot
(VM create to first console output) came in at a median of **165 ms** (p95 171 ms, N=20), and kernel
start to init exec at a median of **50 ms**, on an M1 Ultra Mac Studio. On this path,
**container restart is pod recreate**, and it is cheap enough that a `CrashLoopBackOff` cycle behaves
the same way it would on the native path.

### `vm` Pods: `linux/arm64` Only

The `vm` path runs **`linux/arm64`** guest images. It does not run `linux/amd64` in this release,
because in-guest translation for that architecture is a planned follow-up rather than something you
can opt into today. What you see depends on how the image is described:

- An image whose manifest names `linux/amd64` **only**, and is annotated as such, is refused
  **before** anything is created. The RuntimeClass's platform check rejects it at admission and
  records an event naming the missing capability. Nothing boots and nothing is left half-started.
- An image with no usable platform annotation at all fails later, at the ordinary image-pull step, the
  same way any unresolvable image reference would.

A multi-arch image that includes a `linux/arm64` variant is unaffected either way, and pulls and runs
that variant normally.

### `vm` Pods: PVCs Work; `fsGroup` and a Foreign uid Do Not

PVC-backed storage works on the `vm` path and is host-visible. What the guest writes lands on the host
filesystem, readable from Finder or `sudo`, same as native pod storage. Three ceilings go with that,
and one of them is now measured rather than assumed:

- **Guest writes land host-side as the pod's own OS identity, and mode bits govern readability.** A
  guest process that `chmod`s its data directory narrow (a database tightening its data directory to
  owner-only, for example) makes that host-side tree unreadable without elevated access, even though it
  sits in an ordinary Finder-visible location.
- **A foreign `runAsUser` or `fsGroup` is refused at admission**, as described [above](#vm-pods-node-selection-and-security-context-admission).
  The underlying reason is now measured rather than merely unimplemented: on the tested macOS build,
  the platform's shared-filesystem device **refuses idmapped mounts** (the kernel mechanism that would
  let a guest present files under a different owning uid without rewriting every file). That is a
  property of the current platform build, not a k3sm gap that a future k3sm release closes on its own.
  A workload that needs to write as a specific uid should run as the guest image's own root instead,
  which the guest is isolated enough to allow; a `vm` guest is single-tenant, so running as its own
  root is the shape k3sm supports for that need.
- **Rootfs writes are RAM, not disk**, backed by a bounded upper layer. A guest that writes past that
  bound sees `ENOSPC` from its own filesystem, not an out-of-memory kill. Read an `ENOSPC` inside a
  `vm` guest as "the rootfs filled up," not as a resource-limit surprise.

### `vm` Pods: Filesystem Performance and Case-Sensitivity, Measured

Two properties matter before you plan storage-heavy workloads on this path, both measured on the
tested rig and both a property of the shared-filesystem transport, not of PVC storage generally:

- **A synchronous `fsync` costs meaningfully more than an in-guest tmpfs write**, around 0.4 ms on the
  shared filesystem versus roughly 12 µs on guest tmpfs. That is fine for most workloads, and it is
  the kind of thing to budget for if you are running an `fsync`-heavy database with a tight
  per-transaction latency target.
- **Sequential throughput is transport-bound, not disk-bound.** Sequential IO over the
  shared filesystem reached roughly 1.2 GB/s write and 2.8 GB/s read on the tested rig. Those figures
  describe the transport's ceiling on that rig, not a durable-media benchmark.
- **A plain-directory data root is case-insensitive; a `--data-volume` root is not.** On a plain directory, an image holding a case-only pair is refused, naming both paths and the fix, and a pair a workload creates itself in the guest (`File`, then `file`) collapses to one file with no error. Behaviour inside the guest on a data volume has not been measured.

### `vm` Pods: Services and Direct Pod IPs

A `vm` Pod **consumes and serves** ClusterIP Services on its own node like any other pod. Delivery
from the guest to a Service VIP is native on this path, and the proxy routes a Service to a `vm`
Pod backend the same way.

**A `vm` Pod's pod IP answers a direct dial, through a relay on its node, with these limits.** The
guest never holds its pod IP. The node does, and relays each connection to the guest's own address.
The relay covers each TCP `containerPort` the Pod declares and each port a Service targets on the Pod,
so a peer on the same node, the node itself, or another node can dial the pod IP on those ports, and
headless-Service and per-pod DNS names reach the Pod on them too. What it does not do:

- **TCP only.** UDP to a `vm` Pod's pod IP is not relayed. A client on the Pod's own node reaches it
  over UDP through a ClusterIP Service on a port of 1024 or above; see
  [UDP Services: ClusterIP Only](#udp-services-clusterip-only).
- **Undeclared ports are refused.** A dial to a port the Pod does not declare and no Service targets
  is refused. A native Pod has no such limit. A Pod whose declared and Service-targeted ports together
  exceed the relay's per-pod port ceiling is not relayed at all, rather than relayed on some of them.
- **Ports below 1024 need the network helper's view of the cluster.** The relay opens a port below 1024
  through the root network helper, which allows it only for a port it can itself see the Pod declare or
  a Service target, read from the API server. Until the helper has that view, or if it cannot read Pods
  and EndpointSlices, those ports are refused rather than opened.
- **The guest sees one client address.** Every relayed connection, local or remote, reaches the guest
  from the node's guest-network gateway address, not from the caller's address. A workload in the guest
  must not allowlist that address, and must not rely on the client address in its logs.
- **NetworkPolicy applies, and has the same gap it has for a native Pod.** A direct pod-IP connection
  to a `vm` Pod gets the same NetworkPolicy verdict the Service path applies. A process on the node
  that dials the guest's own guest-network address skips the relay and the policy, exactly as a direct
  dial of a native Pod's pod IP skips it.
- **The relay forwards only to the guest the node attributes to that Pod.** It never forwards a
  connection to any other address.
- **The relay does not follow an address change during a Pod's stop.** It stays up until the guest has
  stopped, and if the guest's own address changes after the delete starts, it keeps dialing the old one.

Traffic a `vm` Pod opens toward another node is out of scope for this release.

Three further properties of the guest network:

- **Guest-to-guest reachability was found to be blocked on the tested rig.** Two `vm` Pods on the same
  node could not address each other at all, at the network layer, under the tested configuration. That
  is an *observation* about the platform, not a documented guarantee from it. k3sm does not rely on it
  as an isolation boundary, and it does not promise it as one either. Do not build a security model on
  guest-to-guest reachability being absent.
- **NetworkPolicy cannot yet name a `vm` Pod as an allowed traffic *source*.** Attributing a policy-table
  entry to a specific `vm` Pod's guest-network address is a planned follow-up; until it ships, a policy
  rule that tries to allow traffic *from* a `vm` Pod cannot admit it. In the meantime, on a node hosting
  `vm` Pods, traffic arriving from that guest-network segment that cannot be attributed to a known source
  is **denied**, not silently allowed, at any destination a NetworkPolicy selects, and the resulting
  deny is logged plainly, naming what was denied and why.
- **A `vm` Pod's Service can start accepting connections a few seconds after the Pod reports Ready.**
  The proxy learns the guest's live address from a lease the runtime polls every 5 seconds, and in that
  window a dial to the Service fails just as an unreachable backend does. An admission or conversion
  webhook with `failurePolicy: Fail` backed by a `vm` Pod rejects every matching request in that window.
  Give the backend a readiness probe and wait on it, and prefer `failurePolicy: Ignore` or a longer
  `timeoutSeconds` where the chart allows. Withholding Ready until the lease is live is tracked as a fix.

### `vm` Pods: What Attach Carries, and What It Does Not

`kubectl exec -it` and `kubectl attach` both work on the `vm` path; see
[`vm` RuntimeClass](vm-runtimeclass.md). Three things about attach are worth knowing before you
build a workflow on it.

**`stdinOnce` is not honored.** A container that sets `stdinOnce: true` behaves as though it had set
`false`. Stdin stays open across attaches, and the first client to detach neither closes it nor ends
the container. Kubernetes uses that field to model "one interactive session, then done"; k3sm does
not implement it, and accepts it silently rather than rejecting it at admission. If a workload
depends on stdin reaching EOF when the operator walks away, do not rely on `stdinOnce` to deliver it.

**Attach replays a bounded buffer, so a screen can start out wrong.** Attaching replays the most
recent output the guest still holds, bounded to **64 KiB** and to 4096 separate writes, and then
follows live. Two consequences follow for a full-screen program. The replay can begin in the middle
of an escape sequence, and a client too slow to keep up has bytes dropped, with an in-band
notice saying so; the alternative would block the workload on its
own `stdout` because somebody's terminal is slow. Both render as a garbled line or two. Redraw with
`Ctrl-L`; nothing is wrong with the process.

**An out-of-date guest refuses rather than misbehaves.** A Pod booted from a guest image that
predates these verbs answers `exec -it` and `attach` with a message naming the fix (recreate the Pod
so it boots the guest image this node pins) instead of a bare "not implemented". This only arises
under a development override that points a node at a guest image it does not pin; an ordinary node
pins that image in the binary and cannot reach the mismatch.

### `kubectl attach` on the Default Native Path Is Output-Only

On the default native runtime a container is a Darwin process started with its combined output wired
to the log pipe and **no retained stdin**, so there is no descriptor left to feed input to a process
that is already running. `kubectl attach` there serves the output half faithfully: it replays the
buffered output, follows new output live, and delivers the exit code. But `kubectl attach -i` or
`-t` is reported `Unimplemented` rather than quietly discarding what you type. Use `kubectl exec -it`,
which does allocate a terminal on the native path, or the [`vm` RuntimeClass](vm-runtimeclass.md),
whose guest keeps these endpoints from the moment the container starts.

### `vm` Pods: Isolation Posture

The process that constructs and drives a `vm` Pod's guest runs confined under the **same Seatbelt
sandbox profile** as every other pod-hosting process on the node. That was measured working on the
tested rig, in both possible orderings (confine-then-construct and construct-then-confine). The `vm`
RuntimeClass remains the recommended choice for untrusted or multi-tenant workloads; see
[above](#no-per-pod-uid-isolation) for why the default native path cannot offer the same boundary.

Inside one `vm` Pod the boundary is the Pod, not the container:

- A volume that no container in the Pod mounts is not staged into the guest, so no container
  can reach it, including a uid 0 container that mounts the shared volume device.
- Every container sees every volume that any container in the Pod mounts, at that container's
  mount path.
- Containers inside the guest are separated by chroot only: no pid namespace, no mount namespace,
  no capability bounding. A container can reach a sibling container's root through
  `/proc/<pid>/root` when it runs as the same uid or as uid 0.
- A container running as uid 0 in the guest holds `CAP_SYS_ADMIN` and can mount the Pod's shared
  volume device, which stays attached to the guest, and so read every volume that any container in
  the Pod mounts.
- Put credentials that must not be shared in separate Pods; the Pod is the boundary this
  RuntimeClass enforces.

### Node Capability Labels Are Probed Once at Daemon Start

The `k3sm.io/*` node capability labels (`k3sm.io/virtualization`, `k3sm.io/rosetta`,
`k3sm.io/rosetta-linux`) are stamped from probes that run **once, when the node daemon starts**, and
are not re-evaluated while it runs.

The **gain** direction is merely inconvenient. Install Rosetta 2, restart the daemon, and the label
appears
(see [`vm` RuntimeClass](vm-runtimeclass.md#installing-rosetta-after-the-node-is-up-restart-required)).

The **loss** direction is a ceiling. A node that **loses** a capability, whether Rosetta 2 was removed
or the virtualization capability withdrawn, **keeps advertising it** until the daemon restarts. In
that window the scheduler keeps binding Pods that select the capability onto a node that can no longer
honor them, and those Pods fail at start rather than staying `Pending` on another node. Until the
daemon is restarted, remediate by hand:

```sh
# stop advertising the capability immediately
kubectl label node <node> k3sm.io/rosetta- k3sm.io/rosetta-linux-

# then restart the daemon so the probes re-run and the labels reflect reality
sudo launchctl kickstart -k system/io.k3sm.server
```

The label removal on restart is only tested against the node object k3sm *constructs*; whether a
label **deletion** propagates through Virtual Kubelet's node reconcile to the datastore in every case is
not yet verified in a lab. `k3sm.io/virtualization` has always had the same property. Treat the manual
`kubectl label ... -` above as the reliable way to withdraw a capability claim.

### Unprivileged `server` + PVCs Need `--pod-root`

An unprivileged `k3sm server` (no `sudo`) with no `--pod-root` override roots the runtime (image
cache and pod dirs, including PV storage) under `$HOME`, because the default derives from the
control-plane work-dir's parent. The sandbox generator denies `/Users` **unconditionally**. It is a
hard-coded protected prefix with no allowlist knob, and none will be added (closed 2026-08-29). A
PVC under that default root is therefore refused with `ErrProtectedPath`. The remedy is `--pod-root`,
which relocates the runtimed on-disk root off `/Users`. `--work-dir` alone only moves control-plane
state (kine DB, certs, kubeconfig) and does not change the pods root.

### `--work-dir` Must End in `server` or `agent`

A server's `--work-dir` must be a directory named `server`, and an agent's a directory named
`agent`: `--work-dir <data root>/server` or `--work-dir <data root>/agent`, for example
`/data/k3sm/server`. The parent directory is the data root. Pods run under a sandbox that denies
`<data root>/server` and `<data root>/agent`, and that deny is what keeps a pod out of the
datastore, the cluster CA keys, the registry store and the node credentials. A work dir under any
other name, such as `/data/k3sm/srv`, would sit outside the deny, so `k3sm server` and
`k3sm agent` refuse to start with it and the error names the path to use instead. An existing work dir must also be a real directory, not a symlink, with exactly that name on disk, so `Server` is refused behind `--work-dir .../server`. Symlinks higher in the path, such as macOS's `/var`, are fine. The defaults
and every layout `k3sm install` and `k3sm dev` create already follow this rule. To move an
existing work dir, stop the daemon, rename the directory to `server` (or `agent`) under the same
parent, and start it again with the new path.

### Node State the Sandbox Does Not Deny

The sandbox denies pods the `server` and `agent` directories of their own node's data root. Two
cases fall outside that deny:

- **`k3sm node`.** The standalone node has no work dir and names no state directory to the sandbox.
  The files it is given, such as its `--kubeconfig`, are covered only by the sandbox's fixed denies,
  such as `/Users`, and by their own file permissions.
- **A second role on the same Mac.** A node's pods are denied only their own node's data root. A
  second `k3sm server` or `k3sm agent` on the same Mac with another data root is not among the paths
  they are denied, and the same holds the other way round. Its state is then kept from them only by
  the sandbox's default deny and its file permissions.

### Single-Node Datastore Consistency

k3sm embeds **kine** over **SQLite (WAL)**. On a single node the datastore serves a **consistent LIST**;
under churn there is a **potential watch-staleness** risk that is **soak-pending** validation (the
dev-Mac churn soak). Until that soak is signed off, treat heavy-churn watch semantics as
accepted-with-known-issue rather than guaranteed. See [Backup & restore](backup-restore.md) for the
datastore operational model.

### Mesh MTU Spread and UDP Fragmentation

- Loopback pod aliases sit at MTU 16384. The mesh WireGuard tunnel sits at 1380.
- TCP: the kernel takes the MSS from the route to the destination, and the pod-CIDR routes inherit
  the tunnel MTU, so cross-node connections (IPv4, the only pod family) negotiate an MSS of 1340. k3sm enables no pf and loads
  no pf rule.
- UDP: datagrams up to 1352 bytes cross the tunnel whole. Larger ones are fragmented and delivered.
  With don't-fragment set, a larger send fails locally with `EMSGSIZE`.
- Two host kernel panics are on record, on two Macs running a node with the mesh active, both in
  the kernel's network packet-segmentation code. The cause is not established. One path that
  could reach that code is a connection that outlives the loopback alias of the pod or Service
  address it was opened to: the route then falls through to the mesh tunnel with a segment size
  taken from the 16384-byte loopback MTU. k3sm defends that path in two ways. Connections k3sm
  opens or accepts toward those addresses have their TCP segment size lowered to 1328 after
  connect, and when a pod's alias is torn down its address gets a blackhole route, so a lingering
  connection stays on loopback and its segments are dropped until it times out. No panic has been
  reproduced since both are in place. UDP above 1352 bytes has not been exercised under load, so
  avoid sustained large-datagram UDP across the mesh. A panic costs a reboot of the host.

### Thunderbolt Interconnect

The [interconnect](interconnects.md) lets opted-in Pods reach each other over a Thunderbolt cable
between Macs. It is alpha, not yet run on real Macs, and off until an admin arms it.

- Traffic on the cable is plaintext. Once armed, any device on a cabled port can reach and spoof
  interconnect addresses, because nothing on the wire ties an address to the Pod that owns it.
- NetworkPolicy does not cover interconnect addresses, and k3sm loads no packet filter.
- A Pod is reached over the cable only when it binds its interconnect address explicitly. A
  wildcard bind stays on the Pod IP.
- Only nodes with cluster index 0 to 30 get an address, so at most 31 nodes share the
  interconnect. A node above that is reported and left out.
- Each node holds one MLX rank and at most six other interconnect Pods.
- `vm` Pods cannot attach. Neither can `container-vm` Pods once that RuntimeClass ships; it is a
  planned RuntimeClass, one lightweight Linux VM per container, and no release includes it yet.
- An established connection on a pulled cable hangs until its own timeout, because the interface
  stays up. Only sharded MLX models move back to the mesh on their own.
- Cables must not form a loop. Loop members are marked and not used, because k3sm never turns on
  spanning tree.

## MLX / Apple-GPU Workloads

MLX and Apple-GPU workloads (the `MLXModel` CRD and the `mlx.k3sm.io/gpu` extended resource) have
their own page; see [MLX quickstart](mlx-quickstart.md). They are not covered by these general
user pages, and nothing here should be read as describing GPU behavior.
