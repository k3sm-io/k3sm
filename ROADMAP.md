# k3sm roadmap

> The roadmap is grouped by minor version: each block below is one minor release line, what it
> shipped or what it is planned to carry. When the plan changes, the block a feature belongs to is
> changed here, and the per-repo engineering ledgers stay the source of truth for delivery state.

k3sm is a macOS-native Kubernetes distribution for Apple Silicon, the macOS/arm64 analog of
[k3s](https://github.com/k3s-io/k3s). Pods run as **native Darwin processes**, with zero Linux and
no VM in the default path, isolated with macOS's own primitives (Seatbelt, `lo0`/vmnet,
wireguard-go, launchd, APFS) instead of Linux's (cgroups, namespaces, iptables, systemd,
OverlayFS). A `vm` RuntimeClass adds an opt-in path that boots `linux/arm64` OCI images in a
per-pod micro-VM (see v0.1, below).

Where a capability is implemented but not yet run live, this page says so. The trade-offs page is [**docs/user/limitations.md**](docs/user/limitations.md), which ships with
the docs today.

## v0.1 (shipped)

v0.1.0 was the public release (2026-09-01); v0.1.1 through v0.1.7 followed. [CHANGELOG.md](CHANGELOG.md)
has every release's notes.

### What the v0.1 line ships

Everything listed below is implemented and passes k3sm's own test suite. The single-node path is
complete: the Virtual Kubelet node, the embedded control plane, and pod isolation/resource
fidelity. The isolation checks are the strongest evidence so far. Run against a root install on
macOS 26.5, all **13 required conformance criteria passed**, together with the full
install/uninstall lifecycle checks. The two-Mac features are being tested on hardware as part of
release engineering. What ships:

- **Native Darwin-process pods, zero Linux on the default path.** OCI images ship an arm64
  Mach-O payload (never `/System`); the runtime `posix_spawn`s them **in place at host paths**,
  with no chroot, and stays SIP-compatible. *(on macOS 26.5.1)* Linux images run too, opt-in,
  under the `vm` RuntimeClass below.
- **Seatbelt isolation.** A generated **default-deny SBPL profile** per pod (read `/System`+the pod
  dir, write only the pod's APFS data volume). The profile does not filter the network: a native pod
  can reach any pod IP, any Service and any outside address.
- **One `k3sm server`.** A single binary embeds the upstream apiserver / scheduler /
  controller-manager (built from source for darwin/arm64) over **kine → SQLite**, plus the Virtual
  Kubelet Darwin node, a userspace Service proxy, and DNS.
- **Pod networking.** IP-per-pod on `lo0` aliases (XNU preserves the bound source IP, so nothing
  is NATed), a userspace ClusterIP/NodePort Service proxy, and a per-node DNS resolver.
- **Multi-node mesh.** A **wireguard-go** userspace mesh over root utun; peers join with one token;
  public keys distributed via a `MeshPeer` CRD. *(the join flow, the worker side, and the server's
  own mesh device are built; cross-node Pod traffic passes on a two-Mac rig, 2026-09-01)*
- **Local-path storage.** A local-path provisioner with node-affinity PVs + StatefulSet identity.
- **RBAC + admission.** `Node,RBAC` authorization with `NodeRestriction`, and admission guardrails
  (workloads must select `kubernetes.io/os=darwin`). *(implemented; the live RBAC flip is checked
  on a dev Mac)*
- **`vm` RuntimeClass.** A fail-closed dispatch to a
  Virtualization.framework Linux micro-VM for `linux/arm64` images (e.g. Postgres): the RuntimeClass,
  the fail-closed backend selection, the capability labels, the scheduler overhead accounting, and
  PVC-backed storage. Covered (see
  [docs/user/limitations.md](docs/user/limitations.md)): boot and restart, `kubectl logs`/`exec` with
  exit-code propagation, PersistentVolumeClaims that survive a hard hypervisor kill, in-guest cluster
  DNS, per-container CPU and memory, and a Service routing to a `vm` pod through its ClusterIP.
  Shipped at v0.1.0 (tagged 2026-09-01), `linux/arm64` only. An `amd64` image is refused at pull
  rather than started and left to crash, on either the native or the `vm` path. See v0.2.
- **A built-in image build engine.** `k3sm builder up|down|delete` manages a guest-root buildkitd
  engine inside a `vm`-RuntimeClass micro-VM with a PVC-backed cache; `k3sm build` auto-routes any
  Dockerfile with `RUN` (or another engine-only verb) through it while a COPY-only Dockerfile keeps
  the native fast path, and `k3sm builder buildx` exposes the bundled, pinned buildx directly. You
  install only k3sm, then build and run containers with no separate container engine. The full loop
  is a RUN build → OCI export →
  `k3sm image push` → a Pod running the result.
  `linux/arm64` only; `linux/amd64` under guest Rosetta is not wired (see Not yet assigned, below). The
  buildkitd image currently defaults to the pinned upstream digest rather than the (still-private)
  k3sm GHCR mirror, and buildx ships as a verified prebuilt asset rather than source-built; both are
  the remaining packaging work.
- **HA control plane (experimental).** Since v0.1.7 two Macs can share the control plane on
  embedded etcd: `k3sm install --cluster-init` on the first server and `k3sm install
  --server-join` on the second, each server's pod range coming from its `--mesh-ip`. Two servers
  tolerate no failures, workers stay attached to the server they joined through, and a leader
  lease lost to quorum loss is still counted as a crash. The external-datastore path (kine to
  Postgres) was removed in v0.1.6, and single-node installs keep the SQLite-backed datastore.
- **Conformance hardening.** As close to standard k8s as the Darwin substrate
  allows: per-pod IPs (headless/SRV/StatefulSet DNS), an in-process Ingress controller +
  LoadBalancer, native sidecar containers, Job/CronJob fidelity, Pod Security Admission + audit
  logging, node lifecycle Events. Checked against k3sm's own synthetic-conformance criteria, which
  is **not** a CNCF `[Conformance]` pass (the default path, which the suite targets, runs no Linux
  containers). [`docs/conformance-profile.md`](docs/conformance-profile.md) is the self-assessment,
  mapping targeted feature classes to a passing criterion or a documented ceiling.
- **Native Apple-Silicon ML serving with MLX (the GPU-operator analog for Mac).** Schedule
  and serve ML models on Apple GPUs / unified memory with first-class Kubernetes semantics: an
  **`MLXModel` CRD** (`mlx.k3sm.io/v1alpha1`), an `mlx.k3sm.io/gpu` **extended resource**, and an
  in-binary operator that reconciles a model to a StatefulSet + Service serving an
  `/v1/chat/completions` API. *(22 of 22 checks pass on an
  Apple GPU, including a model-hub weight
  download under a default-deny Seatbelt profile and a clean deletion)*

### v0.1.0, the public release (2026-09-01)

- Install arrives in three generations, in shipping order: *(1)*
  `curl -fsSL https://k3sm.io/install.sh | sh`, a checksum-verified release tarball handed to
  `sudo k3sm install` (a curl download carries no quarantine xattr); *(2)*
  the k3sm app, a Developer ID signed, notarized download from k3sm.io; *(3)* a signed, notarized `.pkg`. Underneath it are goreleaser,
  [user docs](docs/user/), and the website.
- `k3sm image load` / `k3sm image import` ingest docker-save
  tarballs and OCI layouts (the `docker buildx -o type=oci` output) into k3sm's image store, and
  `k3sm build` packages native darwin/arm64 binaries from a COPY-only Dockerfile subset
  (`RUN` arrives with the vm-backed builder, see What the v0.1 line ships, above).
- Standard **linux/arm64 images**
  run as `vm`-RuntimeClass pods, one lightweight micro-VM per pod, with `kubectl exec/logs/top`,
  PVC-backed persistence, Service/DNS reachability, readiness probes, and private-registry
  pulls. A whole multi-part app's containers run this way, as unmodified images with a three-line
  manifest adaptation (`kubernetes.io/os: darwin` + `runtimeClassName: vm`).
  *(it was run and passed against the released build, see What the v0.1 line ships, above;
  published performance figures and the remaining gaps are under Not yet assigned, below)*
- linux/amd64 images do not run on any path yet. Running them needs Rosetta-for-Linux
  translation inside the guest, cut from the first release so the arm64 path could
  ship on its own. There is no emulation fallback, because no user-mode x86 emulator exists for a Darwin host. An
  amd64-only image is refused at pull with a no-matching-platform error rather than started and
  left to crash, and a node that cannot translate does not advertise that it can.
  *(scheduled for a v0.1.x follow-up)*

### v0.1.6 and v0.1.7

- **v0.1.6.** Hosts survive heavy pod-network traffic: TCP connections on the pod network have
  their segment size lowered after connect, and a torn-down pod's address is blackholed, so an open
  connection fails cleanly instead of re-routing onto the mesh interface and triggering a macOS
  kernel panic. A shadow set of re-signed shell utilities makes mounted paths work for `tar`, the
  usual coreutils and recursive walks (`rm -r`, `ls -R`, `find`, `cp -R`). Native Pods run `curl`
  and other TLS clients. The server's node runs as `system:node:<name>` under the Node authorizer.
  The node evicts Pods under memory pressure, one at a time. Container logs are written to disk in
  the CRI format, and a resident shim keeps container output and exit status. `k3sm status`
  reports the data volume, and `k3sm install --data-volume` puts the data root on a size-capped
  APFS volume. Two alphas ride along: the groundwork for Thunderbolt direct links between Macs
  (contracts and the networking library, not yet wired into the node) and sharded MLX models
  placed over the existing mesh, neither yet run on hardware.
- **v0.1.7.** A `vm` Pod answers on its pod IP from every node: its node holds the address and
  relays each TCP connection on the Pod's declared and Service-targeted ports to the guest, so
  Services reach `vm` Pods across nodes. The experimental two-server control plane above ships in
  this release.

## v0.2 (shipped)

v0.2.3 (2026-10-29) was the last release of the v0.2 line.

- **One image store and one name for it.** The server's registry becomes the single place the
  cluster's images live, under one flat reference, `registry-k3sm:6450/<repo>:<tag>`, that works
  the same in a Pod spec, inside native and `vm` Pods, and from every node. `k3sm build`,
  `k3sm image load` and the other image commands write to it, each node keeps only a pull cache,
  and an upgrade moves the images already on a node into the registry without losing any. The
  registry serves HTTPS with a certificate from the cluster CA, which every Pod already trusts, so
  no client needs an insecure-registry setting. The macOS app's Images view shows the registry. An
  opt-in NodePort exposes it off the cluster.
- **Pushing from inside a Pod.** A Pod pushes with its own ServiceAccount token, in a namespace
  that opts in with a label and a RoleBinding, into a repository prefix that namespace owns.
  Reads stay anonymous; no shared push password is handed out.
- **Managed updates.** `k3sm update check` and `k3sm update apply` roll the cluster to a release
  node by node, and each node installs only a payload its server signed.
- **A real stop and start.** `sudo k3sm stop`, `start` and `restart`, with a stop that holds
  across a reboot.
- **Operations.** `k3sm status top`, `kubectl top` through the bundled metrics-server, build
  history and cancellation, LoadBalancer Services on every node, and scheduled etcd snapshots on
  HA servers.
- **The k3sm app.** A Developer ID signed, notarized disk image: drag `k3sm.app` into
  Applications for a second way to install k3sm beside the command line. While k3sm runs, a
  menu-bar item shows status and offers stop, restart and logs (and, on a server, a command that
  copies a join command for a worker). The window handles first-time setup, lists workloads,
  images, builds and services, offers a newer k3sm release, and uninstalls. The command-line
  install stays exactly as it is. The app ships from v0.2.2, the first published v0.2 release.
- **Local-only by default.** A new install answers NodePort, LoadBalancer and ingress traffic on
  this Mac and the cluster mesh only. `sudo k3sm network lan on` opens those listeners to the
  networks the Mac is attached to, `k3sm network lan status` reports the setting, and the app has a
  matching switch. An existing install keeps LAN access on across an upgrade.
- **Thunderbolt interconnect (alpha).** `k3sm interconnect enable` arms a Thunderbolt cable
  between Macs as an opt-in network beside the mesh. A Pod opts in with the `k3sm.io/interconnects`
  annotation, a sharded `MLXModel` places its ranks on it with `spec.distributed.interconnect`, and
  `k3sm doctor` and `k3sm status` report it. Experimental.

## v0.3 (shipped)

v0.3.1 was released on 2026-12-15. It is the first published v0.3 release.
[CHANGELOG.md](CHANGELOG.md) has its notes. Two capabilities this line was planned to carry are not
in v0.3.1 and are listed under "Still planned for the v0.3 line", below.

### What v0.3.1 ships

- **An encrypted keystore on the server.** `sudo k3sm keys put|list|show|rotate|rm|rewrap` keeps key
  material encrypted at rest under a master key k3sm creates, with scope-qualified names
  (`system/<name>`), versions you can roll back to, and a record of deletions that keeps an old copy
  of an entry from coming back. `sudo k3sm keys deliver` hands an entry to the cluster as an `Opaque`
  Secret in a namespace you name, and the server keeps that Secret at the entry's current version, so
  a rotation reaches it within a minute. The keystore also has a scope for each login account, stored
  encrypted under the same master key, and root maintains those scopes. v0.3.1 does not serve them:
  no account can reach its own scope yet.
- **Hardware names for the GPU and the chip.** A node advertises the GPU as the `k3sm.io/gpu`
  extended resource, with `k3sm.io/gpu.present` and `k3sm.io/gpu-memory-gb` labels on a node that can
  grant a Pod the GPU, and `k3sm.io/chip`, `k3sm.io/chip-family` and `k3sm.io/memory-gb` labels on any
  node with a usable Metal device. A chip label alone does not mean a Pod can have the GPU; request
  `k3sm.io/gpu` for that. The `mlx.k3sm.io/*` names are unchanged and still advertised beside the new
  ones, so a hand-written Pod keeps working while you move it over. They retire in v0.4 (see below).
- **The app checks for new releases.** The k3sm app checks a release index signed with the
  project's Developer ID for a newer release of itself and of k3sm, and says so. On a server, the app
  can also roll the cluster to the k3sm release it carries with `k3sm update apply --version <tag>
  --pin-sha256 <digest>`, the digest taken from the app's signed record. Installing a release in
  place comes after it. A Privacy page lists what the check sends.
- **Developer mode.** A build from source can be installed over an existing install: `k3sm install
  --developer-mode on` stops comparing the signature of the k3sm that runs as root with the installed
  one, a development build of the app opens beside it, and `k3sm status` shows a `developer-mode` row
  while it is on. `k3sm install --developer-mode off` turns it off, and so does installing a signed
  release (through the app, every program must be signed by one Developer ID team, the installed
  build's team if it has one).
- **Update channels.** `stable` (the default, tagged releases only) and `rc` (release candidates
  too), set once for the cluster with `k3sm update channel`. `k3sm update check`, `k3sm update apply`
  and `k3sm status` follow the cluster's channel, and a channel changes what is offered and never
  starts a roll.
- **Developer builds rank in the version order.** A k3sm built from source reads as a pre-release of
  the next patch (`0.2.4-0.<stamp>-<commit>`), below every release candidate and release of that
  version. The app's developer build uses the same shape instead of `0.0.0`, so a developer app and a
  developer k3sm rank against releases the same way.
- **Terminals inside native Pods.** A process in a native Pod can allocate its own pseudo-terminals
  and open `/dev/tty`, so terminal UIs and terminal multiplexers run inside a Pod. A Pod can open only
  the terminals it allocated.
- **Publishing a Pod's volume to a Mac user.** An `expose.k3sm.io` inline volume puts a Pod's files
  at a path on the host that one named account can reach. The node admin grants it per account and
  namespace with `sudo k3sm expose allow`, takes it back with `sudo k3sm expose revoke`, and lists
  grants with `k3sm expose list`.
- **Scheduling that notices a busy Mac.** New unpinned Pods prefer a node whose Mac is not CPU-busy.
  Each node reports a `HostCPUBusy` condition and a `PreferNoSchedule` taint while it is.
- **A cooperative node budget, first part.** Nodes report a `SoftPressure` condition: an early
  warning, graded on a ladder of available memory, the memory compressor, swap growth, free space on
  the swap and data volumes, and free process IDs, which taints and evicts nothing. A node also
  publishes its budget on its own Node and in `k3sm status -o json`, and a node under memory pressure
  refuses a new BestEffort Pod. Nothing sets a node's budget policy yet.
- **A registry k3sm owns.** The cluster registry is k3sm's own OCI registry server, served by the
  `k3sm` binary itself in place of the bundled third-party server, with the same pushes, pulls, tags
  and cross-repository mounts, garbage collection that runs while pushes continue, and an image prune
  that leaves alone anything a push changed in the meantime. A layer pushed to several repositories is
  stored once, so the move does not cost more disk, and images already in the registry stay where
  they are across the upgrade.
- **Models in the cluster registry.** `k3sm model push` stores a model once in the cluster registry,
  one layer per weight file, with quantization variants under one name. `k3sm model import
  hf://<org>/<repo>` imports a model repository from a public model hub at a pinned revision and
  verifies every file, and `k3sm model ls` lists models with their size and quantization. A Pod can
  mount a stored artifact read-only, an `MLXModel` serves a stored model from `spec.artifact`, and the
  registry caps and reclaims artifact space by type.
- **LAN access that expires and says what it exposes.** `sudo k3sm network lan on --for <duration>`
  turns LAN access on for at most 24 hours, after which the node turns it off by itself. `k3sm
  network lan status` lists the sockets a LAN peer can reach that LAN access does not move:
  host-network pods, pod processes bound to an explicit address, macOS services, and the node
  daemon's own control-plane ports.
- **Nodes that sleep say so.** A node holds a power assertion so a Mac on AC power does not
  idle-sleep under its Pods. When the Mac sleeps anyway (on battery, or a forced sleep), the node
  publishes a `Sleeping` condition and sleep and wake Events, so a node that goes NotReady while
  asleep says why.

### Still planned for the v0.3 line

- **llama.cpp serving.** A second native model-serving engine beside MLX: a model resource names a
  GGUF model and its serving settings (context size, parallel slots, GPU layers), and k3sm runs
  llama.cpp's own server, which speaks the common chat-completions API, for it as a native Pod on
  the Mac's GPU, behind a Service, the same way `MLXModel` runs an MLX model.
- **Media engines and the Neural Engine.** The media engines become countable resources for video
  work, and node labels report whether the Neural Engine and Apple's on-device model are available.
  The GPU, chip and memory names are in v0.3.1 (above); these are not.

## v0.4 (planned)

- **De-EXPERIMENTAL HA.** The headline of this line, once it has been run on two Macs on embedded etcd.
- **Multi-node graduates.** Multi-node clusters leave EXPERIMENTAL together with the two-server
  control plane.
- **The old GPU names retire.** `mlx.k3sm.io/gpu` and the `mlx.k3sm.io/*` node labels are removed
  in favor of the engine-neutral names v0.3 advertises beside them. This is a breaking change, and
  the release notes say how to move a hand-written Pod to the new names.

## Not yet assigned to a minor version

- **`linux/amd64` in the build engine, via guest Rosetta.** The managed buildkitd builder (see
  v0.1, above) builds `linux/arm64` only today; targeting `linux/amd64` needs the same
  in-guest Rosetta translation the `vm` RuntimeClass itself doesn't have yet (see Limitations).
- **ANE.** Apple Neural Engine serving, pending a stable public API (CoreML-only today).
- **DRA.** Dynamic Resource Allocation for GPUs, once extended resources have shipped.
- **A serving fleet for MLX models.** Multi-model, multi-worker inference above `MLXModel`: an
  `/v1/chat/completions` frontend, worker discovery, and routing that prefers the worker already
  holding a request's prefix. The control plane is an upstream open-source inference-serving stack
  (Apache-2.0) run as `vm` Pods, with the workers native beneath it on the GPU. It is the layer
  the two bullets below would attach to: distributed inference is what a fleet would route
  across, and autoscaling is a planner sitting above one. `MLXModel` stays the one-object way to
  serve a single model.
- **Direct links.** Macs cabled together over Thunderbolt find each other on the cable. On top of
  the link graph, an `MLXModel` can be sharded across cabled Macs (the reserved
  `MLXModel.Distributed` seam, one rank per Mac) on MLX's `ring` backend. The `jaccl` backend over
  RDMA follows where macOS exposes it, which today means Thunderbolt 5 Macs on macOS 26.2 or later
  with RDMA enabled once in macOS Recovery.
- **Local-only on untrusted Wi-Fi.** An opt-in setting in the app switches LAN access off when the
  Mac joins a new or open Wi-Fi network, and posts a notification with an Allow on this network
  action that remembers the network. Workloads keep running for this Mac and the mesh. It is a
  convenience, not a security boundary.
- **Typed credentials, and keys without sudo.** The keystore's record format already has token, SSH
  key and OAuth kinds, but no `k3sm keys` command creates or reads one yet, so v0.3.1 stores
  `opaque` and `ed25519` entries only. Planned: storing typed credentials and delivering them to Pods.
- **Keys in your own scope, without sudo.** The server serves a per-user socket so a login user
  puts and reads keys in their own scope without `sudo`, and only that user's namespaces' Pods
  receive them. The per-user scopes are stored in v0.3.1 and the socket is not served.
- **darwin/amd64 pod payloads under host Rosetta.** The native path also runs darwin/amd64 pod
  payloads under the host's Rosetta. It was planned for v0.3 and v0.3.1 does not carry it.
- **A cluster-wide node budget.** A cluster-wide `NodeBudget` resource and a node-local page that
  applications read through C++ and Swift client libraries, so batch work can slow down or be asked
  to stop gracefully before the node's hard eviction fires. It builds on the `SoftPressure` signal
  v0.3.1 ships.
- **Serving a model with its network off.** An `MLXModel` that serves a model from the cluster store
  with the Pod's network egress off, and a sharded rank that fetches only the weight files its shard
  needs.
- **A dedicated root updater.** Managed updates are unpacked today by the root network helper. The
  planned updater is a separate small root program that checks every binary against the project's
  Developer ID requirement and the cluster's signing certificate before it activates a version,
  refuses any version older than the newest it has run (rolling back to the previous version stays
  possible), and keeps the previous version in place.
- **WebAssembly workloads.** `runtimeClassName: wasm` runs a WASI module or component as a native
  pod inside a small host process that embeds the wasmtime engine. Core modules get WASI preview 1;
  components get WASI 0.2 and can serve HTTP on the pod IP. Such pods schedule only to Macs that
  advertise the capability, and they run under the default ad-hoc signature policy only. A pod can
  ask k3sm to verify a cosign signature on its module image against a key the pod names, and is
  refused when that check fails; without it, the module is checked for integrity and its
  provenance is not. This is a convenience sandbox beside
  the native path and is no tenant boundary, so untrusted workloads still go to `vm`. There is no
  shell inside a module, so `kubectl exec` has nothing to reach.
- **Autoscaling.** Scale-to-zero / activator-fronted model serving.
- **Published `vm` performance figures and the remaining `vm` gaps.** Measured numbers for VM boot
  latency (which is the restart cost), the Rosetta non-TSO ratio and virtiofs I/O against native
  APFS, with the remaining ceilings either closed or documented: per-pod network segmentation
  between micro-VMs and host-path sharing.

## Non-goals

- **Not a Linux-container runtime.** k3sm runs native Darwin processes. Linux images run only
  under the `vm` RuntimeClass (a separate micro-VM stack, `linux/arm64` only), never
  the default path.
- **A single node is one trust domain.** Same-node pods share `lo0` and a uid. Seatbelt bounds
  filesystem/network *reach*, but there are no per-pod network namespaces or uid isolation.
  Untrusted multi-tenancy is out of scope for the native path; the `vm` RuntimeClass is the
  intended boundary.
