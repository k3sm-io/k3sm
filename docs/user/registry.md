# The cluster registry

Every k3sm server runs its own small **OCI registry**, the cluster's one image store. It is k3sm's own, served by a `k3sm registry serve` child process the server runs, with no separate registry program to install or run. It serves the OCI distribution API, collects its own garbage, and takes writes through the push gate. You push a locally
built image to it and a Pod pulls it back through the ordinary Kubernetes image path, including
`imagePullPolicy: Always`, the digest index, and real pull failures.

Inside the cluster it has one name, on every node and in every namespace:

```
registry-k3sm:6450
```

That address serves **HTTPS**, under a certificate issued by the cluster's own CA, the same CA
every Pod already trusts for the Kubernetes API. On the Mac you keep using `localhost:6450`.

It is **on by default** on port 6450. Choose another loopback port with `--registry-port`, or turn
it off with `--registry-port 0`:

```sh
k3sm server --registry-port 0
```

`k3sm dev` clusters run it on a per-instance port, so a disposable dev cluster is always a push
target.

## Why It Exists

Putting an image straight into a node's store is the fastest way to try something, but it steps
around every image semantic Kubernetes defines: the node already has the
content, so `imagePullPolicy: Always` pulls nothing, a moved tag is never noticed, and a broken
reference fails at a different place than it would in a real cluster.

A registry puts those semantics back. The image travels the same way it would from a public
registry. This one happens to live on your server Mac, and `k3sm build`, `k3sm image load` and
`k3sm image import` record there for that reason.

## Finding It

The cluster publishes its own address. k3sm writes the standard `local-registry-hosting` ConfigMap
into `kube-public`:

```sh
kubectl get configmap local-registry-hosting -n kube-public \
  -o jsonpath='{.data.localRegistryHosting\.v1}'
```

```yaml
help: https://k3sm.io/docs/user/registry/ (the in-cluster name serves HTTPS; trust
  the cluster CA, a Pod's service-account ca.crt)
host: registry-k3sm:6450
hostFromClusterNetwork: registry-k3sm:6450
hostFromContainerRuntime: localhost:6450
```

`host` and `hostFromClusterNetwork` are the address for anything running **inside the cluster**.
`hostFromContainerRuntime` is the address the node's runtime pulls from on the server.

On a single Mac that hosts no Linux guests there is nothing listening off loopback, so no in-cluster
name is published: `host` is `localhost:6450` and `hostFromClusterNetwork` is absent.

`k3sm status` shows the registry's row: the loopback port, the in-cluster name, that it serves
HTTPS, and when the serving certificate expires.

## The Name Must Carry the Port

Write `registry-k3sm:6450/app:v1`, never `registry-k3sm/app:v1`. An image reference whose first part
has no port and no dot is a repository on the default public registry by the OCI rule, so `registry-k3sm/app` is
pulled from there, not from this cluster.

## Pushing From the Mac

`k3sm build`, `k3sm image load`, `k3sm image import` and `k3sm image push` write to the cluster
registry with a push token for the `builder` ServiceAccount, minted through your kubeconfig for each
command (see [Who can mint a token](#who-can-mint-a-token)). You need no credential on the command
line:

```sh
k3sm build --tag myapp:v1 .                               # recorded as registry-k3sm:6450/myapp:v1
k3sm build --tag myapp:v1 --format oci --output ./myapp-layout .
k3sm image push ./myapp-layout registry-k3sm:6450/myapp:v1
```

A bare tag, `registry-k3sm:6450/...` and `localhost:6451/...` all name the cluster registry. Where
the upload goes depends on the Mac:

- On the server it goes to the push gate on loopback, `127.0.0.1:6451`. The gate checks the token
  and hands the write to the registry. It always runs, with or without workers or Linux guests.
- On a worker it goes to the server's cluster address on port 6450, the endpoint of the
  `registry-k3sm` Service.

Both serve HTTPS under a certificate from the cluster CA that names `registry-k3sm`, and k3sm
verifies it against the CA in your kubeconfig. The gate's port is the registry port plus one: 6451
with the default `--registry-port 6450`.

A Mac with no kubeconfig stops with an error that names the fix (see [On a worker](#on-a-worker)).

Reference the image like any other:

```yaml
apiVersion: v1
kind: Pod
metadata:
  name: myapp
spec:
  containers:
    - name: app
      image: registry-k3sm:6450/myapp:v1
      imagePullPolicy: Always
```

The Mac does not resolve `registry-k3sm`, and does not need to: every node maps that name to the
registry itself.
From another Mac, see [Reaching It From Another Mac](#reaching-it-from-another-mac).

`k3sm image tag` writes as you, through the push gate with your builder token, like a push.
`inspect` and `save` read the registry's own loopback listener anonymously, so they run on the
server, as any account. `untag` deletes, and the push gate never forwards a delete, so it needs the
server's per-boot credential, `<work-dir>/registry/push-credential.json` (mode `0600`): run it on the
server as root, `sudo k3sm image --work-dir /var/lib/k3sm/server untag <tag>`. That credential is
regenerated on every server start. An account that can read it uses it for all four verbs.

## macOS app bundles

The standalone [app-bundle.sh](../../hack/app-bundle.sh) helper publishes signed macOS
apps under `apps/` in this registry. Each tag names an OCI manifest with artifact type
`application/vnd.k3sm.app.bundle.v1`, an OCI empty config and one
`application/vnd.k3sm.app.bundle.v1+zip` layer, titled `bundle.zip` for OCI artifact clients. The layer is a macOS `ditto` archive
containing the top-level `.app`. The bundle's executable modes, symlinks and signature
travel together. Registry storage, tag resolution, quotas and garbage collection use the
same paths as images. A pod can consume the archive as data. The archive is not a pod
root filesystem. To discover published app tags and their digests while the catalog streams:

```sh
k3sm image ls -o ndjson | jq -c 'select(.type == "image") | select(.repository | startswith("apps/")) | {repository,tag,digest}'
```

On the building Mac, publish a completed bundle to a channel tag. On the receiving Mac,
fetch it once or leave a foreground watcher running. Both Macs need the helper file and
k3sm. The helper uses tools supplied by macOS 26, including Bash, jq, curl and ditto.

```sh
# Publisher, after the build and signing step succeeds
./hack/app-bundle.sh push ./Example.app apps/example:dev

# Consumer, in a writable directory
./hack/app-bundle.sh pull apps/example:dev ./Example.zip
./hack/app-bundle.sh watch apps/example:dev ./Example.zip 60
```

Push makes a private copy of the bundle, verifies its code signature, packages it and
uploads through the existing `k3sm image push` credential path. The publisher needs
temporary space for that copy and the archive. Use a trusted temporary directory and
a trusted download directory, owned by the caller. The helper rejects group- or
world-writable directories; give other users no write access through ACLs or parent directories. The cluster accepts archives up to the
registry's configured limits; the helper caps an archive at 8 GiB. A build pipeline can
run the publish command after each successful build. Only completed pushes move the tag.
Any principal authorized to write the repository can move it. Use a separate version
tag for builds that should remain reachable through garbage collection.

The push prints a manifest digest. To download that exact build, replace `:dev` with
`@sha256:<64 lowercase hex digits>` in the pull command. The downloader checks a pinned
manifest against its digest, validates the artifact type and layer descriptor, and checks
the archive length and SHA-256 before renaming a private temporary file over the destination.
Only the archive is downloaded. A program that installs it must independently verify
the publisher identity it expects, such as a Developer ID Team ID, and its installation policy.
An ad-hoc signature also passes the publisher's structural signature check.

Watch resolves the tag every 60 seconds by default. It checks an existing local archive
against the advertised layer and skips downloading an identical file. A failed read keeps
the last complete archive and retries on the next poll. The adjacent `.lock` file serializes
writers for that destination. Stop the watcher with Control-C. Watch does not extract,
replace or launch a GUI, so a new build cannot interrupt a running app.

On a cluster Mac, pull uses the cluster CA from the current k3sm kubeconfig and the ready
endpoint of `k3sm-registry/registry-k3sm`. That identity needs permission to get the named
EndpointSlice. In a native macOS pod, include the helper and its system tools; pull and watch
use the mounted service-account CA and the registry Service’s fully qualified DNS name directly, with anonymous HTTPS
reads. `REGISTRY_K3SM_SERVICE_PORT` may supply a different published port. Blob reads are
confined to the selected repository on that TLS endpoint.

## Pulling

Pulls are anonymous. The node's runtime pulls with no credential at all, which is what lets a Pod
reference an image here with nothing configured.

The registry also holds copies of public images. `k3sm image pull docker.io/library/nginx:1`
copies the image to `registry-k3sm:6450/docker.io/library/nginx:1`, and a node whose pull of the
public name cannot reach that registry at all (a DNS failure, a refused connection, a timeout)
pulls the copy instead. An answer from the public registry, such as a 404 or a certificate the
node does not trust, is never replaced by the copy. See
[Naming and Reading Images](images.md#naming-and-reading-images-tag-untag-inspect-save-pull).

Pushes are authenticated. Together those two are the whole access model. Anyone who can reach the
registry can read the images this cluster runs, and only a user holding a builder token (see
[Pushing With Other Tools](#pushing-with-other-tools)), or a Pod the cluster's RBAC allows to push (see [Pushing From Inside a Pod](#pushing-from-inside-a-pod)),
can put a new one there.

A pull is a read, so it is timed differently from a push. If the registry behind the gate sends no
response headers within 30 seconds, the gate closes the connection without an error status, or
answers 502 where it cannot take over the connection, and logs the warning
`ingest registry gate could not reach the local registry`. A pull the client itself gave up on is
not logged as a warning. A node's runtime reads a closed connection as this registry not having the
image and moves on to its next source, if it has one. The 30 seconds covers the registry's response
headers only, not the time a transfer takes once the registry has started to answer. If the
registry starts an answer and the gate then waits 5 minutes for its next byte, the gate cuts the
connection and logs a warning. A slow answer that keeps moving is never cut, and time the gate spends
sending to a slow client does not count.

The cluster reaches the registry through the registry relay, a front that listens on the
server's cluster network address and on its guest network's gateway address, terminates TLS, and
hands each request to the push gate, which passes reads through to the registry and checks every
write. (The listener on `127.0.0.1:6451` for the server's own Mac is built from the same code, so
the limits below apply to it too and its warnings name that address.) A pull through it is cut if the transfer makes no
progress for 5 minutes, and so is a push body sent through it. A slow transfer that keeps moving
is not cut mid-layer, because a node cannot resume a cut layer and would download it again from
the start. Separately, the relay does not keep a connection open for ever. Once a connection is
more than 10 minutes old, or has carried 100 requests, the relay closes it after the response in
progress finishes. A response is never cut short for this. The relay serves 256 connections at
once on each address it listens on, and one client address may hold 64 of them. A pull that
arrives through the registry's Service address counts as coming from the node it came from, so
that node's Pods share its 64. A connection past that client's share is closed at once, and when
all 256 are held a further connection waits, with no error, until one frees.

While a connection waits like that, the relay applies a rate floor of 8 KiB/s to the pulls it
holds. The rate is the bytes of a response sent to the client, divided by the time spent waiting
for the client to take them, averaged over the last 5 to 10 minutes of the response. Time spent
waiting on the registry behind the relay does not count, so a slow registry never makes a client
look slow. At most once every 5 minutes on each address, the relay cuts the slowest pull below the
floor, and the node pulling it downloads that layer again. The cut takes effect when the write in
progress to that client returns, so a client that has stopped reading altogether is freed by the
5 minute cut above instead. A connection younger than 5 minutes, or a response that has sent less
than 2.4 MB, is never cut this way, and neither is a connection between two responses. While a
slot is free, no pull is cut for being slow, whatever its rate or however long it pauses. A pull
over the cluster network at 64 KiB/s is eight times the floor. The rate counts bytes once the
Mac's network stack has taken them, so a client that slows down can stay above the floor for up
to about 15 minutes of its response. A waiting connection whose client has already given up still
counts as waiting until a slot frees. One cut every 5 minutes frees slots slowly when many clients
are below the floor. The floor and its window are fixed in this release; changing them takes a new
build.

The relay writes these cases to the server log as warnings. Search the server log for these
messages. `ingest registry relay is at its connection limit` means all 256 are held, and
`ingest registry relay refused a connection` means a client already held its 64. Each of those
names the address it listens on and is logged at most once a minute for that address.
`ingest registry relay cut a stalled connection` means the 5 minute cut closed a connection, and
it is logged once for each connection cut. `ingest registry relay cut its slowest connection`
means the rate floor cut a pull for a waiting connection. It names the client, the bytes and the
time the rate was measured over, and is logged at most once a minute for that address. The
refused-connection line names the first client
refused in that minute, which may not be the only one. These lines show that the limits were
reached. A client that keeps its connections above the floor still holds its share, and clients
on several addresses can still hold all 256 between them.

## Models

`k3sm model push <dir> <name>[:tag]` stores a model directory in the registry as a
[ModelPack](https://github.com/modelpack/model-spec) artifact under `registry-k3sm:6450/models/<name>`,
one uncompressed layer per file, and `k3sm model rm <name>[:tag]` removes the tag. Run
`k3sm model --help` for the files push refuses.

`k3sm model ls` lists every tag under `models/` whose manifest is a ModelPack artifact:

```sh
k3sm model ls             # a table
k3sm model ls -o json     # the same, as a versioned document
```

```text
NAME      FORMAT       QUANT   PARAMS  SIZE     FILES  SHARDS  DIGEST
llama:v1  safetensors  4bit    -       4.2 GiB  9      2       sha256:54f859a80552
qwen:q4   gguf         Q4_K_M  7B      4.4 GiB  2      1       sha256:fd6616d87d32
```

The listing reads each model's manifest and its small config document, never the model's files, and
over your own credentials, as `k3sm image ls` does. **SHARDS** is the number of weight files: 1 for a
single file, N for a split safetensors or GGUF set. **QUANT** and **PARAMS** are copied from the
model's own `config.json` when it is pushed, and only when it records them: a string `quantization`,
the `quant_method` in a model's `quantization_config`, or MLX's `quantization.bits` (shown as `4bit`),
and a string `paramSize`. A value is kept only when it is at most 64 characters of letters, digits and
`. _ + -`. A `config.json` larger than 1 MiB, or one that is not a JSON object, gives no metadata and
the push still succeeds. A model whose MLX quantization was pushed by an earlier k3sm shows `-` until it
is pushed again.

`-o json` writes:

```json
{
  "schemaVersion": 1,
  "registry": { "name": "registry-k3sm:6450", "reachable": true },
  "models": [
    {
      "name": "qwen", "repository": "models/qwen", "tag": "q4",
      "reference": "registry-k3sm:6450/models/qwen:q4", "digest": "sha256:fd66...",
      "format": "gguf", "sizeBytes": 4718592000, "files": 2, "shards": 1,
      "quantization": "Q4_K_M", "paramSize": "7B"
    }
  ]
}
```

Every key on a model is always present, `""` or `0` when the model does not record it. A model whose
manifest or config cannot be read is still listed, with an `error` key (present only then) and no
metadata. A registry that does not answer gives `"reachable": false`, an `error` on `registry`, an
empty `models` list, and exit status 0. A listing walks at most 10000 tags; one that stops there
adds `"truncated": true` (absent otherwise) and ends the table with a line saying so. New keys may be added under the same `schemaVersion`; an
existing key never changes meaning.

## One Store for the Cluster

The registry runs on the **server**. With several servers, the first server, the one the others
joined, publishes `registry-k3sm`; the others run their own registry for local pushes and publish
nothing. Their own Pods pull `registry-k3sm:6450` from the first server's registry, like every
agent's do, never from the local one. Every node in the cluster reaches the same store under the same name, so an image pushed
once is pullable from any Mac, and every layer is verified against its digest exactly as it is on a
pull from a public registry.

Each node learns where that store is from the `registry-k3sm` EndpointSlice in `k3sm-registry`: the
first server's address and the port its registry listens on. A server started with another
`--registry-port` therefore still serves every reference to `registry-k3sm:6450`, because the port
in a reference never changes. A node reads the EndpointSlice when it starts, waiting up to 30 seconds
for a server that is restarting; a node that started while the server was down for longer maps the
name only after it restarts too.

The direction matters. The node running the Pod pulls from the server, so the server has to be up
and on the cluster network at the moment the pull happens. If it is off, the pull fails, and the Pod
reports the usual image-pull error.

## Using It From Inside a Pod

A process running **inside** a Pod, say a build running in the cluster, uses `registry-k3sm:6450`.
It is an ordinary Kubernetes Service in the `k3sm-registry` namespace:

```sh
kubectl get svc,endpointslice -n k3sm-registry
```

Cluster DNS answers the short name from every namespace, and each of these names the same Service:

```
registry-k3sm:6450
registry-k3sm.k3sm-registry:6450
registry-k3sm.k3sm-registry.svc:6450
registry-k3sm.k3sm-registry.svc.cluster.local:6450
<the Service's ClusterIP>:6450
```

The registry's certificate carries every one of those names and addresses, so a client verifies it
whichever spelling it dialled.

Trust the cluster CA. It is the Pod's service-account `ca.crt`, mounted at
`/var/run/secrets/kubernetes.io/serviceaccount/ca.crt` in a Pod that mounts its token (the
default), and the `ca.crt` key of the `kube-root-ca.crt` ConfigMap in every namespace. Each tool
takes it differently:

```sh
CA=/var/run/secrets/kubernetes.io/serviceaccount/ca.crt

# crane reads the system trust store, which Go takes from SSL_CERT_FILE on Linux,
# so this works in a Linux (vm) Pod
SSL_CERT_FILE=$CA crane ls registry-k3sm:6450/team/app

# oras takes the CA as a flag
oras pull --ca-file "$CA" registry-k3sm:6450/team/app:v1
```

For buildkit, the push is made by `buildkitd`, so the CA goes in its configuration file
(`buildkitd.toml`):

```toml
[registry."registry-k3sm:6450"]
  ca = ["/var/run/secrets/kubernetes.io/serviceaccount/ca.crt"]
```

Plain HTTP is refused. A client told to use HTTP (`--plain-http`, `--insecure`, or a `localhost`
special case) gets `400 Bad Request`; drop those flags.

A vm Pod needs the server to be running guests or to be on a mesh. The address the Service sends a
caller to is the server's cluster-network address, which is the mesh address on a multi-machine
cluster and otherwise the guest network's gateway. A single Mac with neither publishes no Service
at all.

## Pushing From Inside a Pod

A Pod can push to the registry with its own ServiceAccount token. No shared password is handed out:
the Pod presents a token the cluster minted for it, and the registry asks the cluster whether that
ServiceAccount may push that repository. Reads stay anonymous, as everywhere else.

A push is allowed only when all of these hold:

- The token is a projected ServiceAccount token minted for the audience `k3sm-registry`. The Pod's
  default API token is refused.
- The Pod's namespace carries the label `k3sm.io/registry-push`, whose value is the namespace's own
  name. That name is the namespace's repository prefix, so each prefix belongs to one namespace.
- The repository sits under that prefix, at least one level down. In the namespace `team`,
  `team/app` and `team/tools/app` are allowed, and `team`, `teamx/app` and `other/app` are not.
- The ServiceAccount is bound to the `k3sm:registry-pusher` ClusterRole in that namespace.

Deleting is never allowed from a Pod, whatever the grant. Delete images from the Mac.

Opting a namespace in is two steps. Labelling a namespace is a cluster-admin act. Any value other
than the namespace's own name is refused, so two namespaces can never share a prefix and overwrite
each other's images. To fix a namespace labelled with another value, relabel it:
`kubectl label namespace <ns> k3sm.io/registry-push=<ns> --overwrite`.

```sh
kubectl label namespace team k3sm.io/registry-push=team
```

```yaml
apiVersion: rbac.authorization.k8s.io/v1
kind: RoleBinding
metadata:
  name: registry-pusher
  namespace: team
roleRef:
  apiGroup: rbac.authorization.k8s.io
  kind: ClusterRole
  name: k3sm:registry-pusher
subjects:
  - kind: ServiceAccount
    name: builder
    namespace: team
```

k3sm ships the `k3sm:registry-pusher` ClusterRole with one binding. The `builder` ServiceAccount in the
`k3sm-registry` namespace is bound to it cluster-wide, for [pushes from a Mac](#pushing-with-other-tools).
No other ServiceAccount can push until a namespace binds it.

Because of that binding, whoever can run a Pod as `builder`, or get its token, can push to every
repository. So rights in the `k3sm-registry` namespace are a push right on the whole registry, and an
admission policy, `k3sm-guard-registry-namespace`, guards it. In that namespace the policy refuses these
requests from anyone but a cluster admin: the admin kubeconfig (the `system:masters` group), or a user
bound cluster-wide to the `cluster-admin` ClusterRole.

- Creating or changing a Pod. A Deployment or a Job is accepted there, but it gets no Pods, whoever
  created it.
- Creating or changing a RoleBinding or a Role.
- Requesting a ServiceAccount token with a role that covers every ServiceAccount there, as the built-in
  `edit` and `admin` roles do. The `k3sm:registry-builder-token` Role still works, for a user with no such
  wider role.

The policy judges new requests only. It removes nothing that is already there, and it does not stop
`kubectl exec` into a Pod that a cluster admin runs there. If the namespace holds a Pod, or a RoleBinding
or Role that k3sm did not create, the server logs a warning at each start that names them, your own
bindings of `k3sm:registry-builder-token` included. To see them, run
`kubectl get pods,rolebindings,roles -n k3sm-registry`. k3sm itself creates no Pod there, one RoleBinding
(`k3sm-registry-advert-reader`) and two Roles (`k3sm-registry-advert-reader` and
`k3sm:registry-builder-token`).

Give the Pod a token for the registry with a projected volume:

```yaml
apiVersion: v1
kind: Pod
metadata:
  name: build
  namespace: team
spec:
  serviceAccountName: builder
  containers:
    - name: build
      image: localhost:6450/team/buildtools:v1
      volumeMounts:
        - name: registry-token
          mountPath: /var/run/secrets/registry
          readOnly: true
  volumes:
    - name: registry-token
      projected:
        sources:
          - serviceAccountToken:
              audience: k3sm-registry
              expirationSeconds: 3600
              path: token
```

A native Pod's token file is re-minted once less than a fifth of its lifetime is left, and the check
runs about once a minute, so read the file again before each push. A Linux (`vm`) Pod's token is
written once at start and is never re-minted, so the job must finish its pushes within
`expirationSeconds`.

Log in with HTTP Basic: the password is the token and the username is ignored. Push to
`registry-k3sm:6450`, trusting the cluster CA as shown above. See
[What the token is exposed to](#what-the-token-is-exposed-to) before you rely on it.

```sh
REG=registry-k3sm:6450
CA=/var/run/secrets/kubernetes.io/serviceaccount/ca.crt
TOKEN=$(cat /var/run/secrets/registry/token)

# crane (a Linux Pod: Go reads SSL_CERT_FILE there)
export SSL_CERT_FILE=$CA
crane auth login "$REG" -u pod -p "$TOKEN"
crane push ./app.tar "$REG/team/app:v1"

# oras
oras push --ca-file "$CA" -u pod -p "$TOKEN" "$REG/team/app:v1" ./artifact.txt

# buildctl: credentials from the container client's config file, the CA from buildkitd.toml (above)
mkdir -p ~/.docker
printf '{"auths":{"%s":{"auth":"%s"}}}' "$REG" "$(printf 'pod:%s' "$TOKEN" | base64 | tr -d '\n')" \
  > ~/.docker/config.json
buildctl build --frontend dockerfile.v0 --local context=. --local dockerfile=. \
  --output "type=image,name=$REG/team/app:v1,push=true"
```

### What the token is exposed to

The token is encrypted on every hop. The registry's in-cluster address terminates TLS, so a token
sent to `registry-k3sm:6450` is never on the wire in cleartext, on the guest network, on the mesh,
or through the Service proxy, and a client that verifies the certificate against the cluster CA
cannot be handed to an impostor that lacks a certificate from that CA. What remains is the token's
lifetime: anything that reads the token file inside the Pod can push into that namespace's prefix
until the token expires. Ask for the shortest `expirationSeconds` the job allows, and keep untrusted
workloads out of namespaces that can push.

### Refusals

A refused push says why, in an OCI error body. Every status a push can get:

| Status | Meaning |
|---|---|
| `400` | The request path, query or request target is malformed, or the request was plain HTTP. |
| `401` | No token, a malformed token, an expired or otherwise invalid token, or a token minted for another audience. The response carries a Basic `WWW-Authenticate` challenge. |
| `403` | The caller is authenticated but refused: the token is not a ServiceAccount's, the namespace has not opted in (no label, or a label value other than the namespace's own name; the message gives the `kubectl label` command that fixes it), the repository is outside the prefix, or RBAC denies the push. |
| `405` | A delete, or any other write shape the registry never takes from a Pod. |
| `429` | Token checks are rate-limited, and each client address has its own share of connections, requests and pushes, so one busy client slows itself rather than every other caller; wait for the `Retry-After` interval and retry. |
| `502` | The registry behind the gate is unreachable, or it did not answer in time. The gate waits for the registry's response headers for up to 15 minutes on a manifest push, up to 2 hours on a blob upload request (start, chunk or finish), and 30 seconds on an upload status check. A manifest push can wait up to 15 minutes because the registry can make it wait behind a garbage-collection sweep of the repository and then link and re-check its layers, so a push that is slow is not necessarily stuck. A 502 means the registry did not answer within that time: retry the push, and if it keeps failing, look in the server log for the warning `ingest registry gate could not forward an authorized write`, which is logged for each of the three cases above. The bounds apply to the registry's response headers only, not to the time a transfer takes once the registry has started to answer. A client with a shorter timeout gives up before the gate does. |
| `503` | The cluster API is unreachable, the gate has no identity to ask it with, or the registry process is restarting. The server restarts that process by itself when it exits. Retry. |

## Pushing With Other Tools

The cluster has one push identity for people: the `builder` ServiceAccount in the `k3sm-registry`
namespace. Every server creates it on start and binds it, cluster-wide, to `k3sm:registry-pusher`,
so a token for it may push any repository. You do not share a password. Each push token is minted
through your own kubeconfig, and you can mint one only if your kubeconfig may create tokens for
that ServiceAccount.

Print a token, valid for an hour unless you ask for another lifetime:

```sh
k3sm registry token
k3sm registry token --duration 20m
```

The lifetime is at least 10 minutes and at most 24 hours; a lifetime outside that range is refused
rather than adjusted. The command makes the same call as:

```sh
kubectl create token builder -n k3sm-registry --audience k3sm-registry
```

The registry holds every `builder` token to the same 24 hours, however it was minted. `kubectl create
token` will issue a longer one, and pushing with it gets a 401 that says to mint a new one. Other
ServiceAccounts' tokens keep their own lifetime.

To let docker, buildx, crane and oras push with nothing else in the loop, write the token into your
docker config:

```sh
k3sm registry login
```

That writes the entry for the address a tool on this Mac reaches the registry at: `127.0.0.1:6451`
on the server, or the server's cluster address with port 6450 on a worker. It goes in
`$DOCKER_CONFIG/config.json`, or `~/.docker/config.json`, with mode `0600`, and everything else in
the file is kept. `login` also writes the cluster CA to `certs.d/<host:port>/ca.crt` beside that
file (mode `0644`), where docker and buildx look for a registry's CA, and prints each path it wrote.
Run it again when the token expires. An entry for `localhost:6451` from an earlier release is left
as it is and stops working when its token expires; push to `127.0.0.1:6451` instead.

```sh
crane copy alpine:3.20 127.0.0.1:6451/alpine:3.20     # on the server
```

If your docker config keeps credentials in a credential store (some desktop container clients do), `login` stops
and tells you to feed the store instead:

```sh
k3sm registry token | docker login 127.0.0.1:6451 -u builder --password-stdin
```

A tool that does not read `certs.d` needs the cluster CA another way. It is the CA your kubeconfig
embeds:

```sh
kubectl config view --raw --minify \
  -o jsonpath='{.clusters[0].cluster.certificate-authority-data}' | base64 -d > k3sm-ca.crt
```

### Who can mint a token

- A cluster admin can, with the admin kubeconfig for example. `sudo k3sm install` merges that
  kubeconfig into the installing user's `~/.kube/config` on the server, so `k3sm registry token` works there right after the install.
- Anyone else needs a grant. k3sm ships the `k3sm:registry-builder-token` Role in `k3sm-registry`,
  which allows only `create` on `serviceaccounts/token` for the name `builder` and `get` on the
  `registry-k3sm` EndpointSlice, and binds it to nobody. Only a cluster admin, with the admin
  kubeconfig for example, can make the RoleBinding in `k3sm-registry` that grants it. The user must
  hold no wider role there, such as `edit`. Because it is a namespaced Role, no binding can make it
  reach a ServiceAccount named `builder` in another namespace:

```yaml
apiVersion: rbac.authorization.k8s.io/v1
kind: RoleBinding
metadata:
  name: registry-builder-token
  namespace: k3sm-registry
roleRef:
  apiGroup: rbac.authorization.k8s.io
  kind: Role
  name: k3sm:registry-builder-token
subjects:
  - apiGroup: rbac.authorization.k8s.io
    kind: User
    name: alice
```

A token is a push credential for the whole cluster registry until it expires. Keep it out of shell
history and logs, and ask for the shortest lifetime the job allows.

Treat the `k3sm-registry` namespace as part of the push credential. Whoever acts as the `builder`
ServiceAccount there can push any repository. [An admission policy](#pushing-from-inside-a-pod) keeps the
holders of the built-in `edit` and `admin` roles from doing so through a new Pod, RoleBinding, Role or
token, but it does not undo what was there before it. On a server where the policy could not be installed,
which `k3sm` logs as an error at start, either role there is a push grant for the whole registry. Grant
nothing in that namespace beyond the `k3sm:registry-builder-token` binding above.

On the server, `k3sm registry login` stores the token for `127.0.0.1:6451`. While the k3sm server
runs with its registry on, it keeps ports 6450 and 6451 on `127.0.0.1` and `::1` for itself, also
while the registry or the push gate is down. If another program had one of them first,
`k3sm status` names it; do not use a login stored for that address until `k3sm status` no longer
lists it. While the server is stopped, nothing keeps those ports: on a Mac that other
users also log in to, a program of theirs could be listening there, and a tool that does not verify
the cluster CA would send it the token. On a shared Mac, skip `login`, and pipe `k3sm registry token`
into the tool's `--password-stdin` when you push, with the server running.

### On a worker

A worker writes no user kubeconfig, so `k3sm build`, `image load`, `import` and `push`, and
`registry token` and `login`, stop there with an error that names the fix. `k3sm kubeconfig --write`
is refused on a worker too. Run `k3sm kubeconfig > k3sm.yaml` on the server, copy the admin
kubeconfig to the worker, save it as `~/.kube/config`, owned by you and not group- or
world-writable, and run the verb with sudo. Under sudo the worker ignores `$KUBECONFIG` and reads
that file. The file has to meet three requirements:

- The server address is `https`, and the file does not skip TLS verification.
- It carries an inline CA that matches the cluster this worker joined.
- Its credentials are inline. A token file, a client certificate or key given by path, an `exec`
  plugin or an auth provider is refused. So is a `proxy-url` or an impersonation field.

Instead of the copy, a cluster admin can bind the `k3sm:registry-builder-token` Role to you with a
RoleBinding in `k3sm-registry`. Nobody else can make that RoleBinding.

The worker finds the server's registry address by getting the `registry-k3sm` EndpointSlice in
`k3sm-registry` by name. The admin kubeconfig may, and so may a user bound to the
`k3sm:registry-builder-token` Role, which grants `get` on that one slice and no `list`, so such a
user can log in and push from a worker with no other grant.

## Reaching It From Another Mac

The in-cluster name does not resolve on a Mac, and k3sm does not make it resolve. A tool running on
a Mac that is not the server can reach the registry through a NodePort instead. It is off by
default. Turn it on with `--registry-node-port` on the server, choosing a port in the NodePort range
(30000 to 32767), and restart the server. Pick it from the static band, `30000-30085`, which the
apiserver gives to a Service without a `nodePort` only once the rest of the range is full (see
[Fixed NodePorts](install.md#fixed-nodeports)):

```sh
k3sm server --registry-node-port 30050
```

On an installed server, add the flag to the server daemon's arguments; every later install carries
it over (see [Server flags across a reinstall](install.md#server-flags-across-a-reinstall)).

The `registry-k3sm` Service then becomes a NodePort Service, and the registry answers at that port
on every node:

```
<node-address>:30050
```

It is the same registry behind the same front. It serves HTTPS under the cluster CA, a plain-HTTP
request is refused, and every write goes through the same checks as a push from a Pod. On a single
Mac with no mesh and no Linux guests no Service is published, so there is no NodePort either; use
`localhost:6450` there.

Dial the **server** by its name:

```
https://<server hostname>:30050
```

With the NodePort on, the registry's certificate also names the server as another Mac knows it: the
host's name, its `.local` name (both `<name>.local` and `<name>` for a Mac that calls itself
`<name>.local`), and the InternalIP addresses on the server's Node object. A tool that trusts the
cluster CA then verifies the registry with no extra flags. Take the CA from the cluster:

```sh
kubectl get configmap kube-root-ca.crt -n default -o jsonpath='{.data.ca\.crt}' > k3sm-ca.crt
curl --cacert k3sm-ca.crt https://<name>.local:30050/v2/_catalog
```

The server's InternalIP is its mesh address on a mesh server, so a bare LAN address is not in the
certificate; use the hostname or `.local` name, which resolve to the LAN address. Dial the server
rather than another node: the other nodes forward the port too, but their names are not in the
certificate. When the server's address or name changes, the certificate is re-issued within five
minutes.

What this changes:

- Reads become anonymous to everything that can reach a node on that port. With LAN access on
  (`k3sm network lan on`), that is every network the Mac is on, so anyone there can list and pull
  every image the cluster runs. With LAN access off, NodePorts bind only this Mac and the mesh.
- Writes still need a token. A push needs a ServiceAccount token for the audience `k3sm-registry`,
  which `k3sm registry token` prints. That token is for the `builder` identity, so it can push to every
  repository. A token of any other ServiceAccount is held to
  [the rules for a push from a Pod](#pushing-from-inside-a-pod), which limit it to its namespace's
  repositories. An anonymous push is answered `401`.
- Every client that comes in through the NodePort reaches the registry from the node's own address:
  the Service proxy does not keep the client's source address, and `externalTrafficPolicy: Local`
  does not change that. So all of them share one client's share of the [rate limits](#refusals),
  and one LAN client sending many requests can make every other one get `429`s. Turn the flag on
  only on a LAN you trust.

If another Service already holds the port, the server logs an error, publishes the Service with
its cluster address only, and tries the NodePort again every five minutes until the port is free.

Drop the flag and restart the server to close the port again; the Service goes back to a cluster
address only. Do this before you install an earlier k3sm release on the server: an earlier server
does not change the Service back, so the port would stay open.

## Storage

Image content lives under the control plane's state directory:

```
<work-dir>/registry/
```

Garbage collection is on. Blobs that no manifest references are collected on a periodic sweep,
with a delay long enough that a slow push is never collected out from under itself. Deleting the
directory while the server is stopped resets the registry to empty; nothing else in the cluster
depends on its contents.

A signature or other referrer is kept while the image it names as its subject is. When a tag moves,
the old image's signatures are collected with it after the delay, and a referrer pushed before its
image (signed, then copied) is protected only by that delay, so push the image within it.

The first sweep that meets a repository only reports. The server log lists what it would remove as
`registry gc: would reap` lines, and later sweeps delete. A repository stays in that state until a
sweep can read it and the half-repository brake lets it through, and one in that state does not
hold back any other. Each sweep ends with a `registry gc: sweep finished` line that counts the
repositories stopped and failed and carries the error.

### Quotas

A server can cap the bytes one artifact type takes in the registry. Give `k3sm server` one
`--registry-quota <artifactType>=<bytes>` per type, for example:

```
k3sm server --registry-quota application/vnd.cncf.model.manifest.v1+json=500000000000
```

A manifest's type is its `artifactType`, or its config media type when it has none, so an
ordinary image counts as `application/vnd.oci.image.config.v1+json`. Types without a quota are not
limited, and there are no quotas by default. The server writes the quotas into
`<work-dir>/registry-state/serve.json` at each start, so a change takes effect when the server
restarts.

A type's usage is the size of the distinct layers its stored manifests name, across every
repository. A layer that two manifests share, in one repository or several, counts once, and the
size is the stored blob's, not the size the manifest claims. A push of a manifest that would take
its type past the quota is refused with `403 DENIED`, the message
`the push would exceed the registry's storage quota for its artifact type`, and a detail naming the
type and the quota in bytes. The refused manifest is not stored; its blobs stay until garbage
collection takes them. Pushing a manifest the registry already holds under another tag costs
nothing.

The quota is cooperative accounting, not isolation. It is kept per artifact type across the whole
store, never per repository, namespace or user, and the type is whatever the pushing client
declares in its manifest. A client that labels a push with another type is charged to that type,
and one that pushes blobs without a manifest is charged nothing. Use it to keep one kind of
content from crowding out the rest, not to keep tenants apart. What keeps the registry from filling
the disk is the free-space check: uploads are refused with `507` once the volume falls below the
registry's free-space floor, whatever the quotas say.

To make room, delete tags or digests of that type. A digest delete gives its layers back at once.
A tag delete leaves the manifest stored by digest until garbage collection removes it, and the
room comes back after that sweep.

### Restoring a Backup of the Registry

Restore into an emptied `<work-dir>/registry/`, with the server stopped. Do not merge a backup over
a live registry (`rsync` without `--delete`, or `tar -x` into the directory as it stands).

A merge keeps the live `<work-dir>/registry/.k3sm-store-id`, and the collector cannot always tell a
restored `index.json` from a push. A repository the merge adds is reported on first, like any new one.

The registry records how many rows it last wrote to each repository's `index.json`, in a file under
`<work-dir>/registry-state/rows/`. When a merge leaves an `index.json` with fewer rows than that, for
example because tags were pushed after the backup was taken, every sweep of that repository stops
and deletes nothing in it, so the blobs of the rows the merge dropped are kept. The other
repositories are swept as usual. The `registry gc: sweep finished` line carries the error,
`index.json holds fewer rows than the store recorded`, with the repository's name, both row counts
and the path of its record.

To let sweeps of that repository run again:

1. Check that its tags are the ones you intend to keep, for example with
   `curl -s http://localhost:6450/v2/<repository>/tags/list` on the Mac. Push or tag again
   anything the merge dropped that you still want. A push alone does not clear the stop.
2. Remove the repository's record. The error prints its path. The file name is also the SHA-256 of
   the repository's name, so for `team/app`:

   ```sh
   sudo rm <work-dir>/registry-state/rows/$(printf '%s' team/app | shasum -a 256 | cut -d' ' -f1)
   ```

The next sweep records the rows `index.json` holds now and sweeps the repository. Anything the
remaining rows no longer name is then deleted once it is past the grace period, so do the check in
step 1 first.

A merge that leaves an `index.json` with as many rows as before, or more, is not detected. In a
repository the collector has already reviewed, the next sweep can delete what that `index.json` no
longer names.

If you must merge, or already have, stop the server and remove the id file before you start it
again:

```sh
sudo rm <work-dir>/registry/.k3sm-store-id
```

The server then treats the root as a new store: every repository gets one report-only sweep, so you
can read what it would remove in the log before anything goes. A backup restored into an emptied
root without the id file gets the same sweep.

### When Garbage Collection Stops

Nothing is deleted in any of these cases. Each shows on every sweep in the
`registry gc: sweep finished` line.

- **`malformed store id`, or the id file cannot be read.** The sweep runs no further. Remove
  `<work-dir>/registry/.k3sm-store-id`, or fix its permissions if it should still be read. After a
  removal the next sweep only reports, and the one after it deletes.
- **`write store id`.** The sweep could not create the id file, which it does by making a hard
  link, so a filesystem without hard links never succeeds and repositories stay report-only. Move
  the registry to a volume with hard links, or write the id yourself, as the server's user, in
  the form the server expects (32 lowercase hexadecimal digits and a newline):
  `openssl rand -hex 16 > <work-dir>/registry/.k3sm-store-id`.
- **`manifest unreadable`.** A stored manifest cannot be read, so the sweep of that repository
  stops and the others go on. The server now refuses such a manifest at push, but one pushed
  earlier stays until you delete it: delete its tag, or its digest if it has no tag, and sweeps of
  that repository run again. The error names the digest. Deleting a tag clears the row when the
  read failed because the manifest is over the size limit, fails its hash, has no blob, or is not a
  regular file or is a symlink. Any other read error, such as a permission or I/O fault, makes the
  tag delete answer 500 and change nothing. Deleting by digest does not read the manifest's own
  body, so it clears the row whatever the fault, unless another index in the repository is also
  unreadable, which refuses it the same way. On a fault that persists, fix the permissions or the
  disk under `<work-dir>/registry`, or delete the digest; if the digest delete is refused too,
  repair the other index's file first. An index's child that has no row of its
  own stops the sweep the same way only when its bytes do not hash to its digest: delete the index
  that names it. A child with no row over the 4 MiB manifest limit is no manifest the registry would
  store or serve, so it is kept as a blob, is not read, and stops nothing, whatever media type the
  index gives it. Any other blob named as a child does not stop the sweep either. It is kept, along
  with every digest its JSON contains, and the sweep follows each of those digests the repository
  holds a blob for. A manifest found this way keeps what it names, as any manifest does, and if it
  is an index, a child of its own failing its hash stops the sweep too. A blob the strict read
  refuses is searched for digests in the same way. A blob found this way that is over the limit or
  fails its hash is kept and stops nothing. A sweep reads each blob at most
  once per pass over a repository, and at most 4 MiB of it, so the extra reading is bounded by the
  number of blobs the repository holds, and the memory by the digests those blobs name, each held
  once however often a body repeats it. A cancelled sweep stops before its next read.
- **`index.json holds fewer rows than the store recorded`.** Rows went from that repository's
  `index.json` without the registry removing them, as after a backup merged over a live registry.
  The sweep of that repository stops and the others go on. See
  [Restoring a Backup of the Registry](#restoring-a-backup-of-the-registry) for how to check the
  rows and clear the stop.
- **`would delete more than half`.** The half-repository brake stopped the sweep of that repository,
  and a `registry gc: sweep stopped` line says how many blobs it held back. Check that the
  repository's tags are the ones you expect.
- GC logs `registry gc: leaving out blobs not older than index.json` and a later sweep reaps the rest,
  so a layer or child manifest finished longer than the grace before its index push must be uploaded
  again, and re-running the push uploads only what was reaped.

## Security Posture

- The registry binds loopback only. It listens on `127.0.0.1` and `::1`, serves plain HTTP there, and
  that is not configurable; a non-loopback bind is rejected at startup rather than served.
- The cluster reaches it through one front, over HTTPS only. A separate listener on the server's
  cluster network address and its guest network's gateway, and never a wildcard bind, terminates
  TLS and passes reads through and checks every write. The same front also listens on
  port 6451 of `127.0.0.1` and `::1` for the server's own Mac. It does not expose the registry to any other
  network your Mac is on, and a plain-HTTP request to it is refused.
- The certificate comes from the cluster CA. It is minted in the server's memory at start, its key
  is never written to disk, and it is replaced before it expires. No new trust anchor is involved:
  every Pod already holds the CA as its service-account `ca.crt`.
- Reads are anonymous. Anything that can reach the registry can list and pull the images the
  cluster runs. Do not treat it as a private store for content the host's other users or the
  cluster's other workloads should not see.
- Writes are authenticated. A push from a Mac needs a token for the `builder` ServiceAccount
  minted through a kubeconfig allowed to (see [Pushing With Other Tools](#pushing-with-other-tools)),
  so a process that merely reached the port cannot plant an image the cluster will then run. From inside the cluster,
  a Pod can push only with its own ServiceAccount token, in a namespace that opted in, under that
  namespace's prefix, with an RBAC grant to push, and it can never delete. The token is encrypted on
  every hop; see [What the token is exposed to](#what-the-token-is-exposed-to).

## Turning It Off

Set `--registry-port 0` and restart the server. The registry stops, the `registry-k3sm` Service is
removed, and the registry's directory is left where it is; delete `<work-dir>/registry/` to reclaim
the space.

## See Also

- [Images](images.md) is the full image reference: `k3sm build`, `image load`/`import`/`push`, and
  the deliberate differences from the `docker` verb of the same name.
- [What runs](what-runs.md) traces the path from a Dockerfile to a running Pod.
- [Shared base images](images.md#shared-base-images) is the convention for runtimes several projects
  share in this registry, under `registry-k3sm:6450/base/`.
- [Linux images](vm-runtimeclass.md) covers the guest path.
