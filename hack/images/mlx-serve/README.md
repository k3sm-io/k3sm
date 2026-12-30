# mlx-serve: the k3sm MLX serving image

`ghcr.io/k3sm-io/mlx-serve` is the runtime image behind `MLXModel`: an
OpenAI-compatible MLX inference server that runs as a native Darwin process on
Apple silicon.

The image is `FROM scratch` and COPY-only. It holds a
[python-build-standalone](https://github.com/astral-sh/python-build-standalone)
CPython dist plus the serving engine's wheel closure, and nothing else: no
shell, no package manager, and **no model weights**. Weights are a volume
concern: `HF_HOME` points at `/models`, which the operator mounts.

| | |
|---|---|
| engine | `vllm-mlx==0.5.0` (Apache-2.0), pinned in `requirements.in`; `mlx-lm==0.32.2` in `requirements.lock` |
| interpreter | CPython 3.12.15, python-build-standalone, macos-aarch64 |
| entrypoint | `/bin/python3.12 -m k3sm_serve serve --continuous-batching --host 0.0.0.0 --port 8000` (the engine's own CLI, run in-process with the context guard below) |
| args | the model, a repo id or a path under `/models`, supplied by the pod |
| port | 8000; readiness at `GET /health`, which reports `model_loaded` |
| platform | `darwin/arm64` only |

`--continuous-batching` is part of the image, not a tuning knob. At the engine's
defaults it serves one request at a time and answers **HTTP 503** to every other
concurrent client, while `/health` stays green and a readiness probe stays
green: so nothing else catches it. Measurements:
[`hack/spike/m8/findings-s5.md`](../../spike/m8/findings-s5.md).

## Context length

The engine has no `--max-model-len` and checks no prompt length. Its only
per-sequence bound is `--max-kv-size`, which k3sm renders from the model's
derived context and which selects a rotating KV cache: a sequence that outgrows
it loses its first tokens, and the engine answers HTTP 200 with text built on
the context it has left. `k3sm_serve` closes that gap the way vLLM enforces
`max_model_len`. It runs `vllm_mlx.cli` in the same process with the same
arguments, after hooking the server so that, on `/v1/completions`,
`/v1/chat/completions`, `/v1/messages` and `/v1/responses` (streaming or not),
a request is checked before a response starts. With the window W taken from
the engine's `--max-kv-size` (the last one in argv wins, as it does for the
cache) and the prompt counted with the model's tokenizer after the chat
template:

- a prompt of W tokens or more is refused;
- a prompt plus a client `max_tokens` over W is refused;
- an omitted `max_tokens` runs as the rest of the window.

A refusal is HTTP 400 with vLLM's error object
(`{"error": {"message": "This model's maximum context length is W tokens. ...",
"type": "BadRequestError", "param": null, "code": 400}}`). The guard hooks
engine functions by name and the process exits at start if one has moved, so
an engine bump fails loudly rather than serving unguarded; selftest rung 9
checks the hooks against a staged tree. Image and audio tokens a multimodal
processor adds after the template are not counted.

**Remote media URLs are refused.** `k3sm_serve` refuses every image, video or
audio URL that is not a `data:` URL, including a local path; a client sends media
inline as a base64 `data:image/`, `data:video/` or `data:audio/` URL, the prefixes
the engine's own classifiers take, and any other `data:` URL is refused too.
vllm-mlx 0.5.0 would otherwise fetch an `http(s)`
URL through `vllm_mlx/models/mllm.py`'s `download_image`, `download_video` and
`download_audio`. Its `_validate_url_safety` rejects a name that resolves to a
non-global address, but `requests` resolves the name again to connect, so a name
that answers differently the second time (DNS rebinding) reaches an internal
address, and any global address is still a blind GET from the pod.

The refusal looks at the parts `image_url`, `video_url` and `audio_url` under the
key of that name, and `image`, `video` and `audio` under that key or `url`. The
entrypoint wraps `server._validate_remote_media_urls`, so a request is answered
HTTP 400 before a response starts and before a name is resolved, and it replaces
the three download functions, so no other path reaches the network for a request's
media. Each original's signature and normalized body hash (`FETCH_HOOKS`,
`MEDIA_CHECK_SHA256`) are checked first, and the process exits naming the hook if
one moved. `/v1/messages` has nothing to refuse: vllm-mlx's Anthropic adapter drops
an image block, so the request is served without the image. A Responses `message`
item is the same: its content keeps text parts only, and nothing in vllm-mlx reads
`input_image`. Its `function_call_output` keeps its parts and is refused.

`selftest.sh --case serve.image.remote` runs the check alone: http, https, a
rebinding-shaped name and a `data:` pass for each kind, against fixtures carrying
the functions verbatim and, on a staged tree, on the real routes with name lookups
and requests recorded.

**A request cannot load another model.** vllm-mlx 0.5.0's `/v1/embeddings`,
`/v1/audio/transcriptions` and `/v1/audio/speech` resolve a model named in the
request against fixed lists in `endpoint_model_policies.py`, and download and load
a listed model that is not loaded, beside the served one. `k3sm_serve` replaces
those three resolvers, after checking each one's signature and normalized body
hash (`MODEL_ROUTE_HOOKS`); the process exits naming the hook if one moved.

- `/v1/embeddings` answers HTTP 400 until an operator pins a model with
  `--embedding-model <repo>` in `spec.runtime.args`. The engine then loads that
  model at start and locks the route to its name. k3sm does not render the option
  itself: `spec.model` is the only model it could name, and the option loads
  through `mlx-embeddings` before the server starts, so a chat architecture
  `mlx-embeddings` does not know exits the pod and one it does know takes a second
  copy of the weights. A pinned model is not counted in the `memory` a pod is sized
  for, and it downloads into the cache volume at start, so a pod that pins one
  needs room for both.
- `/v1/audio/transcriptions` and `/v1/audio/speech` answer HTTP 400. The engine has
  no option that pins a model for them, so there is nothing to allow. A multipart
  upload to the transcription route is read by the HTTP framework before the
  refusal.
- `/v1/rerank` already answers 404 unless `--rerank-model` was given.

`selftest.sh --case serve.model.routes` runs the check alone, against fixtures
carrying the resolvers verbatim and, on a staged tree, on the real routes with
the loaders recorded.

`k3sm_serve` also patches the prefill mask of mlx-lm's `RotatingKVCache`. The
cache keeps its first four tokens as attention sinks, but mlx-lm (0.32.0 and 0.32.2) builds
the multi-token mask as a plain sliding window, so after a chunked prefill
trims the cache the sinks are masked out and recall inside the window drops
while decode looks fine. The patched mask keeps the sinks attended and the
recent band at the window minus the sinks, as proposed upstream in
[ml-explore/mlx-lm#1978](https://github.com/ml-explore/mlx-lm/pull/1978). In
this image the cache with sinks is the one the multimodal scheduler builds; the
text scheduler's caches have none, and their mask is unchanged.

Before the engine starts, `k3sm_serve` clamps `--max-kv-size` to the model's
KV geometry. k3sm sizes W from a fixed 157286 bytes of KV cache per token
(`kvBytesPerToken` in `pkg/mlx/sizing.go`, measured on a 3B model), because the
model's `config.json` is only on disk inside the pod. The real fp16 cost is
4 x `num_hidden_layers` x `num_key_value_heads` x `head_dim` bytes per token
(262144 for Qwen2.5-32B, 327680 for Llama-3.3-70B), so `k3sm_serve` reads
`config.json` (from a local model directory, or only that file from the Hub
into the cache the weight download then reuses; a nested `text_config` wins)
and, when the real cost is higher, lowers W to W x 157286 / cost, never below
1024, logging one line. A config it cannot read leaves W as given. The assumed
figure is `K3SM_KV_BYTES_PER_TOKEN`, `K3SM_MODEL_CONFIG_DIR` names a directory
to read `config.json` from instead, and `K3SM_KV_GEOMETRY_CLAMP=off` disables
the clamp. Selftest rung 8 checks it against fake configs.

A pinned revision reaches the engine as its snapshot path in the cache volume,
`<HF_HOME>/hub/models--<org>--<name>/snapshots/<revision>`, because the engine
has no revision option, and the engine only loads that path. So before the
clamp, `k3sm_serve` reads the repository and revision back out of the path and
fetches that revision into the same hub cache with
`huggingface_hub.snapshot_download`, on every start: a complete snapshot moves
no weights, and a half-written one is finished. A failed fetch serves the
snapshot if the volume already holds it, and otherwise exits 2 naming the
revision; a revision the Hub resolves to another commit (a branch or tag name)
exits 2 too. A model reference that is not such a path is left to the engine.
`TestRenderSeedsPinnedRevision` in `pkg/mlx` runs the rendered argv through it.
A rank of a sharded model runs the same fetch from `k3sm_shard` (see below).

## The serving port

The single-node port has **no API key**. k3sm renders no `--api-key`, the image's
ENTRYPOINT passes none, and with none set vllm-mlx answers every route with no
credential, so any non-empty key a client sends is ignored. The engine binds the
wildcard, which the default runtime rewrites onto the Pod's own address. The port
is behind a `ClusterIP` Service, so every Pod in the cluster and every process on
a node can call it, including the routes that spend GPU time. NetworkPolicy does
not close this: it is a hint, enforced only for connections through the Service VIP
(see the Limitations guide). Nothing publishes the port on the LAN unless you add a
NodePort, LoadBalancer or Ingress in front of it. Keep it to trusted tenants, or
isolate the clients.

`--api-key <key>` in `spec.runtime.args` does make the engine check a key on every
route but `/health`, with two costs: the key is in plain text in the Pod spec, and
the operator's status probe sends no key, so `/v1/models` answers it 401 and the
model never reports that it is serving.

## Files

| file | what it is |
|---|---|
| `build.sh` | stages the tree with uv and packages it with `k3sm build` |
| `stage-job.sh` | runs the stage step as a native Job on the cluster |
| `requirements.in` | the engine pin: the only direct requirement |
| `requirements.lock` | the resolved closure, one hash per artifact; do not hand-edit |
| `walk-verify.sh` | asserts every Mach-O in the payload is validly signed |
| `k3sm_serve.py` | the single-node entrypoint: the engine's CLI plus the context guard (above) |
| `k3sm_shard.py` | the entrypoint of one rank of a sharded `MLXModel` (see below) |
| `selftest.sh` | the checks that do not need a build (see below) |

## Sharded models

A sharded `MLXModel` (one that sets `spec.distributed`) runs one Pod per rank,
and every rank runs this same image with a different command:

```
/bin/python3.12 -m k3sm_shard --model <ref> --served-model-name <spec.model> [spec.runtime.args...]
```

The sharded engine is **`mlx-lm`'s server** (`mlx_lm.server`), which the
engine closure already carries. **`vllm-mlx` is not used for sharded models**: it
has no multi-node support, so the image's `ENTRYPOINT` stays the single-node
server and only the operator's sharded render overrides the command. A sharded
model is one logical replica; rank 0 alone serves HTTP.

`k3sm_shard` does name resolution, then runs the engine in its own process. It reads the
environment the operator renders (`MLX_RANK`, `MLX_WORLD_SIZE`,
`MLX_METAL_FAST_SYNCH`, `K3SM_MLX_BACKEND`, `K3SM_MLX_PARALLELISM`,
`K3SM_MLX_RANKS`, `K3SM_MLX_PORT`, `K3SM_MLX_SERVE_PORT`, for `jaccl`
`K3SM_MLX_IBV_DEVICES_JSON`, and on the Thunderbolt path `K3SM_MLX_HOSTS`). On
the network path it resolves every rank's per-pod name under the model's
headless Service (retrying, bounded), taking its own address from
`K3SM_POD_IP` when the runtime set it. On the Thunderbolt path nothing is
resolved: `K3SM_MLX_HOSTS` already names every rank's interconnect address and
port in rank order, and the rank refuses to start unless its own entry is
`K3SM_INTERCONNECT_IP`, the address the runtime attached to it. Either way it
writes MLX's rendezvous file into the pod data volume (`$TMPDIR`, the one
writable path under the pod's sandbox profile):

| backend | file | also set |
|---|---|---|
| `ring` | `MLX_HOSTFILE`: `[["<podIP>:<port>"], ...]`, one entry per rank | |
| `jaccl` | `MLX_IBV_DEVICES`: the per-rank RDMA device matrix, `null` for self | `MLX_JACCL_COORDINATOR=<rank 0 podIP>:<port>` |

It then runs `mlx_lm.server --host 0.0.0.0 --port <serve port>` in the same
process, adding `--pipeline` for pipeline parallelism, with its own arguments
last.

A pinned model's `--model` is its snapshot path in the rank's own cache volume,
and `mlx_lm.server` only loads that path. So once a rank's plan is made,
`k3sm_shard` calls the same `seed_pinned_revision` as `k3sm_serve`, with the same
outcomes, except that a refusal exits 1, not 2, because the operator reads exit 2
on the thunderbolt path as a refusal to start on the interconnect. The fetch runs
in the rank's own container, so a rank still downloading is a running Pod with
no listener, which rank 0's liveness probe passes.
`TestShardedRanksFetchPinnedSnapshotBeforeEngine` in `pkg/mlx` runs each rank's
rendered command through it. Each rank downloads on its own, so the ranks can
finish at different times.

`mlx_lm.server` has no `--served-model-name`, so `k3sm_shard` takes that option
itself and does not pass it on. Without it a pinned model, whose `--model` is
the snapshot path in the cache volume, would list that path on `/v1/models`,
and a request naming `spec.model` would make every rank load the model again
from the Hub cache. With it, `/v1/models` lists `spec.model` alone, a request
naming `spec.model` or no model is served by the model already loaded, and a
request naming any other `model`, `draft_model` or `adapters` is answered HTTP
404. The engine would otherwise hand a model or draft model, which any client of
the port sets, to its loader, which downloads the repository and drops the model
being served. A refused request still costs the batch in progress: `mlx_lm.server`
checks the model in its generation loop, so a request naming another model while a
batch runs stops new requests joining that batch, waits for it to finish, and only
then gets its 404. Requests behind it wait too. Any client of the port can cause
that, one batch at a time; it loses no output and loads nothing. The check is not
moved ahead of the queue because the handler's own validation hook answers 400, and
the 404 is the documented status. The single-node engine has no such cost: it
checks the name before it reaches the engine. The selftest checks the status through the real handler. The operator always renders the
option on a rank. This hooks four
`mlx_lm.server` internals (`ModelProvider.load`,
`APIHandler.handle_models_request`, `run` and `_run_http_server`). The rank
checks each one against the shape mlx-lm 0.32.2 gives it (the same as 0.32.0) and exits, naming the
hook, if one is missing or has changed. Without `--served-model-name` nothing
is hooked and the engine runs as stock `mlx_lm.server`. On a staged tree the
selftest checks the same hooks, checks that the real `run` is the 0.32.0 body (0.32.2's is identical)
the replacement copies (`ENGINE_RUN_SHA256`; an mlx-lm bump that changes it
re-derives the copy and the hash), and compares the real `/v1/models` answer
with the aliased one.

mlx-lm 0.32.2 changed more than these hooks. `ModelProvider._load` now returns
the model config and sets `self.processor`, `APIHandler._tokenize` returns a
five-tuple that carries the images of a prompt, and the server accepts image
parts in chat requests. None of that reaches `k3sm_shard`: its provider
subclass overrides only `load` and calls `super().load`, whose result is still
`(model, tokenizer)`, and it never calls or overrides `_load` or `_tokenize`.

**Remote image URLs are refused.** 0.32.2's chat handler calls
`_inline_image_urls`, which fetches every `http(s)` image URL in a request body
with `urlopen`, follows redirects, and reads the whole response into memory,
with no host check and no size limit. Anyone who can reach a rank's port could
make the pod request an internal address or exhaust its memory. Every rank
therefore replaces that function, with or without `--served-model-name`, with
one that refuses any image URL that is not a `data:` URL before a connection is
made (HTTP 400); inline base64 images still work. Like the other hooks, it is
fail-closed: the original's signature and normalized body hash
(`IMAGE_HOOK_SHA256`) are checked first, and the rank exits naming the hook if
either moved. The selftest drives the guard against a fake engine (a remote URL
is refused with no request reaching a local listener, a `data:` URL passes, a
changed body, another signature or a missing function fails the check) and, on
a staged tree, checks the real function. The single-node entrypoint has a guard
of its own, described under [Context length](#context-length).

`k3sm_shard --probe` is the rank-0 liveness probe: a one-token completion
against the local server every 60 seconds, to catch a collective that hung
while the listener stayed up. A server that is not listening yet passes, so a
long first download is never killed. The probe costs one forward pass of the
whole sharded model per minute; that cost is measured on the lab Macs beside
the serving figure.

Rank ports are unauthenticated and reachable by every pod in the cluster, so
sharded serving is for trusted tenants only.

## Build

The build runs on k3sm. The stage step (fetch the pinned interpreter and the
hash-pinned closure, precompile) runs as a native Job on the cluster, and the
host only packages the staged tree and pushes it, as the operator's own user:

```sh
# 1. stage on the cluster, onto a local volume of the named node
hack/images/mlx-serve/stage-job.sh apply --node <node>

# 2. copy the stage out, read as the runtime user, into your own cache
hack/images/mlx-serve/stage-job.sh fetch

# 3. package the copy (no uv, no network)
CGO_ENABLED=1 go build -o /tmp/k3sm ./cmd/k3sm
K3SM_BIN=/tmp/k3sm hack/images/mlx-serve/build.sh \
    --from-stage ~/.cache/k3sm/mlx-serve/stage
```

`stage-job.sh render --node <node>` prints the manifests without applying them:
a Namespace (`mlx-serve-build`), a `local-path` claim for the stage, a ConfigMap
carrying `build.sh`, `requirements.lock`, `k3sm_shard.py` and `k3sm_serve.py`
verbatim, and the Job. The Job's pod is a native pod that:

- checks the ConfigMap's `requirements.lock` against the sha256 rendered into
  the Job;
- downloads uv at the exact version that generated the lockfile and checks it
  against the sha256 its release publishes, failing closed on a mismatch;
- runs `build.sh --stage-only`, which is every check and step below up to the
  context ceiling, into the claim.

If a wheel download stays below 1 MB/s for 60 seconds, `build.sh` kills uv and runs
it again, up to 25 times, because a stalled connection stays stalled while bytes
keep arriving and a fresh one usually gets the normal rate. Finished wheels stay
in uv's cache, and uv still checks them against the lockfile's hashes. Running out
of restarts fails the stage with `uv download stalled`.

It carries **no credential**: no Secret, no service-account token, no pull
secret. The registry credential never leaves the operator's user on the host.
The node is chosen with a `nodeSelector`, so the scheduler places the pod and
binds the claim (a `WaitForFirstConsumer` claim stays `Pending` under a
`nodeName` pod). The staged tree lands at
`/var/lib/k3sm/storage/<namespace>/<claim>/stage` on that node, owned by the
runtime user. The operator cannot read it there: the storage tree is open to
the runtime user alone (mode 0700), so that one Pod's volume is not readable by
the other local accounts. `stage-job.sh fetch` reads the stage as the runtime
user instead. It runs a short-lived native Pod on the stage's node
(`mlx-serve-stage-reader`, printed by `stage-job.sh render-reader --node <node>`)
that mounts the claim read-only, carries no credential and only waits. Then it
streams the stage and its stamp out with `kubectl exec … tar` into
`${K3SM_MLX_WORK:-~/.cache/k3sm/mlx-serve}/stage` (or `--dest <dir>`), and
deletes the Pod. The copy replaces an earlier fetch only once the stream is
complete, and never a directory that is not one. There is no root step, and the
storage tree stays closed. The read-only mount is the manifest's intent, not a
kernel guarantee: the runtime user owns the storage tree, and the Pod runs
nothing but that one `tar`.

`build.sh --from-stage` refuses a stage that was not made from the checkout's
pins (it compares the stamp the stage step writes beside the tree), that lacks
the interpreter, whose entrypoint modules differ from the checkout's, or that holds
a file the packaging user cannot read. Then it packages and walk-verifies as
below.

### Building on the host

Staging on the host is the fallback. It needs a Mac on Apple silicon, in a
**native arm64 shell** (a Rosetta-translated shell would stage x86_64 wheels
into an arm64 image, so the script refuses one), with
[uv](https://docs.astral.sh/uv/), `python3`, and a `k3sm` binary.

```sh
CGO_ENABLED=1 go build -o /tmp/k3sm ./cmd/k3sm
K3SM_BIN=/tmp/k3sm hack/images/mlx-serve/build.sh
```

It runs as your own user with no `sudo`: it packages with
`k3sm build --no-record`, which writes the OCI layout and never records the image
in this node's image store (recording needs root, because it goes through the
runtime daemon's socket). To run the image on the build Mac, tar the layout and
import it as a separate root step:

```sh
tar -cf ~/.cache/k3sm/mlx-serve/oci.tar -C ~/.cache/k3sm/mlx-serve/oci .
sudo k3sm image import ~/.cache/k3sm/mlx-serve/oci.tar
```

It stages into `~/.cache/k3sm/mlx-serve` (override with `K3SM_MLX_WORK`, or
`--stage` / `--output` individually), and re-running is cheap: the staged tree is
reused unless the lockfile or the interpreter pin changed, or `--restage` is
given. Expect roughly 1.3 GB unpacked and a couple of minutes on a cold cache.

What the script does, on either path, and why each step is there:

1. **Refuses a lockfile that is not fully pinned**: every requirement must be an
   exact `==` with at least one hash, and no direct (`git+`) URL, which cannot
   carry a hash at all. Checked before the network is touched.
2. **Installs the pinned interpreter and asserts the artifact URL.** The uv
   version key alone is not a pin: a later uv ships a newer
   python-build-standalone build of the same CPython patch release. `build.sh`
   compares uv's resolved URL against `PY_URL` and stops if they differ. The
   stage clears uv's catalog, mirror and config-file redirects
   (`UV_PYTHON_DOWNLOADS_JSON_URL`, `UV_PYTHON_INSTALL_MIRROR`,
   `UV_ASTRAL_MIRROR_URL`, `UV_CONFIG_FILE`, and it sets `UV_NO_CONFIG=1`), so
   none of them can point uv at another interpreter source. On the Job path
   the uv binary is digest-pinned, so the digests built into it are fixed. On a
   local run they come from whatever uv is supplied, at or above `UV_MIN`. The
   listing is parsed by the interpreter just installed, run with `-I -B` so it
   leaves no bytecode in the tree it is about to stage.
3. **Stages the resolved versioned directory.** uv keeps a version-alias symlink
   beside the dist whose target is an absolute path; the builder accepts
   relative, resolvable, in-context symlinks and nothing else, so the alias is
   never staged. The script also names any absolute or dangling symlink in the
   tree itself, because the builder's own error names only the context root.
4. **Removes the `EXTERNALLY-MANAGED` marker** uv stamps on its interpreters,
   rather than defeating it with `--break-system-packages`, which would also
   silence a genuine misconfiguration.
5. **Installs the closure with `--require-hashes`.**
6. **Precompiles bytecode** (`unchecked-hash`, with in-image source paths).
   Without it every pod writes its own `__pycache__` into its copy-on-write
   clone of the rootfs: breaking sharing for exactly the model-architecture
   modules the lockfile could not know would be imported. It runs serially:
   a parallel `compileall` needs a POSIX semaphore, which a pod's sandbox
   refuses. The build then fails if more than five modules have no `.pyc`, on
   both paths, so a precompile that did not run cannot pass quietly.
7. **Checks the staged tree against the builder's 2 GiB context ceiling**, which
   binds well before any image-size budget does.
8. **Writes the Dockerfile outside the context** (`COPY . /` would otherwise
   absorb it) and runs `k3sm build --no-record --format oci`.
9. **Runs `walk-verify.sh`** on the result, unless `--no-verify`.

## Verify

```sh
hack/images/mlx-serve/walk-verify.sh --layout ~/.cache/k3sm/mlx-serve/oci
```

It verifies every blob against the digest that names it, checks that each
layer's declared media type matches the bytes it actually holds, unpacks the
payload, finds every Mach-O by reading its magic in a single pass, and verifies
each one **per architecture**. Exit 1 on any invalid signature.

Per-architecture matters: universal wheels ship a valid arm64 slice and an
unsigned x86_64 slice, and a whole-file `codesign -v` calls those "not signed at
all". The foreign slice never executes on a darwin/arm64 pod, so verifying it
would fail a perfectly good file: and re-signing it would break the
copy-on-write sharing the runtime depends on. Evidence:
[`hack/spike/m8/findings-s2.md`](../../spike/m8/findings-s2.md).

## Publish

Push the layout with the registry token from the environment, as your own user:

```sh
K3SM_REGISTRY_TOKEN=<ghcr-token> \
  k3sm image push ~/.cache/k3sm/mlx-serve/oci ghcr.io/k3sm-io/mlx-serve:0.5.0-k3sm.5
```

The credential is read from the environment or the docker config chain, never
from argv, and is not stored. `push` prints the digest and the pin:

```
pushed ghcr.io/k3sm-io/mlx-serve:0.5.0-k3sm.5
  digest: sha256:…
  pin:    ghcr.io/k3sm-io/mlx-serve@sha256:…
```

The tag is the engine version, with a `-k3sm.N` suffix when k3sm rebuilds the same engine with changes of its own (the context-length guard is `0.5.0-k3sm.1`; the attention-sink mask fix and the guard on `/v1/messages` and `/v1/responses` are `0.5.0-k3sm.2`; mlx and mlx-metal 0.32.4, staged with uv 0.13.1 on the python-build-standalone 20260929 build of CPython 3.12.14 (was 20260825), and the sharded entrypoint's `--served-model-name` are `0.5.0-k3sm.3`; the sharded entrypoint's check that the engine's run body matches its pin at pod start, and its exit with the engine's status, are `0.5.0-k3sm.4`; a sharded rank's fetch of its pinned revision into its cache, and the stage's uv settings and stalled-download restart, are `0.5.0-k3sm.5`), so a tag never changes what it names.

Record that pin. The operator resolves the image **by digest**; the tag is
display-only and the next push moves it.

## Selftest

```sh
hack/images/mlx-serve/selftest.sh
hack/images/mlx-serve/selftest.sh --case serve.image.remote   # one check alone
hack/images/mlx-serve/selftest.sh --case serve.model.routes   # one check alone
```

Runs in seconds on any Mac and needs neither uv nor a `k3sm` binary: it checks
that the scripts are shellcheck-clean, that `build.sh` packages with
`k3sm build --no-record --output`, that the emitted Dockerfile is COPY-only
and carries the serving argv, that the lockfile is exactly pinned with a hash
per artifact, that `build.sh` refuses a lockfile that is not and refuses to run
without uv, and that `walk-verify.sh` goes red on an invalid signature, on a
mislabelled layer, on a blob that does not match its digest, and on a
non-Mach-O entrypoint. It checks the stage Job `stage-job.sh` renders (the uv
version and sha256, the lockfile digest, the files carried verbatim, no
credential, the placement and toleration) and that its entry script stops on a
digest mismatch before downloading anything. It checks the reader Pod
`stage-job.sh fetch` runs (read-only claim, no credential, the placement) and
drives `fetch` against a fake `kubectl` through to a `--from-stage` package of
the copy. It drives
`build.sh --from-stage` against a fake stage and a fake `k3sm`, including every
refusal. It also drives `k3sm_shard` with fake name resolution
(no model, no GPU): the ring hostfile and the `jaccl` device matrix land in the
pod data volume, resolution retries and gives up on time, and the liveness
probe answers correctly. It drives the `k3sm_serve` context guard against
fakes, the `--max-kv-size` clamp against fake `config.json` files, and, when a staged tree exists (`K3SM_MLX_STAGE`, default the build's
work dir), against the real engine's HTTP app, and checks the attention-sink
mask on the real mlx-lm cache. It prints what it does **not** cover; the stage Job on a cluster, the live build,
the real payload walk, the push, and a sharded model on two Macs are the lab
run.

`--staged` makes the staged-tree engine rung fail instead of skip when there is
no staged tree. `--strict-self-test` checks only that strictness and that the
rung compares against the real pin, in seconds. Any other argument exits 2.

## Regenerating the lockfile

Change `requirements.in`, then regenerate in the same commit: on a Mac,
**natively**:

```sh
uv python install cpython-3.12.15-macos-aarch64-none
uv pip compile --generate-hashes --no-header \
    --exclude-newer "$(date -u -v-14d +%Y-%m-%dT00:00:00Z)" \
    --python "${UV_PYTHON_INSTALL_DIR:-$HOME/.local/share/uv/python}/cpython-3.12.15-macos-aarch64-none/bin/python3.12" \
    requirements.in -o requirements.lock
```

`--exclude-newer` is the 14-day dependency cooldown: the resolver ignores every
artifact uploaded after midnight UTC 14 days before the run, so a version
published inside the cooldown never enters the closure. The current lockfile
was compiled with `--exclude-newer 2026-10-17T00:00:00Z`.

To move only some packages, compile over the existing lockfile (the `-o` file)
and name them with `--upgrade-package <name>`: uv keeps every other pin it
finds there. The current lockfile moved only `mlx-lm` that way.
A full re-resolve moves every package to the newest version before the cutoff
and can add new ones, so it changes the payload and wants a rebuild and a
size check.

Keep the comment header at the top of `requirements.lock` (it records the uv
version, the interpreter the closure was resolved against, and the upload
cutoff) and update its generated-on and cutoff lines.

Do **not** pass `--python-platform macos`: it defaults to macOS 13.0, for which
no `mlx` wheel exists, mlx ships `macosx_14_0_arm64` and newer, so the
lockfile comes out unsatisfiable.

Then re-run `selftest.sh`, rebuild, and re-run `walk-verify.sh`: a new closure
can add Mach-Os, and the image size and the signing verdict are both properties
of the payload, not of the recipe.

## Bumping the interpreter

Edit `PY_KEY` **and** `PY_URL` in `build.sh` together, the URL is what actually
pins the build, then `--restage`, rebuild, and regenerate the lockfile against
the new interpreter.

## Limits

- The interpreter is pinned by artifact URL, not by a checksum in this repo; uv
  verifies the archive it downloads against its own manifest.
- Two builds of the same context on the same machine produce the same digest.
  That has not been shown to hold across Go toolchain versions, so do not treat
  a digest as reproducible across build hosts.
- The staged tree depends on where it was staged, so a stage made by the Job and
  one made on the host package to different digests. uv writes the stage's
  absolute interpreter path into the console-script shebangs under `bin/` and
  their `RECORD` entries, the interpreter's install directory into
  `libpython3.12.dylib` and its sysconfig data, and the handful of modules the
  staging interpreter imports carry timestamp `.pyc` files. The file set is the
  same; the image runs its entrypoint through `-m`, never a `bin/` script.
- `selftest.sh`'s invalid-signature fixture is an *unsigned* hand-written Mach-O.
  A signed-then-tampered binary is rejected for a different reason; only the
  live payload walk exercises that.
- Pruning the payload (the engine's base dependencies include a vision/audio/UI
  surface a text-only server never executes) has not been tested and must not be
  assumed to work.
