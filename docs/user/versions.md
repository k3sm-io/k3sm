# Versions

Which Kubernetes version k3sm tracks, how to read the **live** pin so this page cannot silently
drift, and what the version of a k3sm build means.

## Read the Live Pin

The authoritative version is what the binary reports and what the conformance register records; a
number written into prose can go stale. Always read the live values:

```sh
k3sm version    # prints the k3sm build version + the embedded Kubernetes control-plane pin
```

Line 1 is `k3sm <version>`, and `k3sm version --short` prints the version alone. The `build tier:`
line below it says what kind of build the binary is. [The Version of a Build](#the-version-of-a-build)
explains both.

The **machine-authoritative** Kubernetes pin is the shipped control-plane pin
(`executor.DefaultKubeVersion`), which release tooling compares against the version the project has
triaged its conformance notes against. When a pin bump lands, that tooling
updates the register. Treat that pin, and `k3sm version`, as the source of truth over this page.

## The Version of a Build

A k3sm version has one of these forms. A leading `v`, as in the release tags, does not change what
the build is.

| version | the build is | build tier |
|---|---|---|
| `X.Y.Z` | a release | `release` |
| `X.Y.Z-rc.N`, N from 1 | a release candidate: a build to try before the final | `rc` |
| `X.Y.Z-rc.0.C` | a build made before a candidate is cut, and not a release | `rc` |
| `X.Y.Z-full.C` | a build of the `full` build tier, and not a release | `full` |
| `X.Y.Z-test.C` | a build of the `test` build tier, and not a release | `test` |
| `X.Y.Z-dev.<commit>` | a development build in an older form | `unknown` |
| `X.Y.Z-snapshot-<commit>` | a snapshot build | `unknown` |
| `vX.Y.Z-0.<time>-<commit>` and similar | a build of an untagged commit, which Go names with a pseudo-version | `unknown` |
| `dev` | a build that carries no version | `unknown` |

`C` is a build count. The three forms that have one can end in `+` and the first 12 digits of the
source commit, such as `0.4.0-test.57+2eda966a1b2c`. A node's kubelet version cannot hold a second `+`,
so there the commit follows a dot: `v1.37.3+k3sm.0.4.0-test.57.2eda966a1b2c`. A version that ends in
`dirty` was built from a modified source tree, and its build tier is `unknown`. `X.Y.Z-rc.0`, with no
count, is never released.

`k3sm version` prints the build tier, and `k3sm status -o json` has the same word in
`version.buildTier`. A binary with a development flag compiled in reads `full`, whatever its version
says. The word is a label for people and does not prove what the binary is. Installs and updates
decide from the version and never read the word.

Only releases and release candidates have an order: `0.3.1`, then `0.4.0-rc.1`, then `0.4.0-rc.2`, then
`0.4.0`. k3sm does not rank any other build as older or newer, even against a build of the same form.
`k3sm update check` shows a node on such a build as `unknown`.

### What an Install Accepts

A plain `sudo k3sm install` does not check the version. `k3sm install --from-staging <dir>`, which the
k3sm app and a managed update run, does. The table shows what that check allows; the signature checks
run first and can still refuse the build.

| build in the staging directory | no flag | `--allow-downgrade` | `--allow-non-release` |
|---|---|---|---|
| a release or release candidate, on a first install or no older than the installed one | installs | installs | installs |
| a release or release candidate older than the installed one | refused | installs | refused |
| a release or release candidate, when the installed version cannot be read or compared | refused | installs | refused |
| `X.Y.Z-rc.0.C` | refused | refused | installs |
| `X.Y.Z-full.C`, `X.Y.Z-test.C` or `X.Y.Z-dev.<commit>`, from a modified tree too | refused | refused | installs |
| `X.Y.Z-rc.0.C` from a modified tree | refused | refused | refused |
| any other version, such as `dev`, a snapshot, a pseudo-version or `X.Y.Z-rc.0` | refused | refused | refused |

`--allow-downgrade` is about the version already installed, and `--allow-non-release` is about the build
being installed. See [Installing a Build That Is Not a Release](install.md#installing-a-build-that-is-not-a-release).

### What a Managed Update Accepts

The target of `k3sm update apply` is a release tag (`vX.Y.Z`) or a release candidate tag (`vX.Y.Z-rc.N`,
N from 1). An update to anything else ends `Failed`, no flag admits it, and each node checks the target
again before it downloads anything. `--allow-non-release` is a flag of `k3sm install` only, and a managed
update never passes it.

A node that runs a newer release, or a build that has no order against the target, stops the update
before any node is touched. `k3sm update apply --allow-downgrade` lets the update replace both. See
[Managed Update](upgrade.md#managed-update).

## Current Skew (Point-in-Time)

As built from `main` at the time of writing. The [releases page](https://k3sm.io/releases/) and `k3sm version` show the pin a published release carries:

- **Control plane** (embedded kube-apiserver / KCM / scheduler): `DefaultKubeVersion` **v1.37.3**.
- **Client libraries** (`k8s.io/api`, `k8s.io/client-go`): **v0.37.1**.

The client libraries match the control-plane minor. If the numbers here disagree with `k3sm version`,
**the live output wins**. A future pin bump moves the register and the
binary before this prose catches up.

## Compatibility

Standard `kubectl` and client-go clients within a minor of the control-plane pin work normally, since the
API surface is a **real upstream apiserver** (see [Concepts](concepts.md)). The divergences are on the
node side, not the API version.

## Next

- [Upgrade](upgrade.md) covers moving to a new k3sm release.
- [kubectl access](kubectl-access.md) covers client setup.
