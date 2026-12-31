# Versions

Which Kubernetes version k3sm tracks, and how to read the **live** pin so this page cannot silently
drift.

## Read the Live Pin

The authoritative version is what the binary reports and what the conformance register records; a
number written into prose can go stale. Always read the live values:

```sh
k3sm version    # prints the k3sm build version + the embedded Kubernetes control-plane pin
```

Line 1 is `k3sm <version>`. The `build tier:` line below it says what kind of build the binary is:

| build tier | the binary is |
|---|---|
| `release` | a release, `X.Y.Z` |
| `rc` | a release candidate, or an uncut build on the way to one (`X.Y.Z-rc.0.C`) |
| `full` | a build with a development flag compiled in, or an `X.Y.Z-full.C` build |
| `test` | an `X.Y.Z-test.C` build |
| `unknown` | anything else, such as a development build or a build from a modified tree |

The build tier is a label for people, not proof of what the binary is. Nothing in k3sm decides by it.

The **machine-authoritative** Kubernetes pin is the shipped control-plane pin
(`executor.DefaultKubeVersion`), which release tooling compares against the version the project has
triaged its conformance notes against. When a pin bump lands, that tooling
updates the register. Treat that pin, and `k3sm version`, as the source of truth over this page.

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
