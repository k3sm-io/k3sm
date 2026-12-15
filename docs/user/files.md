# Files (beta)

k3sm keeps state on your Mac for every Pod it runs: the Pod's own directory, the images it was
started from, the data of its volumes, its logs. `k3sm files` shows where that space goes. It is
a beta, and in this step it only reads: nothing is moved, changed or removed.

Both commands read the node's data root (`/var/lib/k3sm` on an installed node), which only root
and the k3sm service user can read, so run them with `sudo`.

## Where the Space Goes

```sh
sudo k3sm files usage
```

prints the data root split by class, with a size and an entry count for each:

| Class | What it holds |
|---|---|
| `pod-root` | one directory per Pod: its root filesystem, temp and home directories, and its emptyDir, configMap and secret volumes |
| `images` | the image store: blobs, unpacked layers, snapshots, and the artifact views |
| `storage` | the data of local-path PersistentVolumes |
| `logs` | the container logs under `/var/log/pods` |
| `vm` | the `vm` RuntimeClass's own state: guest artifacts and boot records |
| `other` | everything else under the data root |

Sizes are logical. A file cloned or hard-linked into several Pods is counted in full each time,
so the total can be larger than the space the volume actually uses.

## Directories No Pod Owns

```sh
sudo k3sm files orphans
```

lists the Pod directories whose Pod is gone. A directory is listed only when all three hold, in
this order:

1. it is on disk;
2. its Pod is absent from a complete listing of every Pod in the cluster, read from the API server
   itself (if the listing fails or cannot be completed, nothing is listed);
3. it is older than the grace period, one hour by default (`--grace`).

Each line shows the Pod UID, the directory's age, its size, and whether its image reference
record (`images.json`) is still there. A directory without one was most likely half removed by an
earlier delete. Only UIDs and numbers are printed, never a name read from inside a Pod's
directory.

`orphans` refuses, and lists nothing, when the cluster's Pod listing is empty while Pod
directories on this Mac changed in the last 24 hours: that means the kubeconfig points at another
cluster or the API server is broken. If the Pods directory itself cannot be read (it is on another
volume, for example), `orphans` says the Pod directories were not examined and exits non-zero
instead of reporting none.

`k3sm doctor` runs the same check and warns when the count is above zero or the Pod directories
were not examined.

## Options

| Flag | Meaning |
|---|---|
| `-o json` | one JSON document instead of the table |
| `--data-root` | the data root to read (default `/var/lib/k3sm`) |
| `--grace` | `orphans` only: how old an unlisted directory must be (default `1h`) |
| `--max-entries`, `--max-time` | bound the scan; a scan that hits a bound says so, and its sizes are lower bounds |
| `--kubeconfig` | `orphans` only: the kubeconfig to list Pods with (default: the one `k3sm kubectl` uses) |

The scan never follows a symbolic link and never enters another volume, so a link or a mount
inside a Pod's directory is not counted.

## Removing Orphans

Removal is not part of this step. It comes with `k3sm files reclaim` in a later beta step, which
asks the node's runtime to remove each directory only after re-checking it.
