# Stopping and Starting k3sm

`k3sm stop` shuts k3sm down on a Mac completely and keeps it down across reboots. `k3sm start`
brings it back. Use them for a maintenance window, to free the Mac for other work, or to take a
node out of a cluster without uninstalling it. All three verbs need root.

| Command | What it does |
|---|---|
| `sudo k3sm stop` | Stops every k3sm daemon, pod and network change on this Mac, and records the stop. The node stays stopped until you start it. |
| `sudo k3sm start` | Undoes a stop: brings the network helper and the node daemon back and clears the record. On a node that is already running it restarts nothing: it finishes an uncordon an earlier start ran out of time for, or makes one uncordon attempt. |
| `sudo k3sm restart` | Restarts the k3sm daemons. Pods keep running, `vm` Pods included, and are re-attached; a container whose shim died loses its logs and exec (see [what survives a restart](limitations.md#what-survives-a-node-daemon-restart)). On a stopped node it refuses; add `--start` to start the node instead. See [Restarting](#restarting). |

Each verb takes `--reason TEXT`, which is recorded in the stop record and in the logs.

## What a Stop Does

In order:

1. Writes the stop record. If it cannot be written, nothing else happens.
2. Cordons the Node and annotates it `k3sm.io/stopped-by-user`. This is best effort and bounded
   at 15 seconds, so a stop still completes when the cluster is unreachable.
3. Disables and stops the node daemon.
4. Stops every pod: `SIGTERM`, ten seconds of grace, then `SIGKILL`. A `vm` Pod's helper gets
   `SIGTERM`, then its Pod's termination grace plus 8 seconds (at most 45 seconds) to shut its
   guest down before `SIGKILL`.
5. Removes the WireGuard mesh.
6. Removes the addresses k3sm added to `lo0` and to the interconnect, and the pf anchor.
7. Disables and stops the network helper (`io.k3sm.netd`).
8. Marks the stop complete.

The LaunchDaemon plists stay installed, and the node identity is kept. Your cluster data is not
touched.

Pods that use a local-path volume are pinned to this node (see [Storage](storage.md)), so they stay
down until you start it. Nothing reschedules them elsewhere.

`k3sm stop`, `k3sm start` and, on a server, `k3sm restart` check the apiserver against the node's
root-owned copy of the cluster CA. If the copy is missing, `k3sm stop` logs that it could not cordon
the Node and still stops the node, and `k3sm start` brings the daemons up but exits 1 because it
cannot uncordon the Node. Both messages say to run `sudo k3sm install`, and then `sudo k3sm start`
uncordons the Node. `k3sm restart` does not need the copy: if it is missing, unusable or from another
cluster, the restart warns, names the remedy and checks only the daemons, and exits 0 when they run.

## Server and Worker

On a server, the node daemon is the control plane. Stopping it halts the cluster's control plane,
and every joined worker loses the apiserver until `sudo k3sm start` runs on the server. The stop
counts the joined workers first and prints a warning with the number. It never asks for
confirmation, so a script can run it unattended.

On a worker, a stop affects only that Mac. The control plane keeps running and sees the Node as
cordoned. A worker uses its own node credential for the cordon.

`k3sm start` removes the annotation and uncordons the Node, but only when the stop did the cordon.
A Node you had already cordoned for another reason stays cordoned. The start retries the uncordon
until the apiserver answers, for up to 90 seconds. If it exits 1 saying the node is still cordoned,
the daemons are up but the Node is not schedulable yet: run `sudo k3sm start` again to uncordon it.

## A Stop Survives Reboot

The stop disables the daemons in launchd and writes a record at
`/Library/Preferences/io.k3sm.stop.json`. A reboot does not bring the node back. Only
`sudo k3sm start` does.

The record also governs the other commands:

- `sudo k3sm install`, including an install that upgrades k3sm, updates the node and leaves it
  stopped. Pass `--start` to start it as part of the install. If the node cannot be uncordoned afterwards, the new release stays installed and running, the command exits 1, and `sudo k3sm start` finishes the job.
- `sudo k3sm restart` refuses, unless you pass `--start`.
- `sudo k3sm uninstall` enables the daemons again and removes the record.

## Seeing a Stop

`k3sm status` prints a line above the rows while a stop is recorded:

```text
stopped by user: maintenance window, 2h14m0s ago
```

`k3sm status -o json` carries the same facts in the `stoppedBy` object (`actor`, `reason`, `at`,
`phase`). The field is documented in [Status JSON](status-json.md#stopped-by). A stopped Mac still
reports the verdict `stopped`; `stoppedBy` only says that someone asked for it.

## A Stop That Left Something Behind

If a stop cannot finish a step, it carries on with the rest, keeps the record in the `stopping`
phase, and exits with a code from 33 to 95. The code is 32 plus one bit for each thing left:

| Bit | Left behind |
|---|---|
| 1 | the node daemon |
| 2 | pods, VM helpers or control-plane processes |
| 4 | the mesh |
| 8 | `lo0`, interconnect or pf state |
| 16 | the network helper |
| 32 | the stop record |

The error message names every leftover and the reason. Run `sudo k3sm stop` again: it finishes an
interrupted stop. A stop that is already complete does nothing and exits 0. `sudo k3sm start` also
cleans up after an interrupted stop before it starts the daemons.

Other exit codes: 1 for a refusal or failure before anything was stopped, 2 for a usage error, and
3 when the command was not run as root (nothing was done).

## Time Bound

A server stop takes at most 215 seconds: the cordon (15), the node daemon's unload (95), the mesh
removal (15), pod grace (10), `vm` Pod grace (45) and any helper it had to kill (5), and the network
helper (30). A worker's stop is never
longer. The command is cut off 30 seconds after that bound, or by `SIGINT`, `SIGTERM` or `SIGHUP`,
and then exits naming what it left. Re-running it converges.

`k3sm start` is cut off after about eleven minutes, or by the same signals. The stop record stays
until the daemons are up, so a start that fails leaves the node reported as stopped, and running
`sudo k3sm start` again is safe.

## Starting a Stopped Node From a Script

A script that runs `sudo k3sm start`, for example after an upgrade, needs to know how long to
wait. `k3sm start --print-time-bound` prints the start's cut-off as a whole number of seconds and
exits 0. It needs no root and does nothing else. The value is the start's
time bound, which includes the uncordon's 90-second retry window, plus a 30-second margin: 675
seconds today. Wait at least that long before treating a start as stuck.

`sudo k3sm start` exits 1 both when it fails and when the daemons are up but the Node is still
cordoned. In the second case stderr carries a line that begins with the fixed token
`k3sm: node is still cordoned`, beside the sentence a person reads. Match that token, not the
sentence, and run `sudo k3sm start` again to uncordon the node.

## Restarting

`sudo k3sm restart` returns once the daemons run and the network helper's local socket is there. On a
server it also waits up to 150 seconds for the API server to answer. On a worker it does not check
that the node joins its cluster again; see `k3sm status` for that.

It exits 1 both when the restart fails and when the server only needs more time: the daemons run, the
API server has not answered within the 150 seconds, and no failure has been recorded since the
restart. In the second case stderr carries a line that begins with the fixed token
`k3sm: server is still starting`. Do not restart again. Check `k3sm status` and the server log.

The line appears as soon as the 150 seconds are over, which can be before the command ends: it may
still be [holding the Mac awake](#when-the-mac-sleeps). If the API server answers by the end of that,
the restart has succeeded and exits 0. So read the line together with the exit code.

## Starting a Node an Older k3sm Does Not Know About

Releases before `k3sm stop` do not read the stop record, and they have no `start` verb. If you
stop a node with a newer k3sm and then install an older release over it, the older install starts
the node again, because it always re-enables and starts the k3sm services. It does not clear the
record, so `k3sm status` from a newer binary would still report the node as stopped while it runs.
Run `sudo k3sm start` with the newer `k3sm` before you install the older release, so the record is
cleared first.

## When the Mac Sleeps

A running node holds a `PreventSystemSleep` power assertion, so a Mac on AC power does not
idle-sleep under its Pods, and releases it when the node leaves or stops. When the Mac sleeps
anyway, on battery or by a forced sleep, the node publishes a `Sleeping` condition and a
`SystemSleep` Event before it sleeps, and a `SystemWake` Event with the sleep length when it wakes,
so a node that goes NotReady while asleep says why.

The node's assertion ends when its daemon stops. So `k3sm restart`, `k3sm start`, an upgrade with
`k3sm install` and `k3sm certificate rotate --restart` hold the same assertion themselves, on servers
and workers, until the new daemon holds its own. They wait for that at most 150 seconds, or 60 once
the API server has answered, so a command can take that much longer to return. macOS ignores the
assertion on battery: the command then warns that a Mac with its lid closed may sleep.

## Next

- [Install](install.md) covers `k3sm install` and `k3sm uninstall`.
- [Upgrade](upgrade.md) covers how an upgrade restarts the daemons.
- [Multi-node clusters](multi-node.md) covers joining and removing workers.
- [Troubleshooting](troubleshooting.md) covers a node that will not come back.
