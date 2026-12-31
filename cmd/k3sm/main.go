/*
Copyright The k3sm Authors.

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
*/

// Command k3sm is the single-binary entrypoint for k3sm, the macOS-native
// Kubernetes distribution. See docs/DESIGN.md for the full architecture.
package main

import (
	"fmt"
	"io"
	"os"
	"slices"

	"k3sm.io/k3sm/pkg/version"
)

const usage = `k3sm %s — Kubernetes for macOS, natively

Usage: k3sm <command> [flags]

Commands ("server", "agent", "node", "netd", "install", "uninstall", "stop", "start", "restart", "network", "share", "expose", "datavol", "token", "certificate", "snapshot", "secrets-encrypt", "keys", "interconnect", "build", "builder", "image", "files", "model", "registry", "kubectl", "kubeconfig", "status", "alerts", "update", "doctor", "dev" are implemented):
  server      run the control plane + a node on this Mac (--mesh-ip enables multi-node join)
  agent       join this Mac to an existing cluster as a worker node
  node        run a Virtual Kubelet node here (HostProcess or runtimed runtime)
  dev         disposable single-node dev cluster (up|down|list|load) — internal dev tooling
  netd        run the root privileged-network helper (launched by the io.k3sm.netd LaunchDaemon)
  install     install the netd + server launchd daemons (run as root via sudo)
  uninstall   remove the k3sm daemons, keeping cluster data (run as root via sudo;
              --purge --yes also removes the data, logs and _k3sm user)
  stop        stop k3sm completely and keep it stopped across reboots (run as root
              via sudo; see k3sm stop --help for what it does and its exit codes)
  start       start k3sm again after a stop (run as root via sudo)
  restart     restart the k3sm daemons, pods keep running (run as root via sudo;
              --start also starts a stopped node)
  network     LAN access for this node's NodePort, LoadBalancer and ingress
              listeners (network lan on|off|status; on/off run as root via sudo)
  share       the host paths native pods may mount with a hostPath volume
              (share add|remove|list|delegate|undelegate; add/remove run as root
              via sudo, or as a user root delegated a prefix to; delegate/undelegate
              run as root via sudo)
  expose      the host accounts native pods may publish a volume to
              (expose allow|revoke|list; allow/revoke run as root via sudo)
  datavol     the APFS volume the data root lives on (datavol mount|status|delete)
  token       mint cluster join tokens (token create)
  certificate re-issue the control-plane leaf certs over the existing CA (certificate rotate)
  build       build an image from a Dockerfile (COPY-only natively; RUN via the build engine)
  builder     manage the in-cluster buildkitd engine (builder up|down|delete|status|buildx)
  image       ingest, publish and reclaim this node's images (image load|import|push|pull|tag|untag|unpin|inspect|save|prune|ls|df|migrate)
  files       what the data root holds, by class, and the pod directories no pod owns
              (files usage|orphans|reclaim; beta, dry run by default, run as root via sudo)
  model       store models in the cluster registry as ModelPack OCI artifacts (model push|import|ls|rm)
  registry    mint the cluster registry's push token for any OCI tool, through your kubeconfig (registry token|login)
  kubectl     run the bundled kubectl against this cluster (KUBECONFIG preset); under sudo your own kubectl plugins do not run
  kubeconfig  print the admin kubeconfig, or --write/merge it into ~/.kube/config
  status      show what is running (daemons, apiserver, node, workloads, data root; status top for CPU and memory) — the exit code is the verdict, see k3sm status --help
  alerts      only what needs attention, each with its cause, fix steps and docs page (-o json)
  update      check for a newer k3sm release and which nodes are behind it, then apply it (update check|apply|status|cancel|abort|channel)
  doctor      run preflight environment + datastore-posture checks
              (--report writes a redacted bug-report bundle)
  snapshot    back up, restore, list and prune datastore snapshots (snapshot save|restore|ls|delete|prune)
  secrets-encrypt  report secrets encryption at rest (secrets-encrypt status)
  keys        keep key material encrypted at rest on this server (keys put|list|show|rotate|rm|adopt|rewrap|floor|deliver|undeliver|rm-scope|audit;
              run as root via sudo)
  interconnect     arm or disarm the Thunderbolt cable as an opt-in network (interconnect enable|disable)
  version     print version (--short: the release version alone)

See docs/DESIGN.md for the roadmap.
`

func main() {
	if code := dispatch(topVerbs, os.Args, os.Stdout, os.Stderr); code != 0 {
		os.Exit(code)
	}
}

// dispatch runs the verb argv names (argv[0] is the program) from table and
// returns the process exit code. A handler's error is printed as
// "k3sm <verb>: <error>" and exits 1; a missing or unknown verb prints the
// usage text to stderr and exits 2.
func dispatch(table []topVerb, argv []string, stdout, stderr io.Writer) int {
	if len(argv) < 2 {
		fmt.Fprintf(stderr, usage, version.Get().Version)
		return 2
	}
	for _, v := range table {
		if v.name != argv[1] && !slices.Contains(v.aliases, argv[1]) {
			continue
		}
		code, err := v.run(argv[2:], stdout, stderr)
		if err != nil {
			fmt.Fprintln(stderr, "k3sm "+v.name+":", err)
			if v.onError != nil {
				v.onError(err, stderr)
			}
			return 1
		}
		return code
	}
	fmt.Fprintf(stderr, "k3sm: unknown command %q\n\n", argv[1])
	fmt.Fprintf(stderr, usage, version.Get().Version)
	return 2
}
