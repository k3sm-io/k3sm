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

package operator

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/utils/ptr"

	mlxv1alpha1 "k3sm.io/apis/mlx/v1alpha1"
	netv1alpha1 "k3sm.io/apis/net/v1alpha1"
	"k3sm.io/k3sm/pkg/interconnect"
	"k3sm.io/k3sm/pkg/mlx"
	"k3sm.io/k3sm/pkg/mlx/topology"
)

// Sharded requeue cadences. Placement and link health depend on objects this
// controller does not watch (Nodes, the Interconnect), so a sharded model
// re-checks itself on a timer instead of waiting for the ten-minute resync.
const (
	// placementRetry is how soon a model that could not be placed tries again:
	// a cable armed or a node joining should not wait for a resync.
	placementRetry = 30 * time.Second
	// interconnectSlotRetry is how soon a gang waiting for its nodes' desired
	// annotation to list the model (AwaitingInterconnectSlot) tries again. The
	// resolver republishes within about a second of an MLXModel change, so a
	// placementRetry poll would add half a minute to every switch onto the
	// thunderbolt path.
	interconnectSlotRetry = 2 * time.Second
	// gangRetry is how soon a gang restart re-checks whether the survivors are
	// gone, so the re-placement follows the teardown promptly.
	gangRetry = 2 * time.Second
	// linkRecheck is how often a gang placed on the network re-reads its
	// status. It watches no link, so it has no loss budget to meet.
	linkRecheck = 30 * time.Second
	// rankUnschedulableGrace is how long the scheduler may refuse to bind a
	// rank Pod (PodScheduled=False, Unschedulable) before Ready says so. A
	// refusal shorter than this is the ordinary wait for a GPU slot to free
	// and reads as plain Pending.
	rankUnschedulableGrace = 30 * time.Second
	// interconnectRecheck is how often a gang placed on the thunderbolt path
	// re-reads the Interconnect for LinksHealthy.
	//
	// The budget (a dead path detected within 20 s, the re-render
	// started within 30 s): the node's probe misses three 5 s rounds and its
	// report reaches the resolver, which writes the member down on that Node
	// change, all inside the 20 s detection budget. This recheck then sees the
	// status within 5 s, and the reconcile that acts on it is bounded by API
	// calls and one rank-0 probe hard-capped at probeTimeout (2 s). 20 + 5 + 2
	// = 27 s at worst, 3 s inside the 30 s budget.
	interconnectRecheck = 5 * time.Second
	// interconnectRestartLimit is the shortest interval between two
	// interconnect-driven gang restarts of one model. A flapping
	// cable cannot turn into a restart loop that re-downloads weights.
	interconnectRestartLimit = 5 * time.Minute
)

// readCable reads what interconnect path selection needs: the thunderbolt
// Interconnect through the operator's own dynamic client, and the node cluster
// indices through the injected source, turned into slot-1 addresses. A cluster
// without the Interconnect CRD or object has no cable, which is an empty
// graph, not an error; the returned object is nil then.
func (c *Controller) readCable(ctx context.Context) (Cable, *netv1alpha1.Interconnect, error) {
	ic, err := interconnect.Store{Client: c.dyn}.Get(ctx, interconnect.Name)
	if apierrors.IsNotFound(err) {
		ic, err = nil, nil
	}
	if err != nil {
		return Cable{}, nil, fmt.Errorf("read interconnect %s: %w", interconnect.Name, err)
	}
	cable := Cable{Graph: topology.FromInterconnect(ic), Addresses: map[string]netip.Addr{}}
	if c.indices == nil || ic == nil || !ic.Spec.Enabled {
		return cable, ic, nil
	}
	idx, err := c.indices(ctx)
	if err != nil {
		return Cable{}, nil, fmt.Errorf("read node cluster indices: %w", err)
	}
	for node, i := range idx.Index {
		// A node beyond the interconnect ceiling has no address and is left
		// out, never given an improvised one.
		if a, err := netv1alpha1.InterconnectSlotAddress(i, netv1alpha1.InterconnectSlotMLXRank); err == nil {
			cable.Addresses[node] = a
		}
	}
	return cable, ic, nil
}

// reconcileSharded is Reconcile for a model with spec.distributed: GANG
// semantics over operator-owned rank Pods.
//
// The gang is all or nothing. A rank Pod that is missing, terminating, ended
// (a rank exits rather than restarts: its restart policy is Never), on a node
// that is NotReady or gone, or rendered from an older spec, means the gang is
// lost: every surviving rank Pod is deleted, and only once none is left is the
// model placed again and every rank created afresh. MLX's collective init
// blocks until every rank joins, so a partial gang can never serve; restarting
// one rank into a collective its peers are stuck in would hang it too.
//
// A spec or a cluster that cannot be served is a status, never a transient
// error, as on the single-node path.
func (c *Controller) reconcileSharded(ctx context.Context, key string, raw *unstructured.Unstructured, model *mlxv1alpha1.MLXModel) error {
	if err := ValidateDistributed(model.Spec); err != nil {
		c.log.Warn("sharded mlxmodel spec refused; no objects applied", "mlxmodel", key, "err", err)
		return c.writeStatus(ctx, raw, model, invalidSpecStatus(model, err, c.now()))
	}
	// The single-node StatefulSet of an earlier spec would hold a GPU a rank
	// needs.
	if err := c.deleteOwnedStatefulSet(ctx, model); err != nil {
		return err
	}

	desired := model.Spec.Distributed.Ranks
	if model.Spec.Replicas != nil && *model.Spec.Replicas == 0 {
		if err := c.deleteRankPods(ctx, model, "spec.replicas is 0"); err != nil {
			return err
		}
		return c.writeShardedStatus(ctx, raw, model, mlx.ShardObservation{Desired: 0})
	}

	// Fit first, as on the single-node path, but per RANK: a sharded model
	// exists precisely to serve memory no one node holds, so the whole of
	// spec.memory is not what one GPU must fund.
	perRank, err := mlx.PerRankMemory(model.Spec.Memory, desired)
	if err != nil {
		return c.writeShardedStatus(ctx, raw, model, mlx.ShardObservation{
			Desired: desired, PlacementReason: mlx.ReasonInsufficientMemory, PlacementMessage: err.Error(),
		})
	}
	if fit := ValidateFit(perRank, c.gpuFacts(ctx)); fit.Blocks() {
		c.log.Warn("sharded mlxmodel rank does not fit this node's gpu; no objects applied",
			"mlxmodel", key, "reason", fit.Reason, "message", fit.Message)
		return c.writeStatus(ctx, raw, model, blockedStatus(model, fit, c.now()))
	}

	headless, clusterIP, err := mlx.RenderShardedServices(model, c.opts)
	if err != nil {
		c.log.Warn("sharded mlxmodel spec cannot be rendered; no objects applied", "mlxmodel", key, "err", err)
		return c.writeStatus(ctx, raw, model, invalidSpecStatus(model, err, c.now()))
	}
	hash, err := mlx.SpecHash(model, c.opts)
	if err != nil {
		return fmt.Errorf("hash mlxmodel %s spec: %w", key, err)
	}

	pods, err := c.rankPods(ctx, model)
	if err != nil {
		return err
	}
	if len(pods) > 0 {
		// A refused interconnect attach comes BEFORE the generic gang check: the
		// rank without its address exits, and a plain gang restart would
		// re-resolve straight back onto the thunderbolt path, a loop with no
		// limit. Here it is an interconnect loss, with the loss's limit.
		if lost := lostRanks(pods); len(lost) > 0 {
			cable, ic, err := c.readCable(ctx)
			if err != nil {
				return fmt.Errorf("read interconnect for mlxmodel %s: %w", key, err)
			}
			obs := c.placedObservation(model, pods, cable.Graph, desired, hash, c.observeRanks(ctx, model, pods))
			obs.LostRanks = lost
			return c.interconnectLost(ctx, key, raw, model, ic, obs)
		}
		// A rank given the wrong interconnect address is a placement error, not
		// an interconnect loss: the cable is up. The gang is re-placed with no
		// restart record, and the re-placement waits for the nodes' desired
		// annotations like any other. A real loss in the same gang is handled
		// above, first.
		if misplaced := misplacedRanks(pods); len(misplaced) > 0 {
			fault := fmt.Sprintf("placement error: %s; re-placing the gang", strings.Join(misplaced, ", "))
			if err := c.deleteRankPods(ctx, model, fault); err != nil {
				return err
			}
			c.log.Warn("sharded mlxmodel rank was placed on the wrong interconnect slot; re-placing the gang", "mlxmodel", key, "ranks", misplaced)
			c.queue.AddAfter(key, gangRetry)
			return c.writeShardedStatus(ctx, raw, model, mlx.ShardObservation{
				Desired: desired, GangRestart: fault, Pods: c.observeRanks(ctx, model, pods),
			})
		}
		fault, err := c.gangFault(ctx, model, pods, hash)
		if err != nil {
			return err
		}
		if fault != "" {
			if err := c.deleteRankPods(ctx, model, fault); err != nil {
				return err
			}
			c.queue.AddAfter(key, gangRetry)
			return c.writeShardedStatus(ctx, raw, model, mlx.ShardObservation{
				Desired: desired, GangRestart: fault, Pods: c.observeRanks(ctx, model, pods),
			})
		}
		// The gang is whole: keep the Services current and report.
		if err := c.applyService(ctx, headless); err != nil {
			return err
		}
		if err := c.applyService(ctx, clusterIP); err != nil {
			return err
		}
		cable, ic, err := c.readCable(ctx)
		if err != nil {
			return fmt.Errorf("read interconnect for mlxmodel %s: %w", key, err)
		}
		obs := c.placedObservation(model, pods, cable.Graph, desired, hash, c.observeRanks(ctx, model, pods))
		// A refusal still inside the grace is reported only once it outlasts
		// it; nothing else is sure to reconcile the model at that moment.
		if wait, ok := unschedulableRecheck(pods, c.now()); ok {
			c.queue.AddAfter(key, wait)
		}
		if obs.Interconnect != mlxv1alpha1.MLXInterconnectThunderbolt {
			c.queue.AddAfter(key, linkRecheck)
			return c.writeShardedStatus(ctx, raw, model, obs)
		}
		return c.watchInterconnect(ctx, key, raw, model, ic, obs)
	}

	// No rank exists: place the gang.
	cable, _, err := c.readCable(ctx)
	if err != nil {
		return fmt.Errorf("read interconnect for mlxmodel %s: %w", key, err)
	}
	cable.ForceNetwork = c.forceNetwork(model)
	nodes, err := c.client.CoreV1().Nodes().List(ctx, metav1.ListOptions{})
	if err != nil {
		return fmt.Errorf("list nodes for mlxmodel %s: %w", key, err)
	}
	// Every pod in the cluster, not only this namespace's: a GPU slot is a node
	// resource, and a model in another namespace holds it just the same.
	allPods, err := c.client.CoreV1().Pods(metav1.NamespaceAll).List(ctx, metav1.ListOptions{})
	if err != nil {
		return fmt.Errorf("list pods for mlxmodel %s gpu slots: %w", key, err)
	}
	placement, err := placeAt(model, cable, nodes.Items, HeldGPUSlots(model, allPods.Items), c.now())
	var refused *PlacementError
	if errors.As(err, &refused) {
		c.log.Info("sharded mlxmodel cannot be placed yet; no rank pod created",
			"mlxmodel", key, "reason", refused.Reason, "message", refused.Message)
		c.queue.AddAfter(key, placementRetry)
		return c.writeShardedStatus(ctx, raw, model, mlx.ShardObservation{
			Desired: desired, PlacementReason: refused.Reason, PlacementMessage: refused.Message,
		})
	}
	if err != nil {
		return fmt.Errorf("place mlxmodel %s: %w", key, err)
	}
	if placement.Path() == mlxv1alpha1.MLXInterconnectThunderbolt {
		if waiting := awaitingDesired(model, nodes.Items, placedNodes(placement)); len(waiting) > 0 {
			msg := fmt.Sprintf("interconnect thunderbolt: the desired annotation of the nodes%s does not list this model yet, so the provider there would not give its rank the MLX interconnect slot; waiting for the interconnect resolver",
				nameList(waiting))
			c.log.Info("sharded mlxmodel waits for its nodes to list it as an interconnect model; no rank pod created",
				"mlxmodel", key, "nodes", waiting)
			c.queue.AddAfter(key, interconnectSlotRetry)
			return c.writeShardedStatus(ctx, raw, model, mlx.ShardObservation{
				Desired: desired, PlacementReason: mlx.ReasonAwaitingInterconnectSlot, PlacementMessage: msg,
			})
		}
	}
	objs, err := mlx.RenderSharded(model, c.opts, placement)
	if err != nil {
		c.log.Warn("sharded mlxmodel spec cannot be rendered; no objects applied", "mlxmodel", key, "err", err)
		return c.writeStatus(ctx, raw, model, invalidSpecStatus(model, err, c.now()))
	}
	if c.pullSecretExists(ctx, model.Namespace) {
		for _, pod := range objs.Pods {
			addPullSecret(&pod.Spec, c.pullName)
		}
	}
	if err := c.applySharded(ctx, objs); err != nil {
		return err
	}
	c.log.Info("placed sharded mlxmodel", "mlxmodel", key, "backend", placement.Backend,
		"interconnect", placement.Path(), "nodes", placedNodes(placement))
	created := make([]corev1.Pod, len(objs.Pods))
	for i, p := range objs.Pods {
		created[i] = *p
	}
	if placement.Path() == mlxv1alpha1.MLXInterconnectThunderbolt {
		c.queue.AddAfter(key, interconnectRecheck)
	}
	return c.writeShardedStatus(ctx, raw, model, c.placedObservation(model, created, cable.Graph, desired, hash, c.observeRanks(ctx, model, created)))
}

// watchInterconnect is the whole-gang reconcile for a gang placed on the
// thunderbolt path: LinksHealthy while every placed member is up, and
// interconnectLost when one is not.
func (c *Controller) watchInterconnect(ctx context.Context, key string, raw *unstructured.Unstructured, model *mlxv1alpha1.MLXModel, ic *netv1alpha1.Interconnect, obs mlx.ShardObservation) error {
	if !obs.InterconnectLost() {
		c.queue.AddAfter(key, interconnectRecheck)
		return c.writeShardedStatus(ctx, raw, model, obs)
	}
	return c.interconnectLost(ctx, key, raw, model, ic, obs)
}

// interconnectLost handles a gang on the thunderbolt path that lost its
// interconnect: a placed segment member is down, or a rank cannot use the
// interconnect (lostRanks). LinksHealthy goes False naming what was lost.
//
// Under the Interconnect's fallback none the gang is held and reported. Under
// fallback network it is re-rendered on pod IPs: the restart time is first
// recorded on the MLXModel (AnnotationInterconnectRestartedAt), then every rank
// is deleted (the gang restart the spec-hash path uses). The limit of one
// interconnect-driven gang restart per model per interconnectRestartLimit is
// enforced at placement (forceNetwork reads that annotation): for that long no
// placement of the model lands on the thunderbolt path, however the gang
// restarts, so no second loss can arise inside the limit and a rank that cannot
// use the interconnect never loops back onto it. Recording first fails closed:
// a gang is never restarted without the record that bounds the next one. A
// gang on the network is never restarted because the cable came back.
func (c *Controller) interconnectLost(ctx context.Context, key string, raw *unstructured.Unstructured, model *mlxv1alpha1.MLXModel, ic *netv1alpha1.Interconnect, obs mlx.ShardObservation) error {
	lost := slices.Concat(obs.DownLinks, obs.LostRanks)
	fallback := netv1alpha1.InterconnectFallbackNetwork
	if ic != nil {
		fallback = ic.Spec.EffectiveFallback()
	}
	if fallback == netv1alpha1.InterconnectFallbackNone {
		obs.DownLinkAction = "the Interconnect's fallback is none, so the gang is held on the interconnect until it is back"
		c.log.Warn("sharded mlxmodel lost its interconnect; fallback none, holding the gang", "mlxmodel", key, "lost", lost)
		c.queue.AddAfter(key, interconnectRecheck)
		return c.writeShardedStatus(ctx, raw, model, obs)
	}
	now := c.now()
	resolved := model.Status.ResolvedArtifact
	raw, model, err := c.recordInterconnectRestart(ctx, model, now)
	if err != nil {
		return err
	}
	model.Status.ResolvedArtifact = resolved // resolved in this pass, not yet written
	fault := fmt.Sprintf("interconnect lost (%s); re-rendering the gang on pod IPs (fallback network)", strings.Join(lost, ", "))
	if err := c.deleteRankPods(ctx, model, fault); err != nil {
		return err
	}
	c.log.Warn("sharded mlxmodel lost its interconnect; re-rendering on pod IPs", "mlxmodel", key, "lost", lost)
	c.queue.AddAfter(key, gangRetry)
	obs.DownLinkAction = fmt.Sprintf("the Interconnect's fallback is network, so the gang is re-rendered on pod IPs and stays off the interconnect until %s",
		now.Add(interconnectRestartLimit).UTC().Format(time.RFC3339))
	return c.writeShardedStatus(ctx, raw, model, mlx.ShardObservation{
		Desired: obs.Desired, GangRestart: fault, Pods: obs.Pods, Interconnect: obs.Interconnect,
		PlacedLinks: obs.PlacedLinks, DownLinks: obs.DownLinks, LostRanks: obs.LostRanks,
		DownLinkAction: obs.DownLinkAction,
	})
}

// recordInterconnectRestart writes now (RFC 3339) as the model's
// AnnotationInterconnectRestartedAt with a merge patch through the operator's
// own client, and returns the patched object for the status write that
// follows (its resourceVersion moved).
func (c *Controller) recordInterconnectRestart(ctx context.Context, model *mlxv1alpha1.MLXModel, now time.Time) (*unstructured.Unstructured, *mlxv1alpha1.MLXModel, error) {
	patch, err := json.Marshal(map[string]any{"metadata": map[string]any{"annotations": map[string]string{
		mlx.AnnotationInterconnectRestartedAt: now.UTC().Format(time.RFC3339),
	}}})
	if err != nil {
		return nil, nil, fmt.Errorf("encode interconnect restart record: %w", err)
	}
	raw, err := c.dyn.Resource(mlxModelResource).Namespace(model.Namespace).
		Patch(ctx, model.Name, types.MergePatchType, patch, metav1.PatchOptions{FieldManager: FieldManager})
	if err != nil {
		return nil, nil, fmt.Errorf("record interconnect restart on mlxmodel %s/%s: %w", model.Namespace, model.Name, err)
	}
	patched, err := toModel(raw)
	if err != nil {
		return nil, nil, fmt.Errorf("decode mlxmodel %s/%s: %w", model.Namespace, model.Name, err)
	}
	return raw, patched, nil
}

// restartedAt reads the model's last interconnect-driven gang restart. An
// absent or unparseable value is no record: a hand-edited annotation can only
// shorten the limit, never invent one.
func restartedAt(model *mlxv1alpha1.MLXModel) (time.Time, bool) {
	v, ok := model.Annotations[mlx.AnnotationInterconnectRestartedAt]
	if !ok {
		return time.Time{}, false
	}
	t, err := time.Parse(time.RFC3339, v)
	return t, err == nil
}

// forceNetwork reports whether the model's next placement must land on the
// network: its last interconnect-driven gang restart is less than
// interconnectRestartLimit ago. It reads the record on the model, so the limit
// holds across an operator restart or failover.
func (c *Controller) forceNetwork(model *mlxv1alpha1.MLXModel) bool {
	at, ok := restartedAt(model)
	return ok && c.now().Sub(at) < interconnectRestartLimit
}

// lostRanks lists the rank Pods placed on the thunderbolt path that cannot use
// the interconnect, as "pod (why)":
//   - its k3sm.io/InterconnectAttached condition is False (the attach was
//     refused);
//   - it failed with exit status 2, k3sm-shard's refusal to start (no
//     interconnect address);
//   - it failed before any attach was recorded.
//
// Every one is an interconnect loss with the loss's limit, never the generic
// gang restart, which would re-resolve straight back onto the cable. A rank
// that exited shardMisplacedExit is not listed: it held an interconnect
// address, only not the one its hostfile entry names (misplacedRanks). A rank
// that failed otherwise, after its attach succeeded, is the generic gang fault;
// that includes shardEngineCheckExit, a rank whose engine failed a hook check
// (the run body among them), which k3sm-shard keeps off exit 2 so a moved
// engine is never read as a lost link. A gang on the network path lists
// nothing.
func lostRanks(pods []corev1.Pod) []string {
	var out []string
	for i := range pods {
		pod := &pods[i]
		if pod.Annotations[mlx.AnnotationInterconnect] != string(mlxv1alpha1.MLXInterconnectThunderbolt) {
			continue
		}
		var attach *corev1.PodCondition
		for j := range pod.Status.Conditions {
			if pod.Status.Conditions[j].Type == netv1alpha1.ConditionInterconnectAttached {
				attach = &pod.Status.Conditions[j]
			}
		}
		switch {
		case attach != nil && attach.Status == corev1.ConditionFalse:
			out = append(out, fmt.Sprintf("%s (attach refused, %s: %s)", pod.Name, attach.Reason, attach.Message))
		case pod.Status.Phase != corev1.PodFailed:
		case exitedWith(pod, shardMisplacedExit):
		case exitedWith(pod, shardRefusedExit):
			out = append(out, fmt.Sprintf("%s (exited %d: k3sm-shard refused to start on the interconnect)", pod.Name, shardRefusedExit))
		case attach == nil:
			out = append(out, fmt.Sprintf("%s (failed before its interconnect attach)", pod.Name))
		}
	}
	return out
}

// The k3sm-shard exit statuses the operator reads
// (hack/images/mlx-serve/k3sm_shard.py, REFUSED_STATUS, MISPLACED_STATUS and
// ENGINE_CHECK_STATUS; TestShardExitStatusesMatchTheScript keeps them in sync).
const (
	// shardRefusedExit is k3sm-shard refusing to start a rank: on the
	// thunderbolt path, a rank without its interconnect address.
	shardRefusedExit = 2
	// shardMisplacedExit is k3sm-shard refusing a rank on the thunderbolt path
	// whose interconnect address is not the one its K3SM_MLX_HOSTS entry
	// names: the node's provider gave it another slot.
	shardMisplacedExit = 3
	// shardEngineCheckExit is k3sm-shard refusing to serve because an engine
	// hook it patches has moved. It is the generic gang fault, never
	// shardRefusedExit: the rank already held its interconnect address.
	shardEngineCheckExit = 1
)

// misplacedRanks lists the rank Pods on the thunderbolt path that exited
// shardMisplacedExit, as "pod (why)". Each is a placement error the operator
// retries by re-placing the gang, never an interconnect loss.
func misplacedRanks(pods []corev1.Pod) []string {
	var out []string
	for i := range pods {
		pod := &pods[i]
		if pod.Annotations[mlx.AnnotationInterconnect] != string(mlxv1alpha1.MLXInterconnectThunderbolt) ||
			pod.Status.Phase != corev1.PodFailed || !exitedWith(pod, shardMisplacedExit) {
			continue
		}
		out = append(out, fmt.Sprintf("%s (exited %d: its interconnect address is not the one K3SM_MLX_HOSTS names)", pod.Name, shardMisplacedExit))
	}
	return out
}

// exitedWith reports whether any of the pod's containers terminated with code.
func exitedWith(pod *corev1.Pod, code int32) bool {
	for _, cs := range pod.Status.ContainerStatuses {
		if t := cs.State.Terminated; t != nil && t.ExitCode == code {
			return true
		}
	}
	return false
}

// applySharded applies the Services, creates the cache claims, then creates the
// rank Pods — Services first for the same reason the single-node apply puts the
// StatefulSet last: a rank resolves its peers through the headless Service the
// moment it starts.
//
// Claims and Pods are CREATED, not applied. A bound claim's spec is immutable
// and a Pod's spec nearly so, so a re-apply could only fail; an existing claim
// (AlreadyExists) is the node's weight cache from an earlier gang and is exactly
// what the new rank should mount.
func (c *Controller) applySharded(ctx context.Context, objs *mlx.ShardedObjects) error {
	if err := c.applyService(ctx, objs.HeadlessService); err != nil {
		return err
	}
	if err := c.applyService(ctx, objs.ClusterIPService); err != nil {
		return err
	}
	for _, claim := range objs.Claims {
		_, err := c.client.CoreV1().PersistentVolumeClaims(claim.Namespace).Create(ctx, claim, metav1.CreateOptions{FieldManager: FieldManager})
		if err != nil && !apierrors.IsAlreadyExists(err) {
			return fmt.Errorf("create cache claim %s/%s: %w", claim.Namespace, claim.Name, err)
		}
	}
	for _, pod := range objs.Pods {
		if _, err := c.client.CoreV1().Pods(pod.Namespace).Create(ctx, pod, metav1.CreateOptions{FieldManager: FieldManager}); err != nil {
			// AlreadyExists here means a Pod by that name that this operator's
			// rank selector did not list — not ours, so not ours to replace.
			return fmt.Errorf("create rank pod %s/%s: %w", pod.Namespace, pod.Name, err)
		}
	}
	return nil
}

// rankPods lists the model's rank Pods, sorted by name.
func (c *Controller) rankPods(ctx context.Context, model *mlxv1alpha1.MLXModel) ([]corev1.Pod, error) {
	list, err := c.client.CoreV1().Pods(model.Namespace).List(ctx, metav1.ListOptions{LabelSelector: mlx.ShardedSelector(model.Name)})
	if err != nil {
		return nil, fmt.Errorf("list rank pods for mlxmodel %s/%s: %w", model.Namespace, model.Name, err)
	}
	pods := list.Items
	slices.SortFunc(pods, func(a, b corev1.Pod) int { return strings.Compare(a.Name, b.Name) })
	return pods, nil
}

// gangFault returns why the gang is lost, or "" when it is whole: exactly
// ranks Pods with ranks 0..n-1, none terminating or ended, every one on the
// current spec hash and on a node that exists and is Ready.
func (c *Controller) gangFault(ctx context.Context, model *mlxv1alpha1.MLXModel, pods []corev1.Pod, hash string) (string, error) {
	n := int(model.Spec.Distributed.Ranks)
	seen := make([]bool, n)
	nodeReadyCache := map[string]bool{}
	for i := range pods {
		pod := &pods[i]
		rank, err := strconv.Atoi(pod.Labels[mlx.LabelRank])
		if err != nil || rank < 0 || rank >= n || seen[rank] || pod.Name != mlx.RankPodName(model.Name, rank) {
			return fmt.Sprintf("rank pod %s does not belong to a %d-rank gang", pod.Name, n), nil
		}
		seen[rank] = true
		switch {
		case pod.DeletionTimestamp != nil:
			return fmt.Sprintf("rank pod %s is terminating", pod.Name), nil
		case pod.Status.Phase == corev1.PodFailed || pod.Status.Phase == corev1.PodSucceeded:
			return fmt.Sprintf("rank pod %s ended (%s)", pod.Name, pod.Status.Phase), nil
		case pod.Annotations[mlx.AnnotationSpecHash] != hash:
			return fmt.Sprintf("rank pod %s was rendered from an older spec", pod.Name), nil
		}
		// The node the rank was placed for (its hostname affinity), not
		// spec.nodeName: a rank still waiting on the scheduler has no
		// spec.nodeName yet, and a rank whose placed node is gone or NotReady is
		// lost whether or not the scheduler has bound it.
		placed := placedNode(pod)
		if placed == "" {
			return fmt.Sprintf("rank pod %s names no placed node", pod.Name), nil
		}
		ready, ok := nodeReadyCache[placed]
		if !ok {
			node, err := c.client.CoreV1().Nodes().Get(ctx, placed, metav1.GetOptions{})
			switch {
			case apierrors.IsNotFound(err):
				ready = false
			case err != nil:
				return "", fmt.Errorf("get node %s for rank pod %s: %w", placed, pod.Name, err)
			default:
				ready = nodeReady(node)
			}
			nodeReadyCache[placed] = ready
		}
		if !ready {
			return fmt.Sprintf("rank pod %s is placed on node %s, which is NotReady or gone", pod.Name, placed), nil
		}
	}
	for rank, ok := range seen {
		if !ok {
			return fmt.Sprintf("rank pod %s is missing", mlx.RankPodName(model.Name, rank)), nil
		}
	}
	return "", nil
}

// deleteRankPods deletes every rank Pod of the model that is not already
// terminating. NotFound is success: the Pod is gone, which is the goal.
func (c *Controller) deleteRankPods(ctx context.Context, model *mlxv1alpha1.MLXModel, why string) error {
	pods, err := c.rankPods(ctx, model)
	if err != nil {
		return err
	}
	for i := range pods {
		pod := &pods[i]
		if pod.DeletionTimestamp != nil {
			continue
		}
		err := c.client.CoreV1().Pods(pod.Namespace).Delete(ctx, pod.Name, metav1.DeleteOptions{
			Preconditions: &metav1.Preconditions{UID: ptr.To(pod.UID)},
		})
		if err != nil && !apierrors.IsNotFound(err) {
			return fmt.Errorf("delete rank pod %s/%s: %w", pod.Namespace, pod.Name, err)
		}
		c.log.Info("deleted rank pod for a gang restart", "pod", pod.Namespace+"/"+pod.Name, "why", why)
	}
	return nil
}

// deleteOwnedStatefulSet removes the single-node StatefulSet an earlier,
// unsharded spec of this model rendered — only when this model controls it.
func (c *Controller) deleteOwnedStatefulSet(ctx context.Context, model *mlxv1alpha1.MLXModel) error {
	sts, err := c.client.AppsV1().StatefulSets(model.Namespace).Get(ctx, mlx.StatefulSetName(model.Name), metav1.GetOptions{})
	if apierrors.IsNotFound(err) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("get statefulset for mlxmodel %s/%s: %w", model.Namespace, model.Name, err)
	}
	if owner := metav1.GetControllerOfNoCopy(sts); owner == nil || owner.UID != model.UID {
		return nil
	}
	err = c.client.AppsV1().StatefulSets(model.Namespace).Delete(ctx, sts.Name, metav1.DeleteOptions{
		PropagationPolicy: ptr.To(metav1.DeletePropagationBackground),
	})
	if err != nil && !apierrors.IsNotFound(err) {
		return fmt.Errorf("delete single-node statefulset %s/%s: %w", sts.Namespace, sts.Name, err)
	}
	return nil
}

// observeRanks builds the per-rank PodStates, probing rank 0 when it runs but
// is not ready (it is the only rank with a serving surface). A rank the
// scheduler has refused to bind for rankUnschedulableGrace or longer carries
// that refusal (rankRefusal).
func (c *Controller) observeRanks(ctx context.Context, model *mlxv1alpha1.MLXModel, pods []corev1.Pod) []mlx.PodState {
	out := make([]mlx.PodState, 0, len(pods))
	rank0 := mlx.RankPodName(model.Name, 0)
	now := c.now()
	for i := range pods {
		pod := &pods[i]
		state := mlx.PodState{
			Name:        pod.Name,
			Phase:       pod.Status.Phase,
			Ready:       podReady(pod),
			Revision:    pod.Annotations[mlx.AnnotationSpecHash],
			Terminating: pod.DeletionTimestamp != nil,
			Container:   mlx.ServingContainerState(pod),
		}
		if pod.Name == rank0 && !state.Ready && state.Phase == corev1.PodRunning && pod.Status.PodIP != "" {
			state.Probe = c.probe(ctx, model, pod.Status.PodIP)
		}
		state.Unschedulable, _ = rankRefusal(pod, now)
		out = append(out, state)
	}
	return out
}

// unschedulable reads the scheduler's refusal off a rank Pod: no
// spec.nodeName and PodScheduled=False with reason Unschedulable. Since is the
// condition's lastTransitionTime, or the Pod's creation time when the
// condition carries none.
func unschedulable(pod *corev1.Pod) (mlx.Unschedulable, bool) {
	if pod.Spec.NodeName != "" {
		return mlx.Unschedulable{}, false
	}
	for _, cond := range pod.Status.Conditions {
		if cond.Type != corev1.PodScheduled {
			continue
		}
		if cond.Status != corev1.ConditionFalse || cond.Reason != corev1.PodReasonUnschedulable {
			return mlx.Unschedulable{}, false
		}
		since := cond.LastTransitionTime.Time
		if since.IsZero() {
			since = pod.CreationTimestamp.Time
		}
		return mlx.Unschedulable{Message: cond.Message, Since: since}, true
	}
	return mlx.Unschedulable{}, false
}

// rankRefusal is the one place a scheduler refusal is measured against
// rankUnschedulableGrace. A refusal that has lasted the grace or longer comes
// back as past, to be reported; one still inside it comes back as the wait
// left until it leaves it. A Pod the scheduler is not refusing returns nil, 0.
func rankRefusal(pod *corev1.Pod, now time.Time) (past *mlx.Unschedulable, wait time.Duration) {
	u, ok := unschedulable(pod)
	if !ok {
		return nil, 0
	}
	if left := rankUnschedulableGrace - now.Sub(u.Since); left > 0 {
		return nil, left
	}
	return &u, 0
}

// unschedulableRecheck is how soon the earliest scheduler refusal still inside
// rankUnschedulableGrace leaves it, so the reconcile that reports it is not
// left to the next unrelated event. ok is false when no refusal is pending.
func unschedulableRecheck(pods []corev1.Pod, now time.Time) (wait time.Duration, ok bool) {
	for i := range pods {
		_, left := rankRefusal(&pods[i], now)
		if left <= 0 {
			continue
		}
		if !ok || left < wait {
			wait, ok = left, true
		}
	}
	return wait, ok
}

// placedObservation is the observation of a placed gang: placement facts read
// back from the rank Pods' own annotations (what the gang was placed for, not
// what a fresh placement would choose), and the placed links re-checked
// against the live interconnect graph. A gang the restart limit put on the
// network carries the path the spec asks for and when the limit ends, so
// LinksHealthy reports it as degraded.
func (c *Controller) placedObservation(model *mlxv1alpha1.MLXModel, pods []corev1.Pod, graph topology.Graph, desired int32, hash string, states []mlx.PodState) mlx.ShardObservation {
	obs := mlx.ShardObservation{Desired: desired, Placed: true, SpecHash: hash, Pods: states}
	var nodes []string
	for i := range pods {
		nodes = append(nodes, placedNode(&pods[i]))
	}
	if len(pods) > 0 {
		obs.Backend = mlxv1alpha1.MLXDistributedBackend(pods[0].Annotations[mlx.AnnotationBackend])
		obs.Interconnect = mlx.Placement{Interconnect: mlxv1alpha1.MLXInterconnect(pods[0].Annotations[mlx.AnnotationInterconnect])}.Path()
		links := mlx.ParsePlacedLinks(pods[0].Annotations[mlx.AnnotationPlacedLinks])
		obs.PlacedLinks = len(links)
		for _, l := range links {
			if _, ok := graph.Edge(l[0], l[1]); !ok {
				obs.DownLinks = append(obs.DownLinks, l[0]+"/"+l[1])
			}
		}
		if _, fellBack := pods[0].Annotations[mlx.AnnotationInterconnectFallback]; fellBack && obs.Interconnect == mlxv1alpha1.MLXInterconnectNetwork {
			obs.DegradedFrom = model.Spec.Distributed.Interconnect
			if obs.DegradedFrom == "" {
				obs.DegradedFrom = mlxv1alpha1.MLXInterconnectAuto
			}
			if at, ok := restartedAt(model); ok {
				obs.FallbackUntil = at.Add(interconnectRestartLimit)
			}
		}
	}
	obs.PlacementMessage = fmt.Sprintf("%d ranks placed on %s (%s over %s)", len(pods), strings.Join(nodes, ", "), obs.Backend, obs.Interconnect)
	return obs
}

// placedNode is the node a rank Pod was placed for: its required hostname
// affinity, or spec.nodeName for a rank Pod rendered before ranks were placed
// through the scheduler. "" when it names neither.
func placedNode(pod *corev1.Pod) string {
	if n := mlx.RankPodNode(pod); n != "" {
		return n
	}
	return pod.Spec.NodeName
}

// awaitingDesired returns the placed nodes whose desired annotation does not
// list the model by namespace, name and UID: absent, unreadable, or written
// before the interconnect resolver saw the model. The provider on such a node
// gives a rank a general interconnect slot instead of the MLX slot that
// K3SM_MLX_HOSTS names, so placing there would only start a rank that refuses.
// It reads the annotation exactly as the provider does
// (netv1alpha1.ParseInterconnectDesired and HasMLXModel).
func awaitingDesired(model *mlxv1alpha1.MLXModel, nodes []corev1.Node, placed []string) []string {
	byName := make(map[string]*corev1.Node, len(nodes))
	for i := range nodes {
		byName[nodes[i].Name] = &nodes[i]
	}
	var out []string
	for _, name := range placed {
		n := byName[name]
		if n == nil {
			out = append(out, name)
			continue
		}
		d, err := netv1alpha1.ParseInterconnectDesired(n.Annotations[netv1alpha1.AnnotationInterconnectDesired])
		if err != nil || !d.HasMLXModel(model.Namespace, model.Name, string(model.UID)) {
			out = append(out, name)
		}
	}
	slices.Sort(out)
	return slices.Compact(out)
}

// placedNodes lists a placement's nodes in rank order, for a log line.
func placedNodes(p Placement) []string {
	out := make([]string, len(p.Ranks))
	for i, r := range p.Ranks {
		out[i] = r.Node
	}
	return out
}

// writeShardedStatus derives and writes a sharded status.
func (c *Controller) writeShardedStatus(ctx context.Context, raw *unstructured.Unstructured, model *mlxv1alpha1.MLXModel, obs mlx.ShardObservation) error {
	status := mlx.DeriveShardedStatus(model, obs, mlx.StatusOptions{Options: c.opts, ClusterDomain: c.domain}, c.now())
	return c.writeStatus(ctx, raw, model, status)
}
