//go:build k3sm_flag_cluster_member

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

package clustermember

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"time"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/kubernetes"

	"k3sm.io/apis/clusterid"
)

const (
	// Interval is the time between two passes over the Nodes.
	Interval = 15 * time.Second
	// RetryInterval is the time between two attempts to read the cluster ID.
	RetryInterval = 5 * time.Second

	// FieldManager is the field manager of every write this package makes.
	FieldManager = "k3sm-clustermember"

	// maxWarnedValues is how many different replaced values of one Node are logged as
	// warnings before the Node is found right again. It bounds what a node that keeps
	// writing new values can add to the log and to memory.
	maxWarnedValues = 8
)

// Clock is the time source Run waits on.
type Clock interface {
	After(d time.Duration) <-chan time.Time
}

type realClock struct{}

func (realClock) After(d time.Duration) <-chan time.Time { return time.After(d) }

// idFailure is why the cluster ID is not known.
type idFailure int

const (
	idFailureNone idFailure = iota
	// idUnread: the namespace could not be read.
	idUnread
	// idInvalid: the namespace was read, and its UID is not a cluster ID.
	idInvalid
)

// Labeler keeps the two labels on every Node of the cluster. The package comment says
// which values they take.
type Labeler struct {
	client kubernetes.Interface
	name   clusterid.MemberName
	clock  Clock
	log    *slog.Logger

	// The fields below are used by Run and Reconcile only, which are not called
	// concurrently.

	// id is the cluster's ID. It is empty until the first read that succeeds, and is
	// never replaced after that.
	id clusterid.ID
	// failure is the last logged reason that id is empty.
	failure idFailure
	// lastErr is the last pass's error text, logged at Warn once.
	lastErr string
	// warned holds the replaced values, as "<label key>=<value>", that were logged as
	// warnings since a pass last found the Node right, by Node name.
	warned map[string]map[string]bool
}

// Config is the input to New.
type Config struct {
	// Client reads the kube-system namespace, and lists and patches Nodes. Required.
	Client kubernetes.Interface
	// Name is the member name. Empty means that the owner chose none.
	Name clusterid.MemberName
	// Clock is what Run waits on; nil uses the real clock.
	Clock Clock
	// Log is the logger; nil uses slog.Default().
	Log *slog.Logger
}

// New returns a Labeler, or an error when cfg has no client or an invalid name.
func New(cfg Config) (*Labeler, error) {
	if cfg.Client == nil {
		return nil, errors.New("clustermember: Config.Client is required")
	}
	if cfg.Name != "" {
		if err := cfg.Name.Validate(); err != nil {
			return nil, fmt.Errorf("clustermember: Config.Name: %w", err)
		}
	}
	l := &Labeler{client: cfg.Client, name: cfg.Name, clock: cfg.Clock, log: cfg.Log, warned: map[string]map[string]bool{}}
	if l.clock == nil {
		l.clock = realClock{}
	}
	if l.log == nil {
		l.log = slog.Default()
	}
	return l, nil
}

// Resolve reads the cluster's ID, the UID of its kube-system namespace. The error
// wraps clusterid.ErrInvalidID when the namespace was read and its UID is not an ID.
func Resolve(ctx context.Context, client kubernetes.Interface) (clusterid.ID, error) {
	ns, err := client.CoreV1().Namespaces().Get(ctx, metav1.NamespaceSystem, metav1.GetOptions{})
	if err != nil {
		return "", fmt.Errorf("get namespace %s: %w", metav1.NamespaceSystem, err)
	}
	id, err := clusterid.FromNamespaceUID(string(ns.UID))
	if err != nil {
		return "", fmt.Errorf("uid of namespace %s: %w", metav1.NamespaceSystem, err)
	}
	return id, nil
}

// Run reconciles until ctx is done, and returns ctx's error. It waits Interval between
// two passes, and RetryInterval while the cluster ID is not known. Every failure is
// logged and tried again.
func (l *Labeler) Run(ctx context.Context) error {
	for {
		err := l.Reconcile(ctx)
		if ctx.Err() != nil {
			return ctx.Err()
		}
		l.report(err)
		wait := Interval
		if l.id == "" {
			wait = RetryInterval
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-l.clock.After(wait):
		}
	}
}

// report logs the outcome of a pass. A failure that lasts is logged once and then at
// Debug.
func (l *Labeler) report(err error) {
	if l.id == "" {
		failure := idUnread
		if errors.Is(err, clusterid.ErrInvalidID) {
			failure = idInvalid
		}
		switch {
		case failure == l.failure:
			l.log.Debug("node labels: the cluster ID is still not known", "err", err)
		case failure == idInvalid:
			l.log.Error("node labels: the cluster ID is not valid; no node is labelled", "err", err)
		default:
			l.log.Warn("node labels: cannot read the cluster ID; no node is labelled until it is read", "err", err)
		}
		l.failure = failure
		return
	}
	switch {
	case err == nil:
		l.lastErr = ""
	case err.Error() == l.lastErr:
		l.log.Debug("node labels: still failing", "err", err)
	default:
		l.lastErr = err.Error()
		l.log.Warn("node labels: pass failed; retrying on the next one", "err", err)
	}
}

// Reconcile makes one pass: it reads the cluster ID if that is not known yet, and
// corrects the labels of every Node. It returns the joined errors of the Nodes it
// could not patch; the others are still handled.
func (l *Labeler) Reconcile(ctx context.Context) error {
	if l.id == "" {
		id, err := Resolve(ctx, l.client)
		if err != nil {
			return err
		}
		l.id = id
		l.log.Info("node labels: read the cluster ID", "id", id)
	}
	nodes, err := l.client.CoreV1().Nodes().List(ctx, metav1.ListOptions{})
	if err != nil {
		return fmt.Errorf("list nodes: %w", err)
	}
	var errs []error
	exists := make(map[string]bool, len(nodes.Items))
	for i := range nodes.Items {
		n := &nodes.Items[i]
		exists[n.Name] = true
		if err := l.label(ctx, n); err != nil {
			errs = append(errs, fmt.Errorf("node %s: %w", n.Name, err))
		}
	}
	for name := range l.warned {
		if !exists[name] {
			delete(l.warned, name)
		}
	}
	return errors.Join(errs...)
}

// label patches the labels of n that are not as they should be, if any, and logs each
// value it replaced.
func (l *Labeler) label(ctx context.Context, n *corev1.Node) error {
	id, name := l.id.String(), l.name.String()
	oldID, hadID := n.Labels[clusterid.LabelMemberClusterID]
	oldName, hadName := n.Labels[clusterid.LabelMemberCluster]

	// A nil value removes the label.
	changes := map[string]*string{}
	if oldID != id {
		changes[clusterid.LabelMemberClusterID] = &id
	}
	switch {
	case name == "" && hadName:
		changes[clusterid.LabelMemberCluster] = nil
	case oldName != name:
		changes[clusterid.LabelMemberCluster] = &name
	}
	if len(changes) == 0 {
		delete(l.warned, n.Name)
		return nil
	}

	patch, err := json.Marshal(map[string]any{"metadata": map[string]any{"labels": changes}})
	if err != nil {
		return fmt.Errorf("encode the label patch: %w", err)
	}
	_, err = l.client.CoreV1().Nodes().Patch(ctx, n.Name, types.MergePatchType, patch, metav1.PatchOptions{FieldManager: FieldManager})
	if apierrors.IsNotFound(err) {
		return nil // deleted since the list
	}
	if err != nil {
		return fmt.Errorf("patch labels: %w", err)
	}
	if _, changed := changes[clusterid.LabelMemberClusterID]; changed && hadID {
		l.replaced(ctx, n.Name, clusterid.LabelMemberClusterID, oldID, id)
	}
	if _, changed := changes[clusterid.LabelMemberCluster]; changed && hadName {
		l.replaced(ctx, n.Name, clusterid.LabelMemberCluster, oldName, name)
	}
	return nil
}

// replaced logs that the label key of a Node was changed from old to value: as a
// warning when that is new since the Node was last right, and at Debug otherwise.
func (l *Labeler) replaced(ctx context.Context, node, key, old, value string) {
	level := slog.LevelDebug
	seen, entry := l.warned[node], key+"="+old
	if !seen[entry] && len(seen) < maxWarnedValues {
		if seen == nil {
			seen = map[string]bool{}
			l.warned[node] = seen
		}
		seen[entry] = true
		level = slog.LevelWarn
	}
	l.log.Log(ctx, level, "node labels: replaced another value", "label", key, "node", node, "old", old, "new", value)
}
