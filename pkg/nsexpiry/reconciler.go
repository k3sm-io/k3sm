//go:build k3sm_flag_namespace_expiry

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

package nsexpiry

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"time"

	coordinationv1 "k8s.io/api/coordination/v1"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/kubernetes"
)

// DefaultInterval is how often the Reconciler reads the cluster. The shortest
// lifetime is 20 times as long.
const DefaultInterval = 30 * time.Second

// component names the Reconciler in the Events it writes.
const component = "k3sm-nsexpiry"

// leaseAbsent is the Lease state of a namespace with no Lease. The state of one that
// exists holds a slash.
const leaseAbsent = "absent"

// Reconciler deletes the namespaces whose lifetime lapsed. The package comment says
// when that is. With several servers every one runs a Reconciler and measures for
// itself, and the preconditions on the delete let one of them win.
//
// It polls and keeps no cache: what it remembers is only when it first saw each
// Lease as it is now. Whatever it cannot read or explain leaves the namespace alone.
type Reconciler struct {
	client   kubernetes.Interface
	interval time.Duration
	log      *slog.Logger
	now      func() time.Time

	// The fields below are used by Reconcile only, which Run calls serially.

	// last is when the previous pass started.
	last time.Time
	// watched holds the observation of every namespace that may expire, by name.
	watched map[string]*observation
	// warned holds what was last logged about a namespace that is marked and cannot
	// expire, so that each reason is logged once.
	warned map[types.UID]string
	// guardProblem is the last guard problem logged.
	guardProblem string
	// lastErr is the last pass's error text, logged at Warn once.
	lastErr string
}

// observation is one namespace's Lease state and since when it has been seen
// unchanged.
type observation struct {
	uid   types.UID
	state string
	since time.Time
}

// Config is the input to New.
type Config struct {
	// Client reads and deletes Namespaces, reads Leases, provisions the admission
	// policy and writes Events. Required. A client-side rate limit slows a pass, and
	// a pass of over two intervals starts every measurement again.
	Client kubernetes.Interface
	// Interval overrides DefaultInterval when positive.
	Interval time.Duration
	// Log is the logger; nil uses slog.Default().
	Log *slog.Logger
}

// New returns a Reconciler, or an error when cfg has no client.
func New(cfg Config) (*Reconciler, error) {
	if cfg.Client == nil {
		return nil, errors.New("nsexpiry: Config.Client is required")
	}
	r := &Reconciler{
		client:   cfg.Client,
		interval: cfg.Interval,
		log:      cfg.Log,
		now:      time.Now,
		watched:  map[string]*observation{},
		warned:   map[types.UID]string{},
	}
	if r.interval <= 0 {
		r.interval = DefaultInterval
	}
	if r.log == nil {
		r.log = slog.Default()
	}
	return r, nil
}

// Run provisions the admission policy, then reconciles every interval until ctx is
// done, and returns ctx's error. A step that fails is logged and tried again an
// interval later. The policy is provisioned once: if it is removed or changed while
// Run is running, nothing expires until the next start.
func (r *Reconciler) Run(ctx context.Context) error {
	t := time.NewTicker(r.interval)
	defer t.Stop()
	provisioned := false
	for {
		var err error
		if !provisioned {
			err = Provision(ctx, r.client)
			provisioned = err == nil
		}
		if provisioned {
			err = r.Reconcile(ctx)
		}
		switch {
		case ctx.Err() != nil:
		case err == nil:
			r.lastErr = ""
		case err.Error() == r.lastErr:
			r.log.Debug("namespace expiry: still failing", "err", err)
		default:
			r.lastErr = err.Error()
			r.log.Warn("namespace expiry: pass failed; retrying on the next one", "err", err)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-t.C:
		}
	}
}

// Reconcile makes one pass: it notes the Lease state of every namespace that may
// expire and deletes those whose state it has seen unchanged for their lifetime. It
// returns the joined errors of the namespaces it could not check; the others are
// still handled. The result of a delete is logged, not returned.
func (r *Reconciler) Reconcile(ctx context.Context) error {
	start := r.now()
	if !r.last.IsZero() && r.interrupted(r.last, start) {
		r.forget()
	}
	r.last = start

	namespaces, err := r.client.CoreV1().Namespaces().List(ctx, metav1.ListOptions{})
	if err != nil {
		r.forget()
		return fmt.Errorf("list namespaces: %w", err)
	}
	marked := r.marked(namespaces.Items)
	if len(marked) == 0 {
		r.forget()
		return nil
	}

	g, err := readGuard(ctx, r.client)
	if err != nil {
		r.forget()
		return err
	}
	if g.problem != r.guardProblem {
		r.guardProblem = g.problem
		if g.problem != "" {
			r.log.Warn("namespace expiry: no namespace will be deleted", "reason", g.problem)
		}
	}
	if g.problem != "" {
		r.forget()
		return nil
	}

	states, err := r.leaseStates(ctx)
	if err != nil {
		r.forget()
		return err
	}
	// A state is dated from after the read and judged from before it, so that time
	// spent reading never counts toward a lifetime.
	seen := r.now()

	watched := make(map[string]*observation, len(marked))
	var due []string
	for _, m := range marked {
		if !g.covers(m.ns) {
			r.warnOnce(m.ns, fmt.Sprintf("it was not created at least %s after the admission policy that checks the annotation", creationMargin))
			continue
		}
		state, ok := states[m.ns.Name]
		if !ok {
			state = leaseAbsent
		}
		o := r.watched[m.ns.Name]
		if o == nil || o.uid != m.ns.UID || o.state != state {
			o = &observation{uid: m.ns.UID, state: state, since: seen}
		}
		watched[m.ns.Name] = o
		if start.Sub(o.since) >= m.lifetime {
			due = append(due, m.ns.Name)
		}
	}
	r.watched = watched

	var errs []error
	for _, name := range due {
		if err := r.expire(ctx, name, start); err != nil {
			errs = append(errs, fmt.Errorf("namespace %s: %w", name, err))
		}
	}
	return errors.Join(errs...)
}

// interrupted reports whether the time between two reads of the clock is not that of
// an undisturbed pass: over two intervals, or negative. The wall clock is compared
// too, because the monotonic one stands still while a Mac sleeps.
func (r *Reconciler) interrupted(from, to time.Time) bool {
	limit := 2 * r.interval
	wall := to.Round(0).Sub(from.Round(0))
	return wall < 0 || wall > limit || to.Sub(from) > limit
}

// forget starts every measurement again.
func (r *Reconciler) forget() { clear(r.watched) }

// markedNamespace is a namespace that may expire, and its lifetime.
type markedNamespace struct {
	ns       *corev1.Namespace
	lifetime time.Duration
}

// marked returns the namespaces that may expire, and logs once each one whose
// lifetime does not parse.
func (r *Reconciler) marked(items []corev1.Namespace) []markedNamespace {
	var out []markedNamespace
	exists := make(map[types.UID]bool, len(items))
	for i := range items {
		ns := &items[i]
		exists[ns.UID] = true
		lifetime, ok, err := declared(ns)
		if err != nil {
			r.warnOnce(ns, err.Error())
		}
		if ok {
			out = append(out, markedNamespace{ns: ns, lifetime: lifetime})
		}
	}
	for uid := range r.warned {
		if !exists[uid] {
			delete(r.warned, uid)
		}
	}
	return out
}

func (r *Reconciler) warnOnce(ns *corev1.Namespace, reason string) {
	if r.warned[ns.UID] == reason {
		return
	}
	r.warned[ns.UID] = reason
	r.log.Warn("namespace expiry: this namespace will not be deleted",
		"namespace", ns.Name, "uid", ns.UID, "annotation", ExpireAfterAnnotation, "reason", reason)
}

// leaseStates returns the state of every renewal Lease, by namespace.
func (r *Reconciler) leaseStates(ctx context.Context) (map[string]string, error) {
	leases, err := r.client.CoordinationV1().Leases(metav1.NamespaceAll).List(ctx,
		metav1.ListOptions{FieldSelector: "metadata.name=" + LeaseName})
	if err != nil {
		return nil, fmt.Errorf("list renewal leases: %w", err)
	}
	out := make(map[string]string, len(leases.Items))
	for i := range leases.Items {
		if l := &leases.Items[i]; l.Name == LeaseName {
			out[l.Namespace] = leaseState(l)
		}
	}
	return out, nil
}

// leaseState identifies one version of a Lease; nil is a Lease that does not exist.
func leaseState(l *coordinationv1.Lease) string {
	if l == nil {
		return leaseAbsent
	}
	return string(l.UID) + "/" + l.ResourceVersion
}

// expire deletes a namespace that the pass begun at start found due, after checking
// everything again on objects read now. The Lease is read last, to keep short the
// time in which a renewal is lost.
func (r *Reconciler) expire(ctx context.Context, name string, start time.Time) error {
	o := r.watched[name]
	ns, err := r.client.CoreV1().Namespaces().Get(ctx, name, metav1.GetOptions{})
	if apierrors.IsNotFound(err) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("get namespace: %w", err)
	}
	lifetime, ok, err := declared(ns)
	if err != nil || !ok || ns.UID != o.uid {
		// It changed since the list. The next pass sees it as it is now.
		return nil
	}
	g, err := readGuard(ctx, r.client)
	if err != nil {
		return err
	}
	if !g.covers(ns) {
		return nil
	}
	lease, err := r.client.CoordinationV1().Leases(name).Get(ctx, LeaseName, metav1.GetOptions{})
	if apierrors.IsNotFound(err) {
		lease = nil
	} else if err != nil {
		return fmt.Errorf("get renewal lease: %w", err)
	}
	decided := r.now()
	if r.interrupted(start, decided) {
		delete(r.watched, name)
		return nil
	}
	if state := leaseState(lease); state != o.state {
		r.watched[name] = &observation{uid: ns.UID, state: state, since: decided}
		return nil
	}
	if decided.Sub(o.since) < lifetime {
		return nil
	}
	r.delete(ctx, ns, lease, o, lifetime, decided)
	return nil
}

// delete deletes exactly the ns that was read, and records why before and how it
// went after.
//
// A delete that fails starts the measurement again. If the apiserver refuses this
// write it may have refused the renewals too, and the renewer needs time to land one
// once writes work.
func (r *Reconciler) delete(ctx context.Context, ns *corev1.Namespace, lease *coordinationv1.Lease, o *observation, lifetime time.Duration, decided time.Time) {
	renewTime, holder := leaseClaims(lease)
	log := r.log.With(
		"namespace", ns.Name, "uid", ns.UID, "lease", LeaseName,
		"lastChange", stamp(o.since), "renewTime", renewTime, "holder", holder,
		"expireAfter", lifetime.String(), "decided", stamp(decided))
	log.Info("namespace expiry: deleting a namespace whose lifetime lapsed")

	uid, version := ns.UID, ns.ResourceVersion
	err := r.client.CoreV1().Namespaces().Delete(ctx, ns.Name, metav1.DeleteOptions{
		Preconditions: &metav1.Preconditions{UID: &uid, ResourceVersion: &version},
	})
	why := fmt.Sprintf("Lease %s last changed %s (renewTime %s, holder %s), expire-after %s, decided %s, uid %s",
		LeaseName, stamp(o.since), renewTime, holder, lifetime, stamp(decided), ns.UID)
	if err != nil && !apierrors.IsNotFound(err) {
		delete(r.watched, ns.Name)
	}
	switch {
	case err == nil:
		log.Info("namespace expiry: deleted")
		r.event(ctx, ns, corev1.EventTypeNormal, "NamespaceExpired", "Deleted: "+why, decided)
	case apierrors.IsNotFound(err):
		log.Info("namespace expiry: already gone")
	case apierrors.IsConflict(err):
		log.Info("namespace expiry: not deleted, the namespace changed meanwhile", "err", err)
	default:
		log.Warn("namespace expiry: delete failed", "err", err)
		r.event(ctx, ns, corev1.EventTypeWarning, "NamespaceExpiryFailed", "Delete failed: "+why, decided)
	}
}

// event writes an Event about ns. It goes to the default namespace, where the
// Events of cluster-scoped objects belong, and so outlives ns.
func (r *Reconciler) event(ctx context.Context, ns *corev1.Namespace, kind, reason, message string, at time.Time) {
	when := metav1.NewTime(at)
	ev := &corev1.Event{
		ObjectMeta: metav1.ObjectMeta{
			Name:      fmt.Sprintf("%s.%x", ns.Name, at.UnixNano()),
			Namespace: metav1.NamespaceDefault,
		},
		InvolvedObject: corev1.ObjectReference{APIVersion: "v1", Kind: "Namespace", Name: ns.Name, UID: ns.UID},
		Type:           kind,
		Reason:         reason,
		Message:        message,
		Source:         corev1.EventSource{Component: component},
		FirstTimestamp: when,
		LastTimestamp:  when,
		Count:          1,
	}
	if _, err := r.client.CoreV1().Events(ev.Namespace).Create(ctx, ev, metav1.CreateOptions{}); err != nil {
		r.log.Warn("namespace expiry: could not write the event", "namespace", ns.Name, "reason", reason, "err", err)
	}
}

// leaseClaims renders what the renewer wrote about itself, for the record only. The
// holder is free text from a tenant, so it is cut and quoted.
func leaseClaims(l *coordinationv1.Lease) (renewTime, holder string) {
	renewTime, holder = "none", "none"
	if l == nil {
		return renewTime, holder
	}
	if l.Spec.RenewTime != nil {
		renewTime = stamp(l.Spec.RenewTime.Time)
	}
	if l.Spec.HolderIdentity != nil {
		holder = fmt.Sprintf("%.64q", *l.Spec.HolderIdentity)
	}
	return renewTime, holder
}

func stamp(t time.Time) string { return t.UTC().Format(time.RFC3339) }
