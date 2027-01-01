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

package provider

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"time"

	corev1 "k8s.io/api/core/v1"
)

// A pod author can name a host in an httpGet or tcpSocket probe and in an
// httpGet lifecycle hook, and the node daemon dials it with the node's own
// network access rather than the pod's. Without a check that turns the daemon
// into a way to test node services the pod's sandbox keeps it away from. The
// rule for such a host lives here, with the narrower one for a probe or hook that
// names no host: that dials the pod's own address, and is refused only for a
// denied port when the pod shares its address with the node, or for a port denied to
// that pod alone. A refusal is told to the pod's owner once per container, as a
// Warning Event.

// errProbeTargetRefused is the answer for a host that names this node. The text
// is fixed: it says nothing about what listens here or how the host resolved.
var errProbeTargetRefused = errors.New("probe target is not allowed: the host is a node-local address")

// probeTargetGuard decides which addresses a probe or hook may reach. The two
// functions are seams, so tests need no resolver and no interfaces.
type probeTargetGuard struct {
	// lookup resolves a hostname to its addresses.
	lookup func(ctx context.Context, host string) ([]netip.Addr, error)
	// hostAddrs lists the addresses this node's interfaces hold.
	hostAddrs func() ([]hostAddr, error)
	// nodeIP is the node's own address, which a hostNetwork pod shares, as does
	// every pod when there is no pod network. The zero Addr matches nothing.
	nodeIP netip.Addr
	// deniedPorts are the TCP ports every pod's sandbox denies on any address the
	// node holds (runtimedRuntime.deniedLocalPorts).
	deniedPorts []uint32
	// boundedPorts are further ports denied to the one pod this guard was made
	// for (withBoundedPorts); nil for any other pod.
	boundedPorts []uint32
}

// withBoundedPorts returns g for a pod that is also denied ports
// (runtimedRuntime.boundedPortsOf).
func (g probeTargetGuard) withBoundedPorts(ports []uint32) probeTargetGuard {
	g.boundedPorts = ports
	return g
}

// hostAddr is one address held by an interface of this node.
type hostAddr struct {
	addr netip.Addr
	// alias marks a non-loopback address on the loopback interface. A pod's own
	// address is held that way, so an alias alone does not make an address the
	// node's.
	alias bool
}

// newProbeTargetGuard returns the production guard: the system resolver and the
// node's live interfaces.
func newProbeTargetGuard(nodeIP string, deniedPorts []uint32) probeTargetGuard {
	g := probeTargetGuard{
		lookup: func(ctx context.Context, host string) ([]netip.Addr, error) {
			return net.DefaultResolver.LookupNetIP(ctx, "ip", host)
		},
		hostAddrs:   interfaceAddrs,
		deniedPorts: deniedPorts,
	}
	if ip, err := netip.ParseAddr(nodeIP); err == nil {
		g.nodeIP = ip.Unmap()
	}
	return g
}

// interfaceAddrs lists the addresses assigned to this node's interfaces. One
// unreadable interface fails the whole read, so a caller never takes a partial
// list for the full one.
func interfaceAddrs() ([]hostAddr, error) {
	ifaces, err := net.Interfaces()
	if err != nil {
		return nil, fmt.Errorf("list interfaces: %w", err)
	}
	var out []hostAddr
	for _, iface := range ifaces {
		addrs, err := iface.Addrs()
		if err != nil {
			return nil, fmt.Errorf("list addresses of %s: %w", iface.Name, err)
		}
		for _, a := range addrs {
			ipn, ok := a.(*net.IPNet)
			if !ok {
				continue
			}
			ip, ok := netip.AddrFromSlice(ipn.IP)
			if !ok {
				continue
			}
			ip = ip.Unmap()
			out = append(out, hostAddr{addr: ip, alias: iface.Flags&net.FlagLoopback != 0 && !ip.IsLoopback()})
		}
	}
	return out, nil
}

// resolve turns a pod-supplied host and port into the addresses to dial, or
// errProbeTargetRefused. A hostname is looked up once, here; the caller dials
// what this returns and never the name, so a second answer cannot differ from
// the one checked. One refused address refuses the whole name.
func (g probeTargetGuard) resolve(ctx context.Context, host string, port int32) ([]netip.AddrPort, error) {
	if port < 1 || port > 65535 {
		// Checked before the conversion below, which would otherwise wrap the
		// value onto another port.
		return nil, fmt.Errorf("probe port %d is out of range 1-65535", port)
	}
	var addrs []netip.Addr
	if ip, err := netip.ParseAddr(host); err == nil {
		addrs = []netip.Addr{ip}
	} else if addrs, err = g.lookup(ctx, host); err != nil {
		return nil, fmt.Errorf("resolve probe host: %w", err)
	}
	if len(addrs) == 0 {
		return nil, errors.New("resolve probe host: no addresses")
	}
	targets := make([]netip.AddrPort, 0, len(addrs))
	for _, a := range addrs {
		a = canonicalAddr(a)
		if nodeLocalAddr(a) || g.deniedOnHost(a, port) {
			return nil, errProbeTargetRefused
		}
		targets = append(targets, netip.AddrPortFrom(a, uint16(port)))
	}
	return targets, nil
}

// canonicalAddr is the one form of a that is checked and dialed: an IPv4-mapped
// address as IPv4, because ::ffff:127.0.0.1 connects to 127.0.0.1, and no zone,
// because netip does not count ::%lo0 as unspecified while the kernel may connect
// it like ::, to this host.
// Nothing dialable loses by it: only link-local addresses need a zone, and those
// are refused.
func canonicalAddr(a netip.Addr) netip.Addr { return a.Unmap().WithZone("") }

// nodeLocalAddr reports whether the canonical address a means this node, or one of
// its links, wherever it is dialed from.
func nodeLocalAddr(a netip.Addr) bool {
	return a.IsLoopback() || a.IsUnspecified() || a.IsLinkLocalUnicast() ||
		a.IsLinkLocalMulticast() || a.IsInterfaceLocalMulticast()
}

// deniedOnHost reports whether port is one pods are denied and a is an address
// this node holds, which is the reach of the sandbox rule: it matches the port on
// every address of the host. If the node's addresses cannot be read, a denied
// port is refused.
func (g probeTargetGuard) deniedOnHost(a netip.Addr, port int32) bool {
	if !slices.Contains(g.deniedPorts, uint32(port)) && !slices.Contains(g.boundedPorts, uint32(port)) {
		return false
	}
	held, err := g.hostAddrs()
	return err != nil || slices.ContainsFunc(held, func(h hostAddr) bool { return h.addr == a })
}

// deniedOnPodAddr reports whether port is one pods are denied and podIP, the
// address a probe or hook with no host dials, is the node's own rather than the
// pod's. The pod's own address is an alias on the loopback interface, so a pod
// that has one may still listen on, and be probed at, a denied port number. If
// podIP or the node's addresses cannot be read, a denied port is refused.
//
// A bounded port is refused on the pod's own address too: a control-plane listener
// bound to the wildcard address answers there as well, and the dial cannot tell it from
// the pod.
func (g probeTargetGuard) deniedOnPodAddr(podIP string, port int32) bool {
	if slices.Contains(g.boundedPorts, uint32(port)) {
		return true
	}
	if !slices.Contains(g.deniedPorts, uint32(port)) {
		return false
	}
	a, err := netip.ParseAddr(podIP)
	if err != nil {
		return true
	}
	a = canonicalAddr(a)
	if a.IsLoopback() || a.IsUnspecified() || a == g.nodeIP {
		return true
	}
	held, err := g.hostAddrs()
	return err != nil || slices.ContainsFunc(held, func(h hostAddr) bool { return h.addr == a && !h.alias })
}

// guardPodAddr wraps check, whose target is podIP and port, so that each attempt
// is refused before it dials when deniedOnPodAddr says so. Any other port on a
// loopback pod address stays allowed: with no pod network that is where the pod
// itself listens.
func (g probeTargetGuard) guardPodAddr(podIP string, port int32, check checkFunc) checkFunc {
	return func(ctx context.Context, timeout time.Duration) error {
		if g.deniedOnPodAddr(podIP, port) {
			return errProbeTargetRefused
		}
		return check(ctx, timeout)
	}
}

// guard wraps check, whose target is the pod-supplied host and port, so that each
// attempt resolves and checks the host first and check then dials exactly the
// checked addresses. check must dial through pinnedDial. The attempt's timeout
// covers the lookup as well.
func (g probeTargetGuard) guard(host string, port int32, check checkFunc) checkFunc {
	return func(ctx context.Context, timeout time.Duration) error {
		cctx, cancel := boundedContext(ctx, timeout)
		defer cancel()
		targets, err := g.resolve(cctx, host, port)
		if err != nil {
			return err
		}
		pin := pinnedTargets{addrs: targets}
		pin.deadline, _ = cctx.Deadline()
		return check(context.WithValue(cctx, pinnedTargetsKey{}, pin), timeout)
	}
}

// pinnedTargetsKey is the context key guard passes a pinnedTargets under. A
// context value is what reaches a dial made inside http.Transport, which keeps
// the request's values while the URL keeps the hostname that the Host header and
// the TLS server name are taken from.
type pinnedTargetsKey struct{}

// pinnedTargets is what one guarded attempt may dial.
type pinnedTargets struct {
	addrs []netip.AddrPort
	// deadline is when the attempt ends; zero means it has none (a postStart
	// hook). It is carried here because http.Transport drops the request's
	// deadline from the context it dials with.
	deadline time.Time
}

// attempt returns the context for dialing one address with left addresses still
// to try, this one included: an equal share of the time that remains, so an
// address that never answers leaves time for the next one.
func (p pinnedTargets) attempt(ctx context.Context, left int) (context.Context, context.CancelFunc) {
	if p.deadline.IsZero() {
		return context.WithCancel(ctx)
	}
	now := time.Now()
	return context.WithDeadline(ctx, now.Add(p.deadline.Sub(now)/time.Duration(left)))
}

// pinnedDial returns a dial that, for a guarded attempt, connects to the checked
// addresses in order within the attempt's deadline and ignores the address it was
// asked for. Any other dial is passed through unchanged. When every address fails
// the first one's error is returned.
func pinnedDial(dial dialFunc) dialFunc {
	return func(ctx context.Context, network, address string) (net.Conn, error) {
		pin, ok := ctx.Value(pinnedTargetsKey{}).(pinnedTargets)
		if !ok {
			return dial(ctx, network, address)
		}
		firstErr := errors.New("probe target has no address")
		for i, t := range pin.addrs {
			actx, cancel := pin.attempt(ctx, len(pin.addrs)-i)
			conn, err := dial(actx, network, t.String())
			cancel() // ends the connect only; an open connection is unaffected
			if err == nil {
				return conn, nil
			}
			if i == 0 {
				firstErr = err
			}
			if ctx.Err() != nil || (!pin.deadline.IsZero() && !time.Now().Before(pin.deadline)) {
				break
			}
		}
		return nil, firstErr
	}
}

// reportRefusal wraps a probe's check so a refused target reaches the pod's owner
// (recordTargetRefused). The result is passed through unchanged.
func (r *runtimedRuntime) reportRefusal(podID, container string, check checkFunc) checkFunc {
	return func(ctx context.Context, timeout time.Duration) error {
		err := check(ctx, timeout)
		r.recordTargetRefused(podID, container, err)
		return err
	}
}

// recordTargetRefused records one Warning ProbeTargetRefused Event for a container
// when err is the refusal of a probe or hook target, and does nothing for any
// other err. It records once per container for the pod's track, so a probe that is
// refused every period does not repeat it: a second target of the same container
// would carry the same fixed message, and a pod's probes and hooks cannot be
// edited in place. The Event is recorded after targetMu is released.
func (r *runtimedRuntime) recordTargetRefused(podID, container string, err error) {
	if !errors.Is(err, errProbeTargetRefused) {
		return
	}
	t, pod := r.trackByID(podID), r.podByID(podID)
	if t == nil || pod == nil {
		return // the pod is gone
	}
	t.targetMu.Lock()
	seen := t.targetRefused[container]
	if t.targetRefused == nil {
		t.targetRefused = map[string]bool{}
	}
	t.targetRefused[container] = true
	t.targetMu.Unlock()
	if seen {
		return
	}
	recordContainerEvent(r.recorder, pod, containerEvent{container,
		podEvent{corev1.EventTypeWarning, reasonProbeTargetRefused, errProbeTargetRefused.Error()}})
}
