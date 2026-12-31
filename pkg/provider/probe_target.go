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
)

// A pod author can name a host in an httpGet or tcpSocket probe and in an
// httpGet lifecycle hook, and the node daemon dials it with the node's own
// network access rather than the pod's. Without a check that turns the daemon
// into a way to test node services the pod's sandbox keeps it away from. The
// rule for such a host lives here; a probe or hook that names no host dials the
// pod's own address and is not subject to it.

// errProbeTargetRefused is the answer for a host that names this node. The text
// is fixed: it says nothing about what listens here or how the host resolved.
var errProbeTargetRefused = errors.New("probe target is not allowed: the host is a node-local address")

// probeTargetGuard decides which addresses a pod-supplied probe or hook host may
// reach. The two functions are seams, so tests need no resolver and no
// interfaces.
type probeTargetGuard struct {
	// lookup resolves a hostname to its addresses.
	lookup func(ctx context.Context, host string) ([]netip.Addr, error)
	// hostAddrs lists the addresses this node's interfaces hold.
	hostAddrs func() ([]netip.Addr, error)
	// deniedPorts are the TCP ports every pod's sandbox denies on any address the
	// node holds (runtimedRuntime.deniedLocalPorts).
	deniedPorts []uint32
}

// newProbeTargetGuard returns the production guard: the system resolver and the
// node's live interfaces.
func newProbeTargetGuard(deniedPorts []uint32) probeTargetGuard {
	return probeTargetGuard{
		lookup: func(ctx context.Context, host string) ([]netip.Addr, error) {
			return net.DefaultResolver.LookupNetIP(ctx, "ip", host)
		},
		hostAddrs:   interfaceAddrs,
		deniedPorts: deniedPorts,
	}
}

// interfaceAddrs lists the addresses assigned to this node's interfaces.
func interfaceAddrs() ([]netip.Addr, error) {
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return nil, err
	}
	out := make([]netip.Addr, 0, len(addrs))
	for _, a := range addrs {
		ipn, ok := a.(*net.IPNet)
		if !ok {
			continue
		}
		if ip, ok := netip.AddrFromSlice(ipn.IP); ok {
			out = append(out, ip.Unmap())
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
		a = a.Unmap() // ::ffff:127.0.0.1 connects to 127.0.0.1
		if nodeLocalAddr(a) || g.deniedOnHost(a, port) {
			return nil, errProbeTargetRefused
		}
		targets = append(targets, netip.AddrPortFrom(a, uint16(port)))
	}
	return targets, nil
}

// nodeLocalAddr reports whether a means this node, or one of its links, wherever
// it is dialed from.
func nodeLocalAddr(a netip.Addr) bool {
	return a.IsLoopback() || a.IsUnspecified() || a.IsLinkLocalUnicast() ||
		a.IsLinkLocalMulticast() || a.IsInterfaceLocalMulticast()
}

// deniedOnHost reports whether port is one pods are denied and a is an address
// this node holds, which is the reach of the sandbox rule: it matches the port on
// every address of the host. If the node's addresses cannot be read, a denied
// port is refused.
func (g probeTargetGuard) deniedOnHost(a netip.Addr, port int32) bool {
	if !slices.Contains(g.deniedPorts, uint32(port)) {
		return false
	}
	held, err := g.hostAddrs()
	return err != nil || slices.Contains(held, a.WithZone(""))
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
		return check(context.WithValue(cctx, pinnedTargetsKey{}, targets), timeout)
	}
}

// pinnedTargetsKey is the context key guard passes the checked addresses under.
// A context value is what reaches a dial made inside http.Transport, which keeps
// the request's values while the URL keeps the hostname that the Host header and
// the TLS server name are taken from.
type pinnedTargetsKey struct{}

// pinnedDial returns a dial that, for a guarded attempt, connects to the checked
// addresses in order and ignores the address it was asked for. Any other dial is
// passed through unchanged.
func pinnedDial(dial dialFunc) dialFunc {
	return func(ctx context.Context, network, address string) (net.Conn, error) {
		targets, ok := ctx.Value(pinnedTargetsKey{}).([]netip.AddrPort)
		if !ok {
			return dial(ctx, network, address)
		}
		firstErr := errors.New("probe target has no address")
		for i, t := range targets {
			conn, err := dial(ctx, network, t.String())
			if err == nil {
				return conn, nil
			}
			if i == 0 {
				firstErr = err
			}
			if ctx.Err() != nil {
				break
			}
		}
		return nil, firstErr
	}
}
