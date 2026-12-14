// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// Horizon (PRVIS fork): learn the public port that our router really uses towards peers.
//
// Linux masquerade keeps the inside port of a connection only while that does not clash with a
// connection the router already tracks. After one clash (for example a peer's probe that reached our
// router a moment before our own first packet to that peer), every later connection of the same
// socket leaves on one replacement port, even towards destinations without any clash. The STUN
// connection, made first, keeps the inside port. STUN then reports a port that no peer will ever
// see, and both sides of a hole punch aim at ports the other side does not use (staging lab,
// 2026-12-14, Linux 6.8 routers: home-pc2 announced 198.51.100.2:41641 but its router used 42616 and,
// after a restart, 15212 towards every peer; home-pc1 announced 41641 and used 44501).
//
// A peer that answers our ping over a direct path writes into its pong the address it saw the ping
// come from. When that address is on our own STUN IPv4 address but has another port, it is the
// replacement port, and we advertise it next to the STUN endpoint.

package magicsock

import (
	"net/netip"
	"slices"
	"time"

	"tailscale.com/disco"
	"tailscale.com/tailcfg"
	"tailscale.com/tstime/mono"
	"tailscale.com/util/mak"
)

const (
	// hzReflectKeep is how long a port seen by a peer stays advertised without being seen again.
	// Pongs on a live direct path renew it every few seconds; a router restart lets it lapse.
	hzReflectKeep = 5 * time.Minute
	// hzReflectMax bounds how many such ports we keep: a peer can only add ports on our own STUN
	// address, and a misbehaving peer cannot make the list grow.
	hzReflectMax = 2
)

// hzReflected holds the public addresses that peers saw our pings come from. Guarded by Conn.mu.
type hzReflected struct {
	seen map[netip.AddrPort]time.Time
}

// note records ap as seen by a peer at now and reports whether it is newly recorded.
func (r *hzReflected) note(ap netip.AddrPort, now time.Time) bool {
	if !hzPublicV4(ap) {
		return false
	}
	ap = netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port())
	_, had := r.seen[ap]
	mak.Set(&r.seen, ap, now)
	r.trim(now)
	_, kept := r.seen[ap]
	return !had && kept
}

// trim drops expired addresses, then the oldest ones above hzReflectMax.
func (r *hzReflected) trim(now time.Time) {
	for ap, at := range r.seen {
		if now.Sub(at) > hzReflectKeep {
			delete(r.seen, ap)
		}
	}
	for len(r.seen) > hzReflectMax {
		var oldest netip.AddrPort
		var oldestAt time.Time
		for ap, at := range r.seen {
			if !oldest.IsValid() || at.Before(oldestAt) || (at.Equal(oldestAt) && ap.Compare(oldest) < 0) {
				oldest, oldestAt = ap, at
			}
		}
		delete(r.seen, oldest)
	}
}

// endpoints returns, sorted, the recorded addresses that lie on one of our STUN IPv4 addresses.
// An address on any other IP is never advertised: a peer can only tell us a port, not an address.
func (r *hzReflected) endpoints(stun4 []netip.AddrPort, now time.Time) []netip.AddrPort {
	r.trim(now)
	var out []netip.AddrPort
	for ap := range r.seen {
		for _, s := range stun4 {
			if s.Addr().Unmap() == ap.Addr() {
				out = append(out, ap)
				break
			}
		}
	}
	slices.SortFunc(out, func(a, b netip.AddrPort) int { return a.Compare(b) })
	return out
}

// hzNotePongLocked records the address a peer saw our ping come from, for a pong received over a
// direct UDP path, and starts an endpoint update when it is a port we do not advertise yet.
// c.mu must be held.
func (c *Conn) hzNotePongLocked(m *disco.Pong, src epAddr) {
	if hzPunchDisabled() || src.vni.IsSet() || src.ap.Addr() == tailcfg.DerpMagicIPAddr {
		return
	}
	if hzPublicV4(m.Src) {
		c.hzReflectedAt.Store(int64(mono.Now())) // a peer reported the address it sees (horizon_openfirst.go)
	}
	if !c.hzReflect.note(m.Src, time.Now()) {
		return
	}
	ap := netip.AddrPortFrom(m.Src.Addr().Unmap(), m.Src.Port())
	if slices.ContainsFunc(c.lastEndpoints, func(ep tailcfg.Endpoint) bool { return ep.Addr == ap }) {
		return
	}
	onSTUN := slices.ContainsFunc(c.lastEndpoints, func(ep tailcfg.Endpoint) bool {
		return ep.Type == tailcfg.EndpointSTUN && ep.Addr.Addr().Unmap() == ap.Addr()
	})
	if !onSTUN {
		return
	}
	c.logf("magicsock: horizon: a peer sees us at %v, a port STUN does not report; advertising it", ap)
	c.hzPendingAt.Store(int64(mono.Now())) // no CallMeMaybe until our endpoints carry this port (horizon_openfirst.go)
	go c.ReSTUN("horizon-reflected-port")
}

// hzReflectedEndpoints returns the ports peers saw on our STUN IPv4 addresses, for determineEndpoints.
func (c *Conn) hzReflectedEndpoints(stun4 []netip.AddrPort) []netip.AddrPort {
	if hzPunchDisabled() {
		return nil
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.hzReflect.endpoints(stun4, time.Now())
}
