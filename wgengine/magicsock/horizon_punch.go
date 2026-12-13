// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

package magicsock

// Horizon direct-path opener (PRVIS fork, 2026-12-13).
//
// Two devices behind NAT routers that record unsolicited UDP (Linux and OpenWrt routers, many ISP
// boxes) never get a direct path with stock Tailscale: the first probe from A reaches B router,
// which records it; B own probe to A then clashes with that record, leaves on a random port and is
// rejected by A router (and the same the other way). Stock Tailscale stays relayed; Horizon free
// customers have no relay at all.
//
// When the stock attempt has not found a direct path within hzGrace, both sides stop probing the
// public IPv4 endpoints of the peer for hzQuietFor, so the stale router records expire. Then the side
// with the lower disco key (the opener) sends a one-byte packet with a small TTL to each public
// endpoint of the peer: it passes its own NAT, opening it towards the peer, and dies before the far
// router. It then sends CallMeMaybe over the relay. The other side (the responder) probes the
// opener only on CallMeMaybe; its probe matches the opened mapping and gets in, and its own router
// records nothing foreign, so its port stays. If no direct path follows within hzRoundWait, both
// go quiet again and the opener tries the next TTL. Once direct, nothing differs from stock.
//
// Private, CGNAT and IPv6 endpoints are always probed as usual; only public IPv4 endpoints of the
// peer are held back, and an endpoint the peer already probed us from may always be probed.

import (
	"net/netip"
	"time"

	"tailscale.com/envknob"
	"tailscale.com/net/tsaddr"
	"tailscale.com/tstime/mono"
)

var hzPunchDisabled = envknob.RegisterBool("TS_HORIZON_NO_PUNCH")

const (
	hzGrace       = 10 * time.Second // stock NAT traversal first
	hzQuietFor    = 35 * time.Second // longer than the usual 30 s unreplied UDP record lifetime
	hzRoundWait   = 5 * time.Second  // a round that opens nothing within this has failed
	hzCMMRecent   = 3 * time.Second  // responder probes public endpoints this long after CallMeMaybe
	hzGotPingKeep = 30 * time.Second // an endpoint the peer probed us from stays probe-able
	hzMinTTL      = 2
	hzMaxTTL      = 8
)

type hzPhase uint8

const (
	hzStock hzPhase = iota
	hzQuiet
	hzRound
)

func (p hzPhase) String() string {
	switch p {
	case hzQuiet:
		return "quiet"
	case hzRound:
		return "round"
	}

	return "stock"
}

// hzPunch is the per-peer opener state; guarded by endpoint.mu.
type hzPunch struct {
	failingSince mono.Time // first discovery round without a direct path
	phase        hzPhase
	phaseAt      mono.Time
	fired        mono.Time // when the opener of the current round was sent
	ttl          int       // TTL of the next or current opener
	good         int       // TTL that last led to a direct path, tried first next time
	cmmAt        mono.Time // last CallMeMaybe received from the peer
}

// hzAction tells sendDiscoPingsLocked what to do in this discovery round.
type hzAction struct {
	skipPublic bool // send no ordinary pings to public IPv4 endpoints of the peer
	opener     int  // > 0: send openers with this TTL to them, then CallMeMaybe
}

// step advances the state machine. direct: a direct (non-relay) path is in use. publicPeer: the peer
// has at least one public IPv4 endpoint. isOpener: our disco key sorts first. Returns the action
// and a non-empty note when the phase changed (for the log).
func (p *hzPunch) step(now mono.Time, direct, publicPeer, isOpener bool) (hzAction, string) {
	if direct || !publicPeer {
		note := ""
		if direct && p.phase != hzStock {
			p.good = p.ttl
			note = "direct path open"
		}
		p.failingSince, p.phase, p.fired = 0, hzStock, 0
		return hzAction{}, note
	}
	if p.failingSince.IsZero() {
		p.failingSince = now
	}
	switch p.phase {
	case hzStock:
		if now.Sub(p.failingSince) < hzGrace {
			return hzAction{}, ""
		}
		p.phase, p.phaseAt, p.cmmAt = hzQuiet, now, 0
		return hzAction{skipPublic: true}, "no direct path after stock traversal; going quiet"
	case hzQuiet:
		if now.Sub(p.phaseAt) < hzQuietFor {
			// A responder answers the deliberate CallMeMaybe of the opener even while its own quiet period is
			// still running (the two clocks differ by a moment); no routine CallMeMaybe is sent in this mode.
			return hzAction{skipPublic: isOpener || now.Sub(p.cmmAt) >= hzCMMRecent}, ""
		}
		p.phase, p.phaseAt, p.fired = hzRound, now, 0
	}
	// hzRound
	if !isOpener {
		return hzAction{skipPublic: now.Sub(p.cmmAt) >= hzCMMRecent}, ""
	}
	if p.fired.IsZero() {
		if p.ttl < hzMinTTL || p.ttl > hzMaxTTL {
			p.ttl = hzMinTTL
			if p.good >= hzMinTTL && p.good <= hzMaxTTL {
				p.ttl = p.good
			}
		}
		p.fired = now
		return hzAction{skipPublic: true, opener: p.ttl}, "opener round"
	}
	if now.Sub(p.fired) < hzRoundWait {
		return hzAction{skipPublic: true}, ""
	}
	p.good = 0
	p.ttl++
	if p.ttl > hzMaxTTL {
		p.ttl = hzMinTTL
	}
	p.phase, p.phaseAt, p.fired, p.cmmAt = hzQuiet, now, 0, 0
	return hzAction{skipPublic: true}, "round failed; going quiet, next TTL"
}

// hzPublicV4 reports whether an endpoint is a public IPv4 address, the only kind held back.
func hzPublicV4(ap netip.AddrPort) bool {
	a := ap.Addr()
	return a.Is4() && !a.IsPrivate() && !a.IsLoopback() && !a.IsLinkLocalUnicast() && !a.IsUnspecified() &&
		!a.IsMulticast() && !tsaddr.IsTailscaleIP(a) && !tsaddr.CGNATRange().Contains(a)
}

// hzActionLocked decides the opener action for this discovery round. de.mu must be held.
func (de *endpoint) hzActionLocked(now mono.Time) hzAction {
	if hzPunchDisabled() || !hzOpenerSupported {
		return hzAction{}
	}
	epDisco := de.disco.Load()
	if epDisco == nil {
		return hzAction{}
	}
	direct := de.bestAddr.ap.IsValid() && !de.bestAddr.vni.IsSet()
	publicPeer := false
	for ap := range de.endpointState {
		if hzPublicV4(ap) {
			publicPeer = true
			break
		}
	}
	isOpener := de.c.discoAtomic.Public().Compare(epDisco.key()) < 0
	act, note := de.hz.step(now, direct, publicPeer, isOpener)
	if note != "" {
		role := "responder"
		if isOpener {
			role = "opener"
		}
		de.c.logf("magicsock: horizon punch %v (%s, ttl %d): %s", de.publicKey.ShortString(), role, de.hz.ttl, note)
	}
	return act
}

// hzSkipLocked reports whether an ordinary ping to ap is held back this round. de.mu must be held.
func (de *endpoint) hzSkipLocked(act hzAction, ap netip.AddrPort, st *endpointState) bool {
	if !act.skipPublic || !hzPublicV4(ap) {
		return false
	}
	return st.lastGotPing.IsZero() || time.Since(st.lastGotPing) > hzGotPingKeep
}

// hzSendOpenersLocked sends the opener to every public IPv4 endpoint of the peer. de.mu must be held.
func (de *endpoint) hzSendOpenersLocked(ttl int) {
	for ap := range de.endpointState {
		if !hzPublicV4(ap) {
			continue
		}
		if err := de.c.hzSendOpener(ap, ttl); err != nil {
			de.c.logf("magicsock: horizon punch %v: opener to %v: %v", de.publicKey.ShortString(), ap, err)
		}
	}
}
