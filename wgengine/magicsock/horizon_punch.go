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
// IPv4 endpoints of the peer for hzQuietFor, so the stale router records expire. That includes the
// private ones: a probe to a private address of a peer elsewhere still leaves through our router,
// and a Linux router keeps the random port it gave us for as long as any such flow is alive. Then the side
// with the lower disco key (the opener) sends a one-byte packet with a small TTL to each public
// endpoint of the peer: it passes its own NAT, opening it towards the peer, and dies before the far
// router. It then sends CallMeMaybe over the relay. The other side (the responder) probes the
// opener only on CallMeMaybe; its probe matches the opened mapping and gets in, and its own router
// records nothing foreign, so its port stays. If no direct path follows within hzRoundWait, both
// go quiet again and the opener tries the next TTL. Once direct, nothing differs from stock.
//
// An engine steps only when something happens: our own traffic to the peer (heartbeat) or a message
// from it. On a free workspace no data passes the relay, so the side that only receives stays silent.
// When that silent side is the opener it never reached its opener round (staging 2026-12-14: a free
// pair never connected). So once a peer has asked for a path, the opener wakes itself at its phase
// boundaries for hzWantFor after the last sign of interest; and a responder that still has traffic for
// the peer sends a CallMeMaybe every hzInterestEvery while it waits. In the quiet and round phases a
// CallMeMaybe makes nobody probe, so it spoils nothing; it only keeps the opener going.
//
// IPv6 endpoints are always probed as usual; an endpoint the peer already probed us from may always
// be probed. Openers go only to public IPv4 endpoints.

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
	hzMinTTL      = 2                // TTL 1 dies inside our own router before it is recorded
	hzMaxTTL      = 8                // openers never go further, whatever the trace found
	hzTraceMax    = 12               // trace at most this many hops
	hzTraceWait   = 500 * time.Millisecond
	hzTraceSilent = 3 // consecutive silent hops that end the trace

	hzWantFor       = 3 * time.Minute  // the opener keeps its own clock this long after the last sign of interest
	hzInterestEvery = 30 * time.Second // a waiting responder with traffic reminds the opener this often
	hzMinTick       = 100 * time.Millisecond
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
//
// The opener must die before the far router: one packet that reaches it is recorded there and spoils
// the round (the clash this method exists to avoid). So the opener first traces the path to each
// public address of the peer with a separate socket (a different port, so the trace itself spoils
// nothing) and learns the ceiling: the highest TTL that still got "time exceeded" from a router that
// is not the peer. Openers are then sent with every TTL from hzMinTTL up to the ceiling, which also
// covers a second NAT layer on our side (carrier-grade NAT). Without a trace result only hzMinTTL is
// used. The TTL is never raised by guessing.
type hzPunch struct {
	failingSince mono.Time // first discovery round without a direct path
	phase        hzPhase
	phaseAt      mono.Time
	fired        mono.Time // when the openers of the current round were sent
	cmmAt        mono.Time // last CallMeMaybe received from the peer
	rounds       int       // opener rounds since the path was last direct
	ceil         map[netip.Addr]int
	tracing      bool
	wantUntil    mono.Time   // the opener runs its own clock until then (refreshed by every real event)
	interestAt   mono.Time   // last reminder sent by a waiting responder
	timer        *time.Timer // the opener's own clock; nil when not running
	timerGen     uint64      // which scheduling the running clock belongs to
	tick         bool        // the current step comes from that clock, not from traffic or a message
	openDue      mono.Time   // open-first: a held probe is due then (horizon_openfirst.go)
	cmmSentAt    mono.Time   // our last CallMeMaybe to the peer (horizon_openfirst.go)
	cmmGen       uint64      // our endpoint generation when that CallMeMaybe went out
}

// hzAction tells sendDiscoPingsLocked what to do in this discovery round.
type hzAction struct {
	skipPublic bool // send no ordinary pings to IPv4 endpoints of the peer
	opener     bool // send the openers to them, then CallMeMaybe
	trace      bool // trace the path to them now (opener only, at the start of a quiet period)
	interest   bool // responder: send a CallMeMaybe only to keep a silent opener going
}

// ttlsFor returns the opener TTLs for the peer address a.
func (p *hzPunch) ttlsFor(a netip.Addr) []int {
	top := min(max(p.ceil[a], hzMinTTL), hzMaxTTL)
	ttls := make([]int, 0, top-hzMinTTL+1)
	for t := hzMinTTL; t <= top; t++ {
		ttls = append(ttls, t)
	}
	return ttls
}

// step advances the state machine. direct: a direct (non-relay) path is in use. publicPeer: the peer
// has at least one public IPv4 endpoint. isOpener: our disco key sorts first. Returns the action
// and a non-empty note when the phase changed (for the log).
func (p *hzPunch) step(now mono.Time, direct, publicPeer, isOpener bool) (hzAction, string) {
	if direct || !publicPeer {
		note := ""
		if direct && p.phase != hzStock {
			note = "direct path open"
		}
		p.failingSince, p.phase, p.fired, p.rounds = 0, hzStock, 0, 0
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
		p.phase, p.phaseAt = hzQuiet, now
		// A routine CallMeMaybe from the stock period is forgotten. But a responder steps only when a message
		// arrives: a CallMeMaybe received after its own grace period has ended can only be the opener round one
		// (the opener sends no routine CallMeMaybe after its grace period, and its first contact came first), and
		// it is often the very message that ends the responder stock period. Dropping it lost round 1 on staging
		// (2026-12-14: direct after about 90 s instead of about 50 s).
		if isOpener || p.cmmAt.Sub(p.failingSince) < hzGrace {
			p.cmmAt = 0
		}
		return hzAction{skipPublic: isOpener || now.Sub(p.cmmAt) >= hzCMMRecent, trace: isOpener}, "no direct path after stock traversal; going quiet"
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
		p.fired = now
		p.rounds++
		return hzAction{skipPublic: true, opener: true}, "opener round"
	}
	if now.Sub(p.fired) < hzRoundWait {
		return hzAction{skipPublic: true}, ""
	}
	p.phase, p.phaseAt, p.fired, p.cmmAt = hzQuiet, now, 0, 0
	return hzAction{skipPublic: true, trace: true}, "round failed; going quiet"
}

// next reports when the opener must step next on its own clock, and false when its clock should stop:
// not the opener, nothing pending, or no interest left.
func (p *hzPunch) next(now mono.Time, isOpener bool) (mono.Time, bool) {
	if !isOpener || p.failingSince.IsZero() || !now.Before(p.wantUntil) {
		return 0, false
	}
	var at mono.Time
	switch p.phase {
	case hzStock:
		at = p.failingSince.Add(hzGrace)
	case hzQuiet:
		at = p.phaseAt.Add(hzQuietFor)
	default:
		if p.fired.IsZero() {
			at = now
		} else {
			at = p.fired.Add(hzRoundWait)
		}
	}
	if at.Before(now.Add(hzMinTick)) {
		at = now.Add(hzMinTick)
	}
	if !at.Before(p.wantUntil) {
		return 0, false
	}
	return at, true
}

// remind reports whether a waiting responder (quiet or round, stepping on its own traffic) sends a
// reminder CallMeMaybe now.
func (p *hzPunch) remind(now mono.Time, isOpener bool) bool {
	if isOpener || p.tick || p.phase == hzStock || p.failingSince.IsZero() {
		return false
	}
	if !p.interestAt.IsZero() && now.Sub(p.interestAt) < hzInterestEvery {
		return false
	}
	p.interestAt = now
	return true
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
	if !de.hz.tick {
		de.hz.wantUntil = now.Add(hzWantFor) // our own traffic or a message from the peer: interest
	}
	act, note := de.hz.step(now, direct, publicPeer, isOpener)
	if !direct && publicPeer {
		act.interest = de.hz.remind(now, isOpener)
	}
	de.hzScheduleLocked(now, isOpener)
	if note != "" {
		role := "responder"
		if isOpener {
			role = "opener"
		}
		de.c.logf("magicsock: horizon punch %v (%s, round %d): %s", de.publicKey.ShortString(), role, de.hz.rounds, note)
	}
	return act
}

// hzScheduleLocked sets or stops the opener's own clock. de.mu must be held.
func (de *endpoint) hzScheduleLocked(now mono.Time, isOpener bool) {
	at, ok := de.hz.next(now, isOpener)
	if d := de.hz.openDue; !d.IsZero() {
		if !d.After(now) {
			de.hz.openDue = 0 // due now: this very step sends the held probe
		} else if !ok || d.Before(at) {
			at, ok = d, true
		}
	}
	if de.hz.timer != nil {
		de.hz.timer.Stop()
		de.hz.timer = nil
	}
	if !ok {
		return
	}
	de.hz.timerGen++
	gen := de.hz.timerGen
	de.hz.timer = time.AfterFunc(at.Sub(now), func() { de.hzTick(gen) })
}

// hzTick is one step of the opener's own clock.
func (de *endpoint) hzTick(gen uint64) {
	de.mu.Lock()
	defer de.mu.Unlock()
	if de.hz.timer == nil || de.hz.timerGen != gen { // stopped or replaced meanwhile
		return
	}
	de.hz.timer = nil
	de.hz.tick = true
	de.sendDiscoPingsLocked(mono.Now(), false)
	de.hz.tick = false
}

// hzStopLocked stops the opener's own clock (the endpoint is being reset). de.mu must be held.
func (de *endpoint) hzStopLocked() {
	if de.hz.timer != nil {
		de.hz.timer.Stop()
		de.hz.timer = nil
	}
}

// hzSkipLocked reports whether an ordinary ping to ap is held back this round. de.mu must be held.
func (de *endpoint) hzSkipLocked(act hzAction, ap netip.AddrPort, st *endpointState) bool {
	if !act.skipPublic || !ap.Addr().Unmap().Is4() {
		return false
	}
	if de.hzAnsweredLocked(mono.Now()) {
		return false // the peer answered our CallMeMaybe: its router is open towards us (horizon_openfirst.go)
	}
	// hzRxPing, not lastGotPing: stock leaves lastGotPing zero for endpoints that are in the network
	// map, so the opener would never answer the probe that just got in (found on staging, 2026-12-13).
	return st.hzRxPing.IsZero() || time.Since(st.hzRxPing) > hzGotPingKeep
}

// hzSendOpenersLocked sends the openers to every public IPv4 endpoint of the peer. de.mu must be held.
func (de *endpoint) hzSendOpenersLocked() {
	for ap := range de.endpointState {
		if !hzPublicV4(ap) {
			continue
		}
		ttls := de.hz.ttlsFor(ap.Addr())
		for _, ttl := range ttls {
			if err := de.c.hzSendOpener(ap, ttl); err != nil {
				de.c.logf("magicsock: horizon punch %v: opener to %v: %v", de.publicKey.ShortString(), ap, err)
				break
			}
		}
		de.c.logf("magicsock: horizon punch %v: openers to %v with TTL %v", de.publicKey.ShortString(), ap, ttls)
	}
}

// hzStartTraceLocked traces, in the background, the path to each public IPv4 address of the peer and
// stores the TTL ceilings. de.mu must be held.
func (de *endpoint) hzStartTraceLocked() {
	if de.hz.tracing {
		return
	}
	var dsts []netip.AddrPort
	seen := map[netip.Addr]bool{}
	for ap := range de.endpointState {
		if hzPublicV4(ap) && !seen[ap.Addr()] {
			seen[ap.Addr()] = true
			dsts = append(dsts, ap)
		}
	}
	if len(dsts) == 0 {
		return
	}
	de.hz.tracing = true
	go func() {
		ceil := make(map[netip.Addr]int, len(dsts))
		for _, ap := range dsts {
			c, hops, err := de.c.hzTraceCeiling(ap)
			if err != nil {
				de.c.logf("magicsock: horizon punch %v: trace to %v: %v; openers use TTL %d only", de.publicKey.ShortString(), ap.Addr(), err, hzMinTTL)
			} else {
				de.c.logf("magicsock: horizon punch %v: trace to %v: routers %v; openers up to TTL %d", de.publicKey.ShortString(), ap.Addr(), hops, min(max(c, hzMinTTL), hzMaxTTL))
			}
			ceil[ap.Addr()] = c
		}
		de.mu.Lock()
		de.hz.ceil, de.hz.tracing = ceil, false
		de.mu.Unlock()
	}()
}
