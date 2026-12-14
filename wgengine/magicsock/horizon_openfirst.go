// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// Horizon (PRVIS fork): open our own router before the first probe to a cold public endpoint.
//
// Linux masquerade (staging lab, Linux 6.8) gives a new connection the outside port of the newest
// connection of the same socket if that is free, else the inside port if that is free, else a random
// one. A probe of the peer that reaches our router before we have sent anything to the peer is
// recorded there, takes the port we would have used, and our own first packet to the peer then
// leaves on a random port. That port becomes the newest one and all later connections reuse it, so
// what we advertise is no longer what the peer sees. Stock traversal sends both sides' probes at the
// same moment, so one of the two routers nearly always records the other side's probe first.
//
// So a cold public IPv4 endpoint first gets an opener (a packet with a TTL that passes our router and
// dies before the peer's router) and a CallMeMaybe, which carries our current endpoints. The peer
// does the same on that CallMeMaybe and answers with its own, which carries its current endpoints
// (the network map can lag behind: staging, 2026-12-14, a learned port reached the peer 12 s late).
// A CallMeMaybe that answers ours means the peer's router is open towards us: we probe at once, and
// our probe passes the peer's router through the record its opener made; the peer probes once ours
// has arrived. A held probe goes out after hzOpenLead at the latest.

package magicsock

import (
	"net/netip"
	"time"

	"tailscale.com/tstime/mono"
)

const (
	// hzWarmFor is how long after we last sent to a public endpoint our router still holds the record
	// (the usual unreplied UDP record lifetime is 30 s); such an endpoint needs no opener.
	hzWarmFor = 25 * time.Second
	// hzOpenLead is the longest our own first probe waits after its opener for the peer to answer.
	// Two CallMeMaybe cross HDR in well under this, also between continents.
	hzOpenLead = 3 * time.Second
	// hzAnswerWithin: a CallMeMaybe this soon after we sent ours answers it.
	hzAnswerWithin = 5 * time.Second
)

type hzOpenStep uint8

const (
	hzPingNow hzOpenStep = iota // send the ordinary probe now
	hzOpenNow                   // send an opener now and hold the probe
	hzHold                      // an opener is out; hold the probe a little longer
)

func (s hzOpenStep) String() string {
	switch s {
	case hzOpenNow:
		return "open"
	case hzHold:
		return "hold"
	}
	return "ping"
}

// hzOpenFirst decides what happens to an ordinary probe to a public IPv4 endpoint of the peer.
// cmmAt: last CallMeMaybe from the peer; cmmSentAt: our last CallMeMaybe to it; lastPing: our last
// probe to the endpoint; openedAt: our last opener to it; rxPing (wall clock, like the field it comes
// from): the peer's last probe from it.
func hzOpenFirst(now mono.Time, wall time.Time, cmmAt, cmmSentAt, lastPing, openedAt mono.Time, rxPing time.Time) hzOpenStep {
	switch {
	case hzAnswered(now, cmmAt, cmmSentAt): // the peer answered ours: its router is open towards us
		return hzPingNow
	case !rxPing.IsZero() && wall.Sub(rxPing) < hzWarmFor: // the peer reached us from this endpoint
		return hzPingNow
	case !lastPing.IsZero() && now.Sub(lastPing) < hzWarmFor: // our router still has the record
		return hzPingNow
	case !openedAt.IsZero() && now.Sub(openedAt) < hzWarmFor:
		if now.Sub(openedAt) >= hzOpenLead {
			return hzPingNow
		}
		return hzHold
	}
	return hzOpenNow
}

// hzAnswered reports whether the recent CallMeMaybe of the peer (cmmAt) answers ours (cmmSentAt).
func hzAnswered(now, cmmAt, cmmSentAt mono.Time) bool {
	return !cmmAt.IsZero() && now.Sub(cmmAt) < hzCMMRecent && !cmmSentAt.IsZero() &&
		cmmAt.Sub(cmmSentAt) >= 0 && cmmAt.Sub(cmmSentAt) < hzAnswerWithin
}

// hzOpenFirstLocked applies hzOpenFirst to an ordinary probe to ap: it sends the opener when one is
// due and reports whether the probe is held back, and whether an opener went out. de.mu must be held.
func (de *endpoint) hzOpenFirstLocked(now mono.Time, ap netip.AddrPort, st *endpointState) (hold, opened bool) {
	if hzPunchDisabled() || !hzOpenerSupported || !hzPublicV4(ap) {
		return false, false
	}
	switch hzOpenFirst(now, time.Now(), de.hz.cmmAt, de.hz.cmmSentAt, st.lastPing, st.hzOpenedAt, st.hzRxPing) {
	case hzPingNow:
		return false, false
	case hzHold:
		return true, false
	}
	ttls := de.hz.ttlsFor(ap.Addr())
	for _, ttl := range ttls {
		if err := de.c.hzSendOpener(ap, ttl); err != nil {
			de.c.logf("magicsock: horizon open-first %v: opener to %v: %v", de.publicKey.ShortString(), ap, err)
			return false, false // no opener: behave as stock
		}
	}
	st.hzOpenedAt = now
	if due := now.Add(hzOpenLead); de.hz.openDue.IsZero() || !de.hz.openDue.After(now) || due.Before(de.hz.openDue) {
		de.hz.openDue = due
	}
	if _, ok := de.hz.ceil[ap.Addr()]; !ok {
		de.hzStartTraceLocked() // later openers use the traced hop count
	}
	de.c.logf("magicsock: horizon open-first %v: opener to %v with TTL %v; probe in up to %v", de.publicKey.ShortString(), ap, ttls, hzOpenLead)
	return true, true
}

// hzIsOpenerLocked reports whether our disco key sorts first (the opener of the punch rounds).
// de.mu must be held.
func (de *endpoint) hzIsOpenerLocked() bool {
	epDisco := de.disco.Load()
	return epDisco != nil && de.c.discoAtomic.Public().Compare(epDisco.key()) < 0
}
