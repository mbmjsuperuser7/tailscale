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
// Our full probe to such an endpoint goes out only once the peer is known to be open towards us: its
// CallMeMaybe answered ours, or its probe reached us. There is no timer that lets a probe out
// unanswered: one probe sent too early is enough to give the peer's router the wrong port (staging,
// 2026-12-14). An answer counts only if our endpoints did not change after our CallMeMaybe; when they
// change, a handshake in progress starts again with the new ones. Our router can give our connections another
// outside port than STUN saw (two devices behind one router using the same inside port, staging 2026-12-14), and we
// learn that port only from a peer; so the probe an answer lets out also waits until a peer has reported the address
// it sees since our endpoints last changed (at most hzSettle). Without an answer the handshake is repeated after
// hzWarmFor; the punch rounds of horizon_punch.go remain the fallback.

package magicsock

import (
	"net/netip"
	"time"

	"tailscale.com/tstime/mono"
)

// hzWarmFor is how long after we last sent to a public endpoint our router still holds the record
// (the usual unreplied UDP record lifetime is 30 s); such an endpoint needs no opener. It is also how
// long a handshake waits for its answer before it is repeated.
const hzWarmFor = 25 * time.Second

// hzAnswerWithin: a CallMeMaybe this soon after we sent ours answers it (the peer may first wait for its own
// endpoints to settle, up to hzSettle).
const hzAnswerWithin = 10 * time.Second

// hzSettle: after our endpoints changed, the probe that an answer lets out waits until a peer has reported the
// address it sees, at most this long (the handshake itself starts at once: opener and CallMeMaybe do no harm). A router may give our connections another outside port than the one STUN saw (two devices behind one
// router using the same inside port, staging 2026-12-14); a handshake started before we learned that port tells
// the peer the wrong one, and the answer then lets out a probe from a port the peer's router does not expect.
const hzSettle = 2 * time.Second

// hzSettleRetry: how often a waiting handshake looks again.
const hzSettleRetry = 500 * time.Millisecond

type hzOpenStep uint8

const (
	hzPingNow hzOpenStep = iota // send the ordinary probe now
	hzOpenNow                   // send an opener and a CallMeMaybe now, and hold the probe
	hzHold                      // an opener is out and not answered yet; hold the probe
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

// hzAnswered reports whether the recent CallMeMaybe of the peer (cmmAt) answers ours (cmmSentAt).
func hzAnswered(now, cmmAt, cmmSentAt mono.Time) bool {
	return !cmmAt.IsZero() && now.Sub(cmmAt) < hzCMMRecent && !cmmSentAt.IsZero() &&
		cmmAt.Sub(cmmSentAt) >= 0 && cmmAt.Sub(cmmSentAt) < hzAnswerWithin
}

// hzOpenFirst decides what happens to an ordinary probe to a public IPv4 endpoint of the peer.
// answered: the peer's CallMeMaybe answers ours and our endpoints are unchanged since; lastPing: our
// last probe to the endpoint; openedAt: our last opener to it; rxPing (wall clock, like the field it
// comes from): the peer's last probe from it.
func hzOpenFirst(now mono.Time, wall time.Time, answered bool, lastPing, openedAt mono.Time, rxPing time.Time) hzOpenStep {
	switch {
	case answered: // the peer answered ours: its router is open towards us
		return hzPingNow
	case !rxPing.IsZero() && wall.Sub(rxPing) < hzWarmFor: // the peer reached us from this endpoint
		return hzPingNow
	case !lastPing.IsZero() && now.Sub(lastPing) < hzWarmFor: // our router still has the record
		return hzPingNow
	case !openedAt.IsZero() && now.Sub(openedAt) < hzWarmFor: // waiting for the answer
		return hzHold
	}
	return hzOpenNow
}

// hzAnsweredLocked: the peer's CallMeMaybe answers ours, sent with the endpoints we still have.
// de.mu must be held.
func (de *endpoint) hzAnsweredLocked(now mono.Time) bool {
	return hzAnswered(now, de.hz.cmmAt, de.hz.cmmSentAt) && de.hz.cmmGen == de.c.hzEpGen.Load()
}

// hzOpenFirstLocked applies hzOpenFirst to an ordinary probe to ap: it sends the opener when one is
// due and reports whether the probe is held back, and whether an opener went out. de.mu must be held.
func (de *endpoint) hzOpenFirstLocked(now mono.Time, ap netip.AddrPort, st *endpointState) (hold, opened bool) {
	if hzPunchDisabled() || !hzOpenerSupported || !hzPublicV4(ap) {
		return false, false
	}
	answered, settled := de.hzAnsweredLocked(now), de.c.hzSettled(now)
	step := hzOpenFirst(now, time.Now(), answered && settled, st.lastPing, st.hzOpenedAt, st.hzRxPing)
	if answered && !settled && step != hzPingNow {
		de.hzRetryLocked(now) // the answer lets our probe out once our endpoints are confirmed
		return true, false
	}
	if step == hzOpenNow && de.c.hzPendingNow(now) {
		de.hzRetryLocked(now) // our CallMeMaybe must carry the port a peer just reported (staging, 2026-12-14)
		return true, false
	}
	switch step {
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
	if retry := now.Add(hzWarmFor); de.hz.openDue.IsZero() || !de.hz.openDue.After(now) || retry.Before(de.hz.openDue) {
		de.hz.openDue = retry // no answer by then: open and ask again
	}
	if _, ok := de.hz.ceil[ap.Addr()]; !ok {
		de.hzStartTraceLocked() // later openers use the traced hop count
	}
	de.c.logf("magicsock: horizon open-first %v: opener to %v with TTL %v; probe once the peer answers", de.publicKey.ShortString(), ap, ttls)
	return true, true
}

// hzPendingFor bounds the wait for a learned port to reach our endpoints (an endpoint update that fails
// must not hold handshakes back for good).
const hzPendingFor = 3 * time.Second

// hzPendingNow reports whether a port a peer reported is still on its way into our endpoints.
func (c *Conn) hzPendingNow(now mono.Time) bool {
	at := mono.Time(c.hzPendingAt.Load())
	return at != 0 && now.Sub(at) < hzPendingFor
}

// hzSettled reports whether our endpoints are confirmed: a peer reported the address it sees since they last
// changed, or hzSettle has passed.
func (c *Conn) hzSettled(now mono.Time) bool {
	if c.hzPendingNow(now) {
		return false // a learned port is on its way into our endpoints
	}
	set := mono.Time(c.hzEpSetAt.Load())
	if set == 0 {
		return true // no change recorded yet
	}
	return mono.Time(c.hzReflectedAt.Load()).After(set) || now.Sub(set) >= hzSettle
}

// hzRetryLocked makes our own clock look at this peer again shortly. de.mu must be held.
func (de *endpoint) hzRetryLocked(now mono.Time) {
	if due := now.Add(hzSettleRetry); de.hz.openDue.IsZero() || !de.hz.openDue.After(now) || due.Before(de.hz.openDue) {
		de.hz.openDue = due
	}
	de.hzScheduleLocked(now, de.hzIsOpenerLocked())
}

// hzPeerProbedLocked: the peer's probe from st reached us. A probe we hold for that endpoint goes out
// at once rather than at our next discovery round. de.mu must be held.
func (de *endpoint) hzPeerProbedLocked(st *endpointState) {
	if st.hzOpenedAt.IsZero() {
		return
	}
	now := mono.Now()
	if now.Sub(st.hzOpenedAt) >= hzWarmFor || (!st.lastPing.IsZero() && st.lastPing.After(st.hzOpenedAt)) {
		return // not held
	}
	de.hz.openDue = now.Add(hzMinTick)
	de.hzScheduleLocked(now, de.hzIsOpenerLocked())
}

// hzRestartLocked starts a handshake in progress again after our endpoints changed, so that the peer
// learns them and opens towards them before any full probe of ours. de.mu must be held.
func (de *endpoint) hzRestartLocked() {
	now := mono.Now()
	if de.hz.cmmSentAt.IsZero() || now.Sub(de.hz.cmmSentAt) >= hzWarmFor {
		return // no handshake in progress
	}
	if de.bestAddr.ap.IsValid() && !de.bestAddr.vni.IsSet() {
		return // direct already
	}
	restart := false
	for ap, st := range de.endpointState {
		if hzPublicV4(ap) && !st.hzOpenedAt.IsZero() && (st.lastPing.IsZero() || !st.lastPing.After(st.hzOpenedAt)) {
			st.hzOpenedAt = 0
			restart = true
		}
	}
	if !restart {
		return
	}
	de.c.logf("magicsock: horizon open-first %v: our endpoints changed; asking the peer again", de.publicKey.ShortString())
	de.sendDiscoPingsLocked(now, true)
}

// hzEndpointsChanged is called after our advertised endpoints changed.
func (c *Conn) hzEndpointsChanged() {
	pending := c.hzPendingAt.Swap(0) != 0
	c.hzEpSetAt.Store(int64(mono.Now()))
	if pending {
		c.hzReflectedAt.Store(int64(mono.Now())) // these endpoints carry the port a peer reported: confirmed
	}
	c.hzEpGen.Add(1)
	if hzPunchDisabled() || !hzOpenerSupported {
		return
	}
	var eps []*endpoint
	c.mu.Lock()
	c.peerMap.forEachEndpoint(func(ep *endpoint) { eps = append(eps, ep) })
	c.mu.Unlock()
	for _, ep := range eps {
		ep.mu.Lock()
		ep.hzRestartLocked()
		ep.mu.Unlock()
	}
}

// hzIsOpenerLocked reports whether our disco key sorts first (the opener of the punch rounds).
// de.mu must be held.
func (de *endpoint) hzIsOpenerLocked() bool {
	epDisco := de.disco.Load()
	return epDisco != nil && de.c.discoAtomic.Public().Compare(epDisco.key()) < 0
}
