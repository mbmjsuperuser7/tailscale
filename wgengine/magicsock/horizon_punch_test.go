// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

package magicsock

import (
	"net/netip"
	"reflect"
	"testing"
	"time"

	"tailscale.com/tstime/mono"
)

func TestHorizonPunchStateMachine(t *testing.T) {
	t0 := mono.Now()
	at := func(d time.Duration) mono.Time { return t0.Add(d) }

	var o, r hzPunch // opener and responder
	// stock traversal first: nothing held back during the grace period
	if a, _ := o.step(at(0), false, true, true); a.skipPublic || a.opener || a.trace {
		t.Fatalf("grace: %+v", a)
	}
	if a, _ := o.step(at(9*time.Second), false, true, true); a.skipPublic {
		t.Fatalf("still grace: %+v", a)
	}
	// stock failed: both go quiet long enough for router records to expire; the opener traces now
	if a, note := o.step(at(10*time.Second), false, true, true); !a.skipPublic || a.opener || !a.trace || note == "" {
		t.Fatalf("quiet: %+v %q", a, note)
	}
	if a, _ := o.step(at(11*time.Second), false, true, true); a.trace {
		t.Fatalf("one trace per quiet period: %+v", a)
	}
	r.step(at(0), false, true, false)
	r.cmmAt = at(9 * time.Second) // a routine CallMeMaybe before the quiet period is forgotten when it starts
	if a, _ := r.step(at(10*time.Second), false, true, false); !a.skipPublic || a.trace {
		t.Fatalf("responder quiet (no trace): %+v", a)
	}
	if a, _ := o.step(at(44*time.Second), false, true, true); a.opener || !a.skipPublic {
		t.Fatalf("quiet not over: %+v", a)
	}
	// the responder answers a CallMeMaybe that arrives just before its own quiet period ends
	r.cmmAt = at(44 * time.Second)
	if a, _ := r.step(at(44*time.Second), false, true, false); a.skipPublic {
		t.Fatalf("responder must answer CallMeMaybe in quiet: %+v", a)
	}
	r.cmmAt = 0
	if a, _ := r.step(at(44*time.Second), false, true, false); !a.skipPublic {
		t.Fatalf("responder quiet without CallMeMaybe: %+v", a)
	}
	// first round: openers, responder probes only after CallMeMaybe
	if a, note := o.step(at(45*time.Second), false, true, true); !a.opener || !a.skipPublic || note != "opener round" {
		t.Fatalf("round 1: %+v %q", a, note)
	}
	if a, _ := r.step(at(45*time.Second), false, true, false); !a.skipPublic {
		t.Fatalf("responder without CallMeMaybe must hold back: %+v", a)
	}
	r.cmmAt = at(46 * time.Second)
	if a, _ := r.step(at(46*time.Second), false, true, false); a.skipPublic {
		t.Fatalf("responder after CallMeMaybe must probe: %+v", a)
	}
	// no second opener inside the round
	if a, _ := o.step(at(47*time.Second), false, true, true); a.opener {
		t.Fatalf("one opener per round: %+v", a)
	}
	// round failed: quiet again with a fresh trace, then another round
	if a, note := o.step(at(50*time.Second), false, true, true); a.opener || !a.trace || note == "" {
		t.Fatalf("round failed: %+v %q", a, note)
	}
	if a, _ := o.step(at(85*time.Second), false, true, true); !a.opener || o.rounds != 2 {
		t.Fatalf("round 2: %+v rounds %d", a, o.rounds)
	}
	// direct: back to stock
	if a, note := o.step(at(86*time.Second), true, true, true); a.skipPublic || a.opener || note != "direct path open" || o.rounds != 0 {
		t.Fatalf("direct: %+v %q rounds %d", a, note, o.rounds)
	}
	// a peer without public IPv4 endpoints is left to stock behaviour
	var n hzPunch
	if a, _ := n.step(at(100*time.Second), false, false, true); a.skipPublic || a.opener || a.trace {
		t.Fatalf("no public peer: %+v", a)
	}
}

// 2026-12-14 (staging, free workspace): the responder had received nothing since its first contact, so the
// CallMeMaybe of opener round 1 was the message that ended its stock period. It must answer that one.
func TestHorizonResponderAnswersTheRoundThatEndsItsStockPeriod(t *testing.T) {
	t0 := mono.Now()
	at := func(d time.Duration) mono.Time { return t0.Add(d) }
	var r hzPunch
	if a, _ := r.step(at(0), false, true, false); a.skipPublic {
		t.Fatalf("first contact is stock: %+v", a)
	}
	r.cmmAt = at(46 * time.Second) // opener round 1, 46 s after first contact; no step in between
	a, note := r.step(at(46*time.Second), false, true, false)
	if a.skipPublic || a.trace || note == "" || r.phase != hzQuiet {
		t.Fatalf("responder must probe on the round-1 CallMeMaybe: %+v %q phase %v", a, note, r.phase)
	}
	if a, _ := r.step(at(50*time.Second), false, true, false); !a.skipPublic {
		t.Fatalf("after the CallMeMaybe window the responder holds back again: %+v", a)
	}
	// a routine CallMeMaybe from inside the stock period is still forgotten when the quiet period starts
	var s hzPunch
	s.step(at(0), false, true, false)
	s.cmmAt = at(9 * time.Second)
	if a, _ := s.step(at(10*time.Second), false, true, false); !a.skipPublic {
		t.Fatalf("routine CallMeMaybe must not be answered in quiet: %+v", a)
	}
	// the opener never keeps a CallMeMaybe across its quiet period
	var o hzPunch
	o.step(at(0), false, true, true)
	o.cmmAt = at(20 * time.Second)
	if a, _ := o.step(at(20*time.Second), false, true, true); !a.skipPublic || !a.trace {
		t.Fatalf("opener quiet: %+v", a)
	}
}

// 2026-12-14 (staging, free workspace): a silent opener never stepped and the pair never connected.
func TestHorizonOpenerOwnClock(t *testing.T) {
	t0 := mono.Now()
	at := func(d time.Duration) mono.Time { return t0.Add(d) }
	var o hzPunch
	if _, ok := o.next(at(0), true); ok {
		t.Fatal("nothing pending: no clock")
	}
	o.wantUntil = at(hzWantFor) // the first CallMeMaybe of the peer
	o.step(at(0), false, true, true)
	if n, ok := o.next(at(0), true); !ok || n != at(hzGrace) {
		t.Fatalf("stock: wake at the end of grace, got %v %v", n.Sub(t0), ok)
	}
	o.step(at(hzGrace), false, true, true) // quiet
	if n, ok := o.next(at(hzGrace), true); !ok || n != at(hzGrace+hzQuietFor) {
		t.Fatalf("quiet: wake at its end, got %v", n.Sub(t0))
	}
	if a, note := o.step(at(hzGrace+hzQuietFor), false, true, true); !a.opener || note != "opener round" {
		t.Fatalf("own clock must reach the opener round: %+v %q", a, note)
	}
	if n, ok := o.next(at(hzGrace+hzQuietFor), true); !ok || n != at(hzGrace+hzQuietFor+hzRoundWait) {
		t.Fatalf("round: wake when it fails, got %v", n.Sub(t0))
	}
	if _, ok := o.next(at(hzWantFor), true); ok {
		t.Fatal("no interest left: the clock stops")
	}
	if _, ok := o.next(at(0), false); ok {
		t.Fatal("a responder has no clock of its own")
	}
	// a near deadline is never in the past
	var q hzPunch
	q.wantUntil = at(hzWantFor)
	q.step(at(0), false, true, true)
	if n, _ := q.next(at(20*time.Second), true); n.Before(at(20*time.Second + hzMinTick)) {
		t.Fatalf("deadline in the past: %v", n.Sub(t0))
	}
}

func TestHorizonResponderReminds(t *testing.T) {
	t0 := mono.Now()
	at := func(d time.Duration) mono.Time { return t0.Add(d) }
	var r hzPunch
	r.step(at(0), false, true, false)
	if r.remind(at(1*time.Second), false) {
		t.Fatal("no reminder during stock traversal")
	}
	r.step(at(hzGrace), false, true, false) // quiet
	if !r.remind(at(hzGrace), false) {
		t.Fatal("first reminder when waiting starts")
	}
	if r.remind(at(hzGrace+10*time.Second), false) {
		t.Fatal("at most one reminder per interval")
	}
	if !r.remind(at(hzGrace+hzInterestEvery), false) {
		t.Fatal("next reminder after the interval")
	}
	r.tick = true
	if r.remind(at(hzGrace+3*hzInterestEvery), false) {
		t.Fatal("a reminder needs real traffic, not a clock")
	}
	var o hzPunch
	o.step(at(0), false, true, true)
	o.step(at(hzGrace), false, true, true)
	if o.remind(at(hzGrace), true) {
		t.Fatal("the opener never sends reminders")
	}
}

func TestHorizonOpenerTTLs(t *testing.T) {
	a := netip.MustParseAddr("198.18.10.2")
	for _, tc := range []struct {
		ceil int
		want []int
	}{
		{0, []int{2}}, // no trace result: the smallest TTL only
		{1, []int{2}},
		{3, []int{2, 3}},
		{20, []int{2, 3, 4, 5, 6, 7, 8}}, // never beyond hzMaxTTL
	} {
		p := hzPunch{ceil: map[netip.Addr]int{a: tc.ceil}}
		if got := p.ttlsFor(a); !reflect.DeepEqual(got, tc.want) {
			t.Errorf("ceiling %d: TTLs %v, want %v", tc.ceil, got, tc.want)
		}
	}
	var p hzPunch // no trace at all
	if got := p.ttlsFor(a); !reflect.DeepEqual(got, []int{2}) {
		t.Errorf("no trace: %v", got)
	}
}

func TestHorizonPublicV4(t *testing.T) {
	for s, want := range map[string]bool{
		"203.0.113.20:41641": true, "1.1.1.1:3478": true,
		"10.10.10.2:41641": false, "192.168.50.1:41641": false, "172.20.30.10:41641": false,
		"100.64.0.21:41641": false, "127.0.0.1:1": false, "169.254.1.1:1": false, "[2001:db8::1]:41641": false,
	} {
		if got := hzPublicV4(netip.MustParseAddrPort(s)); got != want {
			t.Errorf("hzPublicV4(%s) = %v, want %v", s, got, want)
		}
	}
}
