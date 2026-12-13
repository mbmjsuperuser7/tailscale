// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

package magicsock

import (
	"net/netip"
	"testing"
	"time"

	"tailscale.com/tstime/mono"
)

func TestHorizonPunchStateMachine(t *testing.T) {
	t0 := mono.Now()
	at := func(d time.Duration) mono.Time { return t0.Add(d) }

	var o, r hzPunch // opener and responder
	// stock traversal first: nothing held back during the grace period
	if a, _ := o.step(at(0), false, true, true); a.skipPublic || a.opener != 0 {
		t.Fatalf("grace: %+v", a)
	}
	if a, _ := o.step(at(9*time.Second), false, true, true); a.skipPublic {
		t.Fatalf("still grace: %+v", a)
	}
	// stock failed: both go quiet long enough for router records to expire
	if a, note := o.step(at(10*time.Second), false, true, true); !a.skipPublic || a.opener != 0 || note == "" {
		t.Fatalf("quiet: %+v %q", a, note)
	}
	r.step(at(0), false, true, false)
	r.cmmAt = at(9 * time.Second) // a routine CallMeMaybe before the quiet period is forgotten when it starts
	if a, _ := r.step(at(10*time.Second), false, true, false); !a.skipPublic {
		t.Fatalf("responder quiet: %+v", a)
	}
	if a, _ := o.step(at(44*time.Second), false, true, true); a.opener != 0 || !a.skipPublic {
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
	// first round: opener with TTL 2, responder probes only after CallMeMaybe
	if a, _ := o.step(at(45*time.Second), false, true, true); a.opener != hzMinTTL || !a.skipPublic {
		t.Fatalf("round 1: %+v", a)
	}
	if a, _ := r.step(at(45*time.Second), false, true, false); !a.skipPublic {
		t.Fatalf("responder without CallMeMaybe must hold back: %+v", a)
	}
	r.cmmAt = at(46 * time.Second)
	if a, _ := r.step(at(46*time.Second), false, true, false); a.skipPublic {
		t.Fatalf("responder after CallMeMaybe must probe: %+v", a)
	}
	// no second opener inside the round
	if a, _ := o.step(at(47*time.Second), false, true, true); a.opener != 0 {
		t.Fatalf("one opener per round: %+v", a)
	}
	// round failed: quiet again, then TTL 3
	if a, note := o.step(at(50*time.Second), false, true, true); a.opener != 0 || note == "" {
		t.Fatalf("round failed: %+v %q", a, note)
	}
	if a, _ := o.step(at(85*time.Second), false, true, true); a.opener != hzMinTTL+1 {
		t.Fatalf("round 2 TTL: %+v", a)
	}
	// direct: back to stock, TTL remembered for next time
	if a, note := o.step(at(86*time.Second), true, true, true); a.skipPublic || a.opener != 0 || note != "direct path open" {
		t.Fatalf("direct: %+v %q", a, note)
	}
	if o.good != hzMinTTL+1 {
		t.Fatalf("good TTL = %d", o.good)
	}
	// path lost later: after grace and quiet the remembered TTL is tried first
	o.step(at(200*time.Second), false, true, true)
	o.step(at(210*time.Second), false, true, true)
	if a, _ := o.step(at(245*time.Second), false, true, true); a.opener != hzMinTTL+1 {
		t.Fatalf("remembered TTL first: %+v", a)
	}
	// TTL wraps after the maximum
	var w hzPunch
	w.ttl = hzMaxTTL
	w.step(at(0), false, true, true)
	w.step(at(10*time.Second), false, true, true)
	w.step(at(45*time.Second), false, true, true)
	w.step(at(50*time.Second), false, true, true)
	if w.ttl != hzMinTTL {
		t.Fatalf("wrap: ttl %d", w.ttl)
	}
	// a peer without public IPv4 endpoints is left to stock behaviour
	var n hzPunch
	if a, _ := n.step(at(100*time.Second), false, false, true); a.skipPublic || a.opener != 0 {
		t.Fatalf("no public peer: %+v", a)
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
