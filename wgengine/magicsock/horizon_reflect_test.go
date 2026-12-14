// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

package magicsock

import (
	"net/netip"
	"reflect"
	"testing"
	"time"
)

// The staging case of 2026-12-14: STUN reports 41641, the peer sees 42616 on the same address.
func TestHorizonReflectedPortAdvertised(t *testing.T) {
	var r hzReflected
	now := time.Now()
	stun := []netip.AddrPort{netip.MustParseAddrPort("198.51.100.2:41641")}
	if !r.note(netip.MustParseAddrPort("198.51.100.2:42616"), now) {
		t.Fatal("first sighting of the replacement port not reported as new")
	}
	if r.note(netip.MustParseAddrPort("198.51.100.2:42616"), now.Add(time.Second)) {
		t.Fatal("a port seen again must not start another endpoint update")
	}
	got := r.endpoints(stun, now.Add(2*time.Second))
	want := []netip.AddrPort{netip.MustParseAddrPort("198.51.100.2:42616")}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("endpoints = %v, want %v", got, want)
	}
}

// A peer can tell us a port, never an address: anything off our STUN address is not advertised,
// and private or CGNAT addresses (a peer on our LAN, a Horizon VPN address) are not even recorded.
func TestHorizonReflectedOnlyOnOurSTUNAddress(t *testing.T) {
	var r hzReflected
	now := time.Now()
	stun := []netip.AddrPort{netip.MustParseAddrPort("198.51.100.2:41641")}
	for _, s := range []string{"10.10.10.3:41641", "100.64.0.22:41641", "192.168.50.10:5"} {
		if r.note(netip.MustParseAddrPort(s), now) {
			t.Errorf("%s recorded; only public IPv4 may be", s)
		}
	}
	r.note(netip.MustParseAddrPort("203.0.113.9:4000"), now)
	if got := r.endpoints(stun, now); len(got) != 0 {
		t.Fatalf("endpoints = %v, want none (not our STUN address)", got)
	}
}

// The list stays small whatever peers send, and a port not seen again lapses.
func TestHorizonReflectedBoundedAndExpires(t *testing.T) {
	var r hzReflected
	now := time.Now()
	stun := []netip.AddrPort{netip.MustParseAddrPort("198.51.100.2:41641")}
	for i, p := range []string{"198.51.100.2:1001", "198.51.100.2:1002", "198.51.100.2:1003"} {
		r.note(netip.MustParseAddrPort(p), now.Add(time.Duration(i)*time.Second))
	}
	got := r.endpoints(stun, now.Add(3*time.Second))
	want := []netip.AddrPort{netip.MustParseAddrPort("198.51.100.2:1002"), netip.MustParseAddrPort("198.51.100.2:1003")}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("endpoints = %v, want the %d newest %v", got, hzReflectMax, want)
	}
	if got := r.endpoints(stun, now.Add(hzReflectKeep+10*time.Second)); len(got) != 0 {
		t.Fatalf("endpoints after %v = %v, want none", hzReflectKeep, got)
	}
}
