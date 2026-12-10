// Copyright (c) PRVIS. Tests for the Horizon Data-relay packet filter, 2026-12-10.
// SPDX-License-Identifier: BSD-3-Clause

package derpserver

import (
	"testing"

	"tailscale.com/disco"
	"tailscale.com/types/key"
)

func TestRelayRefused(t *testing.T) {
	s := New(key.NewNode(), t.Logf)
	defer s.Close()
	a, b := key.NewNode().Public(), key.NewNode().Public()
	wg := []byte{4, 0, 0, 0, 1, 2, 3} // a WireGuard transport message
	discoMsg := append([]byte(disco.Magic), make([]byte, 32+24+16)...)

	if s.relayRefused(a, b, wg) {
		t.Fatal("no filter installed: every packet must be relayed")
	}
	var sawDisco []bool
	s.SetPacketFilter(func(src, dst key.NodePublic, isDisco bool) bool {
		sawDisco = append(sawDisco, isDisco)
		return (src == a && dst == b) || isDisco
	})
	if s.relayRefused(a, b, wg) {
		t.Error("allowed pair refused")
	}
	if !s.relayRefused(b, a, wg) {
		t.Error("refused pair relayed")
	}
	if s.relayRefused(b, a, discoMsg) {
		t.Error("disco message refused although the filter passes disco")
	}
	if len(sawDisco) != 3 || sawDisco[0] || sawDisco[1] || !sawDisco[2] {
		t.Errorf("filter must be told which packets are disco: %v", sawDisco)
	}
	s.SetPacketFilter(nil)
	if s.relayRefused(b, a, wg) {
		t.Error("filter removed but packet refused")
	}
}

func TestHorizonAccount(t *testing.T) {
	s := New(key.NewNode(), t.Logf)
	defer s.Close()
	a, b := key.NewNode().Public(), key.NewNode().Public()
	wg := []byte{4, 0, 0, 0, 1, 2, 3, 4, 5, 6}
	discoMsg := append([]byte(disco.Magic), make([]byte, 32+24+16)...)

	s.horizonAccount(a, b, wg) // no accounter installed: nothing happens
	var got []int
	s.SetPacketAccounter(func(src, dst key.NodePublic, n int) {
		if src != a || dst != b {
			t.Errorf("wrong pair counted")
		}
		got = append(got, n)
	})
	s.horizonAccount(a, b, wg)
	s.horizonAccount(a, b, discoMsg)
	if len(got) != 1 || got[0] != len(wg) {
		t.Errorf("counted %v, want one packet of %d bytes (disco not counted)", got, len(wg))
	}
	s.SetPacketAccounter(nil)
	s.horizonAccount(a, b, wg)
	if len(got) != 1 {
		t.Error("accounter removed but still called")
	}
}
