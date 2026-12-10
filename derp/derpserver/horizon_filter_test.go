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
	calls := 0
	s.SetPacketFilter(func(src, dst key.NodePublic) bool { calls++; return src == a && dst == b })
	if s.relayRefused(a, b, wg) {
		t.Error("allowed pair refused")
	}
	if !s.relayRefused(b, a, wg) {
		t.Error("refused pair relayed")
	}
	before := calls
	if s.relayRefused(b, a, discoMsg) {
		t.Error("disco message refused; direct paths could not be set up")
	}
	if calls != before {
		t.Error("the filter must not be consulted for disco messages")
	}
	s.SetPacketFilter(nil)
	if s.relayRefused(b, a, wg) {
		t.Error("filter removed but packet refused")
	}
}
