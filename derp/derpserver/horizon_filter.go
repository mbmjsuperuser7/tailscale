// Copyright (c) PRVIS. Horizon Data-relay (HDR) change to the DERP server, 2026-12-10.
// SPDX-License-Identifier: BSD-3-Clause

package derpserver

import (
	"tailscale.com/disco"
	"tailscale.com/types/key"
)

// PacketFilter reports whether a client may relay a WireGuard packet from src to dst.
//
// Horizon (PRVIS) decides per packet who may relay to whom: traffic to or from Horizon's own
// endpoint is always carried; device-to-device traffic only between devices whose workspace has
// an HDR entitlement and a link between them. The decision is made from memory (a map lookup),
// so it does not slow the relay down. The filter must be fast and must not block.
type PacketFilter func(src, dst key.NodePublic) bool

// dropReasonHorizonPolicy is recorded when the PacketFilter refuses a packet.
const dropReasonHorizonPolicy dropReason = "horizon_policy"

// SetPacketFilter installs f; nil removes any filter (every packet is relayed, upstream behaviour).
func (s *Server) SetPacketFilter(f PacketFilter) {
	if f == nil {
		s.packetFilter.Store(nil)
		return
	}
	s.packetFilter.Store(&f)
}

// relayRefused reports whether the installed filter refuses contents from src to dst.
// Path-discovery (disco) messages are never refused: two devices need them to find a direct path,
// and a workspace without HDR depends on direct paths.
func (s *Server) relayRefused(src, dst key.NodePublic, contents []byte) bool {
	f := s.packetFilter.Load()
	if f == nil {
		return false
	}
	if disco.LooksLikeDiscoWrapper(contents) {
		return false
	}
	return !(*f)(src, dst)
}
