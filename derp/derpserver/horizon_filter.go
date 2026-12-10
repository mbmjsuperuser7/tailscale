// Copyright (c) PRVIS. Horizon Data-relay (HDR) change to the DERP server, 2026-12-10.
// SPDX-License-Identifier: BSD-3-Clause

package derpserver

import (
	"tailscale.com/disco"
	"tailscale.com/types/key"
)

// PacketFilter reports whether a client may relay a packet from src to dst. disco is true for a
// path-discovery (disco) message, which carries no data; the filter decides whether to pass it.
//
// Horizon (PRVIS) decides per packet who may relay to whom, from memory (a map lookup), so it does not
// slow the relay down. The filter must be fast and must not block. Two relay roles use it (2026-12-10):
//   - HDR relay: device-to-device data only between linked devices of a workspace with HDR; disco
//     messages pass for everyone, so devices can find direct paths; traffic to Horizon is not carried;
//   - Horizon control relay: only traffic to or from Horizon's own endpoint, disco included.
type PacketFilter func(src, dst key.NodePublic, disco bool) bool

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
func (s *Server) relayRefused(src, dst key.NodePublic, contents []byte) bool {
	f := s.packetFilter.Load()
	if f == nil {
		return false
	}
	return !(*f)(src, dst, disco.LooksLikeDiscoWrapper(contents))
}
