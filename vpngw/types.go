// Copyright (c) vpngw contributors
// SPDX-License-Identifier: BSD-3-Clause

// Package vpngw implements policy-driven gateway routing for non-agent LAN
// clients. It replaces Tailscale's opinionated route/netfilter injection with
// a reconciler that is entirely driven by policy received from the control
// server via CapMap[CapGatewayPolicy].
//
// Integration points (all Linux-only, guarded by router_linux.go build tag):
//
//   - router.Config gains GatewayProfiles []GatewayProfile
//   - linuxRouter.Set() calls reconciler.Apply() instead of its own rule logic
//   - LocalBackend.routerConfigLocked() populates GatewayProfiles from CapMap
//   - LocalBackend gains a *PolicyClient field wired to the reconciler
package vpngw

import (
	"net/netip"
	"time"
)

// CapGatewayPolicy is the NodeCapability key delivered in
// MapResponse.Node.CapMap for nodes tagged tag:gateway.
// The value is a JSON-encoded GatewayPolicyCap.
const CapGatewayPolicy = "vpngw:gateway-policy"

// SecurityLevel controls what the reconciler enforces for a source subnet.
type SecurityLevel uint8

const (
	// SecurityOpen routes through the tunnel but adds no firewall rules.
	// Suitable for IoT, printers — anything where throughput > policy.
	SecurityOpen SecurityLevel = iota

	// SecurityEncrypted requires WireGuard for all traffic from the subnet.
	SecurityEncrypted

	// SecurityFull enforces tunnel + DNS-over-Pi + blocks any WAN bypass.
	SecurityFull
)

// FailMode controls reconciler behaviour when the control server disconnects.
type FailMode uint8

const (
	// FailOpen keeps last-applied routes running. Prioritises availability.
	FailOpen FailMode = iota

	// FailClosed removes all gateway routes. Prioritises security.
	FailClosed
)

// TransportKind identifies the active WireGuard transport.
type TransportKind uint8

const (
	TransportUDP TransportKind = iota // native WireGuard UDP — primary
	TransportTCP                      // WireGuard-over-WebSocket — fallback
)

// GatewayProfile maps one LAN source subnet to a routing policy.
// One Pi can carry multiple profiles simultaneously — different VLANs,
// different security levels, different exit nodes.
type GatewayProfile struct {
	// ID is a stable opaque string assigned by the policy server.
	// Used to correlate ACKs and detect stale state.
	ID string `json:"id"`

	// SourceSubnet is the LAN subnet this profile governs.
	// e.g. "192.168.1.0/24"
	SourceSubnet netip.Prefix `json:"sourceSubnet"`

	// ExitNodeID is the stable tailcfg.StableNodeID of the WireGuard peer
	// that carries this subnet's internet traffic.
	// Headscale resolves tag:exitnode → concrete ID before sending.
	ExitNodeID string `json:"exitNodeID"`

	// SecurityLevel controls firewall enforcement beyond routing.
	SecurityLevel SecurityLevel `json:"securityLevel"`

	// FailMode controls behaviour on control server disconnect.
	FailMode FailMode `json:"failMode"`

	// KernelTableID is the Linux policy routing table for this profile.
	// Auto-assigned by the reconciler at Apply time; never set by the server.
	// Range 210–250 avoids Tailscale's table 52 and WireGuard's 51820.
	KernelTableID uint32 `json:"-"`

	// DNSOverride, if non-nil, forces DNS for this subnet to this address.
	DNSOverride *netip.Addr `json:"dnsOverride,omitempty"`
}

// GatewayPolicyCap is the JSON payload in CapMap[CapGatewayPolicy].
// Headscale emits this for every node tagged tag:gateway.
type GatewayPolicyCap struct {
	Version  uint64           `json:"version"`
	Profiles []GatewayProfile `json:"profiles"`
	FailMode FailMode         `json:"failMode"`
}

// RouteSet is the complete desired kernel state the reconciler enforces.
type RouteSet struct {
	Profiles  []GatewayProfile
	Version   uint64
	AppliedAt time.Time
}

// RouteHash is a stable SHA-256 fingerprint of an applied RouteSet.
// Included in AgentACK messages for server-side verification.
type RouteHash [32]byte

// AgentACK is sent agent → server after every successful Apply.
type AgentACK struct {
	NodeID    string
	Version   uint64
	RouteHash RouteHash
	AppliedAt time.Time
	Transport TransportKind
}

// DriftEvent is sent agent → server when the agent self-corrects
// a routing table change it did not initiate.
type DriftEvent struct {
	NodeID       string
	DetectedAt   time.Time
	CorrectedAt  time.Time
	MissingRules []string
	ExtraRules   []string
}

// DriftNotifier is implemented by PolicyClient (and fakes in tests).
type DriftNotifier interface {
	SendACK(AgentACK)
	NotifyDrift(DriftEvent)
}
