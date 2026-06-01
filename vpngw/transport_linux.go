// Copyright (c) vpngw contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build linux && !android

package vpngw

import (
	"context"
	"fmt"
	"log"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"
)

const (
	udpProbeTimeout      = 4 * time.Second
	tcpFallbackLocalAddr = "127.0.0.1:51821" // wstunnel proxy listens here
	udpRecoveryInterval  = 60 * time.Second
	udpRecoveryThreshold = 3 // consecutive successes before switching back
)

// WireGuardEngine is the subset of wgengine.Engine the monitor needs.
type WireGuardEngine interface {
	SetPeerEndpoint(peerPubKey string, ep netip.AddrPort) error
}

// TunnelProcess manages the wstunnel subprocess.
type TunnelProcess interface {
	Start(ctx context.Context, localAddr, remoteURL string) error
	Stop() error
	Ready() <-chan struct{}
}

// TransportMonitor owns transport selection for one WireGuard peer.
// UDP is always primary. TCP/WebSocket is the fallback.
// Switches back to UDP automatically when the path recovers.
type TransportMonitor struct {
	peerPubKey  string
	udpEndpoint netip.AddrPort
	wsRelayURL  string

	engine WireGuardEngine
	tunnel TunnelProcess

	active    atomic.Uint32 // TransportKind
	mu        sync.Mutex
	successN  int // consecutive UDP successes while on TCP

	OnChange func(TransportKind)

	cancel context.CancelFunc
	done   chan struct{}
}

// NewTransportMonitor selects transport immediately, then starts background monitoring.
func NewTransportMonitor(
	peerPubKey string,
	udpEndpoint netip.AddrPort,
	wsRelayURL string,
	engine WireGuardEngine,
	tunnel TunnelProcess,
) (*TransportMonitor, error) {
	m := &TransportMonitor{
		peerPubKey:  peerPubKey,
		udpEndpoint: udpEndpoint,
		wsRelayURL:  wsRelayURL,
		engine:      engine,
		tunnel:      tunnel,
		done:        make(chan struct{}),
	}

	ctx, cancel := context.WithCancel(context.Background())
	m.cancel = cancel

	if err := m.selectTransport(ctx); err != nil {
		cancel()
		return nil, fmt.Errorf("vpngw: transport init: %w", err)
	}

	go m.loop(ctx)
	return m, nil
}

func (m *TransportMonitor) Active() TransportKind { return TransportKind(m.active.Load()) }

func (m *TransportMonitor) Close() {
	m.cancel()
	<-m.done
	if m.Active() == TransportTCP {
		_ = m.tunnel.Stop()
	}
}

// ── selection ─────────────────────────────────────────────────────────────────

func (m *TransportMonitor) selectTransport(ctx context.Context) error {
	if m.probeUDP(ctx) {
		return m.activateUDP()
	}
	log.Printf("vpngw: UDP blocked for %s — activating TCP fallback", m.udpEndpoint)
	return m.activateTCP(ctx)
}

// probeUDP sends a minimal WireGuard initiator message and waits for any
// UDP response within udpProbeTimeout. Silence → blocked.
func (m *TransportMonitor) probeUDP(ctx context.Context) bool {
	dialer := &net.Dialer{Timeout: udpProbeTimeout}
	conn, err := dialer.DialContext(ctx, "udp", m.udpEndpoint.String())
	if err != nil {
		return false
	}
	defer conn.Close()

	conn.SetDeadline(time.Now().Add(udpProbeTimeout))
	// WireGuard initiator message type byte + 3 reserved bytes.
	if _, err := conn.Write([]byte{0x01, 0x00, 0x00, 0x00}); err != nil {
		return false
	}

	buf := make([]byte, 4)
	_, err = conn.Read(buf)
	if err == nil {
		return true
	}
	if netErr, ok := err.(net.Error); ok && netErr.Timeout() {
		return false // timed out → blocked
	}
	return true // any non-timeout error means UDP is reachable
}

func (m *TransportMonitor) activateUDP() error {
	if err := m.engine.SetPeerEndpoint(m.peerPubKey, m.udpEndpoint); err != nil {
		return fmt.Errorf("vpngw: set UDP endpoint: %w", err)
	}
	old := TransportKind(m.active.Swap(uint32(TransportUDP)))
	if old == TransportTCP {
		_ = m.tunnel.Stop()
		log.Printf("vpngw: switched UDP ← TCP (path recovered)")
	} else {
		log.Printf("vpngw: UDP active → %s", m.udpEndpoint)
	}
	m.mu.Lock()
	m.successN = 0
	m.mu.Unlock()
	if m.OnChange != nil {
		m.OnChange(TransportUDP)
	}
	return nil
}

func (m *TransportMonitor) activateTCP(ctx context.Context) error {
	if err := m.tunnel.Start(ctx, tcpFallbackLocalAddr, m.wsRelayURL); err != nil {
		return fmt.Errorf("vpngw: start tunnel: %w", err)
	}
	select {
	case <-m.tunnel.Ready():
	case <-ctx.Done():
		return ctx.Err()
	case <-time.After(10 * time.Second):
		return fmt.Errorf("vpngw: tunnel ready timeout")
	}
	proxy := netip.MustParseAddrPort(tcpFallbackLocalAddr)
	if err := m.engine.SetPeerEndpoint(m.peerPubKey, proxy); err != nil {
		return fmt.Errorf("vpngw: set TCP proxy endpoint: %w", err)
	}
	m.active.Store(uint32(TransportTCP))
	log.Printf("vpngw: TCP fallback active via %s", m.wsRelayURL)
	if m.OnChange != nil {
		m.OnChange(TransportTCP)
	}
	return nil
}

// ── background loop ───────────────────────────────────────────────────────────

func (m *TransportMonitor) loop(ctx context.Context) {
	defer close(m.done)
	ticker := time.NewTicker(udpRecoveryInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			m.probe(ctx)
		}
	}
}

func (m *TransportMonitor) probe(ctx context.Context) {
	if m.Active() == TransportUDP {
		// Confirm UDP is still alive.
		if !m.probeUDP(ctx) {
			log.Printf("vpngw: UDP path lost — falling back to TCP")
			if err := m.activateTCP(ctx); err != nil {
				log.Printf("vpngw: TCP fallback: %v", err)
			}
		}
		return
	}
	// On TCP — try to recover UDP.
	if m.probeUDP(ctx) {
		m.mu.Lock()
		m.successN++
		n := m.successN
		m.mu.Unlock()
		if n >= udpRecoveryThreshold {
			log.Printf("vpngw: UDP recovered (%d successes) — switching back", n)
			if err := m.activateUDP(); err != nil {
				log.Printf("vpngw: UDP re-activate: %v", err)
			}
		}
	} else {
		m.mu.Lock()
		m.successN = 0 // reset — path still flapping
		m.mu.Unlock()
	}
}
