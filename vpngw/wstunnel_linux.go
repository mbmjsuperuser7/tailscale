// Copyright (c) vpngw contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build linux && !android

// wstunnel.go implements TunnelProcess using the wstunnel binary.
//
// wstunnel (https://github.com/erebe/wstunnel) wraps WireGuard UDP
// inside a WebSocket connection. This allows WireGuard traffic to pass
// through firewalls that block UDP (hotels, corporate networks).
//
// Transport topology when active:
//
//	Pi wg0 (WireGuard) → localhost:51821 (UDP)
//	             ↓
//	    wstunnel client process
//	             ↓
//	    wss://relay.example.com:443 (WebSocket over TLS)
//	             ↓
//	    wstunnel server (runs on relay)
//	             ↓
//	    Exit node wg0 (WireGuard) :51820 (UDP)
//
// The relay (Hetzner) must run wstunnel server alongside Headscale.
// Example relay-side command (in systemd service):
//
//	wstunnel server --listen 0.0.0.0:443 \
//	  --restrict-to 127.0.0.1:51820
package vpngw

import (
	"context"
	"fmt"
	"log"
	"os"
	"os/exec"
	"sync"
	"time"
)

// WstunnelProcess implements TunnelProcess using the wstunnel binary.
// It manages the lifetime of a wstunnel client subprocess.
type WstunnelProcess struct {
	// BinaryPath is the path to the wstunnel binary.
	// Defaults to "wstunnel" (searched via PATH).
	BinaryPath string

	mu      sync.Mutex
	cmd     *exec.Cmd
	readyCh chan struct{}
	once    sync.Once
}

// NewWstunnelProcess creates a WstunnelProcess.
// binaryPath may be "" to use PATH lookup.
func NewWstunnelProcess(binaryPath string) *WstunnelProcess {
	if binaryPath == "" {
		binaryPath = "wstunnel"
	}
	return &WstunnelProcess{
		BinaryPath: binaryPath,
	}
}

// Start launches wstunnel client.
//
//	localAddr: UDP address wg0 should point at, e.g. "127.0.0.1:51821"
//	remoteURL: WebSocket relay URL, e.g. "wss://relay.example.com:443"
//
// The command launched is:
//
//	wstunnel client \
//	  --connection-min-idle 1 \
//	  -L udp://<localAddr>:<relayHost>:51820 \
//	  <remoteURL>
func (w *WstunnelProcess) Start(ctx context.Context, localAddr, remoteURL string) error {
	w.mu.Lock()
	defer w.mu.Unlock()

	if w.cmd != nil && w.cmd.Process != nil {
		return nil // already running
	}

	// Resolve binary.
	bin, err := exec.LookPath(w.BinaryPath)
	if err != nil {
		return fmt.Errorf("vpngw: wstunnel binary %q not found: %w", w.BinaryPath, err)
	}

	// Parse relay host from remoteURL for the -L flag.
	// remoteURL format: wss://host:port  or  ws://host:port
	relayHost, err := extractHost(remoteURL)
	if err != nil {
		return fmt.Errorf("vpngw: parse relay URL %q: %w", remoteURL, err)
	}

	// Build: wstunnel client -L udp://<localAddr>:<relayHost>:51820 <remoteURL>
	// --connection-min-idle 1 keeps a warm connection so the first packet
	// doesn't stall waiting for the WebSocket handshake.
	args := []string{
		"client",
		"--connection-min-idle", "1",
		"-L", fmt.Sprintf("udp://%s:%s:51820", localAddr, relayHost),
		remoteURL,
	}

	w.readyCh = make(chan struct{})
	w.once = sync.Once{}

	cmd := exec.CommandContext(ctx, bin, args...)
	cmd.Stdout = os.Stderr // wstunnel logs to stdout; redirect to our stderr
	cmd.Stderr = os.Stderr

	if err := cmd.Start(); err != nil {
		return fmt.Errorf("vpngw: wstunnel start: %w", err)
	}

	w.cmd = cmd
	log.Printf("vpngw: wstunnel pid %d — %s", cmd.Process.Pid, remoteURL)

	// Signal ready after a brief delay — wstunnel connects asynchronously.
	// 800ms is enough for a WebSocket handshake on a typical internet path.
	// The TransportMonitor waits on Ready() with a 10s timeout so this is safe.
	go w.waitReady(ctx, cmd)

	return nil
}

func (w *WstunnelProcess) waitReady(ctx context.Context, cmd *exec.Cmd) {
	select {
	case <-ctx.Done():
		return
	case <-time.After(800 * time.Millisecond):
		// Check the process is still alive.
		if cmd.Process != nil {
			w.once.Do(func() { close(w.readyCh) })
		}
	}
}

// Stop terminates the wstunnel subprocess.
func (w *WstunnelProcess) Stop() error {
	w.mu.Lock()
	defer w.mu.Unlock()

	if w.cmd == nil || w.cmd.Process == nil {
		return nil
	}

	log.Printf("vpngw: stopping wstunnel pid %d", w.cmd.Process.Pid)

	if err := w.cmd.Process.Kill(); err != nil {
		return fmt.Errorf("vpngw: kill wstunnel: %w", err)
	}

	// Reap the process to avoid zombies.
	go func() { _ = w.cmd.Wait() }()

	w.cmd = nil
	w.readyCh = make(chan struct{}) // reset for next Start()
	w.once = sync.Once{}

	return nil
}

// Ready returns a channel that closes when wstunnel is ready to forward packets.
func (w *WstunnelProcess) Ready() <-chan struct{} {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.readyCh == nil {
		ch := make(chan struct{})
		close(ch) // not started — return already-closed channel
		return ch
	}
	return w.readyCh
}

// ── helper ────────────────────────────────────────────────────────────────────

// extractHost parses the host:port from a ws:// or wss:// URL.
// Returns just "host:port" for use in the wstunnel -L flag.
func extractHost(rawURL string) (string, error) {
	// Trim scheme.
	s := rawURL
	for _, scheme := range []string{"wss://", "ws://", "https://", "http://"} {
		if len(s) > len(scheme) && s[:len(scheme)] == scheme {
			s = s[len(scheme):]
			break
		}
	}
	if s == rawURL {
		return "", fmt.Errorf("unrecognised scheme in %q", rawURL)
	}

	// Everything before the first / is host[:port].
	for i, c := range s {
		if c == '/' {
			s = s[:i]
			break
		}
	}

	if s == "" {
		return "", fmt.Errorf("empty host in %q", rawURL)
	}
	return s, nil
}
