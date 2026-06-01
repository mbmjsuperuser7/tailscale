// Copyright (c) vpngw contributors
// SPDX-License-Identifier: BSD-3-Clause

package vpngw

import (
	"testing"
)

func TestExtractHost(t *testing.T) {
	cases := []struct {
		url     string
		want    string
		wantErr bool
	}{
		{"wss://relay.example.com:443", "relay.example.com:443", false},
		{"wss://relay.example.com:443/path", "relay.example.com:443", false},
		{"ws://relay.example.com:80", "relay.example.com:80", false},
		{"https://relay.example.com:443", "relay.example.com:443", false},
		{"relay.example.com:443", "", true},  // no scheme
		{"wss://", "", true},                 // empty host
	}

	for _, c := range cases {
		got, err := extractHost(c.url)
		if c.wantErr {
			if err == nil {
				t.Errorf("extractHost(%q): want error, got nil", c.url)
			}
			continue
		}
		if err != nil {
			t.Errorf("extractHost(%q): unexpected error: %v", c.url, err)
			continue
		}
		if got != c.want {
			t.Errorf("extractHost(%q): want %q, got %q", c.url, c.want, got)
		}
	}
}

func TestWstunnelProcess_ImplementsInterface(t *testing.T) {
	// Compile-time check: WstunnelProcess implements TunnelProcess.
	var _ TunnelProcess = (*WstunnelProcess)(nil)
}

func TestWstunnelProcess_StopBeforeStart(t *testing.T) {
	w := NewWstunnelProcess("")
	// Stop on a never-started process should not panic or error.
	if err := w.Stop(); err != nil {
		t.Errorf("Stop before Start: unexpected error: %v", err)
	}
}

func TestWstunnelProcess_ReadyBeforeStart(t *testing.T) {
	w := NewWstunnelProcess("")
	ch := w.Ready()
	// Ready() before Start() should return an already-closed channel.
	select {
	case <-ch:
		// expected
	default:
		t.Error("Ready() before Start() should return a closed channel")
	}
}
