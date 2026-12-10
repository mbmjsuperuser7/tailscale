// Copyright (c) PRVIS. Tests for the Horizon Data-relay relay rule in derper, 2026-12-10.
// SPDX-License-Identifier: BSD-3-Clause

package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"tailscale.com/types/key"
)

func hexKey(k key.NodePublic) string {
	b, _ := k.MarshalText() // "nodekey:<hex>"
	return strings.TrimPrefix(string(b), "nodekey:")
}

func signed(s horizonSnapshot) horizonSnapshot {
	s.Schema = horizonSnapshotSchema
	sum := sha256.Sum256(canonicalSnapshot(&s))
	s.ETag = hex.EncodeToString(sum[:])
	return s
}

type fixture struct {
	platform, a1, a2, b1, stranger key.NodePublic
	snap                           horizonSnapshot
}

func newFixture() fixture {
	f := fixture{platform: key.NewNode().Public(), a1: key.NewNode().Public(), a2: key.NewNode().Public(),
		b1: key.NewNode().Public(), stranger: key.NewNode().Public()}
	f.snap = signed(horizonSnapshot{Revision: 7,
		Nodes: []hzNode{{hexKey(f.platform), "platform"}, {hexKey(f.a1), "tenant"}, {hexKey(f.a2), "tenant"}, {hexKey(f.b1), "tenant"}},
		Links: [][2]string{{hexKey(f.a1), hexKey(f.a2)}}})
	return f
}

func TestAllowRule(t *testing.T) {
	f := newFixture()
	p, err := buildHorizonPolicy(&f.snap)
	if err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		name     string
		role     string
		src, dst key.NodePublic
		disco    bool
		want     bool
	}{
		// HDR relay: subscribers' device-to-device data only; never Horizon traffic.
		{"hdr: linked pair, HDR workspace", roleHDR, f.a1, f.a2, false, true},
		{"hdr: linked pair, reverse direction", roleHDR, f.a2, f.a1, false, true},
		{"hdr: no link (no HDR or other workspace)", roleHDR, f.a1, f.b1, false, false},
		{"hdr: device to Horizon is not HDR traffic", roleHDR, f.b1, f.platform, false, false},
		{"hdr: Horizon to device is not HDR traffic", roleHDR, f.platform, f.b1, false, false},
		{"hdr: unknown destination", roleHDR, f.a1, f.stranger, false, false},
		{"hdr: disco between unlinked devices passes", roleHDR, f.a1, f.b1, true, true},
		{"hdr: disco from a device not in the snapshot passes", roleHDR, f.stranger, f.b1, true, true},
		// Control relay: only traffic to or from Horizon's endpoint.
		{"control: device to Horizon", roleControl, f.b1, f.platform, false, true},
		{"control: Horizon to device", roleControl, f.platform, f.b1, false, true},
		{"control: device not in the snapshot to Horizon (admission decides)", roleControl, f.stranger, f.platform, false, true},
		{"control: disco to Horizon", roleControl, f.a1, f.platform, true, true},
		{"control: linked devices refused", roleControl, f.a1, f.a2, false, false},
		{"control: disco between devices refused", roleControl, f.a1, f.a2, true, false},
		{"unknown role relays nothing", "", f.b1, f.platform, false, false},
	}
	for _, c := range cases {
		if got := p.allow(c.role, c.src, c.dst, c.disco); got != c.want {
			t.Errorf("%s: allow=%v, want %v", c.name, got, c.want)
		}
	}
}

func TestBuildRejectsBadInput(t *testing.T) {
	f := newFixture()
	bad := f.snap
	bad.Schema = "other"
	if _, err := buildHorizonPolicy(&bad); err == nil {
		t.Error("wrong schema accepted")
	}
	bad = f.snap
	bad.Nodes = append([]hzNode{}, f.snap.Nodes...)
	bad.Nodes[1].Key = strings.ToUpper(bad.Nodes[1].Key)
	if _, err := buildHorizonPolicy(&bad); err == nil {
		t.Error("upper-case key accepted")
	}
	bad = f.snap
	bad.Nodes = append([]hzNode{}, f.snap.Nodes...)
	bad.Nodes[1].Kind = "admin"
	if _, err := buildHorizonPolicy(&bad); err == nil {
		t.Error("unknown kind accepted")
	}
}

func TestNoSnapshotRelaysNothing(t *testing.T) {
	f := newFixture()
	for _, role := range []string{roleHDR, roleControl} {
		r := &horizonRelayRule{role: role}
		if r.Allow(f.a1, f.platform, false) || r.Allow(f.a1, f.a2, false) {
			t.Errorf("%s: relayed with no snapshot ever loaded", role)
		}
	}
}

// authority is a TLS test server speaking the snapshot contract.
func authority(t *testing.T, current *atomic.Pointer[horizonSnapshot], status *atomic.Int32, seenEtag *atomic.Value) *httptest.Server {
	return httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		if req.Method != "POST" || req.Header.Get("Authorization") != "Bearer relay-secret" {
			http.Error(w, "forbidden", 403)
			return
		}
		if code := status.Load(); code != 0 {
			http.Error(w, "down", int(code))
			return
		}
		var in struct {
			ETag string `json:"etag"`
		}
		json.NewDecoder(req.Body).Decode(&in)
		seenEtag.Store(in.ETag)
		s := current.Load()
		if in.ETag == s.ETag {
			json.NewEncoder(w).Encode(map[string]any{"schema": horizonSnapshotSchema, "etag": s.ETag, "unchanged": true})
			return
		}
		json.NewEncoder(w).Encode(s)
	}))
}

func TestRefreshCacheAndOutage(t *testing.T) {
	f := newFixture()
	dir := t.TempDir()
	tokenFile := filepath.Join(dir, "token")
	os.WriteFile(tokenFile, []byte("relay-secret\n"), 0o600)
	var current atomic.Pointer[horizonSnapshot]
	var status atomic.Int32
	var seen atomic.Value
	snap := f.snap
	current.Store(&snap)
	srv := authority(t, &current, &status, &seen)
	defer srv.Close()

	r := &horizonRelayRule{role: roleHDR, url: srv.URL, tokenFile: tokenFile, cacheFile: filepath.Join(dir, "policy.json"), client: srv.Client()}
	ctx := context.Background()
	if err := r.refresh(ctx); err != nil {
		t.Fatalf("first refresh: %v", err)
	}
	if !r.Allow(f.a1, f.a2, false) || r.Allow(f.a1, f.b1, false) {
		t.Fatal("rule not applied after the first refresh")
	}
	if fi, err := os.Stat(r.cacheFile); err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("cache not written privately: %v %v", fi, err)
	}

	// Unchanged: the relay sends its etag and keeps its policy.
	if err := r.refresh(ctx); err != nil {
		t.Fatalf("unchanged refresh: %v", err)
	}
	if seen.Load().(string) != f.snap.ETag {
		t.Error("relay did not send its current etag")
	}

	// A new revision: the link is withdrawn.
	next := signed(horizonSnapshot{Revision: 8, Nodes: f.snap.Nodes, Links: nil})
	current.Store(&next)
	if err := r.refresh(ctx); err != nil {
		t.Fatalf("new revision: %v", err)
	}
	if r.Allow(f.a1, f.a2, false) {
		t.Error("withdrawn link still relayed")
	}

	// Authority down: the last snapshot stays in force.
	status.Store(503)
	if err := r.refresh(ctx); err == nil {
		t.Error("outage not reported")
	}
	if p := r.cur.Load(); p == nil || p.revision != 8 || !p.allow(roleControl, f.b1, f.platform, false) {
		t.Error("an authority outage dropped the last snapshot")
	}

	// Tampered body (etag does not match the content): refused, last snapshot kept.
	status.Store(0)
	tampered := next
	tampered.Revision = 9
	tampered.Links = [][2]string{{hexKey(f.a1), hexKey(f.b1)}}
	tampered.ETag = strings.Repeat("0", 64) // differs from the relay's etag, so the full body is sent; it does not match the content
	current.Store(&tampered)
	if err := r.refresh(ctx); err == nil {
		t.Error("snapshot with a wrong etag accepted")
	}
	if r.Allow(f.a1, f.b1, false) {
		t.Error("tampered link applied")
	}

	// Restart: the cache is loaded before the authority answers.
	r2 := &horizonRelayRule{role: roleControl, cacheFile: r.cacheFile}
	r2.loadCache()
	if p := r2.cur.Load(); p == nil || p.revision != 8 || !r2.Allow(f.b1, f.platform, false) || r2.Allow(f.a1, f.a2, false) {
		t.Error("cache did not restore the last good snapshot (revision 8)")
	}
}

func TestCanonicalMatchesAuthority(t *testing.T) {
	// The authority computes the etag over Python's json.dumps(..., separators=(',',':')).
	// The revision is not part of it: an unchanged rule under a new revision keeps its etag.
	r1 := horizonSnapshot{Revision: 1, Nodes: []hzNode{{"ab", "tenant"}}}
	r2 := horizonSnapshot{Revision: 2, Nodes: []hzNode{{"ab", "tenant"}}}
	if string(canonicalSnapshot(&r1)) != string(canonicalSnapshot(&r2)) {
		t.Error("revision changed the canonical form")
	}
	s := horizonSnapshot{Revision: 3, Nodes: []hzNode{{"ab", "tenant"}}, Links: [][2]string{{"ab", "cd"}}}
	want := `{"nodes":[{"key":"ab","kind":"tenant"}],"links":[["ab","cd"]]}`
	if got := string(canonicalSnapshot(&s)); got != want {
		t.Errorf("canonical form\n got %s\nwant %s", got, want)
	}
	empty := horizonSnapshot{Revision: 1}
	if got := string(canonicalSnapshot(&empty)); got != `{"nodes":[],"links":[]}` {
		t.Errorf("empty canonical form %s", got)
	}
}
