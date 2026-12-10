// Copyright (c) PRVIS. Horizon Data-relay (HDR) relay rule for derper, 2026-12-10.
// SPDX-License-Identifier: BSD-3-Clause

package main

// Horizon's relay rule, applied per packet from memory. One build, two roles (-horizon-relay-role):
//
//   - "hdr" (Horizon Data-relay, an on-demand layer for subscribers): device-to-device data only
//     between two devices in the snapshot the HDR authority publishes, with a link between them;
//     links exist only between devices of one workspace that has HDR. Traffic to or from Horizon's
//     own endpoint is not carried (it has its own relay). Disco messages pass for everyone.
//   - "control" (Horizon control relay, the always-on TLS tunnel of HCC and Oziroh to Horizon): only
//     traffic to or from Horizon's own endpoint ("platform" in the snapshot), disco included.
//     Device-to-device traffic is refused.
//
// Decided 2026-12-10 (spec Part A increment (6)): HDR is never in the path of control traffic.
//
// The snapshot is fetched from the authority every few seconds and kept in memory and on disk.
// If the authority cannot be reached the last snapshot stays in force (devices keep working);
// a device the relay has never seen in a snapshot is refused, and with no snapshot nothing is relayed.

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"time"

	"go4.org/mem"
	"tailscale.com/derp/derpserver"
	"tailscale.com/types/key"
)

var (
	horizonPolicyURL   = flag.String("horizon-policy-url", "", "Horizon: HDR authority snapshot URL (https). Empty: no Horizon relay rule (upstream behaviour)")
	horizonTokenFile   = flag.String("horizon-token-file", "", "Horizon: file holding this relay's authority credential")
	horizonPolicyCache = flag.String("horizon-policy-cache", "", "Horizon: file keeping the last snapshot, loaded at start")
	horizonPolicyEvery = flag.Duration("horizon-policy-interval", 5*time.Second, "Horizon: how often the snapshot is refreshed")
	horizonRelayRole   = flag.String("horizon-relay-role", "", "Horizon: \"hdr\" (data relay for HDR subscribers) or \"control\" (Horizon control relay); required with -horizon-policy-url")
)

const horizonSnapshotSchema = "horizon.hdr.snapshot.v1"

// horizonSnapshot is the authority's answer (and the on-disk cache).
type horizonSnapshot struct {
	Schema    string      `json:"schema"`
	ETag      string      `json:"etag"`
	Unchanged bool        `json:"unchanged,omitempty"`
	Revision  int64       `json:"revision"`
	Nodes     []hzNode    `json:"nodes"`
	Links     [][2]string `json:"links"`
}

type hzNode struct {
	Key  string `json:"key"`
	Kind string `json:"kind"` // "tenant" or "platform"
}

type pairKey struct{ a, b key.NodePublic }

// horizonPolicy is the immutable in-memory form of one snapshot.
type horizonPolicy struct {
	etag     string
	revision int64
	known    map[key.NodePublic]bool // value: platform
	links    map[pairKey]struct{}    // both orders stored
}

const (
	roleHDR     = "hdr"
	roleControl = "control"
)

func (p *horizonPolicy) allow(role string, src, dst key.NodePublic, disco bool) bool {
	srcPlatform, srcKnown := p.known[src]
	dstPlatform, dstKnown := p.known[dst]
	switch role {
	case roleControl:
		// Only Horizon's own endpoint and the devices talking to it. Who may connect at all is
		// decided at admission (Headscale /verify, fail-closed); which devices may reach Horizon is
		// decided by Horizon's access rules.
		return (srcKnown && srcPlatform) || (dstKnown && dstPlatform)
	case roleHDR:
		if disco {
			return true // path finding, no data: every device may use it to open direct tunnels
		}
		if !srcKnown || !dstKnown || srcPlatform || dstPlatform {
			return false
		}
		_, ok := p.links[pairKey{src, dst}]
		return ok
	}
	return false
}

func parseNodeKey(s string) (key.NodePublic, error) {
	if len(s) != 64 || strings.ToLower(s) != s {
		return key.NodePublic{}, fmt.Errorf("node key must be 64 lowercase hex characters")
	}
	return key.ParseNodePublicUntyped(mem.S(s))
}

func buildHorizonPolicy(snap *horizonSnapshot) (*horizonPolicy, error) {
	if snap.Schema != horizonSnapshotSchema {
		return nil, fmt.Errorf("unexpected snapshot schema %q", snap.Schema)
	}
	if len(snap.Nodes) > 100000 || len(snap.Links) > 500000 {
		return nil, errors.New("snapshot exceeds bounds")
	}
	p := &horizonPolicy{etag: snap.ETag, revision: snap.Revision,
		known: make(map[key.NodePublic]bool, len(snap.Nodes)), links: make(map[pairKey]struct{}, 2*len(snap.Links))}
	for _, n := range snap.Nodes {
		k, err := parseNodeKey(n.Key)
		if err != nil {
			return nil, fmt.Errorf("node %q: %w", n.Key, err)
		}
		if n.Kind != "tenant" && n.Kind != "platform" {
			return nil, fmt.Errorf("node %q: unknown kind %q", n.Key, n.Kind)
		}
		p.known[k] = n.Kind == "platform"
	}
	for _, l := range snap.Links {
		a, err := parseNodeKey(l[0])
		if err != nil {
			return nil, fmt.Errorf("link: %w", err)
		}
		b, err := parseNodeKey(l[1])
		if err != nil {
			return nil, fmt.Errorf("link: %w", err)
		}
		if _, ok := p.known[a]; !ok {
			continue // a link to a device that is not current carries nothing
		}
		if _, ok := p.known[b]; !ok {
			continue
		}
		p.links[pairKey{a, b}] = struct{}{}
		p.links[pairKey{b, a}] = struct{}{}
	}
	return p, nil
}

// horizonRelayRule holds the current policy and keeps it fresh.
type horizonRelayRule struct {
	role                      string // roleHDR or roleControl
	url, tokenFile, cacheFile string
	client                    *http.Client
	cur                       atomic.Pointer[horizonPolicy]
	lastErrLog                time.Time
}

// Allow is the derpserver.PacketFilter. With no snapshot ever loaded nothing is known, so nothing is relayed.
func (r *horizonRelayRule) Allow(src, dst key.NodePublic, disco bool) bool {
	p := r.cur.Load()
	return p != nil && p.allow(r.role, src, dst, disco)
}

func (r *horizonRelayRule) loadCache() {
	if r.cacheFile == "" {
		return
	}
	raw, err := os.ReadFile(r.cacheFile)
	if errors.Is(err, os.ErrNotExist) {
		log.Printf("horizon: no cached relay snapshot yet; waiting for the authority")
		return
	}
	if err != nil {
		log.Printf("horizon: cached relay snapshot unreadable: %v", err)
		return
	}
	var snap horizonSnapshot
	if err := json.Unmarshal(raw, &snap); err != nil {
		log.Printf("horizon: cached relay snapshot invalid: %v", err)
		return
	}
	p, err := buildHorizonPolicy(&snap)
	if err != nil {
		log.Printf("horizon: cached relay snapshot rejected: %v", err)
		return
	}
	r.cur.Store(p)
	log.Printf("horizon: relay rule loaded from cache: revision %d, %d devices, %d links", p.revision, len(p.known), len(p.links)/2)
}

func (r *horizonRelayRule) saveCache(raw []byte) error {
	if r.cacheFile == "" {
		return nil
	}
	tmp, err := os.CreateTemp(filepath.Dir(r.cacheFile), ".policy-*.json")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if err := tmp.Chmod(0o600); err != nil {
		tmp.Close()
		return err
	}
	if _, err := tmp.Write(raw); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), r.cacheFile)
}

// refresh fetches the snapshot once. It returns an error but never discards the current policy.
func (r *horizonRelayRule) refresh(ctx context.Context) error {
	token, err := os.ReadFile(r.tokenFile) // read each time: the credential may be rotated
	if err != nil {
		return fmt.Errorf("credential: %w", err)
	}
	etag := ""
	if p := r.cur.Load(); p != nil {
		etag = p.etag
	}
	body, _ := json.Marshal(map[string]string{"etag": etag})
	req, err := http.NewRequestWithContext(ctx, "POST", r.url, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+strings.TrimSpace(string(token)))
	req.Header.Set("Content-Type", "application/json")
	resp, err := r.client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 64<<20))
	if err != nil {
		return err
	}
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("authority answered %d", resp.StatusCode)
	}
	var snap horizonSnapshot
	if err := json.Unmarshal(raw, &snap); err != nil {
		return fmt.Errorf("snapshot: %w", err)
	}
	if snap.Unchanged {
		if snap.ETag != etag {
			return errors.New("authority reported unchanged for a different snapshot")
		}
		return nil
	}
	sum := sha256.Sum256(canonicalSnapshot(&snap))
	if snap.ETag != hex.EncodeToString(sum[:]) {
		return errors.New("snapshot does not match its etag")
	}
	p, err := buildHorizonPolicy(&snap)
	if err != nil {
		return err
	}
	r.cur.Store(p)
	if err := r.saveCache(raw); err != nil {
		log.Printf("horizon: relay snapshot not cached: %v", err)
	}
	log.Printf("horizon: relay rule updated: revision %d, %d devices, %d links", p.revision, len(p.known), len(p.links)/2)
	return nil
}

// canonicalSnapshot is the byte form the etag is computed over (same on both sides): compact JSON of
// {"nodes":[..],"links":[..]} with the authority's ordering. The revision is not part of it: Horizon republishes
// its policy every few seconds with a new revision even when nothing changed (2026-12-10).
func canonicalSnapshot(s *horizonSnapshot) []byte {
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	enc.Encode(struct {
		Nodes []hzNode    `json:"nodes"`
		Links [][2]string `json:"links"`
	}{nonNilNodes(s.Nodes), nonNilLinks(s.Links)})
	return bytes.TrimRight(b.Bytes(), "\n")
}

func nonNilNodes(n []hzNode) []hzNode {
	if n == nil {
		return []hzNode{}
	}
	return n
}

func nonNilLinks(l [][2]string) [][2]string {
	if l == nil {
		return [][2]string{}
	}
	return l
}

func (r *horizonRelayRule) run(ctx context.Context, every time.Duration) {
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		rctx, cancel := context.WithTimeout(ctx, 15*time.Second)
		err := r.refresh(rctx)
		cancel()
		if err != nil && time.Since(r.lastErrLog) > time.Minute {
			r.lastErrLog = time.Now()
			if r.cur.Load() != nil {
				log.Printf("horizon: relay snapshot refresh failed, keeping the last one: %v", err)
			} else {
				log.Printf("horizon: relay snapshot refresh failed and none is known yet (relaying nothing): %v", err)
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

// setupHorizonRelayRule installs the rule on s when -horizon-policy-url is set.
func setupHorizonRelayRule(ctx context.Context, s *derpserver.Server) {
	if *horizonPolicyURL == "" {
		return
	}
	u, err := url.Parse(*horizonPolicyURL)
	if err != nil || u.Scheme != "https" || u.Host == "" {
		log.Fatalf("horizon: -horizon-policy-url must be an https URL")
	}
	if *horizonTokenFile == "" {
		log.Fatalf("horizon: -horizon-token-file is required with -horizon-policy-url")
	}
	if *horizonRelayRole != roleHDR && *horizonRelayRole != roleControl {
		log.Fatalf("horizon: -horizon-relay-role must be %q or %q", roleHDR, roleControl)
	}
	if *horizonPolicyEvery < time.Second {
		log.Fatalf("horizon: -horizon-policy-interval must be at least 1s")
	}
	r := &horizonRelayRule{role: *horizonRelayRole, url: u.String(), tokenFile: *horizonTokenFile, cacheFile: *horizonPolicyCache,
		client: &http.Client{Timeout: 15 * time.Second}}
	r.loadCache()
	s.SetPacketFilter(r.Allow)
	log.Printf("horizon: relay role %s", r.role)
	go r.run(ctx, *horizonPolicyEvery)
}
