// Copyright (c) PRVIS. Horizon Data-relay (HDR) usage accounting for derper, 2026-12-10.
// SPDX-License-Identifier: BSD-3-Clause

package main

// The HDR relay counts the bytes it relays for each device, in memory, and reports them to the HDR authority every
// few seconds (decision Vikas 2026-12-10: the relay helps with accounting; no hop and no decision on the packet path).
// The relay never decides from these counts: when a workspace reaches its allowance the authority removes its links
// from the relay rule, and the rule turns the tap off.
//
// Nothing counted is lost: counts move into a pending batch on disk; a batch is sent with a random batch id (and a
// sequence number for the record) and stays on disk, unchanged, until the authority confirms it; the authority records
// a batch id once, so a resend can never be counted twice, even if the relay lost its state and starts over. While a batch is
// unconfirmed new counts keep collecting in the next one. Only role hdr counts; control traffic is never charged.

import (
	"bytes"
	"context"
	"crypto/rand"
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
	"sync"
	"sync/atomic"
	"time"

	"tailscale.com/derp/derpserver"
	"tailscale.com/types/key"
)

var (
	horizonUsageURL   = flag.String("horizon-usage-url", "", "Horizon: HDR authority accounting URL (https .../v1/accounting); role hdr only")
	horizonUsageState = flag.String("horizon-usage-state", "", "Horizon: file keeping unconfirmed usage batches across restarts")
	horizonUsageEvery = flag.Duration("horizon-usage-interval", 10*time.Second, "Horizon: how often usage is reported")
)

const horizonUsageSchema = "horizon.hdr.usage.v1"

// usageCounters holds the bytes relayed per sending device since the last report.
type usageCounters struct {
	m sync.Map // key.NodePublic -> *atomic.Int64
}

// Add is the derpserver.PacketAccounter: one map lookup and one atomic add per packet.
func (u *usageCounters) Add(src, _ key.NodePublic, n int) {
	if v, ok := u.m.Load(src); ok {
		v.(*atomic.Int64).Add(int64(n))
		return
	}
	c := new(atomic.Int64)
	v, _ := u.m.LoadOrStore(src, c)
	v.(*atomic.Int64).Add(int64(n))
}

// drain moves every non-zero count into out (hex node key -> bytes) and resets it.
func (u *usageCounters) drain(out map[string]int64) {
	u.m.Range(func(k, v any) bool {
		if n := v.(*atomic.Int64).Swap(0); n > 0 {
			out[usageKeyHex(k.(key.NodePublic))] += n
		}
		return true
	})
}

func usageKeyHex(k key.NodePublic) string {
	b, _ := k.MarshalText()
	return strings.TrimPrefix(string(b), "nodekey:")
}

type usageBatch struct {
	ID    string           `json:"id,omitempty"` // random, set when the batch is closed; the authority records it once
	Seq   int64            `json:"seq"`
	Since int64            `json:"since"`
	Until int64            `json:"until"`
	Usage map[string]int64 `json:"usage"`
}

type usageState struct {
	LastSeq  int64       `json:"last_seq"`
	InFlight *usageBatch `json:"in_flight,omitempty"` // sent or to be sent; unchanged until confirmed
	Pending  usageBatch  `json:"pending"`             // collecting
}

type horizonUsage struct {
	url, tokenFile, stateFile string
	client                    *http.Client
	counters                  usageCounters
	now                       func() time.Time

	mu         sync.Mutex
	st         usageState
	lastErrLog time.Time
}

func (h *horizonUsage) load() error {
	h.st = usageState{Pending: usageBatch{Usage: map[string]int64{}}}
	if h.stateFile == "" {
		return nil
	}
	raw, err := os.ReadFile(h.stateFile)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	var st usageState
	if err := json.Unmarshal(raw, &st); err != nil {
		return fmt.Errorf("usage state unreadable: %w", err)
	}
	if st.Pending.Usage == nil {
		st.Pending.Usage = map[string]int64{}
	}
	h.st = st
	return nil
}

func (h *horizonUsage) save() error {
	if h.stateFile == "" {
		return nil
	}
	raw, err := json.Marshal(h.st)
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(h.stateFile), ".usage-*.json")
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
	return os.Rename(tmp.Name(), h.stateFile)
}

// collect moves the in-memory counts into the pending batch and, if nothing is waiting for confirmation, turns the
// pending batch into the next numbered batch. The result is on disk before anything is sent.
func (h *horizonUsage) collect() error {
	h.mu.Lock()
	defer h.mu.Unlock()
	now := h.now().Unix()
	if h.st.Pending.Since == 0 {
		h.st.Pending.Since = now
	}
	h.counters.drain(h.st.Pending.Usage)
	if h.st.InFlight == nil && len(h.st.Pending.Usage) > 0 {
		var id [16]byte
		if _, err := rand.Read(id[:]); err != nil {
			return fmt.Errorf("batch id: %w", err)
		}
		h.st.LastSeq++
		b := h.st.Pending
		b.ID, b.Seq, b.Until = hex.EncodeToString(id[:]), h.st.LastSeq, now
		h.st.InFlight = &b
		h.st.Pending = usageBatch{Since: now, Usage: map[string]int64{}}
	}
	return h.save()
}

// send reports the batch waiting for confirmation, if any. A confirmed or already-recorded batch is cleared.
func (h *horizonUsage) send(ctx context.Context) error {
	h.mu.Lock()
	b := h.st.InFlight
	h.mu.Unlock()
	if b == nil {
		return nil
	}
	token, err := os.ReadFile(h.tokenFile)
	if err != nil {
		return fmt.Errorf("credential: %w", err)
	}
	body, _ := json.Marshal(struct {
		Schema string `json:"schema"`
		*usageBatch
	}{horizonUsageSchema, b})
	req, err := http.NewRequestWithContext(ctx, "POST", h.url, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+strings.TrimSpace(string(token)))
	req.Header.Set("Content-Type", "application/json")
	resp, err := h.client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	reply, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("usage batch %d: authority answered %d: %s", b.Seq, resp.StatusCode, strings.TrimSpace(string(reply)))
	}
	var ok struct {
		Recorded  bool   `json:"recorded"`
		Duplicate bool   `json:"duplicate"`
		ID        string `json:"id"`
	}
	if err := json.Unmarshal(reply, &ok); err != nil || ok.ID != b.ID || !(ok.Recorded || ok.Duplicate) {
		return fmt.Errorf("usage batch %d: unexpected confirmation %q", b.Seq, strings.TrimSpace(string(reply)))
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.st.InFlight != nil && h.st.InFlight.ID == b.ID {
		h.st.InFlight = nil
	}
	return h.save()
}

func (h *horizonUsage) tick(ctx context.Context) error {
	if err := h.collect(); err != nil {
		return fmt.Errorf("saving usage: %w", err)
	}
	if err := h.send(ctx); err != nil {
		return err
	}
	// A batch confirmed now lets the counts collected meanwhile go out without waiting another interval.
	if err := h.collect(); err != nil {
		return fmt.Errorf("saving usage: %w", err)
	}
	return h.send(ctx)
}

func (h *horizonUsage) run(ctx context.Context, every time.Duration) {
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			if err := h.collect(); err != nil { // keep what was counted since the last report
				log.Printf("horizon: usage not saved at shutdown: %v", err)
			}
			return
		case <-t.C:
		}
		rctx, cancel := context.WithTimeout(ctx, 15*time.Second)
		err := h.tick(rctx)
		cancel()
		if err != nil && time.Since(h.lastErrLog) > time.Minute {
			h.lastErrLog = time.Now()
			log.Printf("horizon: usage report failed, kept for the next attempt: %v", err)
		}
	}
}

// setupHorizonUsage installs the counter on s for role hdr when -horizon-usage-url is set.
func setupHorizonUsage(ctx context.Context, s *derpserver.Server) {
	if *horizonUsageURL == "" {
		return
	}
	if *horizonRelayRole != roleHDR {
		log.Fatalf("horizon: -horizon-usage-url is for role hdr only (control traffic is never charged)")
	}
	u, err := url.Parse(*horizonUsageURL)
	if err != nil || u.Scheme != "https" || u.Host == "" {
		log.Fatalf("horizon: -horizon-usage-url must be an https URL")
	}
	if *horizonTokenFile == "" || *horizonUsageState == "" {
		log.Fatalf("horizon: -horizon-usage-url needs -horizon-token-file and -horizon-usage-state")
	}
	if *horizonUsageEvery < time.Second {
		log.Fatalf("horizon: -horizon-usage-interval must be at least 1s")
	}
	h := &horizonUsage{url: u.String(), tokenFile: *horizonTokenFile, stateFile: *horizonUsageState,
		client: &http.Client{Timeout: 15 * time.Second}, now: time.Now}
	if err := h.load(); err != nil {
		log.Fatalf("horizon: %v", err)
	}
	s.SetPacketAccounter(h.counters.Add)
	log.Printf("horizon: usage accounting on, reported every %v (last batch %d)", *horizonUsageEvery, h.st.LastSeq)
	go h.run(ctx, *horizonUsageEvery)
}
