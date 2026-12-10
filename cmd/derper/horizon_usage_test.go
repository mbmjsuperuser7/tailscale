// Copyright (c) PRVIS. Tests for HDR usage accounting in derper, 2026-12-10.
// SPDX-License-Identifier: BSD-3-Clause

package main

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"tailscale.com/types/key"
)

type fakeAuthority struct {
	mu     sync.Mutex
	status atomic.Int32
	lose   atomic.Bool // record the batch but lose the answer
	seen   map[string]map[string]int64
	posts  int
	srv    *httptest.Server
}

func newFakeAuthority(t *testing.T) *fakeAuthority {
	f := &fakeAuthority{seen: map[string]map[string]int64{}}
	f.srv = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer relay-secret" {
			http.Error(w, "forbidden", 403)
			return
		}
		var b struct {
			Schema string           `json:"schema"`
			ID     string           `json:"id"`
			Seq    int64            `json:"seq"`
			Usage  map[string]int64 `json:"usage"`
		}
		json.NewDecoder(r.Body).Decode(&b)
		f.mu.Lock()
		defer f.mu.Unlock()
		f.posts++
		if code := f.status.Load(); code != 0 {
			http.Error(w, "down", int(code))
			return
		}
		if b.Schema != horizonUsageSchema {
			http.Error(w, "schema", 400)
			return
		}
		if len(b.ID) != 32 {
			http.Error(w, "id", 400)
			return
		}
		_, dup := f.seen[b.ID]
		if !dup {
			f.seen[b.ID] = b.Usage
		}
		if f.lose.Load() {
			hj, _ := w.(http.Hijacker)
			c, _, _ := hj.Hijack()
			c.Close()
			return
		}
		json.NewEncoder(w).Encode(map[string]any{"recorded": !dup, "duplicate": dup, "id": b.ID, "seq": b.Seq})
	}))
	t.Cleanup(f.srv.Close)
	return f
}

func (f *fakeAuthority) total(k string) (n int64) {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, u := range f.seen {
		n += u[k]
	}
	return n
}

func newUsage(t *testing.T, f *fakeAuthority, state string) *horizonUsage {
	dir := t.TempDir()
	tok := filepath.Join(dir, "token")
	os.WriteFile(tok, []byte("relay-secret\n"), 0o600)
	h := &horizonUsage{url: f.srv.URL, tokenFile: tok, stateFile: state, client: f.srv.Client(), now: time.Now}
	if err := h.load(); err != nil {
		t.Fatal(err)
	}
	return h
}

func TestUsageCountsAndReports(t *testing.T) {
	f := newFakeAuthority(t)
	state := filepath.Join(t.TempDir(), "usage.json")
	h := newUsage(t, f, state)
	a, b := key.NewNode().Public(), key.NewNode().Public()
	for range 100 {
		h.counters.Add(a, b, 1000)
	}
	h.counters.Add(b, a, 7)
	ctx := context.Background()
	if err := h.tick(ctx); err != nil {
		t.Fatal(err)
	}
	if f.total(hexKey(a)) != 100000 || f.total(hexKey(b)) != 7 {
		t.Fatalf("reported %d and %d, want 100000 and 7", f.total(hexKey(a)), f.total(hexKey(b)))
	}
	if h.st.InFlight != nil || len(h.st.Pending.Usage) != 0 {
		t.Error("confirmed batch not cleared")
	}
	if fi, err := os.Stat(state); err != nil || fi.Mode().Perm() != 0o600 {
		t.Errorf("state not kept privately: %v %v", fi, err)
	}
	if err := h.tick(ctx); err != nil || f.posts != 1 {
		t.Errorf("nothing new counted, yet %d posts (%v)", f.posts, err)
	}
}

func TestUsageSurvivesOutageAndRestartWithoutDoubleCounting(t *testing.T) {
	f := newFakeAuthority(t)
	state := filepath.Join(t.TempDir(), "usage.json")
	h := newUsage(t, f, state)
	a, b := key.NewNode().Public(), key.NewNode().Public()
	ctx := context.Background()

	// Authority down: counts are kept, nothing is lost.
	f.status.Store(503)
	h.counters.Add(a, b, 500)
	if err := h.tick(ctx); err == nil {
		t.Fatal("outage not reported")
	}
	h.counters.Add(a, b, 300) // collected into the next batch while batch 1 waits

	// The relay restarts: the unconfirmed batch and the collected counts come back from disk.
	if err := h.collect(); err != nil {
		t.Fatal(err)
	}
	h2 := newUsage(t, f, state)
	if h2.st.InFlight == nil || h2.st.InFlight.Usage[hexKey(a)] != 500 || h2.st.Pending.Usage[hexKey(a)] != 300 {
		t.Fatalf("state after restart: %+v", h2.st)
	}

	// The authority records batch 1 but the answer is lost: the resend must not count it twice.
	f.status.Store(0)
	f.lose.Store(true)
	if err := h2.tick(ctx); err == nil {
		t.Fatal("lost answer not reported")
	}
	f.lose.Store(false)
	if err := h2.tick(ctx); err != nil {
		t.Fatal(err)
	}
	if got := f.total(hexKey(a)); got != 800 {
		t.Errorf("authority recorded %d bytes, want exactly 800", got)
	}
	if h2.st.InFlight != nil || len(h2.st.Pending.Usage) != 0 {
		t.Errorf("batches left after confirmation: %+v", h2.st)
	}
}

func TestUsageRejectsWrongConfirmation(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`{"recorded":true,"id":"00000000000000000000000000000000","seq":1}`))
	}))
	defer srv.Close()
	f := &fakeAuthority{srv: srv}
	h := newUsage(t, f, filepath.Join(t.TempDir(), "usage.json"))
	h.counters.Add(key.NewNode().Public(), key.NewNode().Public(), 10)
	if err := h.tick(context.Background()); err == nil || h.st.InFlight == nil {
		t.Error("a confirmation for another batch cleared this one")
	}
}
