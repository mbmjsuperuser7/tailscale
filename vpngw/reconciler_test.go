// Copyright (c) vpngw contributors
// SPDX-License-Identifier: BSD-3-Clause

package vpngw

import (
	"context"
	"fmt"
	"net/netip"
	"sync"
	"testing"
	"time"

	"github.com/tailscale/netlink"
)

// ── fake kernel ───────────────────────────────────────────────────────────────

type fakeKernel struct {
	mu     sync.Mutex
	rules  []netlink.Rule
	routes []netlink.Route
	calls  []string
	ch     chan netlink.RouteUpdate
}

func newFakeKernel() *fakeKernel {
	return &fakeKernel{ch: make(chan netlink.RouteUpdate, 16)}
}

func (f *fakeKernel) RuleAdd(r *netlink.Rule) error {
	f.mu.Lock(); defer f.mu.Unlock()
	f.rules = append(f.rules, *r)
	f.calls = append(f.calls, fmt.Sprintf("RuleAdd:table:%d", r.Table))
	return nil
}

func (f *fakeKernel) RuleDel(r *netlink.Rule) error {
	f.mu.Lock(); defer f.mu.Unlock()
	out := f.rules[:0]
	for _, x := range f.rules {
		if x.Table != r.Table {
			out = append(out, x)
		}
	}
	f.rules = out
	f.calls = append(f.calls, fmt.Sprintf("RuleDel:table:%d", r.Table))
	return nil
}

func (f *fakeKernel) RuleList(family int) ([]netlink.Rule, error) {
	f.mu.Lock(); defer f.mu.Unlock()
	cp := make([]netlink.Rule, len(f.rules))
	copy(cp, f.rules)
	return cp, nil
}

func (f *fakeKernel) RouteAdd(r *netlink.Route) error {
	f.mu.Lock(); defer f.mu.Unlock()
	f.routes = append(f.routes, *r)
	f.calls = append(f.calls, fmt.Sprintf("RouteAdd:table:%d", r.Table))
	return nil
}

func (f *fakeKernel) RouteDel(r *netlink.Route) error {
	f.mu.Lock(); defer f.mu.Unlock()
	out := f.routes[:0]
	for _, x := range f.routes {
		if x.Table != r.Table {
			out = append(out, x)
		}
	}
	f.routes = out
	return nil
}

func (f *fakeKernel) RouteListFiltered(family int, filter *netlink.Route, mask uint64) ([]netlink.Route, error) {
	f.mu.Lock(); defer f.mu.Unlock()
	var out []netlink.Route
	for _, r := range f.routes {
		if filter == nil || r.Table == filter.Table {
			out = append(out, r)
		}
	}
	return out, nil
}

func (f *fakeKernel) LinkByName(name string) (netlink.Link, error) {
	return &netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Index: 5, Name: name}}, nil
}

func (f *fakeKernel) RouteSubscribe(ctx context.Context, ch chan<- netlink.RouteUpdate) error {
	go func() {
		for {
			select {
			case <-ctx.Done():
				return
			case u := <-f.ch:
				ch <- u
			}
		}
	}()
	return nil
}

func (f *fakeKernel) triggerDrift(tableID uint32) {
	f.mu.Lock()
	out := f.rules[:0]
	for _, r := range f.rules {
		if uint32(r.Table) != tableID {
			out = append(out, r)
		}
	}
	f.rules = out
	f.mu.Unlock()
	f.ch <- netlink.RouteUpdate{Route: netlink.Route{Table: int(tableID)}}
}

func (f *fakeKernel) ruleCount() int {
	f.mu.Lock(); defer f.mu.Unlock()
	return len(f.rules)
}

func (f *fakeKernel) callCount() int {
	f.mu.Lock(); defer f.mu.Unlock()
	return len(f.calls)
}

// ── fake notifier ─────────────────────────────────────────────────────────────

type fakeNotifier struct {
	mu     sync.Mutex
	acks   []AgentACK
	drifts []DriftEvent
}

func (n *fakeNotifier) SendACK(a AgentACK) {
	n.mu.Lock(); defer n.mu.Unlock()
	n.acks = append(n.acks, a)
}

func (n *fakeNotifier) NotifyDrift(e DriftEvent) {
	n.mu.Lock(); defer n.mu.Unlock()
	n.drifts = append(n.drifts, e)
}

func (n *fakeNotifier) ackCount() int {
	n.mu.Lock(); defer n.mu.Unlock()
	return len(n.acks)
}

func (n *fakeNotifier) lastACK() AgentACK {
	n.mu.Lock(); defer n.mu.Unlock()
	return n.acks[len(n.acks)-1]
}

func (n *fakeNotifier) driftCount() int {
	n.mu.Lock(); defer n.mu.Unlock()
	return len(n.drifts)
}

// ── nftables stubs (no root needed in tests) ──────────────────────────────────

func applyNFTSNAT(subnet netip.Prefix, iface string) error  { return nil }
func removeNFTSNAT(subnet netip.Prefix, iface string) error { return nil }

// ── helpers ───────────────────────────────────────────────────────────────────

func prof(id, subnet, exit string, level SecurityLevel) GatewayProfile {
	return GatewayProfile{
		ID:            id,
		SourceSubnet:  netip.MustParsePrefix(subnet),
		ExitNodeID:    exit,
		SecurityLevel: level,
	}
}

func rs(version uint64, profiles ...GatewayProfile) *RouteSet {
	return &RouteSet{Profiles: profiles, Version: version}
}

// ── tests ─────────────────────────────────────────────────────────────────────

func TestApply_WritesRulesAndRoutes(t *testing.T) {
	k := newFakeKernel()
	n := &fakeNotifier{}
	r := NewRouteReconciler("node-01", "tailscale0", k, n)
	defer r.Close()

	if err := r.Apply(rs(1,
		prof("p1", "192.168.1.0/24", "exit-de", SecurityFull),
		prof("p2", "192.168.2.0/24", "exit-de", SecurityEncrypted),
	)); err != nil {
		t.Fatal(err)
	}

	if got := k.ruleCount(); got != 2 {
		t.Errorf("rules: want 2, got %d", got)
	}
	if n.ackCount() != 1 {
		t.Errorf("ACK count: want 1, got %d", n.ackCount())
	}
}

func TestApply_OpenProfile_NoRules(t *testing.T) {
	k := newFakeKernel()
	n := &fakeNotifier{}
	r := NewRouteReconciler("node-01", "tailscale0", k, n)
	defer r.Close()

	r.Apply(rs(1, prof("iot", "192.168.10.0/24", "exit-de", SecurityOpen)))

	if k.ruleCount() != 0 {
		t.Errorf("SecurityOpen must write 0 kernel rules, got %d", k.ruleCount())
	}
}

func TestApply_Idempotent_MinimalDiff(t *testing.T) {
	k := newFakeKernel()
	n := &fakeNotifier{}
	r := NewRouteReconciler("node-01", "tailscale0", k, n)
	defer r.Close()

	r.Apply(rs(1,
		prof("p1", "192.168.1.0/24", "exit-de", SecurityFull),
		prof("p2", "192.168.2.0/24", "exit-de", SecurityFull),
	))
	before := k.callCount()

	// p1 unchanged, p2 removed, p3 added.
	r.Apply(rs(2,
		prof("p1", "192.168.1.0/24", "exit-de", SecurityFull),
		prof("p3", "192.168.3.0/24", "exit-de", SecurityFull),
	))
	delta := k.callCount() - before

	// Expect: RuleDel p2, RouteDel p2, RouteAdd p3, RuleAdd p3 = 4 calls.
	// A full rewrite would be 8 calls. We want ≤ 6.
	if delta > 6 {
		t.Errorf("expected minimal diff (≤6 kernel calls), got %d — full rewrite?", delta)
	}
}

func TestApply_ACK_VersionAndHash(t *testing.T) {
	k := newFakeKernel()
	n := &fakeNotifier{}
	r := NewRouteReconciler("node-01", "tailscale0", k, n)
	defer r.Close()

	r.Apply(rs(42, prof("p1", "192.168.1.0/24", "exit-de", SecurityFull)))

	ack := n.lastACK()
	if ack.Version != 42 {
		t.Errorf("ACK version: want 42, got %d", ack.Version)
	}
	if ack.RouteHash == (RouteHash{}) {
		t.Error("ACK RouteHash should not be zero")
	}
}

func TestApply_HashStability_ProfileOrder(t *testing.T) {
	k := newFakeKernel()
	n := &fakeNotifier{}
	r := NewRouteReconciler("node-01", "tailscale0", k, n)
	defer r.Close()

	s1 := rs(5, prof("a", "192.168.1.0/24", "exit-de", SecurityFull), prof("b", "192.168.2.0/24", "exit-de", SecurityFull))
	s2 := rs(5, prof("b", "192.168.2.0/24", "exit-de", SecurityFull), prof("a", "192.168.1.0/24", "exit-de", SecurityFull))

	if r.hash(s1) != r.hash(s2) {
		t.Error("hash must be stable regardless of profile order")
	}
}

func TestDrift_DetectedAndCorrected(t *testing.T) {
	k := newFakeKernel()
	n := &fakeNotifier{}
	r := NewRouteReconciler("node-01", "tailscale0", k, n)
	defer r.Close()

	r.Apply(rs(1, prof("p1", "192.168.1.0/24", "exit-de", SecurityFull)))
	tableID := r.tableMap["p1"]

	// Simulate external rule deletion.
	k.triggerDrift(tableID)

	// Wait for debounce + correction.
	deadline := time.Now().Add(driftDebounce + 400*time.Millisecond)
	for time.Now().Before(deadline) {
		if k.ruleCount() > 0 && n.driftCount() > 0 {
			return // pass
		}
		time.Sleep(50 * time.Millisecond)
	}

	if k.ruleCount() == 0 {
		t.Error("drift not corrected: rule still missing after debounce")
	}
	if n.driftCount() == 0 {
		t.Error("drift event not reported to notifier")
	}
}
