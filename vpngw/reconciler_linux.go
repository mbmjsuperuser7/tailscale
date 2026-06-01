// Copyright (c) vpngw contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build linux && !android

package vpngw

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"log"
	"net"
	"net/netip"
	"sort"
	"sync"
	"time"

	"github.com/tailscale/netlink"
)

const (
	reconcileInterval = 30 * time.Second
	driftDebounce     = 500 * time.Millisecond
	tableBase         = uint32(210) // avoids TS table 52 and WG table 51820
	tableMax          = uint32(250)
)

// KernelWriter abstracts netlink operations so tests can use a fake.
type KernelWriter interface {
	RuleAdd(*netlink.Rule) error
	RuleDel(*netlink.Rule) error
	RuleList(family int) ([]netlink.Rule, error)
	RouteAdd(*netlink.Route) error
	RouteDel(*netlink.Route) error
	RouteListFiltered(family int, filter *netlink.Route, mask uint64) ([]netlink.Route, error)
	LinkByName(name string) (netlink.Link, error)
	RouteSubscribe(ctx context.Context, ch chan<- netlink.RouteUpdate) error
}

// RouteReconciler owns the kernel routing tables for all gateway profiles.
// It is the ONLY writer to those tables. Anything else touching them is drift.
type RouteReconciler struct {
	mu       sync.Mutex
	kernel   KernelWriter
	notifier DriftNotifier
	nodeID   string
	wgIface  string // tailscale0 or wg0

	current   *RouteSet
	tableMap  map[string]uint32 // profileID → table number
	nextTable uint32

	cancel context.CancelFunc
}

// NewRouteReconciler creates a reconciler and starts the drift-watch goroutine.
func NewRouteReconciler(nodeID, wgIface string, kernel KernelWriter, notifier DriftNotifier) *RouteReconciler {
	r := &RouteReconciler{
		kernel:    kernel,
		notifier:  notifier,
		nodeID:    nodeID,
		wgIface:   wgIface,
		tableMap:  make(map[string]uint32),
		nextTable: tableBase,
	}
	ctx, cancel := context.WithCancel(context.Background())
	r.cancel = cancel
	go r.watchLoop(ctx)
	return r
}

// Apply atomically replaces the current RouteSet with next.
// Computes minimal diff, applies it, sends ACK. Idempotent.
func (r *RouteReconciler) Apply(next *RouteSet) error {
	r.mu.Lock()
	defer r.mu.Unlock()

	// Assign kernel table numbers to new profiles.
	for i := range next.Profiles {
		p := &next.Profiles[i]
		if _, ok := r.tableMap[p.ID]; !ok {
			if r.nextTable > tableMax {
				return fmt.Errorf("vpngw: ran out of routing table numbers")
			}
			r.tableMap[p.ID] = r.nextTable
			r.nextTable++
		}
		p.KernelTableID = r.tableMap[p.ID]
	}

	diff := r.computeDiff(r.current, next)
	if err := r.applyDiff(diff); err != nil {
		return fmt.Errorf("vpngw: apply: %w", err)
	}

	next.AppliedAt = time.Now()
	r.current = next

	r.notifier.SendACK(AgentACK{
		NodeID:    r.nodeID,
		Version:   next.Version,
		RouteHash: r.hash(next),
		AppliedAt: next.AppliedAt,
	})
	return nil
}

// Close stops the drift watcher.
func (r *RouteReconciler) Close() { r.cancel() }

// ── diff ──────────────────────────────────────────────────────────────────────

type diff struct {
	addRules  []netlink.Rule
	delRules  []netlink.Rule
	addRoutes []netlink.Route
	delRoutes []netlink.Route
	addNFT    []GatewayProfile
	delNFT    []GatewayProfile
}

func (r *RouteReconciler) computeDiff(old, next *RouteSet) diff {
	want := map[string]GatewayProfile{}
	if next != nil {
		for _, p := range next.Profiles {
			if p.SecurityLevel != SecurityOpen {
				want[p.ID] = p
			}
		}
	}
	have := map[string]GatewayProfile{}
	if old != nil {
		for _, p := range old.Profiles {
			if p.SecurityLevel != SecurityOpen {
				have[p.ID] = p
			}
		}
	}

	var d diff
	for id, p := range want {
		if _, exists := have[id]; !exists {
			d.addRules = append(d.addRules, r.ruleFor(p))
			d.addRoutes = append(d.addRoutes, r.routeFor(p))
			d.addNFT = append(d.addNFT, p)
		}
	}
	for id, p := range have {
		if _, exists := want[id]; !exists {
			d.delRules = append(d.delRules, r.ruleFor(p))
			d.delRoutes = append(d.delRoutes, r.routeFor(p))
			d.delNFT = append(d.delNFT, p)
		}
	}
	return d
}

func (r *RouteReconciler) ruleFor(p GatewayProfile) netlink.Rule {
	rule := netlink.NewRule()
	rule.Src = netipPrefixToIPNet(p.SourceSubnet)
	rule.Table = int(p.KernelTableID)
	rule.Priority = 100 + int(p.KernelTableID-tableBase)
	rule.Family = netlink.FAMILY_V4
	return *rule
}

func (r *RouteReconciler) routeFor(p GatewayProfile) netlink.Route {
	return netlink.Route{
		Table: int(p.KernelTableID),
		// LinkIndex filled in at apply time.
	}
}

// ── apply ─────────────────────────────────────────────────────────────────────

func (r *RouteReconciler) applyDiff(d diff) error {
	link, err := r.kernel.LinkByName(r.wgIface)
	if err != nil {
		return fmt.Errorf("vpngw: interface %q: %w", r.wgIface, err)
	}
	idx := link.Attrs().Index

	// Remove stale nftables rules (must go before we add new ones to avoid
	// the table being wiped mid-flight).
	for _, p := range d.delNFT {
		if err := removeNFTSNAT(p.SourceSubnet, r.wgIface); err != nil {
			log.Printf("vpngw: del nft %s: %v", p.SourceSubnet, err)
		}
	}

	// Remove stale ip rules and routes.
	for i := range d.delRules {
		ru := d.delRules[i]
		if err := r.kernel.RuleDel(&ru); err != nil {
			log.Printf("vpngw: del rule table %d: %v", ru.Table, err)
		}
	}
	for i := range d.delRoutes {
		rt := d.delRoutes[i]
		if err := r.kernel.RouteDel(&rt); err != nil {
			log.Printf("vpngw: del route table %d: %v", rt.Table, err)
		}
	}

	// Add new routes first (rule must reference an existing table entry).
	for i := range d.addRoutes {
		rt := d.addRoutes[i]
		rt.LinkIndex = idx
		if err := r.kernel.RouteAdd(&rt); err != nil {
			return fmt.Errorf("vpngw: add route table %d: %w", rt.Table, err)
		}
	}

	// Add new ip rules.
	for i := range d.addRules {
		ru := d.addRules[i]
		if err := r.kernel.RuleAdd(&ru); err != nil {
			return fmt.Errorf("vpngw: add rule %v: %w", ru.Src, err)
		}
	}

	// Add new nftables SNAT rules.
	for _, p := range d.addNFT {
		if err := applyNFTSNAT(p.SourceSubnet, r.wgIface); err != nil {
			return fmt.Errorf("vpngw: add nft %s: %w", p.SourceSubnet, err)
		}
	}

	return nil
}

// ── drift detection ───────────────────────────────────────────────────────────

func (r *RouteReconciler) watchLoop(ctx context.Context) {
	ch := make(chan netlink.RouteUpdate, 32)
	if err := r.kernel.RouteSubscribe(ctx, ch); err != nil {
		log.Printf("vpngw: route subscribe: %v — drift detection disabled", err)
		return
	}

	ticker := time.NewTicker(reconcileInterval)
	defer ticker.Stop()

	var debounce <-chan time.Time

	for {
		select {
		case <-ctx.Done():
			return
		case upd := <-ch:
			if r.ownsTable(uint32(upd.Route.Table)) {
				debounce = time.After(driftDebounce)
			}
		case <-debounce:
			debounce = nil
			r.reconcileNow("netlink-event")
		case <-ticker.C:
			r.reconcileNow("periodic")
		}
	}
}

func (r *RouteReconciler) reconcileNow(reason string) {
	r.mu.Lock()
	defer r.mu.Unlock()

	if r.current == nil {
		return
	}

	missing, extra := r.detectDrift()
	if len(missing) == 0 && len(extra) == 0 {
		return
	}

	log.Printf("vpngw: drift (%s): %d missing %d extra — correcting", reason, len(missing), len(extra))
	detected := time.Now()

	// Re-apply full desired state (addRoutes/addRules are idempotent).
	full := r.computeDiff(nil, r.current)
	if err := r.applyDiff(full); err != nil {
		log.Printf("vpngw: drift correction failed: %v", err)
		return
	}

	r.notifier.NotifyDrift(DriftEvent{
		NodeID:       r.nodeID,
		DetectedAt:   detected,
		CorrectedAt:  time.Now(),
		MissingRules: missing,
		ExtraRules:   extra,
	})
}

func (r *RouteReconciler) detectDrift() (missing, extra []string) {
	actual, err := r.kernel.RuleList(netlink.FAMILY_V4)
	if err != nil {
		log.Printf("vpngw: RuleList: %v", err)
		return
	}

	actualTables := map[uint32]bool{}
	for _, ru := range actual {
		if r.ownsTable(uint32(ru.Table)) {
			actualTables[uint32(ru.Table)] = true
		}
	}

	for _, p := range r.current.Profiles {
		if p.SecurityLevel == SecurityOpen {
			continue
		}
		if !actualTables[p.KernelTableID] {
			missing = append(missing, fmt.Sprintf("rule src:%s→table:%d", p.SourceSubnet, p.KernelTableID))
		}
	}
	return
}

func (r *RouteReconciler) ownsTable(t uint32) bool {
	for _, v := range r.tableMap {
		if v == t {
			return true
		}
	}
	return false
}

// ── hash ──────────────────────────────────────────────────────────────────────

func (r *RouteReconciler) hash(rs *RouteSet) RouteHash {
	sorted := make([]GatewayProfile, len(rs.Profiles))
	copy(sorted, rs.Profiles)
	sort.Slice(sorted, func(i, j int) bool { return sorted[i].ID < sorted[j].ID })

	h := sha256.New()
	for _, p := range sorted {
		h.Write([]byte(p.ID))
		h.Write([]byte(p.SourceSubnet.String()))
		h.Write([]byte(p.ExitNodeID))
		var b [8]byte
		binary.LittleEndian.PutUint64(b[:], uint64(p.KernelTableID))
		h.Write(b[:])
		h.Write([]byte{byte(p.SecurityLevel), byte(p.FailMode)})
	}
	var out RouteHash
	copy(out[:], h.Sum(nil))
	return out
}

// ── helpers ───────────────────────────────────────────────────────────────────

func netipPrefixToIPNet(p netip.Prefix) *net.IPNet {
	a := p.Addr().As4()
	ones := p.Bits()
	return &net.IPNet{
		IP:   net.IP(a[:]),
		Mask: net.CIDRMask(ones, 32),
	}
}
