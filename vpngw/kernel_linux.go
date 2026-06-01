// Copyright (c) vpngw contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build linux && !android

package vpngw

import (
	"context"

	"github.com/tailscale/netlink"
)

// netlinkKernel is the production KernelWriter.
// It wraps github.com/tailscale/netlink — the same library the rest of
// tailscaled uses, so we don't introduce a second netlink dependency.
type netlinkKernel struct{}

// NewNetlinkKernel returns the production KernelWriter.
func NewNetlinkKernel() KernelWriter {
	return &netlinkKernel{}
}

func (k *netlinkKernel) RuleAdd(r *netlink.Rule) error {
	return netlink.RuleAdd(r)
}

func (k *netlinkKernel) RuleDel(r *netlink.Rule) error {
	return netlink.RuleDel(r)
}

func (k *netlinkKernel) RuleList(family int) ([]netlink.Rule, error) {
	return netlink.RuleList(family)
}

func (k *netlinkKernel) RouteAdd(r *netlink.Route) error {
	return netlink.RouteAdd(r)
}

func (k *netlinkKernel) RouteDel(r *netlink.Route) error {
	return netlink.RouteDel(r)
}

func (k *netlinkKernel) RouteListFiltered(family int, filter *netlink.Route, mask uint64) ([]netlink.Route, error) {
	return netlink.RouteListFiltered(family, filter, netlink.RT_FILTER_TABLE)
}

func (k *netlinkKernel) LinkByName(name string) (netlink.Link, error) {
	return netlink.LinkByName(name)
}

func (k *netlinkKernel) RouteSubscribe(ctx context.Context, ch chan<- netlink.RouteUpdate) error {
	// netlink.RouteSubscribeWithOptions lets us pass a context for clean shutdown.
	return netlink.RouteSubscribeWithOptions(ch, ctx.Done(), netlink.RouteSubscribeOptions{
		ListExisting: false,
	})
}
