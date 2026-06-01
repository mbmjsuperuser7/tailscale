// Copyright (c) vpngw contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build linux && !android

package vpngw

import (
	"encoding/binary"
	"fmt"
	"net/netip"

	"github.com/google/nftables"
	"github.com/google/nftables/expr"
	"golang.org/x/sys/unix"
)

const (
	vpngwTableName    = "vpngw"
	vpngwPostRouting  = "postrouting"
	vpngwPreRouting   = "prerouting"
)

// applyNFTSNAT adds two nftables rules for a gateway profile:
//
//  1. postrouting: oifname <iface> ip saddr <subnet> masquerade
//     — SNAT client traffic leaving via the WireGuard interface
//
//  2. prerouting: iifname <iface> ct state established,related mark set 0x1
//     — Mark return traffic so the policy rule in table 200+ routes it back
//     to the client via the same interface (prevents asymmetric routing)
func applyNFTSNAT(subnet netip.Prefix, iface string) error {
	c, err := nftables.New()
	if err != nil {
		return fmt.Errorf("nftables new: %w", err)
	}

	table := &nftables.Table{
		Family: nftables.TableFamilyIPv4,
		Name:   vpngwTableName,
	}

	// Add table (idempotent — existing table survives).
	c.AddTable(table)

	// postrouting chain (NAT hook).
	postChain := &nftables.Chain{
		Name:     vpngwPostRouting,
		Table:    table,
		Type:     nftables.ChainTypeNAT,
		Hooknum:  nftables.ChainHookPostrouting,
		Priority: nftables.ChainPriorityNATSource,
	}
	c.AddChain(postChain)

	// prerouting chain (filter hook — for conntrack mark).
	preChain := &nftables.Chain{
		Name:     vpngwPreRouting,
		Table:    table,
		Type:     nftables.ChainTypeFilter,
		Hooknum:  nftables.ChainHookPrerouting,
		Priority: nftables.ChainPriorityFilter,
	}
	c.AddChain(preChain)

	// Rule 1: postrouting SNAT
	// match: oifname == iface AND ip saddr == subnet → masquerade
	c.AddRule(&nftables.Rule{
		Table: table,
		Chain: postChain,
		Exprs: buildSNATExprs(subnet, iface),
	})

	// Rule 2: prerouting conntrack mark
	// match: iifname == iface AND ct state {established, related} → mark 0x1
	c.AddRule(&nftables.Rule{
		Table: table,
		Chain: preChain,
		Exprs: buildConntrackMarkExprs(iface),
	})

	if err := c.Flush(); err != nil {
		return fmt.Errorf("nftables flush (add SNAT %s): %w", subnet, err)
	}
	return nil
}

// removeNFTSNAT removes the SNAT and conntrack mark rules for a subnet.
// It flushes the entire vpngw table and re-adds all remaining rules.
// This is safe because applyNFTSNAT is called for every active profile
// after any removal — the reconciler always applies the full desired state.
func removeNFTSNAT(subnet netip.Prefix, iface string) error {
	c, err := nftables.New()
	if err != nil {
		return fmt.Errorf("nftables new: %w", err)
	}

	table := &nftables.Table{
		Family: nftables.TableFamilyIPv4,
		Name:   vpngwTableName,
	}

	// Delete the whole table. The reconciler re-adds all current profiles
	// via applyNFTSNAT after any removal.
	c.DelTable(table)

	if err := c.Flush(); err != nil {
		return fmt.Errorf("nftables flush (del table for %s): %w", subnet, err)
	}
	return nil
}

// ── expression builders ───────────────────────────────────────────────────────

// buildSNATExprs builds nftables match+action expressions for:
//   oifname <iface> ip saddr <subnet> masquerade
func buildSNATExprs(subnet netip.Prefix, iface string) []expr.Any {
	// Network address and mask as 4-byte big-endian.
	addr := subnet.Addr().As4()
	ones := subnet.Bits()
	mask := net32(ones)

	return []expr.Any{
		// match oifname
		&expr.Meta{Key: expr.MetaKeyOIFNAME, Register: 1},
		&expr.Cmp{
			Op:       expr.CmpOpEq,
			Register: 1,
			Data:     ifaceBytes(iface),
		},
		// match ip saddr (load src IP at offset 12 in IPv4 header)
		&expr.Payload{
			DestRegister: 1,
			Base:         expr.PayloadBaseNetworkHeader,
			Offset:       12,
			Len:          4,
		},
		// mask against subnet mask
		&expr.Bitwise{
			SourceRegister: 1,
			DestRegister:   1,
			Len:            4,
			Mask:           mask[:],
			Xor:            []byte{0, 0, 0, 0},
		},
		// compare against network address
		&expr.Cmp{
			Op:       expr.CmpOpEq,
			Register: 1,
			Data:     addr[:],
		},
		// action: masquerade
		&expr.Masq{},
	}
}

// buildConntrackMarkExprs builds:
//   iifname <iface> ct state {established, related} meta mark set 0x1
func buildConntrackMarkExprs(iface string) []expr.Any {
	const (
		ctStateEstablished = 0x2
		ctStateRelated     = 0x4
		markVal            = uint32(0x1)
	)
	stateMask := uint32(ctStateEstablished | ctStateRelated)

	return []expr.Any{
		// match iifname
		&expr.Meta{Key: expr.MetaKeyIIFNAME, Register: 1},
		&expr.Cmp{
			Op:       expr.CmpOpEq,
			Register: 1,
			Data:     ifaceBytes(iface),
		},
		// load ct state
		&expr.Ct{Register: 1, Key: expr.CtKeySTATE},
		// bitwise AND with state mask
		&expr.Bitwise{
			SourceRegister: 1,
			DestRegister:   1,
			Len:            4,
			Mask:           u32Bytes(stateMask),
			Xor:            []byte{0, 0, 0, 0},
		},
		// compare != 0 (meaning at least one of established|related matched)
		&expr.Cmp{
			Op:       expr.CmpOpNeq,
			Register: 1,
			Data:     []byte{0, 0, 0, 0},
		},
		// set meta mark 0x1
		&expr.Immediate{Register: 1, Data: u32Bytes(markVal)},
		&expr.Meta{Key: expr.MetaKeyMARK, SourceRegister: true, Register: 1},
	}
}

// ── helpers ───────────────────────────────────────────────────────────────────

// net32 returns a 4-byte big-endian subnet mask for the given prefix length.
func net32(ones int) [4]byte {
	m := ^uint32(0) << (32 - ones)
	var b [4]byte
	binary.BigEndian.PutUint32(b[:], m)
	return b
}

// u32Bytes returns val as a 4-byte little-endian slice (nftables register format).
func u32Bytes(val uint32) []byte {
	b := make([]byte, 4)
	binary.LittleEndian.PutUint32(b, val)
	return b
}

// ifaceBytes returns an interface name as a null-padded 16-byte slice
// matching the kernel's IFNAMSIZ representation.
func ifaceBytes(name string) []byte {
	b := make([]byte, unix.IFNAMSIZ)
	copy(b, name)
	return b
}
