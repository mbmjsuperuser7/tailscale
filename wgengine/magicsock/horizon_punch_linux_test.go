// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

package magicsock

import (
	"net"
	"net/netip"
	"testing"
	"time"

	"golang.org/x/net/ipv4"
)

// The opener carries its own TTL; packets sent on the same socket before and after keep the default.
func TestHorizonOpenerTTLIsPerPacket(t *testing.T) {
	recv, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer recv.Close()
	pc := ipv4.NewPacketConn(recv)
	if err := pc.SetControlMessage(ipv4.FlagTTL, true); err != nil {
		t.Fatal(err)
	}
	send, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer send.Close()
	rc, err := send.SyscallConn()
	if err != nil {
		t.Fatal(err)
	}
	dst := netip.MustParseAddrPort(recv.LocalAddr().String())
	if _, err := send.WriteToUDPAddrPort([]byte("a"), dst); err != nil {
		t.Fatal(err)
	}
	if err := hzSendTTL(rc, dst, 3); err != nil {
		t.Fatal(err)
	}
	if _, err := send.WriteToUDPAddrPort([]byte("b"), dst); err != nil {
		t.Fatal(err)
	}
	var ttls []int
	buf := make([]byte, 16)
	for range 3 {
		recv.SetReadDeadline(time.Now().Add(2 * time.Second))
		_, cm, _, err := pc.ReadFrom(buf)
		if err != nil {
			t.Fatal(err)
		}
		ttls = append(ttls, cm.TTL)
	}
	if ttls[1] != 3 || ttls[0] == 3 || ttls[2] == 3 || ttls[0] != ttls[2] {
		t.Fatalf("TTLs = %v, want [default 3 default]", ttls)
	}
}
