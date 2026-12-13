// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

package magicsock

import (
	"encoding/binary"
	"net"
	"net/netip"
	"testing"
	"time"

	"golang.org/x/net/icmp"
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

// hzFakeICMP plays back scripted ICMP answers: one entry per read; a nil message is a timeout.
type hzFakeICMP struct {
	msgs  [][]byte
	froms []netip.Addr
	extra int // queued answers that do not belong to a probe of their own
}

type hzTimeout struct{}

func (hzTimeout) Error() string   { return "i/o timeout" }
func (hzTimeout) Timeout() bool   { return true }
func (hzTimeout) Temporary() bool { return true }

func (f *hzFakeICMP) ReadFrom(b []byte) (int, net.Addr, error) {
	if len(f.msgs) == 0 {
		return 0, nil, hzTimeout{}
	}
	m, from := f.msgs[0], f.froms[0]
	f.msgs, f.froms = f.msgs[1:], f.froms[1:]
	if m == nil {
		return 0, nil, hzTimeout{}
	}
	return copy(b, m), &net.IPAddr{IP: from.AsSlice()}, nil
}
func (f *hzFakeICMP) WriteTo(b []byte, a net.Addr) (int, error) { return len(b), nil }
func (f *hzFakeICMP) Close() error                              { return nil }
func (f *hzFakeICMP) LocalAddr() net.Addr                       { return &net.IPAddr{} }
func (f *hzFakeICMP) SetDeadline(time.Time) error               { return nil }
func (f *hzFakeICMP) SetReadDeadline(time.Time) error           { return nil }
func (f *hzFakeICMP) SetWriteDeadline(time.Time) error          { return nil }

// add queues the answer to the probe with this TTL (len of the queue + 1 unless given).
func (f *hzFakeICMP) add(t *testing.T, from string, typ icmp.Type, lport uint16, dst netip.AddrPort) {
	dst = netip.AddrPortFrom(dst.Addr(), hzTracePort(len(f.msgs)+1-f.extra, dst.Port()))
	inner := make([]byte, 28)
	inner[0], inner[9] = 0x45, 17
	d := dst.Addr().As4()
	copy(inner[16:20], d[:])
	binary.BigEndian.PutUint16(inner[20:], lport)
	binary.BigEndian.PutUint16(inner[22:], dst.Port())
	var body icmp.MessageBody = &icmp.TimeExceeded{Data: inner}
	if typ == ipv4.ICMPTypeDestinationUnreachable {
		body = &icmp.DstUnreach{Data: inner}
	}
	b, err := (&icmp.Message{Type: typ, Body: body}).Marshal(nil)
	if err != nil {
		t.Fatal(err)
	}
	f.msgs, f.froms = append(f.msgs, b), append(f.froms, netip.MustParseAddr(from))
}

func (f *hzFakeICMP) silence() { f.msgs, f.froms = append(f.msgs, nil), append(f.froms, netip.Addr{}) }

func TestHorizonTraceCeiling(t *testing.T) {
	sink, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer sink.Close()
	send, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer send.Close()
	rc, err := send.SyscallConn()
	if err != nil {
		t.Fatal(err)
	}
	dst := netip.MustParseAddrPort(sink.LocalAddr().String())
	lport := uint16(send.LocalAddr().(*net.UDPAddr).Port)
	te, un := ipv4.ICMPTypeTimeExceeded, ipv4.ICMPTypeDestinationUnreachable

	// The staging path India to Germany: own router, two transit routers, then the far router refuses.
	// An unrelated error (another port) is ignored.
	f := &hzFakeICMP{}
	f.add(t, "172.20.30.1", te, lport+1, dst) // another socket: ignored
	f.extra++
	f.add(t, "172.20.30.1", te, lport, dst)
	f.add(t, "198.18.10.1", te, lport, dst)
	f.add(t, "203.0.113.11", te, lport, dst)
	f.add(t, "127.0.0.1", un, lport, dst)
	c, hops, err := hzTrace(f, rc, lport, dst, 10*time.Millisecond)
	if err != nil || c != 3 || len(hops) != 3 || hops[2] != netip.MustParseAddr("203.0.113.11") {
		t.Fatalf("ceiling %d hops %v err %v, want 3", c, hops, err)
	}

	// An answer about the peer port itself (not a trace probe) is ignored as well.
	if hzTracePort(1, 33434) == 33434 || hzTracePort(2, 41641) != 33435 {
		t.Fatal("trace ports")
	}

	// A silent hop in the middle is fine once a later one answers; three silent hops end the trace.
	f = &hzFakeICMP{}
	f.add(t, "192.168.1.1", te, lport, dst)
	f.silence()
	f.add(t, "100.64.0.1", te, lport, dst)
	f.silence()
	f.silence()
	f.silence()
	if c, _, _ := hzTrace(f, rc, lport, dst, 10*time.Millisecond); c != 3 {
		t.Fatalf("silent hops: ceiling %d, want 3", c)
	}

	// The peer itself answering "time exceeded" (TTL ran out at its router) means that TTL reached it.
	f = &hzFakeICMP{}
	f.add(t, "192.168.1.1", te, lport, dst)
	f.add(t, "10.0.0.1", te, lport, dst)
	f.add(t, "127.0.0.1", te, lport, dst)
	if c, _, _ := hzTrace(f, rc, lport, dst, 10*time.Millisecond); c != 2 {
		t.Fatalf("peer answered: ceiling %d, want 2", c)
	}

	// Nothing answers at all: no ceiling, so openers use the smallest TTL only.
	if c, hops, _ := hzTrace(&hzFakeICMP{}, rc, lport, dst, 10*time.Millisecond); c != 0 || len(hops) != 0 {
		t.Fatalf("no answers: ceiling %d hops %v", c, hops)
	}
}
