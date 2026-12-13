// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

package magicsock

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/net/icmp"
	"golang.org/x/sys/unix"
	"tailscale.com/net/netns"
)

const hzOpenerSupported = true

// hzSendOpener sends one byte to ap from the IPv4 socket with the given TTL in this packet only
// (IP_TTL ancillary data), so no other packet on the socket is affected.
func (c *Conn) hzSendOpener(ap netip.AddrPort, ttl int) error {
	if !ap.Addr().Is4() {
		return errors.New("opener: IPv4 only")
	}
	rc, err := c.pconn4.SyscallConn()
	if err != nil {
		return err
	}
	return hzSendTTL(rc, ap, ttl)
}

// hzSendTTL sends one byte to the IPv4 ap through rc with ttl set on this packet only.
func hzSendTTL(rc syscall.RawConn, ap netip.AddrPort, ttl int) error {
	sa := &unix.SockaddrInet4{Port: int(ap.Port()), Addr: ap.Addr().As4()}
	oob := make([]byte, unix.CmsgSpace(4))
	h := (*unix.Cmsghdr)(unsafe.Pointer(&oob[0]))
	h.Level = unix.IPPROTO_IP
	h.Type = unix.IP_TTL
	h.SetLen(unix.CmsgLen(4))
	binary.NativeEndian.PutUint32(oob[unix.CmsgLen(0):], uint32(ttl))
	var serr error
	if err := rc.Write(func(fd uintptr) bool {
		serr = unix.Sendmsg(int(fd), []byte{0}, oob, sa, 0)
		return serr != unix.EAGAIN
	}); err != nil {
		return err
	}
	return serr
}

// hzTraceCeiling traces the path to dst from a fresh UDP socket (its own port, so nothing it sends
// can clash with the records of our real socket) that carries the tailscaled bypass mark, so an exit
// node in use does not pull the trace into the tunnel. ICMP answers are read from a raw socket.
func (c *Conn) hzTraceCeiling(dst netip.AddrPort) (int, []netip.Addr, error) {
	ic, err := icmp.ListenPacket("ip4:icmp", "0.0.0.0")
	if err != nil {
		return 0, nil, fmt.Errorf("icmp listener: %w", err)
	}
	defer ic.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	pc, err := netns.Listener(c.logf, c.netMon).ListenPacket(ctx, "udp4", ":0")
	if err != nil {
		return 0, nil, fmt.Errorf("trace socket: %w", err)
	}
	defer pc.Close()
	uc, ok := pc.(*net.UDPConn)
	if !ok {
		return 0, nil, errors.New("trace socket: not UDP")
	}
	rc, err := uc.SyscallConn()
	if err != nil {
		return 0, nil, err
	}
	lport := uint16(uc.LocalAddr().(*net.UDPAddr).Port)
	return hzTrace(ic, rc, lport, dst, hzTraceWait)
}

// hzTracePort is the destination port of the trace probe with this TTL: the classic traceroute ports,
// never the port of the peer. The last probe does reach the far router, and a Linux router that has
// recorded an unsolicited packet to a port gives every new outgoing flow from that port a random
// one (found on staging, 2026-12-13); probing another port leaves the peer's port untouched.
func hzTracePort(ttl int, peerPort uint16) uint16 {
	p := uint16(33433 + ttl)
	if p == peerPort {
		p += 100
	}
	return p
}

// hzTrace sends one byte to the address of dst (on hzTracePort) with TTL 1, 2, ... and reads the ICMP answers from ic. It returns the
// ceiling: the highest TTL that got "time exceeded" from a router other than dst, with no answer
// from dst (or any refusal) at or below it; and the routers seen. It stops when dst answers, when
// something refuses the packet, after hzTraceSilent silent hops in a row, or at hzTraceMax.
func hzTrace(ic net.PacketConn, rc syscall.RawConn, lport uint16, dst netip.AddrPort, wait time.Duration) (int, []netip.Addr, error) {
	var hops []netip.Addr
	ceiling, silent := 0, 0
	buf := make([]byte, 1500)
	for ttl := 1; ttl <= hzTraceMax; ttl++ {
		probe := netip.AddrPortFrom(dst.Addr(), hzTracePort(ttl, dst.Port()))
		if err := hzSendTTL(rc, probe, ttl); err != nil {
			return ceiling, hops, err
		}
		from, exceeded, ok := hzAwaitICMP(ic, buf, lport, probe, time.Now().Add(wait))
		switch {
		case !ok:
			silent++
			if silent >= hzTraceSilent {
				return ceiling, hops, nil
			}
		case !exceeded || from == dst.Addr():
			// The peer itself answered, or something refused the packet: this TTL reaches too far.
			return ceiling, hops, nil
		default:
			silent = 0
			ceiling = ttl
			hops = append(hops, from)
		}
	}
	return ceiling, hops, nil
}

// hzAwaitICMP waits until deadline for an ICMP error about our trace packet (UDP from lport to dst).
// exceeded is true for "time exceeded", false for "destination unreachable".
func hzAwaitICMP(ic net.PacketConn, buf []byte, lport uint16, dst netip.AddrPort, deadline time.Time) (from netip.Addr, exceeded, ok bool) {
	for {
		if err := ic.SetReadDeadline(deadline); err != nil {
			return from, false, false
		}
		n, addr, err := ic.ReadFrom(buf)
		if err != nil {
			return from, false, false
		}
		m, err := icmp.ParseMessage(1, buf[:n])
		if err != nil {
			continue
		}
		var data []byte
		switch b := m.Body.(type) {
		case *icmp.TimeExceeded:
			data, exceeded = b.Data, true
		case *icmp.DstUnreach:
			data, exceeded = b.Data, false
		default:
			continue
		}
		if !hzInnerMatches(data, lport, dst) {
			continue
		}
		ia, okAddr := addr.(*net.IPAddr)
		if !okAddr {
			continue
		}
		from, okFrom := netip.AddrFromSlice(ia.IP)
		if !okFrom {
			continue
		}
		return from.Unmap(), exceeded, true
	}
}

// hzInnerMatches reports whether the quoted packet in an ICMP error is our trace packet.
func hzInnerMatches(data []byte, lport uint16, dst netip.AddrPort) bool {
	if len(data) < 20 || data[0]>>4 != 4 {
		return false
	}
	ihl := int(data[0]&0x0f) * 4
	if ihl < 20 || len(data) < ihl+4 || data[9] != unix.IPPROTO_UDP {
		return false
	}
	if netip.AddrFrom4([4]byte(data[16:20])) != dst.Addr() {
		return false
	}
	return binary.BigEndian.Uint16(data[ihl:]) == lport && binary.BigEndian.Uint16(data[ihl+2:]) == dst.Port()
}
