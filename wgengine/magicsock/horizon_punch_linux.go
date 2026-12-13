// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

package magicsock

import (
	"encoding/binary"
	"errors"
	"net/netip"
	"syscall"
	"unsafe"

	"golang.org/x/sys/unix"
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
