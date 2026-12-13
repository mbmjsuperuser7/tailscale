// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

//go:build !linux

package magicsock

import (
	"errors"
	"net/netip"
)

const hzOpenerSupported = false

func (c *Conn) hzSendOpener(ap netip.AddrPort, ttl int) error {
	return errors.New("opener: Linux only")
}

func (c *Conn) hzTraceCeiling(dst netip.AddrPort) (int, []netip.Addr, error) {
	return 0, nil, errors.New("trace: Linux only")
}
