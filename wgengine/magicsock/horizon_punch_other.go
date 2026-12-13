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
