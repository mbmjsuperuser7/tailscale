// Copyright (c) PRVIS. Horizon: relay behind the TLS load balancer on 443, 2026-12-10.
// SPDX-License-Identifier: BSD-3-Clause

package main

// Horizon runs its relays (control relay, HDR relays) behind a load balancer on TCP 443 that routes by
// TLS server name without decrypting (one public IP per host; spec Part A increment (6)). The relay then
// sees the load balancer's address, not the device's. With -horizon-proxy-protocol-from the relay accepts
// connections only from the load balancer and reads the PROXY protocol v1 header the load balancer puts
// in front of the TLS stream, so the device's real address is kept (location of a site, rate limits, IDS).
//
// -horizon-stun-addr lets STUN (UDP, never through the load balancer) listen on the public address while
// the relay itself listens on a loopback port behind the load balancer.

import (
	"bufio"
	"errors"
	"flag"
	"fmt"
	"log"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"time"
)

var (
	horizonProxyFrom = flag.String("horizon-proxy-protocol-from", "", "Horizon: comma-separated addresses or prefixes of the load balancer; when set, only these may connect and each connection must start with a PROXY protocol v1 header")
	horizonSTUNAddr  = flag.String("horizon-stun-addr", "", "Horizon: STUN listen address (ip:port) when it differs from the relay's own listen host (relay behind the load balancer)")
)

// proxyHeaderTimeout bounds how long a connection may take to send its PROXY header.
const proxyHeaderTimeout = 10 * time.Second

// maxProxyV1Line is the longest valid PROXY protocol v1 line, CRLF included (protocol specification).
const maxProxyV1Line = 107

func parseProxyFrom(s string) ([]netip.Prefix, error) {
	var out []netip.Prefix
	for _, f := range strings.Split(s, ",") {
		f = strings.TrimSpace(f)
		if f == "" {
			continue
		}
		if p, err := netip.ParsePrefix(f); err == nil {
			out = append(out, p.Masked())
			continue
		}
		a, err := netip.ParseAddr(f)
		if err != nil {
			return nil, fmt.Errorf("%q is neither an address nor a prefix", f)
		}
		out = append(out, netip.PrefixFrom(a, a.BitLen()))
	}
	if len(out) == 0 {
		return nil, errors.New("no address given")
	}
	return out, nil
}

// proxyListener admits only the load balancer and wraps its connections so the PROXY header is read
// (lazily, in the connection's own goroutine, so a slow client cannot stall Accept).
type proxyListener struct {
	net.Listener
	trusted []netip.Prefix

	mu         sync.Mutex
	lastRefuse time.Time
	refused    int
}

func newProxyListener(ln net.Listener, trusted []netip.Prefix) *proxyListener {
	return &proxyListener{Listener: ln, trusted: trusted}
}

func (l *proxyListener) isTrusted(a netip.Addr) bool {
	a = a.Unmap()
	for _, p := range l.trusted {
		if p.Contains(a) {
			return true
		}
	}
	return false
}

func (l *proxyListener) Accept() (net.Conn, error) {
	for {
		c, err := l.Listener.Accept()
		if err != nil {
			return nil, err
		}
		ap, err := netip.ParseAddrPort(c.RemoteAddr().String())
		if err == nil && l.isTrusted(ap.Addr()) {
			return &proxyConn{Conn: c}, nil
		}
		c.Close()
		l.mu.Lock()
		l.refused++
		if time.Since(l.lastRefuse) > time.Minute {
			log.Printf("horizon: refused %d connection(s) not coming from the load balancer (last from %v)", l.refused, c.RemoteAddr())
			l.lastRefuse, l.refused = time.Now(), 0
		}
		l.mu.Unlock()
	}
}

// proxyConn reads the PROXY v1 header before the first byte of TLS and reports the device's address.
type proxyConn struct {
	net.Conn
	once sync.Once
	br   *bufio.Reader
	src  net.Addr
	err  error
}

func (c *proxyConn) init() {
	c.once.Do(func() {
		timer := time.AfterFunc(proxyHeaderTimeout, func() { c.Conn.Close() })
		defer timer.Stop()
		c.br = bufio.NewReaderSize(c.Conn, 256)
		line, err := c.br.ReadSlice('\n')
		if err == nil && len(line) > maxProxyV1Line {
			err = errors.New("header too long")
		}
		if err == nil {
			c.src, err = parseProxyV1(string(line))
		}
		if err != nil {
			c.err = fmt.Errorf("horizon: PROXY header from load balancer %v: %w", c.Conn.RemoteAddr(), err)
			c.Conn.Close()
		}
	})
}

func (c *proxyConn) Read(b []byte) (int, error) {
	c.init()
	if c.err != nil {
		return 0, c.err
	}
	return c.br.Read(b)
}

// RemoteAddr is the device's address from the PROXY header (the load balancer's if the header was bad;
// such a connection is already closed).
func (c *proxyConn) RemoteAddr() net.Addr {
	c.init()
	if c.src != nil {
		return c.src
	}
	return c.Conn.RemoteAddr()
}

// parseProxyV1 parses "PROXY TCP4|TCP6 <src> <dst> <srcport> <dstport>\r\n".
// UNKNOWN is refused: the load balancer always knows the device's address.
func parseProxyV1(line string) (net.Addr, error) {
	if !strings.HasSuffix(line, "\r\n") {
		return nil, errors.New("header not terminated by CRLF")
	}
	f := strings.Split(strings.TrimSuffix(line, "\r\n"), " ")
	if len(f) != 6 || f[0] != "PROXY" {
		return nil, errors.New("not a PROXY protocol v1 header")
	}
	src, err := netip.ParseAddr(f[2])
	if err != nil {
		return nil, fmt.Errorf("source address: %w", err)
	}
	dst, err := netip.ParseAddr(f[3])
	if err != nil {
		return nil, fmt.Errorf("destination address: %w", err)
	}
	switch f[1] {
	case "TCP4":
		if !src.Is4() || !dst.Is4() {
			return nil, errors.New("TCP4 with non-IPv4 addresses")
		}
	case "TCP6":
		if !src.Is6() || src.Is4In6() || !dst.Is6() {
			return nil, errors.New("TCP6 with non-IPv6 addresses")
		}
	default:
		return nil, fmt.Errorf("protocol %q refused", f[1])
	}
	sp, err := parsePort(f[4])
	if err != nil {
		return nil, fmt.Errorf("source port: %w", err)
	}
	if _, err := parsePort(f[5]); err != nil {
		return nil, fmt.Errorf("destination port: %w", err)
	}
	return net.TCPAddrFromAddrPort(netip.AddrPortFrom(src, sp)), nil
}

func parsePort(s string) (uint16, error) {
	if s == "" || len(s) > 5 || (len(s) > 1 && s[0] == '0') {
		return 0, errors.New("invalid port")
	}
	n, err := strconv.ParseUint(s, 10, 16)
	if err != nil || n == 0 {
		return 0, errors.New("invalid port")
	}
	return uint16(n), nil
}

// horizonWrapListener applies -horizon-proxy-protocol-from to the relay's listener.
func horizonWrapListener(ln net.Listener) net.Listener {
	if *horizonProxyFrom == "" {
		return ln
	}
	trusted, err := parseProxyFrom(*horizonProxyFrom)
	if err != nil {
		log.Fatalf("horizon: -horizon-proxy-protocol-from: %v", err)
	}
	log.Printf("horizon: behind the load balancer; PROXY protocol required from %v", trusted)
	return newProxyListener(ln, trusted)
}

// horizonSTUNListenAddr returns where STUN listens: -horizon-stun-addr, else the relay's host and -stun-port.
func horizonSTUNListenAddr(listenHost string, port int) string {
	if *horizonSTUNAddr != "" {
		if _, err := netip.ParseAddrPort(*horizonSTUNAddr); err != nil {
			log.Fatalf("horizon: -horizon-stun-addr must be ip:port: %v", err)
		}
		return *horizonSTUNAddr
	}
	return net.JoinHostPort(listenHost, fmt.Sprint(port))
}
