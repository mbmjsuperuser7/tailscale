// Copyright (c) PRVIS. Tests for the relay behind the TLS load balancer, 2026-12-10.
// SPDX-License-Identifier: BSD-3-Clause

package main

import (
	"io"
	"net"
	"net/netip"
	"testing"
	"time"
)

func TestParseProxyV1(t *testing.T) {
	good := map[string]string{
		"PROXY TCP4 203.0.113.7 192.168.1.32 51234 443\r\n": "203.0.113.7:51234",
		"PROXY TCP6 2001:db8::7 2001:db8::1 51234 443\r\n":  "[2001:db8::7]:51234",
	}
	for in, want := range good {
		a, err := parseProxyV1(in)
		if err != nil || a.String() != want {
			t.Errorf("%q: got %v, %v; want %s", in, a, err, want)
		}
	}
	bad := []string{
		"PROXY UNKNOWN\r\n",
		"PROXY TCP4 203.0.113.7 192.168.1.32 51234 443\n",
		"PROXY TCP4 2001:db8::7 192.168.1.32 51234 443\r\n",
		"PROXY TCP6 203.0.113.7 2001:db8::1 51234 443\r\n",
		"PROXY TCP4 203.0.113.7 192.168.1.32 0 443\r\n",
		"PROXY TCP4 203.0.113.7 192.168.1.32 65536 443\r\n",
		"PROXY TCP4 203.0.113.7 192.168.1.32 0443 443\r\n",
		"PROXY TCP4 203.0.113.7 192.168.1.32 51234\r\n",
		"GET / HTTP/1.1\r\n",
		"PROXY TCP4 not-an-ip 192.168.1.32 51234 443\r\n",
	}
	for _, in := range bad {
		if a, err := parseProxyV1(in); err == nil {
			t.Errorf("%q accepted as %v", in, a)
		}
	}
}

func TestParseProxyFrom(t *testing.T) {
	p, err := parseProxyFrom("127.0.0.1, 10.0.0.0/8")
	if err != nil || len(p) != 2 || p[0] != netip.MustParsePrefix("127.0.0.1/32") {
		t.Fatalf("got %v, %v", p, err)
	}
	for _, bad := range []string{"", " , ", "lb.example"} {
		if _, err := parseProxyFrom(bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}

func listen(t *testing.T, trusted string) (*proxyListener, chan net.Conn) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	p, err := parseProxyFrom(trusted)
	if err != nil {
		t.Fatal(err)
	}
	pl := newProxyListener(ln, p)
	got := make(chan net.Conn, 1)
	go func() {
		c, err := pl.Accept()
		if err == nil {
			got <- c
		}
		close(got)
	}()
	t.Cleanup(func() { pl.Close() })
	return pl, got
}

func TestProxyListenerKeepsDeviceAddress(t *testing.T) {
	pl, got := listen(t, "127.0.0.1")
	c, err := net.Dial("tcp", pl.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	// Header and payload in separate writes: the header may arrive split from the TLS bytes.
	c.Write([]byte("PROXY TCP4 203.0.113.7 192.168.1.32 51234 443\r\n"))
	time.Sleep(20 * time.Millisecond)
	c.Write([]byte("\x16\x03\x01hello"))
	sc := <-got
	if sc == nil {
		t.Fatal("trusted connection not accepted")
	}
	if sc.RemoteAddr().String() != "203.0.113.7:51234" {
		t.Errorf("RemoteAddr = %v, want the device address", sc.RemoteAddr())
	}
	buf := make([]byte, 8)
	if _, err := io.ReadFull(sc, buf); err != nil || string(buf) != "\x16\x03\x01hello" {
		t.Errorf("payload after the header: %q, %v", buf, err)
	}
}

func TestProxyListenerRefusesOthers(t *testing.T) {
	pl, got := listen(t, "10.9.9.9")
	c, err := net.Dial("tcp", pl.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, err := c.Read(make([]byte, 1)); err == nil {
		t.Error("a connection not from the load balancer was kept open")
	}
	pl.Close()
	if sc, ok := <-got; ok && sc != nil {
		t.Error("a connection not from the load balancer was accepted")
	}
}

func TestProxyConnBadHeaderClosed(t *testing.T) {
	pl, got := listen(t, "127.0.0.1")
	c, err := net.Dial("tcp", pl.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.Write([]byte("\x16\x03\x01 direct TLS without a header\r\n"))
	sc := <-got
	if _, err := sc.Read(make([]byte, 4)); err == nil {
		t.Error("connection without a valid PROXY header was served")
	}
	if sc.RemoteAddr().String() == "203.0.113.7:51234" {
		t.Error("unexpected address")
	}
}
