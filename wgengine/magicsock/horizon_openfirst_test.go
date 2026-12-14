// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

package magicsock

import (
	"testing"
	"time"

	"tailscale.com/tstime/mono"
)

func TestHorizonOpenFirst(t *testing.T) {
	now := mono.Now()
	wall := time.Now()
	ago := func(d time.Duration) mono.Time { return now.Add(-d) }
	tests := []struct {
		name               string
		answered           bool
		lastPing, openedAt mono.Time
		rxPing             time.Time
		want               hzOpenStep
	}{
		{name: "cold endpoint: opener and CallMeMaybe first", want: hzOpenNow},
		{name: "the peer answered our CallMeMaybe: probe now", answered: true, openedAt: ago(time.Second), want: hzPingNow},
		{name: "the peer reached us from there: probe now", rxPing: wall.Add(-5 * time.Second), want: hzPingNow},
		{name: "we probed it a moment ago: our router still has the record", lastPing: ago(5 * time.Second), want: hzPingNow},
		{name: "our record has gone: open again", lastPing: ago(hzWarmFor + time.Second), want: hzOpenNow},
		{name: "opener out, no answer yet: hold", openedAt: ago(500 * time.Millisecond), want: hzHold},
		{name: "no answer after 20 s: still hold, never a probe on a timer", openedAt: ago(20 * time.Second), want: hzHold},
		{name: "no answer for the whole wait: open and ask again", openedAt: ago(hzWarmFor + time.Second), want: hzOpenNow},
		{name: "held, then the peer's probe arrives: probe at once", openedAt: ago(300 * time.Millisecond), rxPing: wall.Add(-100 * time.Millisecond), want: hzPingNow},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := hzOpenFirst(now, wall, tt.answered, tt.lastPing, tt.openedAt, tt.rxPing); got != tt.want {
				t.Errorf("got %v, want %v", got, tt.want)
			}
		})
	}
}

// A CallMeMaybe answers ours only shortly after ours, never before it.
func TestHorizonAnswered(t *testing.T) {
	now := mono.Now()
	if !hzAnswered(now, now.Add(-200*time.Millisecond), now.Add(-time.Second)) {
		t.Fatal("an answer 0.8 s after our CallMeMaybe not recognised")
	}
	if hzAnswered(now, now.Add(-200*time.Millisecond), 0) {
		t.Fatal("a CallMeMaybe without ours before it counted as an answer")
	}
	if hzAnswered(now, now.Add(-time.Second), now) {
		t.Fatal("a CallMeMaybe from before ours counted as an answer")
	}
	if hzAnswered(now, now.Add(-200*time.Millisecond), now.Add(-200*time.Millisecond-hzAnswerWithin)) {
		t.Fatal("a CallMeMaybe long after ours counted as an answer")
	}
}

// An answer to a CallMeMaybe that carried endpoints we no longer have does not count: the peer opened
// towards the old ones (staging, 2026-12-14: our learned port came after our CallMeMaybe).
func TestHorizonAnswerNeedsUnchangedEndpoints(t *testing.T) {
	c := newConn(t.Logf)
	de := &endpoint{c: c}
	now := mono.Now()
	de.hz.cmmSentAt = now.Add(-time.Second)
	de.hz.cmmGen = c.hzEpGen.Load()
	de.hz.cmmAt = now.Add(-500 * time.Millisecond)
	if !de.hzAnsweredLocked(now) {
		t.Fatal("answer with unchanged endpoints not recognised")
	}
	c.hzEpGen.Add(1) // our endpoints changed after our CallMeMaybe
	if de.hzAnsweredLocked(now) {
		t.Fatal("answer to a CallMeMaybe with old endpoints counted")
	}
}

// The probe an answer lets out waits until a peer reported the address it sees after our endpoints changed, at most hzSettle.
func TestHorizonSettled(t *testing.T) {
	c := newConn(t.Logf)
	now := mono.Now()
	if !c.hzSettled(now) {
		t.Fatal("no endpoint change recorded: must not wait")
	}
	c.hzEpSetAt.Store(int64(now.Add(-time.Second)))
	if c.hzSettled(now) {
		t.Fatal("endpoints changed 1 s ago, nothing confirmed: must wait")
	}
	c.hzReflectedAt.Store(int64(now.Add(-500 * time.Millisecond)))
	if !c.hzSettled(now) {
		t.Fatal("a peer reported our address after the change: must not wait")
	}
	c.hzReflectedAt.Store(0)
	if !c.hzSettled(now.Add(hzSettle)) {
		t.Fatalf("must not wait longer than %v", hzSettle)
	}
}

// While a port a peer reported is not yet in our endpoints, nothing counts as settled; the endpoint change
// that adds it settles at once (staging, 2026-12-14: a CallMeMaybe sent in that moment carried the old port).
func TestHorizonPendingPort(t *testing.T) {
	c := newConn(t.Logf)
	now := mono.Now()
	c.hzPendingAt.Store(int64(now))
	if c.hzSettled(now) {
		t.Fatal("settled while a learned port is pending")
	}
	c.hzEndpointsChanged()
	if c.hzPendingNow(mono.Now()) || !c.hzSettled(mono.Now()) {
		t.Fatal("the endpoint change that adds the learned port must settle at once")
	}
}

// A learned port that never reaches our endpoints (a failed update) holds handshakes back for hzPendingFor only.
func TestHorizonPendingExpires(t *testing.T) {
	c := newConn(t.Logf)
	now := mono.Now()
	c.hzPendingAt.Store(int64(now.Add(-hzPendingFor)))
	if c.hzPendingNow(now) {
		t.Fatalf("still pending after %v", hzPendingFor)
	}
}
