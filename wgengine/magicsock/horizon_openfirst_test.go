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
		name                                 string
		cmmAt, cmmSentAt, lastPing, openedAt mono.Time
		rxPing                               time.Time
		want                                 hzOpenStep
	}{
		{name: "cold endpoint, our initiative: opener first", want: hzOpenNow},
		{name: "the peer answered our CallMeMaybe: its side is open, probe now", cmmSentAt: ago(1500 * time.Millisecond), cmmAt: ago(time.Second), openedAt: ago(1500 * time.Millisecond), want: hzPingNow},
		{name: "the peer asked first: open our side and answer, hold the probe", cmmAt: ago(100 * time.Millisecond), want: hzOpenNow},
		{name: "a CallMeMaybe long after ours is no answer", cmmSentAt: ago(hzAnswerWithin + 2*time.Second), cmmAt: ago(time.Second), want: hzOpenNow},
		{name: "an old CallMeMaybe does not count", cmmSentAt: ago(hzCMMRecent + 2*time.Second), cmmAt: ago(hzCMMRecent + time.Second), want: hzOpenNow},
		{name: "the peer reached us from there", rxPing: wall.Add(-5 * time.Second), want: hzPingNow},
		{name: "we probed it a moment ago: our router still has the record", lastPing: ago(5 * time.Second), want: hzPingNow},
		{name: "our record has gone: open again", lastPing: ago(hzWarmFor + time.Second), want: hzOpenNow},
		{name: "opener out, peer not seen yet: hold", openedAt: ago(500 * time.Millisecond), want: hzHold},
		{name: "opener out for the whole lead: probe", openedAt: ago(hzOpenLead), want: hzPingNow},
		{name: "opener long gone: open again", openedAt: ago(hzWarmFor + time.Second), want: hzOpenNow},
		{name: "held opener, then the peer's probe arrives: probe at once", openedAt: ago(300 * time.Millisecond), rxPing: wall.Add(-100 * time.Millisecond), want: hzPingNow},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := hzOpenFirst(now, wall, tt.cmmAt, tt.cmmSentAt, tt.lastPing, tt.openedAt, tt.rxPing); got != tt.want {
				t.Errorf("got %v, want %v", got, tt.want)
			}
		})
	}
}

// The lead must be long enough for the peer to get our CallMeMaybe and probe us, and short enough
// that our record on the router (hzWarmFor) is still there when our own probe follows.
func TestHorizonOpenFirstTimes(t *testing.T) {
	if hzOpenLead >= hzWarmFor || hzWarmFor >= 30*time.Second {
		t.Fatalf("hzOpenLead %v must be below hzWarmFor %v, and that below the 30 s UDP record lifetime", hzOpenLead, hzWarmFor)
	}
}

// During a punch round public probes are held back; a CallMeMaybe that answers ours still lets them out.
func TestHorizonAnswerLetsProbesOutInARound(t *testing.T) {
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
}
