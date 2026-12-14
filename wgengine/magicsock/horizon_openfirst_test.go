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
		name                      string
		cmmAt, lastPing, openedAt mono.Time
		rxPing                    time.Time
		want                      hzOpenStep
	}{
		{name: "cold endpoint, our initiative: opener first", want: hzOpenNow},
		{name: "the peer just asked: its side is open, probe now", cmmAt: ago(time.Second), want: hzPingNow},
		{name: "an old CallMeMaybe does not count", cmmAt: ago(hzCMMRecent + time.Second), want: hzOpenNow},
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
			if got := hzOpenFirst(now, wall, tt.cmmAt, tt.lastPing, tt.openedAt, tt.rxPing); got != tt.want {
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
