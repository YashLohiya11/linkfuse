// Package sched decides which link each packet goes out on, and paces
// each link so its queue does not build up.
package sched

import "time"

const (
	// MinRate (bytes/sec, 4 Mbit/s) is assumed for links with no
	// measurement yet, and pacing never goes below it. Lightly used links
	// (the TCP-ACK direction of a download carries ~100 KB/s at 25 Mbit/s)
	// would otherwise be paced at their low past usage and throttle ACKs
	// the moment traffic shifts onto them.
	MinRate = 500000.0
	// LossCutoff drops a link whose loss is at least this, when a better link exists.
	LossCutoff = 0.2
)

// LinkState is what the picker knows about one link.
type LinkState struct {
	ID     uint8
	RTT    time.Duration
	Rate   float64 // bytes/sec
	Queued int     // bytes waiting in this link's send queue
	Loss   float64
	Alive  bool
	New    bool // on probation: up too briefly for its loss to be known
}

// Pick returns the index of the link where a packet of `size` bytes is
// expected to arrive first, or false if no link is usable.
//
// Links are filtered first, so one bad link cannot make bonding slower
// than the best link alone:
//   - links on probation are skipped while a seasoned link exists; when
//     every link is new (session start), only the single best one is used;
//   - links with no RTT sample are skipped while a measured one exists;
//   - links losing LossCutoff or more are skipped while a better one exists.
func Pick(links []LinkState, size int) (int, bool) {
	haveSeasoned, haveRTT := false, false
	for _, l := range links {
		if l.Alive && !l.New {
			haveSeasoned = true
		}
		if l.Alive && l.RTT > 0 {
			haveRTT = true
		}
	}
	usable := func(l LinkState) bool {
		return l.Alive && (!haveSeasoned || !l.New) && (!haveRTT || l.RTT > 0)
	}
	haveGood := false
	for _, l := range links {
		if usable(l) && l.Loss < LossCutoff {
			haveGood = true
		}
	}
	eligible := func(l LinkState) bool { return usable(l) && (!haveGood || l.Loss < LossCutoff) }

	if !haveSeasoned {
		// Session start: one link only, the lowest RTT (then lowest ID).
		best := -1
		for i, l := range links {
			if eligible(l) && (best < 0 || l.RTT < links[best].RTT ||
				(l.RTT == links[best].RTT && l.ID < links[best].ID)) {
				best = i
			}
		}
		return best, best >= 0
	}

	best, bestT := -1, 0.0
	for i, l := range links {
		if !eligible(l) {
			continue
		}
		rate := max(l.Rate, MinRate)
		t := float64(l.Queued+size)/rate + l.RTT.Seconds()/2
		if best < 0 || t < bestT || (t == bestT && l.ID < links[best].ID) {
			best, bestT = i, t
		}
	}
	return best, best >= 0
}
