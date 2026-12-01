// Package sched decides which link each packet goes out on, and paces
// each link so its queue does not build up.
package sched

import "time"

const (
	// MinRate (bytes/sec) is assumed for links with no measurement yet.
	MinRate = 125000.0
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
}

// Pick returns the index of the link where a packet of `size` bytes is
// expected to arrive first, or false if no link is usable.
func Pick(links []LinkState, size int) (int, bool) {
	haveGood := false
	for _, l := range links {
		if l.Alive && l.Loss < LossCutoff {
			haveGood = true
			break
		}
	}
	best, bestT := -1, 0.0
	for i, l := range links {
		if !l.Alive || (haveGood && l.Loss >= LossCutoff) {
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
