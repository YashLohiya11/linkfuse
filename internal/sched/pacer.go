package sched

import "time"

// Pacing gains, in the style of BBR. During startup the pacer sends at
// startupGain Ã— the measured rate to find the link's capacity fast, then
// drains the queue that built up. After that it cycles: one interval
// probing above the rate, one draining below it, then six at the rate. Sending mostly at the measured rate keeps the
// link's own queue short, so a full link pushes overflow onto the others.
const (
	startupGain   = 2.0
	startupGrowth = 1.1  // startup ends when the rate stops growing this much...
	startupStalls = 3    // ...for this many busy updates in a row
	drainGain     = 0.75 // then this gain drains the queue startup built...
	drainSteps    = 3    // ...for this many updates

	startupMaxQueue = 10 * time.Millisecond // startup ends once this much queue builds
	maxQueue        = 30 * time.Millisecond // above this, skip probing and drain
	busyFloor       = 125000.0              // pacing floor for a busy, queued link (1 Mbit/s)
)

var cycleGains = [...]float64{1.25, 0.85, 1, 1, 1, 1, 1, 1}

// Pacer is a token bucket that limits how fast one link sends.
// SetRate is called once per ack interval with the measured delivery rate.
type Pacer struct {
	rate   float64 // bytes/sec
	tokens float64
	last   time.Time

	startup bool
	best    float64
	stalls  int
	drain   int
	phase   int
	limited bool // the pacer held a packet back since the last SetRate
}

// NewPacer returns a pacer in startup at startupGain x MinRate.
func NewPacer() *Pacer {
	p := &Pacer{startup: true}
	p.rate = startupGain * MinRate
	return p
}

// SetRate updates the pacing rate from the measured delivery rate and the
// link's current queueing delay (latest RTT minus the lowest recent RTT).
func (p *Pacer) SetRate(measured float64, queueDelay time.Duration) {
	limited := p.limited
	// The MinRate floor is for lightly used links. A busy link that shows
	// a queue really is that slow; pace it at what it delivers.
	floor := MinRate
	if limited && queueDelay > startupMaxQueue {
		floor = busyFloor
	}
	base := max(measured, floor)
	p.limited = false
	if p.startup {
		// The rate only "stopped growing" if the link was busy; when the
		// sender has little to send (TCP slow start), that says nothing.
		// A growing queue means the link is full, whatever the rate says.
		if measured >= p.best*startupGrowth && measured > 0 {
			p.best, p.stalls = measured, 0
		} else if limited {
			p.stalls++
		}
		if limited && queueDelay > startupMaxQueue {
			p.stalls = startupStalls
		}
		if p.stalls < startupStalls {
			p.rate = startupGain * base
			return
		}
		p.startup = false
		p.drain = drainSteps
		p.phase = -1
	}
	if p.drain > 0 {
		p.drain--
		p.rate = drainGain * base
		return
	}
	p.phase = (p.phase + 1) % len(cycleGains)
	gain := cycleGains[p.phase]
	if queueDelay > maxQueue && gain > 1 {
		gain = cycleGains[1] // a queue is already standing: drain, don't probe
	}
	p.rate = gain * base
}

// Rate returns the current pacing rate in bytes/sec.
func (p *Pacer) Rate() float64 { return p.rate }

// burst is how much may go out back-to-back: 5ms worth (timers, on Windows
// especially, are too coarse to send a fast link's packets one by one), but
// at least only one full packet. Some links (a mobile carrier's policer,
// measured on the first real run) drop any packet that follows another
// within a few ms; at their slow rates 5ms is one packet, so their packets
// go out one at a time, evenly spaced.
func (p *Pacer) burst() float64 { return max(p.rate*0.005, maxFrame) }

const maxFrame = 1500 // bytes: the largest frame LinkFuse sends

// Allow spends n bytes of tokens and returns (0, true) if they are
// available; otherwise it returns how long until they will be, and false.
func (p *Pacer) Allow(n int, now time.Time) (time.Duration, bool) {
	wait, ok := p.Wait(n, now)
	if ok {
		p.tokens -= float64(n)
	}
	return wait, ok
}

// Wait is like Allow but does not spend the tokens.
func (p *Pacer) Wait(n int, now time.Time) (time.Duration, bool) {
	if p.last.IsZero() {
		p.tokens = p.burst() // a fresh bucket starts full at the current rate
	} else if dt := now.Sub(p.last).Seconds(); dt > 0 {
		p.tokens = min(p.burst(), p.tokens+p.rate*dt)
	}
	p.last = now
	need := float64(n)
	const eps = 1e-6
	if p.tokens+eps >= need {
		return 0, true
	}
	p.limited = true
	wait := (need - p.tokens) / p.rate
	return time.Duration(wait * float64(time.Second)), false
}
