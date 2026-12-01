package sched

import "time"

const pacingGain = 1.25

// Pacer is a token bucket that limits how fast one link sends.
type Pacer struct {
	rate   float64 // bytes/sec
	tokens float64
	last   time.Time
}

// NewPacer returns a pacer at the starting rate (1.25 × MinRate).
func NewPacer() *Pacer {
	p := &Pacer{}
	p.SetRate(0)
	return p
}

// SetRate sets the pacing rate to 1.25 × max(measured, MinRate).
func (p *Pacer) SetRate(measured float64) {
	p.rate = pacingGain * max(measured, MinRate)
}

// Rate returns the current pacing rate in bytes/sec.
func (p *Pacer) Rate() float64 { return p.rate }

func (p *Pacer) burst() float64 { return max(p.rate*0.005, 3000) }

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
	} else {
		if dt := now.Sub(p.last).Seconds(); dt > 0 {
			p.tokens = min(p.burst(), p.tokens+p.rate*dt)
		}
	}
	p.last = now
	need := float64(n)
	const eps = 1e-6
	if p.tokens+eps >= need {
		return 0, true
	}
	wait := (need - p.tokens) / p.rate
	return time.Duration(wait * float64(time.Second)), false
}
