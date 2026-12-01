package sched

import (
	"testing"
	"time"
)

// A mobile carrier's policer dropped packets that followed another within
// 2-5ms (measured on the first real run). On a slow link the pacer must
// space every packet out instead of sending small bursts.
func TestPacerNoBurstsOnSlowLinks(t *testing.T) {
	t0 := time.Unix(1000, 0)
	p := NewPacer()
	p.rate = 312500 // 2.5 Mbit/s
	if _, ok := p.Allow(1438, t0); !ok {
		t.Fatal("first packet not allowed")
	}
	w, ok := p.Allow(1438, t0)
	if ok || w < 4*time.Millisecond {
		t.Fatalf("second packet allowed after %v (ok=%v); want about 4.6ms of spacing", w, ok)
	}
}

func TestPacerStartupIgnoresAppLimited(t *testing.T) {
	p := NewPacer()
	p.SetRate(1e6, 0)
	for i := 0; i < 10; i++ {
		p.SetRate(1e6, 0) // no growth, but the pacer never held anything back
	}
	if p.Rate() != startupGain*1e6 {
		t.Fatalf("left startup while app-limited: rate %v", p.Rate())
	}
}

func TestPacerStartupDrainCycle(t *testing.T) {
	p := NewPacer()
	step := func(measured, want float64) {
		t.Helper()
		p.limited = true // the link was busy: the pacer held packets back
		p.SetRate(measured, 0)
		if p.Rate() != want {
			t.Fatalf("SetRate(%v): rate %v, want %v", measured, p.Rate(), want)
		}
	}
	// Startup while the measured rate grows by >= 10%.
	step(100000, startupGain*MinRate)
	step(1e6, startupGain*1e6)
	// Two busy updates without growth: still startup.
	step(1e6, startupGain*1e6)
	step(1e6, startupGain*1e6)
	// The third leaves startup and drains for drainSteps updates.
	for i := 0; i < drainSteps; i++ {
		step(1e6, drainGain*1e6)
	}
	// Then cycle 1.25, 0.85, 1 x6, and around again.
	for _, w := range []float64{1.25e6, 0.85e6, 1e6, 1e6, 1e6, 1e6, 1e6, 1e6, 1.25e6} {
		step(1e6, w)
	}
}

func TestPacerStartupEndsOnQueue(t *testing.T) {
	p := NewPacer()
	p.limited = true
	p.SetRate(1e6, 0)
	p.limited = true
	p.SetRate(2e6, 15*time.Millisecond) // still growing, but a queue is building
	if p.Rate() != drainGain*2e6 {
		t.Fatalf("rate %v, want drain at %v", p.Rate(), drainGain*2e6)
	}
}

// The 4 Mbit/s floor is for lightly used links. A busy link with a queue
// really is that slow (review finding: floor over-fed slow hotspots).
func TestPacerFloorOnlyWhenNotQueued(t *testing.T) {
	p := NewPacer()
	p.startup, p.phase = false, 2 // steady, gain 1 next
	p.limited = true
	p.SetRate(200000, 20*time.Millisecond)
	if p.Rate() != 200000 {
		t.Fatalf("busy, queued 1.6 Mbit/s link paced at %v, want 200000", p.Rate())
	}
	q := NewPacer()
	q.startup, q.phase = false, 2
	q.SetRate(200000, 0) // lightly used
	if q.Rate() != MinRate {
		t.Fatalf("idle link paced at %v, want the floor %v", q.Rate(), MinRate)
	}
}

func TestPacerDrainsInsteadOfProbingWhenQueued(t *testing.T) {
	p := NewPacer()
	p.startup = false
	p.phase = len(cycleGains) - 1 // next step would probe at 1.25
	p.SetRate(1e6, 40*time.Millisecond)
	if p.Rate() != 0.85e6 {
		t.Fatalf("rate %v, want 0.85e6 while queued", p.Rate())
	}
}
