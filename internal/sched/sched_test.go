package sched

import (
	"testing"
	"time"
)

const ms = time.Millisecond

func pick(t *testing.T, links []LinkState) uint8 {
	t.Helper()
	i, ok := Pick(links, 1400)
	if !ok {
		t.Fatal("no link picked")
	}
	return links[i].ID
}

func TestPickPrefersFaster(t *testing.T) {
	l := []LinkState{{ID: 0, RTT: 20 * ms, Rate: 1.25e6, Alive: true}, {ID: 1, RTT: 20 * ms, Rate: 1.875e6, Alive: true}}
	if pick(t, l) != 1 {
		t.Fatal("want faster link")
	}
}

func TestPickRespectsQueue(t *testing.T) {
	l := []LinkState{{ID: 0, RTT: 20 * ms, Rate: 1.25e6, Alive: true}, {ID: 1, RTT: 20 * ms, Rate: 1.875e6, Queued: 60000, Alive: true}}
	if pick(t, l) != 0 {
		t.Fatal("want link with empty queue")
	}
}

func TestPickRTTMatters(t *testing.T) {
	l := []LinkState{{ID: 0, RTT: 20 * ms, Rate: 1.25e6, Alive: true}, {ID: 1, RTT: 400 * ms, Rate: 1.875e6, Alive: true}}
	if pick(t, l) != 0 {
		t.Fatal("want low-RTT link")
	}
}

func TestPickSkipsDead(t *testing.T) {
	l := []LinkState{{ID: 0, RTT: 20 * ms, Rate: 1.25e6, Alive: true}, {ID: 1, RTT: 20 * ms, Rate: 1.875e6}}
	if pick(t, l) != 0 {
		t.Fatal("picked dead link")
	}
	l[0].Alive = false
	if _, ok := Pick(l, 1400); ok {
		t.Fatal("picked with all links dead")
	}
}

func TestPickDropsLossy(t *testing.T) {
	l := []LinkState{
		{ID: 0, RTT: 20 * ms, Rate: 1.25e6, Queued: 100000, Loss: 0.01, Alive: true},
		{ID: 1, RTT: 20 * ms, Rate: 1.875e6, Loss: 0.3, Alive: true},
	}
	if pick(t, l) != 0 {
		t.Fatal("picked lossy link")
	}
	l[0].Loss = 0.3
	if pick(t, l) != 1 {
		t.Fatal("both lossy: want best by arrival time")
	}
}

func TestPickUnknownRate(t *testing.T) {
	l := []LinkState{{ID: 0, Alive: true}, {ID: 1, Alive: true}}
	if pick(t, l) != 0 {
		t.Fatal("tie should pick lowest ID")
	}
}

func TestPacer(t *testing.T) {
	t0 := time.Unix(1000, 0)
	p := NewPacer()
	p.SetRate(1e6 / 1.25) // pacing rate 1e6 B/s, burst 5000
	if _, ok := p.Allow(5000, t0); !ok {
		t.Fatal("burst not allowed")
	}
	wait, ok := p.Allow(1400, t0)
	if ok || wait < 1390*time.Microsecond || wait > 1410*time.Microsecond {
		t.Fatalf("wait %v ok %v", wait, ok)
	}
	if _, ok := p.Allow(1400, t0.Add(1400*time.Microsecond)); !ok {
		t.Fatal("not allowed after wait")
	}
}

func TestPacerWaitDoesNotSpend(t *testing.T) {
	t0 := time.Unix(1000, 0)
	p := NewPacer()
	p.SetRate(1e6 / 1.25)
	if w, ok := p.Wait(5000, t0); !ok || w != 0 {
		t.Fatalf("wait %v ok %v", w, ok)
	}
	if _, ok := p.Allow(5000, t0); !ok {
		t.Fatal("Wait spent tokens")
	}
	if w, ok := p.Wait(1000, t0); ok || w < 990*time.Microsecond || w > 1010*time.Microsecond {
		t.Fatalf("wait %v ok %v", w, ok)
	}
}

func TestPacerMinRate(t *testing.T) {
	p := NewPacer()
	p.SetRate(0)
	if p.Rate() != MinRate*1.25 {
		t.Fatalf("rate %v", p.Rate())
	}
}
