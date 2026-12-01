package netsim

import (
	"sync"
	"testing"
	"time"
)

func TestLinkRateAndDelay(t *testing.T) {
	var mu sync.Mutex
	var arrivals []time.Duration
	start := time.Now()
	l := NewLink(1.25e6, 50*time.Millisecond, 0, func(f []byte) {
		mu.Lock()
		arrivals = append(arrivals, time.Since(start))
		mu.Unlock()
	})
	defer l.Close()
	for i := 0; i < 120; i++ {
		_ = l.Send(make([]byte, 1250))
	}
	time.Sleep(300 * time.Millisecond)
	mu.Lock()
	defer mu.Unlock()
	if n := len(arrivals); n < 99 || n > 101 {
		t.Fatalf("%d frames arrived, want ~100 (queue limit)", n)
	}
	ms := time.Millisecond
	if a := arrivals[0]; a < 41*ms || a > 61*ms {
		t.Fatalf("first arrival %v, want ~51ms", a)
	}
	if a := arrivals[len(arrivals)-1]; a < 135*ms || a > 165*ms {
		t.Fatalf("last arrival %v, want ~150ms", a)
	}
}

func TestLinkDownDrops(t *testing.T) {
	var mu sync.Mutex
	n := 0
	l := NewLink(1e6, time.Millisecond, 0, func([]byte) { mu.Lock(); n++; mu.Unlock() })
	defer l.Close()
	l.SetDown(true)
	_ = l.Send(make([]byte, 100))
	l.SetDown(false)
	_ = l.Send(make([]byte, 100))
	time.Sleep(50 * time.Millisecond)
	mu.Lock()
	defer mu.Unlock()
	if n != 1 {
		t.Fatalf("delivered %d, want 1", n)
	}
}

func TestLinkLoss(t *testing.T) {
	var mu sync.Mutex
	n := 0
	l := NewLink(1e9, 0, 0.3, func([]byte) { mu.Lock(); n++; mu.Unlock() })
	defer l.Close()
	for i := 0; i < 2000; i++ {
		_ = l.Send(make([]byte, 10))
	}
	time.Sleep(50 * time.Millisecond)
	mu.Lock()
	defer mu.Unlock()
	if n < 1250 || n > 1550 {
		t.Fatalf("delivered %d of 2000 at 30%% loss", n)
	}
}
