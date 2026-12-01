// Package netsim simulates a one-way network link with a rate limit,
// a fixed delay, random loss and a drop-tail queue. It is for tests.
package netsim

import (
	"math/rand/v2"
	"sync"
	"time"
)

const queueTime = 100 * time.Millisecond // queue holds this much at full rate

type inflight struct {
	at    time.Time
	frame []byte
}

// Link is a one-way simulated link. It implements engine.PacketLink.
type Link struct {
	rate    float64 // bytes/sec
	delay   time.Duration
	loss    float64
	deliver func([]byte)

	mu        sync.Mutex
	busyUntil time.Time
	down      bool
	closed    bool
	ch        chan inflight
	done      chan struct{}
}

// NewLink starts a link that serves frames at rateBps bytes/sec, then
// delivers each after `delay`, losing a `loss` fraction at random.
func NewLink(rateBps float64, delay time.Duration, loss float64, deliver func(frame []byte)) *Link {
	l := &Link{
		rate: rateBps, delay: delay, loss: loss, deliver: deliver,
		ch: make(chan inflight, 65536), done: make(chan struct{}),
	}
	go l.run()
	return l
}

// Send queues a frame. Frames over the queue limit, lost frames and frames
// sent while the link is down are dropped silently, like a real network.
func (l *Link) Send(frame []byte) error {
	now := time.Now()
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.down || l.closed || (l.loss > 0 && rand.Float64() < l.loss) {
		return nil
	}
	start := l.busyUntil
	if start.Before(now) {
		start = now
	}
	queued := start.Sub(now).Seconds() * l.rate
	if queued+float64(len(frame)) > queueTime.Seconds()*l.rate {
		return nil
	}
	finish := start.Add(time.Duration(float64(len(frame)) / l.rate * float64(time.Second)))
	l.busyUntil = finish
	l.ch <- inflight{finish.Add(l.delay), append([]byte(nil), frame...)}
	return nil
}

// SetDown makes the link drop everything (true) or work again (false).
// Frames already in flight still arrive unless the link is down when they would.
func (l *Link) SetDown(down bool) {
	l.mu.Lock()
	l.down = down
	l.mu.Unlock()
}

// Close stops the link.
func (l *Link) Close() {
	l.mu.Lock()
	if !l.closed {
		l.closed = true
		close(l.done)
	}
	l.mu.Unlock()
}

func (l *Link) run() {
	timer := time.NewTimer(time.Hour)
	defer timer.Stop()
	for {
		var f inflight
		select {
		case <-l.done:
			return
		case f = <-l.ch:
		}
		if d := time.Until(f.at); d > 0 {
			timer.Reset(d)
			select {
			case <-l.done:
				return
			case <-timer.C:
			}
		}
		l.mu.Lock()
		down := l.down
		l.mu.Unlock()
		if !down {
			l.deliver(f.frame)
		}
	}
}
