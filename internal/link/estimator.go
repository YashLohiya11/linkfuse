// Package link estimates the health of one path: RTT, delivery rate,
// loss and liveness.
package link

import (
	"time"

	"github.com/YashLohiya11/linkfuse/internal/proto"
)

const (
	window    = time.Second // rate and loss look back this far
	deadAfter = time.Second // link is down after this long without a frame
)

type rateSample struct {
	at   time.Time
	rate float64
}

type sentSample struct {
	at      time.Time
	packets uint64
}

type ackSample struct {
	at      time.Time
	peer    uint64 // peer's cumulative packets received
	sentRef uint64 // our cumulative packets sent as of (at - RTT)
}

// Estimator tracks one link. It is not safe for concurrent use.
type Estimator struct {
	srtt time.Duration

	bytesSent   uint64
	packetsSent uint64
	sent        []sentSample

	lastAck   ackSample
	lastAckB  uint64
	haveAck   bool
	rates     []rateSample
	acks      []ackSample
	loss      float64
	lastRecv  time.Time
	everRecv  bool
	createdAt time.Time
}

// NewEstimator returns an estimator with no measurements.
func NewEstimator(now time.Time) *Estimator {
	return &Estimator{createdAt: now}
}

// OnSent records a frame of n bytes sent on this link.
func (e *Estimator) OnSent(n int, now time.Time) {
	e.bytesSent += uint64(n)
	e.packetsSent++
	if k := len(e.sent); k > 0 && now.Sub(e.sent[k-1].at) < time.Millisecond {
		e.sent[k-1].packets = e.packetsSent
	} else {
		e.sent = append(e.sent, sentSample{now, e.packetsSent})
	}
	// Keep a little more than window+RTT of history, plus one older sample.
	cut := now.Add(-3 * window)
	i := 0
	for i < len(e.sent)-1 && e.sent[i+1].at.Before(cut) {
		i++
	}
	e.sent = e.sent[i:]
}

// OnReceived records that an authenticated frame arrived on this link.
func (e *Estimator) OnReceived(now time.Time) {
	e.lastRecv, e.everRecv = now, true
}

// OnProbeReply records an RTT sample from an echoed probe.
func (e *Estimator) OnProbeReply(sentNanos int64, now time.Time) {
	s := now.Sub(time.Unix(0, sentNanos))
	if s < 0 {
		return
	}
	// A reply cannot take zero time; 0 only means the clock is coarser than
	// the RTT (common on Windows). Keep it positive so 0 still means "none".
	s = max(s, time.Microsecond)
	if e.srtt == 0 {
		e.srtt = s
	} else {
		e.srtt += (s - e.srtt) / 8
	}
}

// OnAck records the peer's cumulative receive counters for this link.
func (e *Estimator) OnAck(a proto.AckEntry, now time.Time) {
	if e.haveAck {
		if dt := now.Sub(e.lastAck.at); dt > 0 && a.Bytes >= e.lastAckB {
			e.rates = append(e.rates, rateSample{now, float64(a.Bytes-e.lastAckB) / dt.Seconds()})
		}
	}
	cut := now.Add(-window)
	i := 0
	for i < len(e.rates) && e.rates[i].at.Before(cut) {
		i++
	}
	e.rates = e.rates[i:]

	cur := ackSample{at: now, peer: a.Packets, sentRef: e.sentAsOf(now.Add(-e.srtt))}
	base := ackSample{at: e.createdAt}
	j := -1
	for k, s := range e.acks {
		if !s.at.After(cut) {
			j = k
		}
	}
	if j >= 0 {
		base = e.acks[j]
		e.acks = e.acks[j:]
	}
	// Without an RTT sample we cannot tell lost packets from ones in flight.
	if dSent := int64(cur.sentRef) - int64(base.sentRef); dSent > 0 && e.srtt > 0 {
		l := 1 - float64(int64(cur.peer)-int64(base.peer))/float64(dSent)
		e.loss = min(max(l, 0), 1)
	}
	e.acks = append(e.acks, cur)
	e.lastAck, e.lastAckB, e.haveAck = cur, a.Bytes, true
}

func (e *Estimator) sentAsOf(t time.Time) uint64 {
	var n uint64
	for _, s := range e.sent {
		if s.at.After(t) {
			break
		}
		n = s.packets
	}
	return n
}

// RTT returns the smoothed round-trip time, or 0 before the first sample.
func (e *Estimator) RTT() time.Duration { return e.srtt }

// Rate returns the max delivery rate (bytes/sec) seen over the last second.
func (e *Estimator) Rate() float64 {
	var r float64
	for _, s := range e.rates {
		r = max(r, s.rate)
	}
	return r
}

// Loss returns the fraction (0..1) of packets lost over the last second.
func (e *Estimator) Loss() float64 { return e.loss }

// Alive reports whether a frame arrived on this link within the last second.
func (e *Estimator) Alive(now time.Time) bool {
	return e.everRecv && now.Sub(e.lastRecv) < deadAfter
}

// BytesSent returns the total bytes sent on this link.
func (e *Estimator) BytesSent() uint64 { return e.bytesSent }
