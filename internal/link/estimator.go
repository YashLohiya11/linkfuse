// Package link estimates the health of one path: RTT, delivery rate,
// loss and liveness.
package link

import (
	"time"

	"github.com/YashLohiya11/linkfuse/internal/proto"
)

const (
	window     = time.Second     // loss looks back this far
	rateWindow = 5 * time.Second // Rate is the max sample over this long
	rateSpan   = 100 * time.Millisecond
	deadAfter  = time.Second // link is down after this long without a frame
)

const (
	minRTTWindow = 10 * time.Second
	probation    = 500 * time.Millisecond
	minSilence   = 200 * time.Millisecond
)

type rttSample struct {
	at  time.Time
	rtt time.Duration
}

type byteAck struct {
	at    time.Time // peer's clock
	bytes uint64
}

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
	srtt    time.Duration
	rttvar  time.Duration
	lastRTT time.Duration
	rttHist []rttSample

	bytesSent   uint64
	packetsSent uint64
	sent        []sentSample

	byteAcks  []byteAck
	rates     []rateSample
	acks      []ackSample
	loss      float64
	lastRecv  time.Time
	upSince   time.Time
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
	if !e.Alive(now) {
		e.upSince = now // (re)starting probation
	}
	e.lastRecv, e.everRecv = now, true
}

// Responsive reports whether the link has been heard from recently enough
// to keep giving it data: within max(200ms, 2×SRTT + 4×RTTVar). Probes and
// acks arrive every 50ms, so a dead link is noticed long before it counts
// as down (Alive, 1s), and little data is lost into it.
func (e *Estimator) Responsive(now time.Time) bool {
	limit := max(minSilence, 2*e.srtt+4*e.rttvar)
	return e.everRecv && now.Sub(e.lastRecv) < limit
}

// Seasoned reports whether the link has been up long enough (0.5s) for
// its loss and RTT to mean something.
func (e *Estimator) Seasoned(now time.Time) bool {
	return e.Alive(now) && now.Sub(e.upSince) >= probation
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
	e.lastRTT = s
	e.rttHist = append(e.rttHist, rttSample{now, s})
	i := 0
	for i < len(e.rttHist)-1 && now.Sub(e.rttHist[i].at) > minRTTWindow {
		i++
	}
	e.rttHist = e.rttHist[i:]
	if e.srtt == 0 {
		e.srtt, e.rttvar = s, s/2
	} else {
		diff := e.srtt - s
		if diff < 0 {
			diff = -diff
		}
		e.rttvar = e.rttvar*3/4 + diff/4
		e.srtt += (s - e.srtt) / 8
	}
}

// QueueDelay is how much the latest RTT sample exceeds the lowest one in
// the last 10s: roughly how long packets now wait in the link's queue.
func (e *Estimator) QueueDelay() time.Duration {
	if len(e.rttHist) == 0 {
		return 0
	}
	lo := e.rttHist[0].rtt
	for _, s := range e.rttHist {
		lo = min(lo, s.rtt)
	}
	return e.lastRTT - lo
}

// RTTVar returns the RTT variation (RFC 6298), or 0 before the first sample.
func (e *Estimator) RTTVar() time.Duration { return e.rttvar }

// OnAck records the peer's cumulative receive counters for this link.
func (e *Estimator) OnAck(a proto.AckEntry, now time.Time) {
	// Rate sample: bytes the peer received since the newest ack at least
	// rateSpan older, timed on the peer's clock (when the frames arrived
	// there), so jitter on the way back cannot inflate it.
	peer := time.Unix(0, a.RecvNanos)
	rb := -1
	for k, b := range e.byteAcks {
		if !b.at.After(peer.Add(-rateSpan)) {
			rb = k
		}
	}
	if rb >= 0 {
		b := e.byteAcks[rb]
		if dt := peer.Sub(b.at); dt > 0 && a.Bytes >= b.bytes {
			e.rates = append(e.rates, rateSample{now, float64(a.Bytes-b.bytes) / dt.Seconds()})
		}
		e.byteAcks = e.byteAcks[rb:]
	}
	if k := len(e.byteAcks); k == 0 || peer.After(e.byteAcks[k-1].at) {
		e.byteAcks = append(e.byteAcks, byteAck{peer, a.Bytes})
	}
	rcut := now.Add(-rateWindow)
	i := 0
	for i < len(e.rates) && e.rates[i].at.Before(rcut) {
		i++
	}
	e.rates = e.rates[i:]
	cut := now.Add(-window)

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
