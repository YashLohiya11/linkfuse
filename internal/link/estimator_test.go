package link

import (
	"math"
	"testing"
	"time"

	"github.com/YashLohiya11/linkfuse/internal/proto"
)

var t0 = time.Unix(1000, 0)

func at(ms float64) time.Time { return t0.Add(time.Duration(ms * float64(time.Millisecond))) }

func near(a, b, tol float64) bool { return math.Abs(a-b) <= tol }

func TestRTTEWMA(t *testing.T) {
	e := NewEstimator(t0)
	if e.RTT() != 0 {
		t.Fatal("RTT before samples")
	}
	e.OnProbeReply(t0.UnixNano(), at(100))
	if e.RTT() != 100*time.Millisecond {
		t.Fatalf("rtt %v", e.RTT())
	}
	e.OnProbeReply(at(100).UnixNano(), at(300))
	if e.RTT() != 112500*time.Microsecond {
		t.Fatalf("rtt %v", e.RTT())
	}
}

func TestRTTVar(t *testing.T) {
	e := NewEstimator(t0)
	e.OnProbeReply(t0.UnixNano(), at(100))
	if e.RTTVar() != 50*time.Millisecond {
		t.Fatalf("first rttvar %v, want srtt/2", e.RTTVar())
	}
	e.OnProbeReply(at(100).UnixNano(), at(300)) // sample 200ms, srtt was 100ms
	if e.RTTVar() != 62500*time.Microsecond {
		t.Fatalf("rttvar %v, want 62.5ms", e.RTTVar())
	}
}

// probes feeds one RTT sample per 50ms, starting at startMs.
func probes(e *Estimator, startMs float64, rtts ...float64) float64 {
	ms := startMs
	for _, r := range rtts {
		e.OnProbeReply(at(ms).UnixNano(), at(ms+r))
		ms += 50
	}
	return ms
}

func TestQueueDelaySeesQueue(t *testing.T) {
	e := NewEstimator(t0)
	if e.QueueDelay() != 0 {
		t.Fatal("queue delay before samples")
	}
	rtts := make([]float64, 0, 40)
	for i := 0; i < 20; i++ {
		rtts = append(rtts, 40)
	}
	for i := 0; i < 20; i++ {
		rtts = append(rtts, 100) // a queue builds: +60ms
	}
	probes(e, 0, rtts...)
	if q := e.QueueDelay(); q < 30*time.Millisecond {
		t.Fatalf("queue delay %v after RTT rose from 40 to 100ms, want >= 30ms", q)
	}
}

// Real Wi-Fi: RTT bounces 40/70ms with no queue building. That is jitter,
// not queueing (found on the first real run: pacing never ramped up).
func TestQueueDelayIgnoresJitter(t *testing.T) {
	e := NewEstimator(t0)
	rtts := make([]float64, 0, 40)
	for i := 0; i < 20; i++ {
		rtts = append(rtts, 40, 70)
	}
	probes(e, 0, rtts...)
	if q := e.QueueDelay(); q >= 10*time.Millisecond {
		t.Fatalf("queue delay %v from jitter alone, want < 10ms", q)
	}
}

func TestRTTZeroSampleCounts(t *testing.T) {
	e := NewEstimator(t0)
	e.OnProbeReply(t0.UnixNano(), t0) // below clock resolution
	if e.RTT() <= 0 {
		t.Fatal("a probe reply must yield a positive RTT")
	}
}

func TestRateFromAcks(t *testing.T) {
	e := NewEstimator(t0)
	if e.Rate() != 0 {
		t.Fatal("rate before acks")
	}
	e.OnAck(ack(0, 0), at(0))
	e.OnAck(ack(125000, 100), at(100))
	e.OnAck(ack(187500, 200), at(200))
	if !near(e.Rate(), 1250000, 1) {
		t.Fatalf("rate %v", e.Rate())
	}
}

// ack builds an entry whose last frame reached the peer at peerMs.
func ack(bytes uint64, peerMs float64) proto.AckEntry {
	return proto.AckEntry{Bytes: bytes, RecvNanos: at(peerMs).UnixNano()}
}

func TestRateWindowExpires(t *testing.T) {
	e := NewEstimator(t0)
	e.OnAck(ack(0, 0), at(0))
	e.OnAck(ack(125000, 100), at(100))
	e.OnAck(ack(187500, 200), at(200))
	if !near(e.Rate(), 1250000, 1) {
		t.Fatalf("rate %v", e.Rate())
	}
	e.OnAck(ack(250000, 6500), at(6500)) // old samples now > 5s old
	if !near(e.Rate(), 62500/6.3, 1) {
		t.Fatalf("rate %v", e.Rate())
	}
}

// A link that slows down (mobile) shows a standing queue; then only the
// last second of rate samples counts (review finding: 5s max was stale).
func TestRateForgetsFastPastWhileQueued(t *testing.T) {
	e := NewEstimator(t0)
	e.OnProbeReply(at(0).UnixNano(), at(40)) // floor RTT 40ms
	var bytes uint64
	for ms := 0.0; ms <= 3000; ms += 100 {
		if ms <= 1000 {
			bytes += 187500 // 1.875 MB/s
		} else {
			bytes += 37500 // dropped to 375 KB/s
		}
		e.OnAck(ack(bytes, ms), at(ms))
	}
	if !near(e.Rate(), 1875000, 1) {
		t.Fatalf("without a queue the 5s max should hold: %v", e.Rate())
	}
	// A sustained queue: RTT stays at 100ms (60ms above the floor).
	probes(e, 2000, 100, 100, 100, 100, 100, 100, 100, 100, 100, 100, 100, 100, 100, 100, 100, 100)
	if !near(e.Rate(), 375000, 1) {
		t.Fatalf("rate %v while queued, want the last second's 375000", e.Rate())
	}
}

func TestRateUsesPeerTime(t *testing.T) {
	e := NewEstimator(t0)
	// The peer received 125000 bytes over 100ms of its own time, but the
	// acks reached us bunched 30ms apart: the rate is still 1.25 MB/s.
	e.OnAck(ack(0, 0), at(70))
	e.OnAck(ack(125000, 100), at(100))
	if !near(e.Rate(), 1250000, 1) {
		t.Fatalf("rate %v, want 1.25e6 from peer timestamps", e.Rate())
	}
}

func TestLoss(t *testing.T) {
	e := NewEstimator(t0)
	e.OnProbeReply(at(-50).UnixNano(), at(0)) // RTT 50ms
	for i := 0; i < 100; i++ {
		e.OnSent(1000, t0)
	}
	// Counted once older than SRTT + 4xRTTVar = 50 + 4x25 = 150ms.
	e.OnAck(proto.AckEntry{Packets: 70, Bytes: 70000}, at(200))
	if !near(e.Loss(), 0.3, 1e-9) {
		t.Fatalf("loss %v", e.Loss())
	}
	if e.BytesSent() != 100000 {
		t.Fatalf("bytes sent %d", e.BytesSent())
	}
}

// Every ack carries all links' counters and travels every link, so a copy
// from the slow link arrives late with old counters. It must not count as
// loss (review finding: stale acks could exclude the fast link).
func TestStaleAckIgnored(t *testing.T) {
	e := NewEstimator(t0)
	e.OnProbeReply(at(-50).UnixNano(), at(0)) // RTT 50ms
	for i := 0; i < 100; i++ {
		e.OnSent(1000, t0)
	}
	e.OnAck(proto.AckEntry{Packets: 100, Bytes: 100000, RecvNanos: at(60).UnixNano()}, at(100))
	e.OnAck(proto.AckEntry{Packets: 60, Bytes: 60000, RecvNanos: at(30).UnixNano()}, at(150)) // stale copy
	if e.Loss() != 0 {
		t.Fatalf("loss %v from a stale ack", e.Loss())
	}
}

// A jittery mobile link (RTT swinging 50-250ms): packets that are merely
// late must not count as lost. Found on the first real run, where the
// tether showed 30-48% "loss" and was wrongly excluded.
func TestLossIgnoresLatePacketsOnJitteryLink(t *testing.T) {
	e := NewEstimator(t0)
	end := probes(e, -2000, 50, 250, 50, 250, 50, 250, 50, 250, 50, 250, 50, 250, 50, 250, 50, 250, 50, 250)
	_ = end
	for i := 0; i < 100; i++ {
		e.OnSent(1000, at(0))
	}
	for i := 0; i < 40; i++ {
		e.OnSent(1000, at(250)) // still in flight when the ack is built
	}
	e.OnAck(proto.AckEntry{Packets: 100, Bytes: 100000, RecvNanos: at(380).UnixNano()}, at(400))
	if l := e.Loss(); l > 0.05 {
		t.Fatalf("loss %.2f from late, not lost, packets", l)
	}
}

func TestLossNeedsRTT(t *testing.T) {
	e := NewEstimator(t0)
	for i := 0; i < 100; i++ {
		e.OnSent(1000, at(90))
	}
	e.OnAck(proto.AckEntry{Packets: 50}, at(100))
	if e.Loss() != 0 {
		t.Fatalf("loss %v before any RTT sample", e.Loss())
	}
}

func TestLossIgnoresInFlight(t *testing.T) {
	e := NewEstimator(t0)
	e.OnProbeReply(at(-50).UnixNano(), at(0))
	for i := 0; i < 100; i++ {
		e.OnSent(1000, t0)
	}
	for i := 0; i < 50; i++ { // still in flight at ack time
		e.OnSent(1000, at(90))
	}
	e.OnAck(proto.AckEntry{Packets: 100, Bytes: 100000}, at(100))
	if e.Loss() != 0 {
		t.Fatalf("loss %v", e.Loss())
	}
}

func TestAlive(t *testing.T) {
	e := NewEstimator(t0)
	e.OnReceived(t0)
	if !e.Alive(at(900)) {
		t.Fatal("dead at 0.9s")
	}
	if e.Alive(at(1010)) {
		t.Fatal("alive at 1.01s")
	}
}

func TestResponsive(t *testing.T) {
	e := NewEstimator(t0)
	if e.Responsive(t0) {
		t.Fatal("responsive before any frame")
	}
	e.OnProbeReply(at(0).UnixNano(), at(40)) // srtt 40ms, rttvar 20ms -> 2*40+4*20 = 160 -> floor 200
	e.OnReceived(at(40))
	if !e.Responsive(at(239)) {
		t.Fatal("not responsive 199ms after the last frame")
	}
	if e.Responsive(at(241)) {
		t.Fatal("still responsive 201ms after the last frame")
	}
	if !e.Alive(at(241)) {
		t.Fatal("silent for 0.2s must not count as down yet")
	}
}

func TestSeasoned(t *testing.T) {
	e := NewEstimator(t0)
	if e.Seasoned(t0) {
		t.Fatal("seasoned before any frame")
	}
	e.OnReceived(at(0))
	e.OnReceived(at(400))
	if e.Seasoned(at(400)) {
		t.Fatal("seasoned after 0.4s")
	}
	e.OnReceived(at(500))
	if !e.Seasoned(at(500)) {
		t.Fatal("not seasoned after 0.5s")
	}
	// Down for over a second, then back: probation starts again.
	e.OnReceived(at(2000))
	if e.Seasoned(at(2000)) {
		t.Fatal("still seasoned after coming back from dead")
	}
}

func TestNewEstimatorNotAlive(t *testing.T) {
	if NewEstimator(t0).Alive(t0) {
		t.Fatal("alive before any frame")
	}
}
