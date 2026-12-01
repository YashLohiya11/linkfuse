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
	e.OnAck(proto.AckEntry{Bytes: 0}, at(0))
	e.OnAck(proto.AckEntry{Bytes: 125000}, at(100))
	e.OnAck(proto.AckEntry{Bytes: 187500}, at(200))
	if !near(e.Rate(), 1250000, 1) {
		t.Fatalf("rate %v", e.Rate())
	}
}

func TestRateWindowExpires(t *testing.T) {
	e := NewEstimator(t0)
	e.OnAck(proto.AckEntry{Bytes: 0}, at(0))
	e.OnAck(proto.AckEntry{Bytes: 125000}, at(100))
	e.OnAck(proto.AckEntry{Bytes: 187500}, at(200))
	e.OnAck(proto.AckEntry{Bytes: 250000}, at(1500))
	if !near(e.Rate(), 62500/1.3, 1) {
		t.Fatalf("rate %v", e.Rate())
	}
}

func TestLoss(t *testing.T) {
	e := NewEstimator(t0)
	e.OnProbeReply(at(-50).UnixNano(), at(0)) // RTT 50ms
	for i := 0; i < 100; i++ {
		e.OnSent(1000, t0)
	}
	e.OnAck(proto.AckEntry{Packets: 70, Bytes: 70000}, at(100))
	if !near(e.Loss(), 0.3, 1e-9) {
		t.Fatalf("loss %v", e.Loss())
	}
	if e.BytesSent() != 100000 {
		t.Fatalf("bytes sent %d", e.BytesSent())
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

func TestNewEstimatorNotAlive(t *testing.T) {
	if NewEstimator(t0).Alive(t0) {
		t.Fatal("alive before any frame")
	}
}
