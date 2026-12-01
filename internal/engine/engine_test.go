package engine

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/YashLohiya11/linkfuse/internal/crypto"
	"github.com/YashLohiya11/linkfuse/internal/proto"
)

var psk = [32]byte{7, 7, 7}

const sid = 4242

// memPath delivers frames, in order, to dst.HandleDatagram with `back`
// as the reply path.
type memPath struct {
	ch   chan []byte
	back PacketLink
}

func newMemPath(dst func() *Engine, back func() PacketLink) *memPath {
	p := &memPath{ch: make(chan []byte, 4096)}
	go func() {
		for f := range p.ch {
			_ = dst().HandleDatagram(f, back())
		}
	}()
	return p
}

func (p *memPath) Send(f []byte) error {
	select {
	case p.ch <- append([]byte(nil), f...):
	default: // full: drop like a real network
	}
	return nil
}

// recorder captures frames instead of delivering them.
type recorder struct {
	mu     sync.Mutex
	frames [][]byte
}

func (r *recorder) Send(f []byte) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.frames = append(r.frames, append([]byte(nil), f...))
	return nil
}

func (r *recorder) count() int { r.mu.Lock(); defer r.mu.Unlock(); return len(r.frames) }

type sink struct {
	mu   sync.Mutex
	pkts [][]byte
}

func (s *sink) deliver(ip []byte) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.pkts = append(s.pkts, append([]byte(nil), ip...))
}

func (s *sink) len() int { s.mu.Lock(); defer s.mu.Unlock(); return len(s.pkts) }

func newPair(t *testing.T, nLinks int) (c, s *Engine, cs, ss *sink, cancel func()) {
	t.Helper()
	cs, ss = &sink{}, &sink{}
	var err error
	c, err = New(Config{PSK: psk, SessionID: sid, IsClient: true, Deliver: cs.deliver})
	if err != nil {
		t.Fatal(err)
	}
	s, err = New(Config{PSK: psk, SessionID: sid, IsClient: false, Deliver: ss.deliver})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancelCtx := context.WithCancel(context.Background())
	go c.Run(ctx)
	go s.Run(ctx)
	for i := 0; i < nLinks; i++ {
		var up, down *memPath
		up = newMemPath(func() *Engine { return s }, func() PacketLink { return down })
		down = newMemPath(func() *Engine { return c }, func() PacketLink { return up })
		c.AddLink(uint8(i), up)
	}
	waitFor(t, func() bool { return aliveCount(c) == nLinks }, 2*time.Second, "client links alive")
	return c, s, cs, ss, cancelCtx
}

func aliveCount(e *Engine) int {
	n := 0
	for _, st := range e.Status() {
		if st.Alive {
			n++
		}
	}
	return n
}

func waitFor(t *testing.T, cond func() bool, d time.Duration, what string) {
	t.Helper()
	deadline := time.Now().Add(d)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func packet(i int) []byte {
	p := make([]byte, 1000)
	binary.BigEndian.PutUint32(p, uint32(i))
	return p
}

func sendAll(t *testing.T, e *Engine, n int) {
	t.Helper()
	for i := 0; i < n; i++ {
		// Stay below the smallest queue limit: a full queue drops packets.
		for e.Stats().Pending >= minQueue/2 {
			time.Sleep(time.Millisecond)
		}
		if err := e.SendPacket(packet(i)); err != nil {
			t.Fatal(err)
		}
	}
}

func TestFullQueueDropsOldest(t *testing.T) {
	c, _, _, ss, cancel := newPair(t, 1)
	defer cancel()
	for i := 0; i < 2000; i++ { // far faster than one link drains
		if err := c.SendPacket(packet(i)); err != nil {
			t.Fatal(err)
		}
	}
	if c.Stats().QueueDrops == 0 {
		t.Fatal("no drops from an overfull queue")
	}
	// The newest packet was kept and still arrives.
	waitFor(t, func() bool {
		ss.mu.Lock()
		defer ss.mu.Unlock()
		return len(ss.pkts) > 0 && bytes.Equal(ss.pkts[len(ss.pkts)-1], packet(1999))
	}, 10*time.Second, "the newest packet to arrive")
}

// A small packet at the head must not let bigger packets behind it skip
// their own pacer check (review finding: pacer bypass with mixed sizes).
func TestPacerNotBypassedByMixedSizes(t *testing.T) {
	e, err := New(Config{PSK: psk, SessionID: sid, Deliver: func([]byte) {}})
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	recs := []*recorder{{}, {}}
	for id, r := range recs {
		ls := e.linkLocked(uint8(id), now.Add(-700*time.Millisecond))
		ls.path = r
		ls.est.OnReceived(now.Add(-700 * time.Millisecond))
		ls.est.OnReceived(now)
		ls.est.OnProbeReply(now.Add(-time.Duration(10+20*id)*time.Millisecond).UnixNano(), now)
	}
	// Both pacers start at 1 MB/s with a 5000-byte bucket.
	if _, ok := e.links[0].pacer.Allow(5000, now); !ok { // empty
		t.Fatal("setup: could not empty link 0's bucket")
	}
	if _, ok := e.links[1].pacer.Allow(4800, now); !ok { // 200 bytes left
		t.Fatal("setup: could not drain link 1's bucket")
	}
	e.pending = append(e.pending, pendingPkt{seq: 1, ip: make([]byte, 40)})
	for i := 0; i < 20; i++ {
		e.pending = append(e.pending, pendingPkt{seq: uint64(i + 2), ip: make([]byte, 1400)})
	}
	out, _ := e.sendPendingLocked(now, nil)
	if len(out) > 1 {
		t.Fatalf("sent %d frames at one instant; the pacer allows at most one small frame", len(out))
	}
}

func checkInOrder(t *testing.T, s *sink, n int) {
	t.Helper()
	waitFor(t, func() bool { return s.len() == n }, 20*time.Second, "all packets delivered")
	for i, p := range s.pkts {
		if !bytes.Equal(p, packet(i)) {
			t.Fatalf("packet %d out of order or corrupted (got #%d)", i, binary.BigEndian.Uint32(p))
		}
	}
}

func TestEngineDeliversInOrder(t *testing.T) {
	c, s, cs, ss, cancel := newPair(t, 2)
	defer cancel()
	sendAll(t, c, 1000)
	checkInOrder(t, ss, 1000)
	sendAll(t, s, 1000)
	checkInOrder(t, cs, 1000)
}

func forge(t *testing.T, key [32]byte, session uint32, seq uint64, typ proto.FrameType, pt []byte) []byte {
	t.Helper()
	k, err := crypto.DeriveKeys(key, session, true)
	if err != nil {
		t.Fatal(err)
	}
	return crypto.Seal(k.Send, proto.Header{Type: typ, LinkID: 0, SessionID: session, Seq: seq}, pt, nil)
}

func TestEngineDropsForgedFrames(t *testing.T) {
	ss := &sink{}
	s, err := New(Config{PSK: psk, SessionID: sid, Deliver: ss.deliver})
	if err != nil {
		t.Fatal(err)
	}
	rec := &recorder{}
	data := proto.PutData(nil, 1, []byte{0x45, 0, 0, 1})
	bad := [][]byte{
		forge(t, [32]byte{9}, sid, 1, proto.TypeData, data), // wrong PSK
		forge(t, psk, sid+1, 1, proto.TypeData, data),       // wrong session
		{1, 2, 3}, // garbage
		forge(t, psk, sid, 2, proto.TypeData, []byte{1, 2, 3}), // valid crypto, malformed data
	}
	for i, f := range bad {
		if err := s.HandleDatagram(f, rec); err == nil {
			t.Fatalf("bad frame %d accepted", i)
		}
	}
	good := forge(t, psk, sid, 3, proto.TypeData, data)
	if err := s.HandleDatagram(good, rec); err != nil {
		t.Fatal(err)
	}
	if err := s.HandleDatagram(good, rec); err == nil {
		t.Fatal("replayed frame accepted")
	}
	if ss.len() != 1 {
		t.Fatalf("delivered %d packets, want 1", ss.len())
	}
	if rec.count() != 0 {
		t.Fatalf("sent %d frames in reply to bad input", rec.count())
	}
}

func TestSendPacketTooBig(t *testing.T) {
	c, _, _, _, cancel := newPair(t, 1)
	defer cancel()
	if err := c.SendPacket(make([]byte, 1401)); !errors.Is(err, ErrTooBig) {
		t.Fatalf("err = %v, want ErrTooBig", err)
	}
	if err := c.SendPacket(make([]byte, 1400)); err != nil {
		t.Fatal(err)
	}
}

func TestSendPacketNoLink(t *testing.T) {
	c, err := New(Config{PSK: psk, SessionID: sid, IsClient: true, Deliver: func([]byte) {}})
	if err != nil {
		t.Fatal(err)
	}
	if err := c.SendPacket(make([]byte, 100)); !errors.Is(err, ErrNoLink) {
		t.Fatalf("err = %v, want ErrNoLink", err)
	}
}

func TestServerLearnsNewPath(t *testing.T) {
	s, err := New(Config{PSK: psk, SessionID: sid, Deliver: func([]byte) {}})
	if err != nil {
		t.Fatal(err)
	}
	x, y := &recorder{}, &recorder{}
	if err := s.HandleDatagram(forge(t, psk, sid, 1, proto.TypeHello, nil), x); err != nil {
		t.Fatal(err)
	}
	if x.count() != 1 {
		t.Fatalf("HelloAck not sent to X (%d frames)", x.count())
	}
	if err := s.HandleDatagram(forge(t, psk, sid, 2, proto.TypeProbe, proto.Probe{SentNanos: 1}.Marshal()), y); err != nil {
		t.Fatal(err)
	}
	if y.count() != 1 || x.count() != 1 {
		t.Fatalf("probe reply went to x=%d y=%d", x.count(), y.count())
	}
	if err := s.SendPacket(make([]byte, 100)); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	s.Run(ctx)
	if x.count() != 1 {
		t.Fatalf("frames still sent to old path X: %d", x.count())
	}
	if y.count() < 2 {
		t.Fatalf("data not sent to new path Y: %d", y.count())
	}
}

func TestStatusShowsBothLinks(t *testing.T) {
	c, _, _, _, cancel := newPair(t, 2)
	defer cancel()
	go func() {
		for i := 0; i < 300; i++ {
			for c.SendPacket(packet(i)) != nil {
				time.Sleep(time.Millisecond)
			}
		}
	}()
	time.Sleep(time.Second)
	st := c.Status()
	if len(st) != 2 {
		t.Fatalf("status has %d links", len(st))
	}
	for _, l := range st {
		if !l.Alive || l.RTT <= 0 || l.BytesSent == 0 {
			t.Fatalf("link %d: %+v", l.ID, l)
		}
	}
}
