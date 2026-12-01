// Package engine runs one bonded LinkFuse session. It is the same code on
// the client and the server: IP packets go in through SendPacket, come out
// through Config.Deliver, and travel as encrypted frames over any number of
// PacketLinks.
package engine

import (
	"context"
	"errors"
	"sort"
	"sync"
	"time"

	"github.com/YashLohiya11/linkfuse/internal/crypto"
	"github.com/YashLohiya11/linkfuse/internal/link"
	"github.com/YashLohiya11/linkfuse/internal/proto"
	"github.com/YashLohiya11/linkfuse/internal/reorder"
	"github.com/YashLohiya11/linkfuse/internal/sched"
)

const (
	ackInterval   = 50 * time.Millisecond
	probeInterval = 250 * time.Millisecond
	maxQueue      = 256  // frames per link
	reorderCap    = 4096 // packets
)

var (
	ErrTooBig     = errors.New("engine: packet larger than tunnel MTU")
	ErrNoLink     = errors.New("engine: no usable link")
	ErrQueueFull  = errors.New("engine: link queue full, packet dropped")
	ErrBadSession = errors.New("engine: wrong session id")
	ErrReplay     = errors.New("engine: replayed frame")
	ErrBadFrame   = errors.New("engine: malformed frame")
)

// PacketLink is one path to the peer.
type PacketLink interface {
	Send(frame []byte) error
}

// Config configures an Engine.
type Config struct {
	PSK       [32]byte
	SessionID uint32
	IsClient  bool
	Deliver   func(ip []byte) // called with packets in order; must not call back into the engine synchronously
}

// LinkStatus is a snapshot of one link for display.
type LinkStatus struct {
	ID        uint8
	Alive     bool
	RTT       time.Duration
	RateBps   float64 // bytes/sec
	Loss      float64
	BytesSent uint64
}

type linkState struct {
	id          uint8
	path        PacketLink
	est         *link.Estimator
	pacer       *sched.Pacer
	recvBytes   uint64
	recvPackets uint64
	helloAcked  bool
}

type outFrame struct {
	path  PacketLink
	frame []byte
}

// Engine is one bonded session. All methods are safe for concurrent use.
type Engine struct {
	cfg  Config
	keys *crypto.Keys

	deliverMu sync.Mutex // serializes Deliver so packets leave in order

	mu      sync.Mutex
	sendSeq uint64
	dataSeq uint64
	replay  crypto.ReplayWindow
	reorder *reorder.Buffer
	links   map[uint8]*linkState
	pending [][]byte // IP packets waiting for a link, in app order
	wake    chan struct{}
}

// New creates an engine for one session.
func New(cfg Config) (*Engine, error) {
	k, err := crypto.DeriveKeys(cfg.PSK, cfg.SessionID, cfg.IsClient)
	if err != nil {
		return nil, err
	}
	rb := reorder.New(reorderCap)
	rb.Start(1) // the peer's data seq starts at 1
	return &Engine{
		cfg:     cfg,
		keys:    k,
		reorder: rb,
		links:   make(map[uint8]*linkState),
		wake:    make(chan struct{}, 1),
	}, nil
}

func (e *Engine) linkLocked(id uint8, now time.Time) *linkState {
	ls := e.links[id]
	if ls == nil {
		ls = &linkState{id: id, est: link.NewEstimator(now), pacer: sched.NewPacer()}
		e.links[id] = ls
	}
	return ls
}

// sealLocked builds a frame with the next packet counter.
func (e *Engine) sealLocked(typ proto.FrameType, linkID uint8, pt []byte) []byte {
	e.sendSeq++
	h := proto.Header{Type: typ, LinkID: linkID, SessionID: e.cfg.SessionID, Seq: e.sendSeq}
	return crypto.Seal(e.keys.Send, h, pt, nil)
}

// controlLocked seals a control frame for immediate sending on ls.
func (e *Engine) controlLocked(ls *linkState, typ proto.FrameType, pt []byte, now time.Time, out []outFrame) []outFrame {
	if ls.path == nil {
		return out
	}
	f := e.sealLocked(typ, ls.id, pt)
	ls.est.OnSent(len(f), now)
	return append(out, outFrame{ls.path, f})
}

func send(out []outFrame) {
	for _, o := range out {
		_ = o.path.Send(o.frame)
	}
}

func (e *Engine) deliver(pkts [][]byte) {
	for _, p := range pkts {
		e.cfg.Deliver(p)
	}
}

// AddLink registers a path to the peer (client side) and says Hello on it.
func (e *Engine) AddLink(id uint8, l PacketLink) {
	now := time.Now()
	e.mu.Lock()
	ls := e.linkLocked(id, now)
	ls.path = l
	out := e.controlLocked(ls, proto.TypeHello, nil, now, nil)
	e.mu.Unlock()
	send(out)
}

// HandleDatagram processes one frame received from the network. `from` is
// the path it came in on; replies for its link go back there.
func (e *Engine) HandleDatagram(frame []byte, from PacketLink) error {
	h, err := proto.ParseHeader(frame)
	if err != nil {
		return err
	}
	if h.SessionID != e.cfg.SessionID {
		return ErrBadSession
	}
	h, pt, err := crypto.Open(e.keys.Recv, frame)
	if err != nil {
		return err
	}
	now := time.Now()

	e.deliverMu.Lock()
	defer e.deliverMu.Unlock()
	e.mu.Lock()
	if !e.replay.Accept(h.Seq) {
		e.mu.Unlock()
		return ErrReplay
	}
	var out []outFrame
	var ready [][]byte
	err = nil
	switch h.Type {
	case proto.TypeData:
		var seq uint64
		var ip []byte
		if seq, ip, err = proto.SplitData(pt); err == nil && len(ip) == 0 {
			err = ErrBadFrame
		}
		if err == nil {
			ready = e.reorder.Push(seq, ip, now)
		}
	case proto.TypeAck:
		var a proto.Ack
		if a, err = proto.UnmarshalAck(pt); err == nil {
			for _, en := range a.Entries {
				if ls := e.links[en.LinkID]; ls != nil {
					ls.est.OnAck(en, now)
				}
			}
		}
	case proto.TypeProbe, proto.TypeProbeReply:
		var p proto.Probe
		p, err = proto.UnmarshalProbe(pt)
		if err == nil && h.Type == proto.TypeProbeReply {
			e.linkLocked(h.LinkID, now).est.OnProbeReply(p.SentNanos, now)
		}
	case proto.TypeHello, proto.TypeHelloAck:
	default:
		err = ErrBadFrame
	}
	if err != nil {
		e.mu.Unlock()
		return err
	}

	ls := e.linkLocked(h.LinkID, now)
	ls.path = from
	ls.est.OnReceived(now)
	ls.recvBytes += uint64(len(frame))
	ls.recvPackets++
	switch h.Type {
	case proto.TypeHello:
		out = e.controlLocked(ls, proto.TypeHelloAck, nil, now, out)
	case proto.TypeHelloAck:
		ls.helloAcked = true
	case proto.TypeProbe:
		out = e.controlLocked(ls, proto.TypeProbeReply, pt, now, out)
	}
	e.mu.Unlock()

	send(out)
	e.deliver(ready)
	return nil
}

func (e *Engine) statesLocked(now time.Time) ([]sched.LinkState, []*linkState) {
	ids := make([]int, 0, len(e.links))
	for id := range e.links {
		ids = append(ids, int(id))
	}
	sort.Ints(ids)
	st := make([]sched.LinkState, 0, len(ids))
	ls := make([]*linkState, 0, len(ids))
	for _, id := range ids {
		l := e.links[uint8(id)]
		st = append(st, sched.LinkState{
			ID: l.id, RTT: l.est.RTT(), Rate: l.est.Rate(),
			Loss: l.est.Loss(), Alive: l.path != nil && l.est.Alive(now),
		})
		ls = append(ls, l)
	}
	return st, ls
}

// SendPacket queues one IP packet on the link where it should arrive first.
func (e *Engine) SendPacket(ip []byte) error {
	if len(ip) > proto.MaxIPPacket {
		return ErrTooBig
	}
	now := time.Now()
	e.mu.Lock()
	st, _ := e.statesLocked(now)
	if _, ok := sched.Pick(st, len(ip)); !ok {
		e.mu.Unlock()
		return ErrNoLink
	}
	if len(e.pending) >= maxQueue {
		e.mu.Unlock()
		return ErrQueueFull
	}
	// One shared queue: Run picks the link for the head packet when a link
	// can send, so data order is app order and only path delay reorders it.
	e.pending = append(e.pending, append([]byte(nil), ip...))
	e.mu.Unlock()
	select {
	case e.wake <- struct{}{}:
	default:
	}
	return nil
}

// Run drives timers, pacing and acknowledgements until ctx is done.
func (e *Engine) Run(ctx context.Context) {
	now := time.Now()
	nextAck, nextProbe := now, now
	timer := time.NewTimer(0)
	defer timer.Stop()
	for {
		now = time.Now()
		var out []outFrame
		e.deliverMu.Lock()
		e.mu.Lock()
		next := now.Add(time.Second)

		// Send queued data: the head packet goes on the link where it is
		// expected to arrive first, counting each link's pacing wait as
		// bytes already queued on it. If that link must wait, everything waits.
		for len(e.pending) > 0 {
			ip := e.pending[0]
			n := dataFrameLen(len(ip))
			st, ls := e.statesLocked(now)
			waits := make([]time.Duration, len(ls))
			for i, l := range ls {
				waits[i], _ = l.pacer.Wait(n, now)
				st[i].Queued = int(waits[i].Seconds() * max(st[i].Rate, sched.MinRate))
			}
			i, ok := sched.Pick(st, n)
			if !ok {
				e.pending = nil // no live link: drop, TCP inside resends
				break
			}
			if waits[i] > 0 {
				next = minTime(next, now.Add(waits[i]))
				break
			}
			l := ls[i]
			l.pacer.Allow(n, now)
			e.pending[0] = nil
			e.pending = e.pending[1:]
			e.dataSeq++
			f := e.sealLocked(proto.TypeData, l.id, proto.PutData(nil, e.dataSeq, ip))
			l.est.OnSent(len(f), now)
			out = append(out, outFrame{l.path, f})
		}

		// Acks (and pacer updates) every ackInterval.
		if !now.Before(nextAck) {
			nextAck = now.Add(ackInterval)
			var a proto.Ack
			for _, l := range e.links {
				l.pacer.SetRate(l.est.Rate())
				a.Entries = append(a.Entries, proto.AckEntry{LinkID: l.id, Bytes: l.recvBytes, Packets: l.recvPackets})
			}
			pt := a.Marshal()
			for _, l := range e.links {
				if l.est.Alive(now) {
					out = e.controlLocked(l, proto.TypeAck, pt, now, out)
				}
			}
		}
		next = minTime(next, nextAck)

		// Probes (keepalive + RTT) every probeInterval; Hello until answered.
		if !now.Before(nextProbe) {
			nextProbe = now.Add(probeInterval)
			for _, l := range e.links {
				if e.cfg.IsClient && !l.helloAcked {
					out = e.controlLocked(l, proto.TypeHello, nil, now, out)
				} else {
					out = e.controlLocked(l, proto.TypeProbe, proto.Probe{SentNanos: now.UnixNano()}.Marshal(), now, out)
				}
			}
		}
		next = minTime(next, nextProbe)

		// Give up on gaps that have waited too long.
		wait := reorder.WaitFor(e.rttSpreadLocked(now))
		ready := e.reorder.Expire(now, wait)
		if d, ok := e.reorder.Deadline(wait); ok {
			next = minTime(next, d)
		}
		e.mu.Unlock()

		send(out)
		e.deliver(ready)
		e.deliverMu.Unlock()

		d := time.Until(next)
		if d < 0 {
			d = 0
		}
		timer.Reset(d)
		select {
		case <-ctx.Done():
			return
		case <-e.wake:
			if !timer.Stop() {
				select {
				case <-timer.C:
				default:
				}
			}
		case <-timer.C:
		}
	}
}

func (e *Engine) rttSpreadLocked(now time.Time) time.Duration {
	var lo, hi time.Duration
	first := true
	for _, l := range e.links {
		r := l.est.RTT()
		if !l.est.Alive(now) || r == 0 {
			continue
		}
		if first {
			lo, hi, first = r, r, false
		}
		lo, hi = min(lo, r), max(hi, r)
	}
	return hi - lo
}

// Status returns a snapshot of every link, ordered by ID.
func (e *Engine) Status() []LinkStatus {
	now := time.Now()
	e.mu.Lock()
	defer e.mu.Unlock()
	st, ls := e.statesLocked(now)
	out := make([]LinkStatus, len(st))
	for i, s := range st {
		out[i] = LinkStatus{ID: s.ID, Alive: s.Alive, RTT: s.RTT, RateBps: s.Rate, Loss: s.Loss, BytesSent: ls[i].est.BytesSent()}
	}
	return out
}

// dataFrameLen is the on-wire size of a Data frame carrying n IP bytes.
func dataFrameLen(n int) int { return proto.HeaderLen + 8 + n + proto.TagLen }

func minTime(a, b time.Time) time.Time {
	if b.Before(a) {
		return b
	}
	return a
}
