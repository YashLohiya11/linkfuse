// Package engine runs one bonded LinkFuse session. It is the same code on
// the client and the server: IP packets go in through SendPacket, come out
// through Config.Deliver, and travel as encrypted frames over any number of
// PacketLinks.
package engine

import (
	"context"
	"crypto/cipher"
	"errors"
	"sort"
	"sync"
	"time"

	"github.com/YashLohiya11/linkfuse/internal/crypto"
	"github.com/YashLohiya11/linkfuse/internal/handshake"
	"github.com/YashLohiya11/linkfuse/internal/link"
	"github.com/YashLohiya11/linkfuse/internal/proto"
	"github.com/YashLohiya11/linkfuse/internal/reorder"
	"github.com/YashLohiya11/linkfuse/internal/sched"
)

const (
	ackInterval   = 50 * time.Millisecond
	probeInterval = 50 * time.Millisecond  // fast RTT signal for pacing and reordering
	maxQueue      = 256                    // shared send queue limit, packets: at most...
	minQueue      = 64                     // ...at least...
	queueTime     = 150 * time.Millisecond // ...otherwise this long at the pacing rate
	reorderCap    = 4096                   // packets
)

var (
	ErrTooBig     = errors.New("engine: packet larger than tunnel MTU")
	ErrNoLink     = errors.New("engine: no usable link")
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
	// ClientRand is the client's handshake random (both sides). ServerRand
	// is the server's (server side only; the client learns it from HelloAck).
	ClientRand, ServerRand [16]byte
	Deliver                func(ip []byte) // called with packets in order; must not call back into the engine synchronously
}

// LinkStatus is a snapshot of one link for display.
type LinkStatus struct {
	ID        uint8
	Alive     bool
	RTT       time.Duration
	RateBps   float64 // bytes/sec
	Loss      float64
	BytesSent uint64
	// Frames sent on this link, and frames received and accepted on it.
	PacketsSent, PacketsRecv uint64
}

type linkState struct {
	id          uint8
	path        PacketLink
	est         *link.Estimator
	pacer       *sched.Pacer
	recvBytes   uint64
	recvPackets uint64
	recvAt      time.Time // when the last counted frame arrived
	helloAcked  bool
}

type pendingPkt struct {
	seq uint64
	ip  []byte
	at  time.Time // when it was queued
}

type outFrame struct {
	path  PacketLink
	frame []byte
}

// Engine is one bonded session. All methods are safe for concurrent use.
type Engine struct {
	cfg   Config
	hsKey cipher.AEAD // seals Hello / HelloAck

	// keys are the session's data keys. A client has none until the first
	// HelloAck; serverRand is the ServerRand they were derived from.
	keys       *crypto.Keys
	serverRand [16]byte

	deliverMu sync.Mutex // serializes Deliver so packets leave in order

	mu         sync.Mutex
	sendSeq    uint64
	dataSeq    uint64
	replay     crypto.ReplayWindow
	reorder    *reorder.Buffer
	links      map[uint8]*linkState
	pending    []pendingPkt // IP packets waiting for a link, in app order
	queueDrops uint64
	wake       chan struct{}
}

// New creates an engine for one session.
func New(cfg Config) (*Engine, error) {
	hk, err := handshake.Key(cfg.PSK)
	if err != nil {
		return nil, err
	}
	e := &Engine{
		cfg:   cfg,
		hsKey: hk,
		links: make(map[uint8]*linkState),
		wake:  make(chan struct{}, 1),
	}
	e.resetSessionLocked()
	if !cfg.IsClient {
		if e.keys, err = handshake.SessionKeys(cfg.PSK, cfg.SessionID, cfg.ClientRand, cfg.ServerRand, false); err != nil {
			return nil, err
		}
		e.serverRand = cfg.ServerRand
	}
	return e, nil
}

// resetSessionLocked starts the per-key state afresh: counters, replay
// window and reorder buffer. Queued packets are renumbered from 1.
func (e *Engine) resetSessionLocked() {
	e.sendSeq = 0
	e.replay = crypto.ReplayWindow{}
	e.reorder = reorder.New(reorderCap)
	e.reorder.Start(1) // the peer's data seq starts at 1
	e.dataSeq = 0
	for i := range e.pending {
		e.dataSeq++
		e.pending[i].seq = e.dataSeq
	}
}

// helloLocked seals a Hello or HelloAck for immediate sending on ls.
func (e *Engine) helloLocked(ls *linkState, typ proto.FrameType, pt []byte, now time.Time, out []outFrame) []outFrame {
	if ls.path == nil {
		return out
	}
	f, err := handshake.Seal(e.hsKey, typ, ls.id, e.cfg.SessionID, pt)
	if err != nil {
		return out
	}
	ls.est.OnSent(len(f), now)
	return append(out, outFrame{ls.path, f})
}

func (e *Engine) helloPayload(now time.Time) []byte {
	return handshake.Hello{ClientRand: e.cfg.ClientRand, TimeNanos: now.UnixNano()}.Marshal()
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
	ls.helloAcked = false
	out := e.helloLocked(ls, proto.TypeHello, e.helloPayload(now), now, nil)
	e.mu.Unlock()
	send(out)
}

// openHandshakeLocked handles an authenticated Hello or HelloAck. It
// returns the frames to send in reply.
func (e *Engine) openHandshakeLocked(typ proto.FrameType, pt []byte) error {
	switch typ {
	case proto.TypeHello:
		h, err := handshake.UnmarshalHello(pt)
		if err != nil {
			return err
		}
		if e.cfg.IsClient || h.ClientRand != e.cfg.ClientRand {
			return ErrBadSession // another client run: internal/server decides
		}
	case proto.TypeHelloAck:
		a, err := handshake.UnmarshalHelloAck(pt)
		if err != nil {
			return err
		}
		if !e.cfg.IsClient || a.ClientRand != e.cfg.ClientRand {
			return ErrBadSession
		}
		if e.keys == nil || a.ServerRand != e.serverRand {
			// First contact, or the server restarted: new keys, fresh counters.
			k, err := handshake.SessionKeys(e.cfg.PSK, e.cfg.SessionID, e.cfg.ClientRand, a.ServerRand, true)
			if err != nil {
				return err
			}
			e.keys, e.serverRand = k, a.ServerRand
			e.resetSessionLocked()
			for _, l := range e.links {
				l.helloAcked = false
			}
		}
	}
	return nil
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
	// Handshake frames use the handshake key and random nonces (no replay
	// window: replaying one only repeats an idempotent answer). Everything
	// else needs the session keys.
	isHS := h.Type == proto.TypeHello || h.Type == proto.TypeHelloAck
	e.mu.Lock()
	keys := e.keys
	e.mu.Unlock()
	aead := e.hsKey
	if !isHS {
		if keys == nil {
			return ErrBadFrame
		}
		aead = keys.Recv
	}
	h, pt, err := crypto.Open(aead, frame)
	if err != nil {
		return err
	}
	now := time.Now()

	e.deliverMu.Lock()
	defer e.deliverMu.Unlock()
	e.mu.Lock()
	if isHS {
		err = e.openHandshakeLocked(h.Type, pt)
	} else if e.keys != keys {
		err = ErrBadFrame // rekeyed while this frame was being opened
	} else if !e.replay.Accept(h.Seq) {
		err = ErrReplay
	}
	if err != nil {
		e.mu.Unlock()
		return err
	}
	var out []outFrame
	var ready [][]byte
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
	ls.recvAt = now
	switch h.Type {
	case proto.TypeHello:
		ack := handshake.HelloAck{ClientRand: e.cfg.ClientRand, ServerRand: e.serverRand}
		out = e.helloLocked(ls, proto.TypeHelloAck, ack.Marshal(), now, out)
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
			Loss: l.est.Loss(), Alive: l.path != nil && l.est.Responsive(now), New: !l.est.Seasoned(now),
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
	st, ls := e.statesLocked(now)
	if _, ok := sched.Pick(st, len(ip)); !ok || e.keys == nil {
		e.mu.Unlock()
		return ErrNoLink
	}
	if len(e.pending) >= queueLimit(st, ls) {
		// Full: drop the oldest packet, not this one. The newest is often
		// TCP's retransmission of an earlier loss; dropping that forces a
		// timeout, while dropping the oldest tells TCP about congestion
		// sooner and costs one short gap wait at the receiver.
		e.queueDrops++
		e.pending[0] = pendingPkt{}
		e.pending = e.pending[1:]
	}
	// One shared queue in app order; the data seq is the app order. Run
	// sends each packet on the link where it is predicted to arrive first.
	e.dataSeq++
	e.pending = append(e.pending, pendingPkt{seq: e.dataSeq, ip: append([]byte(nil), ip...), at: now})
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
	// Probes run half an interval out of phase with acks, so the two never
	// leave back-to-back: some links' policers drop a packet that follows
	// another within a few ms.
	nextAck, nextProbe := now, now.Add(probeInterval/2)
	timer := time.NewTimer(0)
	defer timer.Stop()
	for {
		now = time.Now()
		var out []outFrame
		e.deliverMu.Lock()
		e.mu.Lock()
		next := now.Add(time.Second)

		// Send queued data.
		var wait time.Duration
		out, wait = e.sendPendingLocked(now, out)
		if wait > 0 {
			next = minTime(next, now.Add(wait))
		}

		// Acks (and pacer updates) every ackInterval.
		if !now.Before(nextAck) {
			nextAck = now.Add(ackInterval)
			var a proto.Ack
			for _, l := range e.links {
				l.pacer.SetRate(l.est.Rate(), l.est.QueueDelay())
				a.Entries = append(a.Entries, proto.AckEntry{LinkID: l.id, Bytes: l.recvBytes, Packets: l.recvPackets, RecvNanos: l.recvAt.UnixNano()})
			}
			pt := a.Marshal()
			for _, l := range e.links {
				if l.est.Alive(now) && e.keys != nil {
					out = e.controlLocked(l, proto.TypeAck, pt, now, out)
				}
			}
		}
		next = minTime(next, nextAck)

		// Probes (keepalive + RTT) every probeInterval; Hello until answered.
		if !now.Before(nextProbe) {
			nextProbe = now.Add(probeInterval)
			for _, l := range e.links {
				// A client link that has gone quiet says Hello again: if the
				// server restarted, its HelloAck brings the new keys.
				if e.cfg.IsClient && (!l.helloAcked || !l.est.Responsive(now)) {
					out = e.helloLocked(l, proto.TypeHello, e.helloPayload(now), now, out)
				} else if e.keys != nil {
					out = e.controlLocked(l, proto.TypeProbe, proto.Probe{SentNanos: now.UnixNano()}.Marshal(), now, out)
				}
			}
		}
		next = minTime(next, nextProbe)

		// Give up on gaps that have waited too long.
		gapWait := reorder.WaitFor(e.rttSpreadLocked(now))
		ready := e.reorder.Expire(now, gapWait)
		if d, ok := e.reorder.Deadline(gapWait); ok {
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

// rttSpreadLocked is how much later than the fastest link a packet may
// reasonably arrive: the RTT gap between live links plus 4x the largest RTT
// variation. It uses whole RTTs, not one-way delays, because probes cannot
// tell the two directions apart; erring long only delays gap-skipping.
func (e *Engine) rttSpreadLocked(now time.Time) time.Duration {
	var lo, hi, jitter time.Duration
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
		jitter = max(jitter, l.est.RTTVar())
	}
	return hi - lo + 4*jitter
}

// SessionStats counts session-wide events.
type SessionStats struct {
	ReorderSkipped uint64 // packets given up on (never arrived in time)
	ReorderLate    uint64 // packets that arrived after being given up on
	Pending        int    // packets waiting in the send queue
	QueueDrops     uint64 // packets refused because the send queue was full
}

// Stats returns session-wide counters.
func (e *Engine) Stats() SessionStats {
	e.mu.Lock()
	defer e.mu.Unlock()
	return SessionStats{ReorderSkipped: e.reorder.Skipped(), ReorderLate: e.reorder.Late(), Pending: len(e.pending), QueueDrops: e.queueDrops}
}

// Status returns a snapshot of every link, ordered by ID.
func (e *Engine) Status() []LinkStatus {
	now := time.Now()
	e.mu.Lock()
	defer e.mu.Unlock()
	st, ls := e.statesLocked(now)
	out := make([]LinkStatus, len(st))
	for i, s := range st {
		out[i] = LinkStatus{ID: s.ID, Alive: ls[i].path != nil && ls[i].est.Alive(now), RTT: s.RTT, RateBps: s.Rate, Loss: s.Loss, BytesSent: ls[i].est.BytesSent(),
			PacketsSent: ls[i].est.PacketsSent(), PacketsRecv: ls[i].recvPackets}
	}
	return out
}

// sendPendingLocked sends what it can from the shared queue and returns
// how long until it can send more (0 if nothing is waiting).
//
// Scheduling is earliest-arrival over the whole backlog: walking the queue
// in order, each packet is assigned to the link where it would arrive
// first, given what is already assigned to each link (its pacer wait plus
// the bytes assigned ahead of it, at its pacing rate) and half its RTT. A
// link sends the first packet assigned to it as soon as its pacer allows.
// So a slow link takes the packets the fast link could only deliver later,
// and packets on different links arrive close to their data order.
func (e *Engine) sendPendingLocked(now time.Time, out []outFrame) ([]outFrame, time.Duration) {
	for len(e.pending) > 0 {
		st, ls := e.statesLocked(now)
		if _, ok := sched.Pick(st, 0); !ok {
			e.pending = nil // no live link: drop, TCP inside resends
			return out, 0
		}
		n0 := dataFrameLen(len(e.pending[0].ip))
		ahead := make([]float64, len(ls)) // seconds of work assigned to each link
		waits := make([]time.Duration, len(ls))
		taken := make([]bool, len(ls))
		for i, l := range ls {
			waits[i], _ = l.pacer.Wait(n0, now)
			st[i].Rate = l.pacer.Rate()
			ahead[i] = waits[i].Seconds()
		}
		sent, remaining := false, 0
		for i := range ls {
			if st[i].Alive {
				remaining++
			}
		}
		for k := 0; k < len(e.pending) && remaining > 0; k++ {
			p := e.pending[k]
			n := dataFrameLen(len(p.ip))
			for i := range st {
				st[i].Queued = int(ahead[i] * st[i].Rate)
			}
			j, _ := sched.Pick(st, n)
			if !taken[j] {
				taken[j] = true
				remaining--
				// Check the pacer for this packet's own size; waits[] was
				// only an estimate made with the head packet's size.
				waits[j], _ = ls[j].pacer.Wait(n, now)
				if waits[j] == 0 {
					e.pending = append(e.pending[:k], e.pending[k+1:]...)
					l := ls[j]
					l.pacer.Allow(n, now)
					f := e.sealLocked(proto.TypeData, l.id, proto.PutData(nil, p.seq, p.ip))
					l.est.OnSent(len(f), now)
					out = append(out, outFrame{l.path, f})
					sent = true
					break
				}
			}
			ahead[j] += float64(n) / st[j].Rate
		}
		if !sent {
			var w time.Duration
			for i, t := range taken {
				if t && (w == 0 || waits[i] < w) {
					w = waits[i]
				}
			}
			return out, max(w, time.Microsecond)
		}
	}
	return out, 0
}

// queueLimit sizes the shared send queue to about queueTime at the live
// links' pacing rates, between minQueue and maxQueue packets. A fixed
// count is far deeper (in time) on a slow link: TCP overfills it and then
// loses a whole burst at once, which stalls it.
func queueLimit(st []sched.LinkState, ls []*linkState) int {
	var rate float64
	for i, l := range ls {
		if st[i].Alive {
			rate += l.pacer.Rate()
		}
	}
	n := int(rate * queueTime.Seconds() / float64(dataFrameLen(proto.MaxIPPacket)))
	return min(max(n, minQueue), maxQueue)
}

// dataFrameLen is the on-wire size of a Data frame carrying n IP bytes.
func dataFrameLen(n int) int { return proto.HeaderLen + 8 + n + proto.TagLen }

func minTime(a, b time.Time) time.Time {
	if b.Before(a) {
		return b
	}
	return a
}
