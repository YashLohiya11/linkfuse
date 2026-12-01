// Package reorder releases packets in sequence order, giving up on a gap
// after a timeout.
package reorder

import "time"

type entry struct {
	pkt     []byte
	arrived time.Time
}

// Buffer holds packets that arrived ahead of a gap.
type Buffer struct {
	max     int
	next    uint64 // next expected seq; 0 means nothing seen yet
	pending map[uint64]entry
	gaveUp  map[uint64]struct{} // skipped seqs still allowed to arrive late
	skipped uint64
	late    uint64
}

const maxGaveUp = 8192

// Skipped returns how many sequence numbers were given up on.
func (b *Buffer) Skipped() uint64 { return b.skipped }

// Late returns how many packets arrived after their gap was skipped.
func (b *Buffer) Late() uint64 { return b.late }

// New returns a buffer that skips a gap at once if more than maxPackets
// packets are waiting behind it.
func New(maxPackets int) *Buffer {
	return &Buffer{max: maxPackets, pending: make(map[uint64]entry), gaveUp: make(map[uint64]struct{})}
}

// Start sets the first expected seq, for when the sender's numbering is
// known (an engine's data always starts at 1). Without it, the first packet
// pushed sets it.
func (b *Buffer) Start(seq uint64) { b.next = seq }

// Push adds a packet and returns the packets now in order, oldest first.
// Duplicates and packets older than the expected seq are dropped.
func (b *Buffer) Push(seq uint64, pkt []byte, now time.Time) [][]byte {
	if b.next == 0 {
		b.next = seq
	}
	if seq < b.next {
		// A packet we gave up on arrived after all: hand it over once,
		// out of order. TCP copes with reordering far better than loss.
		if _, ok := b.gaveUp[seq]; ok {
			delete(b.gaveUp, seq)
			b.late++
			return [][]byte{append([]byte(nil), pkt...)}
		}
		return nil
	}
	if _, dup := b.pending[seq]; dup {
		return nil
	}
	b.pending[seq] = entry{pkt: append([]byte(nil), pkt...), arrived: now}
	out := b.drain(nil)
	if len(b.pending) > b.max {
		out = b.skipGap(out)
	}
	return out
}

// Expire skips gaps that a buffered packet has waited at least `wait` behind,
// and returns the packets that are then in order.
func (b *Buffer) Expire(now time.Time, wait time.Duration) [][]byte {
	var out [][]byte
	for len(b.pending) > 0 {
		oldest, ok := b.oldestArrival()
		if !ok || now.Sub(oldest) < wait {
			break
		}
		out = b.skipGap(out)
	}
	return out
}

// Deadline returns when Expire would next release something.
func (b *Buffer) Deadline(wait time.Duration) (time.Time, bool) {
	oldest, ok := b.oldestArrival()
	if !ok {
		return time.Time{}, false
	}
	return oldest.Add(wait), true
}

// WaitFor returns how long to wait for a gap given the RTT difference
// between the fastest and slowest live links.
func WaitFor(rttDiff time.Duration) time.Duration {
	return min(max(rttDiff+10*time.Millisecond, 20*time.Millisecond), 300*time.Millisecond)
}

func (b *Buffer) drain(out [][]byte) [][]byte {
	for {
		e, ok := b.pending[b.next]
		if !ok {
			return out
		}
		delete(b.pending, b.next)
		out = append(out, e.pkt)
		b.next++
	}
}

// skipGap jumps to the lowest buffered seq and drains from there.
func (b *Buffer) skipGap(out [][]byte) [][]byte {
	first := true
	var lowest uint64
	for s := range b.pending {
		if first || s < lowest {
			lowest, first = s, false
		}
	}
	if first {
		return out
	}
	b.skipped += lowest - b.next
	if len(b.gaveUp) > maxGaveUp {
		clear(b.gaveUp)
	}
	for s := b.next; s < lowest && s-b.next < maxGaveUp; s++ {
		b.gaveUp[s] = struct{}{}
	}
	b.next = lowest
	return b.drain(out)
}

func (b *Buffer) oldestArrival() (time.Time, bool) {
	var oldest time.Time
	found := false
	for _, e := range b.pending {
		if !found || e.arrived.Before(oldest) {
			oldest, found = e.arrived, true
		}
	}
	return oldest, found
}
