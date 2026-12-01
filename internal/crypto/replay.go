package crypto

const windowBits = 2048

// ReplayWindow rejects duplicate and too-old sequence numbers.
// The zero value is ready to use. Call Accept only after a frame
// has been authenticated.
type ReplayWindow struct {
	highest uint64
	bits    [windowBits / 64]uint64
}

// Accept reports whether seq is new, and records it if so.
func (w *ReplayWindow) Accept(seq uint64) bool {
	if seq > w.highest {
		shift := seq - w.highest
		if shift >= windowBits {
			w.bits = [windowBits / 64]uint64{}
		} else {
			for s := w.highest + 1; s <= seq; s++ {
				w.clear(s)
			}
		}
		w.highest = seq
		w.set(seq)
		return true
	}
	if w.highest-seq >= windowBits {
		return false
	}
	if w.has(seq) {
		return false
	}
	w.set(seq)
	return true
}

func (w *ReplayWindow) idx(seq uint64) (int, uint64) {
	i := seq % windowBits
	return int(i / 64), 1 << (i % 64)
}

func (w *ReplayWindow) set(seq uint64)      { i, m := w.idx(seq); w.bits[i] |= m }
func (w *ReplayWindow) clear(seq uint64)    { i, m := w.idx(seq); w.bits[i] &^= m }
func (w *ReplayWindow) has(seq uint64) bool { i, m := w.idx(seq); return w.bits[i]&m != 0 }
