package reorder

import (
	"testing"
	"time"
)

var t0 = time.Unix(1000, 0)

func p(n byte) []byte { return []byte{n} }

func seqs(out [][]byte) []byte {
	var s []byte
	for _, b := range out {
		s = append(s, b[0])
	}
	return s
}

func eq(t *testing.T, got [][]byte, want ...byte) {
	t.Helper()
	g := seqs(got)
	if len(g) != len(want) {
		t.Fatalf("got %v, want %v", g, want)
	}
	for i := range g {
		if g[i] != want[i] {
			t.Fatalf("got %v, want %v", g, want)
		}
	}
}

func TestInOrder(t *testing.T) {
	b := New(4096)
	eq(t, b.Push(1, p(1), t0), 1)
	eq(t, b.Push(2, p(2), t0), 2)
	eq(t, b.Push(3, p(3), t0), 3)
}

func TestGapFilled(t *testing.T) {
	b := New(4096)
	eq(t, b.Push(1, p(1), t0), 1)
	eq(t, b.Push(3, p(3), t0))
	eq(t, b.Push(2, p(2), t0), 2, 3)
}

func TestGapExpires(t *testing.T) {
	b := New(4096)
	eq(t, b.Push(1, p(1), t0), 1)
	eq(t, b.Push(3, p(3), t0))
	if d, ok := b.Deadline(20 * time.Millisecond); !ok || !d.Equal(t0.Add(20*time.Millisecond)) {
		t.Fatalf("deadline %v %v", d, ok)
	}
	eq(t, b.Expire(t0.Add(19*time.Millisecond), 20*time.Millisecond))
	eq(t, b.Expire(t0.Add(20*time.Millisecond), 20*time.Millisecond), 3)
	// A skipped packet that turns up late is still delivered (once): TCP
	// copes with reordering far better than with loss.
	eq(t, b.Push(2, p(2), t0.Add(30*time.Millisecond)), 2)
	eq(t, b.Push(2, p(2), t0.Add(31*time.Millisecond)))
	if b.Skipped() != 1 || b.Late() != 1 {
		t.Fatalf("skipped %d late %d, want 1 1", b.Skipped(), b.Late())
	}
	if _, ok := b.Deadline(20 * time.Millisecond); ok {
		t.Fatal("empty buffer has a deadline")
	}
}

func TestDuplicateDropped(t *testing.T) {
	b := New(4096)
	eq(t, b.Push(1, p(1), t0), 1)
	eq(t, b.Push(1, p(1), t0))
	eq(t, b.Push(3, p(3), t0))
	eq(t, b.Push(3, p(3), t0))
	eq(t, b.Push(2, p(2), t0), 2, 3)
}

func TestOverflowSkips(t *testing.T) {
	b := New(4)
	eq(t, b.Push(1, p(1), t0), 1)
	for _, s := range []byte{3, 4, 5, 6} {
		eq(t, b.Push(uint64(s), p(s), t0))
	}
	eq(t, b.Push(7, p(7), t0), 3, 4, 5, 6, 7)
}

func TestPushCopies(t *testing.T) {
	b := New(4096)
	b.Push(1, p(1), t0)
	buf := []byte{3}
	b.Push(3, buf, t0)
	buf[0] = 99
	eq(t, b.Push(2, p(2), t0), 2, 3)
}

func TestStartSetsExpected(t *testing.T) {
	b := New(4096)
	b.Start(1)
	eq(t, b.Push(2, p(2), t0))
	eq(t, b.Push(1, p(1), t0), 1, 2)
}

func TestWaitFor(t *testing.T) {
	ms := time.Millisecond
	for _, c := range []struct{ in, want time.Duration }{
		{0, 20 * ms}, {30 * ms, 40 * ms}, {time.Second, 300 * ms},
	} {
		if got := WaitFor(c.in); got != c.want {
			t.Fatalf("WaitFor(%v) = %v, want %v", c.in, got, c.want)
		}
	}
}
