package proto

import (
	"bytes"
	"errors"
	"testing"
)

func TestHeaderRoundTrip(t *testing.T) {
	h := Header{Type: TypeData, LinkID: 1, SessionID: 0xDEADBEEF, Seq: 1<<40 + 7}
	b := make([]byte, HeaderLen)
	h.Put(b)
	want := []byte{byte(TypeData), 1, 0xDE, 0xAD, 0xBE, 0xEF, 0, 0, 1, 0, 0, 0, 0, 7}
	if !bytes.Equal(b, want) {
		t.Fatalf("layout = %x, want %x", b, want)
	}
	got, err := ParseHeader(b)
	if err != nil {
		t.Fatal(err)
	}
	if got != h {
		t.Fatalf("got %+v, want %+v", got, h)
	}
}

func TestParseHeaderShort(t *testing.T) {
	if _, err := ParseHeader(make([]byte, 13)); !errors.Is(err, ErrShort) {
		t.Fatalf("err = %v, want ErrShort", err)
	}
}

func TestAckRoundTrip(t *testing.T) {
	a := Ack{Entries: []AckEntry{{0, 12345, 10, -1}, {1, 999999, 800, 1 << 61}}}
	b := a.Marshal()
	got, err := UnmarshalAck(b)
	if err != nil {
		t.Fatal(err)
	}
	if len(got.Entries) != 2 || got.Entries[0] != a.Entries[0] || got.Entries[1] != a.Entries[1] {
		t.Fatalf("got %+v", got)
	}
	if _, err := UnmarshalAck(b[:len(b)-1]); err == nil {
		t.Fatal("truncated ack: want error")
	}
	if _, err := UnmarshalAck(nil); err == nil {
		t.Fatal("empty ack: want error")
	}
}

func TestProbeRoundTrip(t *testing.T) {
	for _, n := range []int64{-5, 1 << 62} {
		got, err := UnmarshalProbe(Probe{SentNanos: n}.Marshal())
		if err != nil || got.SentNanos != n {
			t.Fatalf("probe %d: got %d, %v", n, got.SentNanos, err)
		}
	}
	if _, err := UnmarshalProbe(make([]byte, 7)); err == nil {
		t.Fatal("short probe: want error")
	}
}

func TestDataRoundTrip(t *testing.T) {
	ip := []byte{0x45, 1, 2, 3, 4}
	seq, got, err := SplitData(PutData(nil, 42, ip))
	if err != nil || seq != 42 || !bytes.Equal(got, ip) {
		t.Fatalf("got %d %x %v", seq, got, err)
	}
	if _, _, err := SplitData(make([]byte, 7)); err == nil {
		t.Fatal("short data: want error")
	}
}
