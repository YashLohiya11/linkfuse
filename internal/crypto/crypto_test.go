package crypto

import (
	"bytes"
	"testing"

	"github.com/YashLohiya11/linkfuse/internal/proto"
)

func keyPair(t *testing.T, psk [32]byte) (client, server *Keys) {
	t.Helper()
	c, err := DeriveKeys(psk, 77, true)
	if err != nil {
		t.Fatal(err)
	}
	s, err := DeriveKeys(psk, 77, false)
	if err != nil {
		t.Fatal(err)
	}
	return c, s
}

var testHdr = proto.Header{Type: proto.TypeData, LinkID: 1, SessionID: 77, Seq: 9}

func TestSealOpen(t *testing.T) {
	c, s := keyPair(t, [32]byte{1})
	frame := Seal(c.Send, testHdr, []byte("hello"), nil)
	h, pt, err := Open(s.Recv, frame)
	if err != nil {
		t.Fatal(err)
	}
	if h != testHdr || !bytes.Equal(pt, []byte("hello")) {
		t.Fatalf("got %+v %q", h, pt)
	}
	if len(frame) != proto.HeaderLen+5+proto.TagLen {
		t.Fatalf("frame len %d", len(frame))
	}
}

func TestOpenRejectsTamperedHeader(t *testing.T) {
	c, s := keyPair(t, [32]byte{1})
	frame := Seal(c.Send, testHdr, []byte("hello"), nil)
	frame[1] ^= 1
	if _, _, err := Open(s.Recv, frame); err == nil {
		t.Fatal("tampered header accepted")
	}
}

func TestOpenRejectsTamperedBody(t *testing.T) {
	c, s := keyPair(t, [32]byte{1})
	frame := Seal(c.Send, testHdr, []byte("hello"), nil)
	frame[len(frame)-1] ^= 1
	if _, _, err := Open(s.Recv, frame); err == nil {
		t.Fatal("tampered body accepted")
	}
}

func TestOpenRejectsWrongKey(t *testing.T) {
	c, _ := keyPair(t, [32]byte{1})
	_, s2 := keyPair(t, [32]byte{2})
	frame := Seal(c.Send, testHdr, []byte("hello"), nil)
	if _, _, err := Open(s2.Recv, frame); err == nil {
		t.Fatal("wrong key accepted")
	}
}

func TestOpenRejectsWrongDirection(t *testing.T) {
	c, _ := keyPair(t, [32]byte{1})
	frame := Seal(c.Send, testHdr, []byte("hello"), nil)
	if _, _, err := Open(c.Recv, frame); err == nil {
		t.Fatal("frame accepted in the wrong direction")
	}
}

func TestOpenRejectsShort(t *testing.T) {
	_, s := keyPair(t, [32]byte{1})
	if _, _, err := Open(s.Recv, make([]byte, proto.HeaderLen+proto.TagLen-1)); err == nil {
		t.Fatal("short frame accepted")
	}
}

func TestReplayWindow(t *testing.T) {
	var w ReplayWindow
	steps := []struct {
		seq  uint64
		want bool
	}{{5, true}, {5, false}, {3, true}, {5000, true}, {100, false}, {4999, true}}
	for _, s := range steps {
		if got := w.Accept(s.seq); got != s.want {
			t.Fatalf("Accept(%d) = %v, want %v", s.seq, got, s.want)
		}
	}
}

func TestGeneratePSK(t *testing.T) {
	a, err := GeneratePSK()
	if err != nil {
		t.Fatal(err)
	}
	b, _ := GeneratePSK()
	if a == b || a == ([32]byte{}) {
		t.Fatal("PSKs not random")
	}
}
