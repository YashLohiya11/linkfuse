package handshake

import (
	"testing"

	"github.com/YashLohiya11/linkfuse/internal/crypto"
	"github.com/YashLohiya11/linkfuse/internal/proto"
)

func TestHelloRoundTrip(t *testing.T) {
	h := Hello{ClientRand: [16]byte{1, 2, 3}, TimeNanos: -42}
	got, err := UnmarshalHello(h.Marshal())
	if err != nil || got != h {
		t.Fatalf("got %+v, %v", got, err)
	}
	if _, err := UnmarshalHello(make([]byte, 23)); err == nil {
		t.Fatal("short hello accepted")
	}
	a := HelloAck{ClientRand: [16]byte{9}, ServerRand: [16]byte{8, 7}}
	gotA, err := UnmarshalHelloAck(a.Marshal())
	if err != nil || gotA != a {
		t.Fatalf("got %+v, %v", gotA, err)
	}
	if _, err := UnmarshalHelloAck(make([]byte, 31)); err == nil {
		t.Fatal("short hello-ack accepted")
	}
}

func TestSessionKeysDifferPerRand(t *testing.T) {
	psk := [32]byte{5}
	base, _ := SessionKeys(psk, 1, [16]byte{1}, [16]byte{2}, true)
	pt := []byte("same plaintext")
	h := proto.Header{Type: proto.TypeData, SessionID: 1, Seq: 1}
	ref := crypto.Seal(base.Send, h, pt, nil)
	for name, k := range map[string][3]any{
		"client rand": {uint32(1), [16]byte{3}, [16]byte{2}},
		"server rand": {uint32(1), [16]byte{1}, [16]byte{4}},
		"session id":  {uint32(2), [16]byte{1}, [16]byte{2}},
	} {
		keys, err := SessionKeys(psk, k[0].(uint32), k[1].([16]byte), k[2].([16]byte), true)
		if err != nil {
			t.Fatal(err)
		}
		hh := h
		hh.SessionID = k[0].(uint32)
		if string(crypto.Seal(keys.Send, hh, pt, nil)[proto.HeaderLen:]) == string(ref[proto.HeaderLen:]) {
			t.Fatalf("changing the %s did not change the key", name)
		}
	}
	// Both sides agree.
	srv, _ := SessionKeys(psk, 1, [16]byte{1}, [16]byte{2}, false)
	if _, _, err := crypto.Open(srv.Recv, ref); err != nil {
		t.Fatalf("server cannot open client frame: %v", err)
	}
}

func TestHandshakeSealRandomSeq(t *testing.T) {
	k, err := Key([32]byte{5})
	if err != nil {
		t.Fatal(err)
	}
	a, _ := Seal(k, proto.TypeHello, 0, 7, []byte("x"))
	b, _ := Seal(k, proto.TypeHello, 0, 7, []byte("x"))
	ha, _ := proto.ParseHeader(a)
	hb, _ := proto.ParseHeader(b)
	if ha.Seq == hb.Seq {
		t.Fatal("two handshake frames share a nonce")
	}
	h, pt, err := crypto.Open(k, a)
	if err != nil || h.Type != proto.TypeHello || h.SessionID != 7 || string(pt) != "x" {
		t.Fatalf("open: %+v %q %v", h, pt, err)
	}
}
