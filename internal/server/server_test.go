package server

import (
	"context"
	"net"
	"net/netip"
	"testing"
	"time"

	"golang.zx2c4.com/wireguard/tun/netstack"

	"github.com/YashLohiya11/linkfuse/internal/crypto"
	"github.com/YashLohiya11/linkfuse/internal/handshake"
	"github.com/YashLohiya11/linkfuse/internal/proto"
)

var psk = [32]byte{4, 2}

// start runs a server on 127.0.0.1 and returns its address and a client socket.
func start(t *testing.T) (*Server, *net.UDPAddr, *net.UDPConn) {
	t.Helper()
	dev, _, err := netstack.CreateNetTUN([]netip.Addr{netip.MustParseAddr("10.77.0.1")}, nil, proto.MaxIPPacket)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { dev.Close() })
	s, err := New(psk, dev)
	if err != nil {
		t.Fatal(err)
	}
	conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(func() { cancel(); conn.Close() })
	go s.Serve(ctx, conn)
	c, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	return s, conn.LocalAddr().(*net.UDPAddr), c
}

func hello(t *testing.T, key [32]byte, session uint32, rand [16]byte, at time.Time) []byte {
	t.Helper()
	k, err := handshake.Key(key)
	if err != nil {
		t.Fatal(err)
	}
	f, err := handshake.Seal(k, proto.TypeHello, 0, session, handshake.Hello{ClientRand: rand, TimeNanos: at.UnixNano()}.Marshal())
	if err != nil {
		t.Fatal(err)
	}
	return f
}

// reply waits briefly for a datagram; ok is false if none came.
func reply(c *net.UDPConn) ([]byte, bool) {
	buf := make([]byte, 2048)
	_ = c.SetReadDeadline(time.Now().Add(300 * time.Millisecond))
	n, _, err := c.ReadFromUDP(buf)
	if err != nil {
		return nil, false
	}
	return buf[:n], true
}

// helloAck sends a Hello and returns the ServerRand of the HelloAck.
func helloAck(t *testing.T, c *net.UDPConn, to *net.UDPAddr, session uint32, rand [16]byte) [16]byte {
	t.Helper()
	if _, err := c.WriteToUDP(hello(t, psk, session, rand, time.Now()), to); err != nil {
		t.Fatal(err)
	}
	k, _ := handshake.Key(psk)
	for {
		b, ok := reply(c)
		if !ok {
			t.Fatal("no HelloAck")
		}
		h, err := proto.ParseHeader(b)
		if err != nil || h.Type != proto.TypeHelloAck {
			continue // probes and acks from the session may arrive too
		}
		_, pt, err := crypto.Open(k, b)
		if err != nil {
			t.Fatal(err)
		}
		a, err := handshake.UnmarshalHelloAck(pt)
		if err != nil || a.ClientRand != rand {
			t.Fatalf("bad HelloAck: %+v %v", a, err)
		}
		return a.ServerRand
	}
}

// drain discards what arrives for 200ms (an active session probes every
// 50ms, so waiting for silence would never end).
func drain(c *net.UDPConn) {
	buf := make([]byte, 2048)
	end := time.Now().Add(200 * time.Millisecond)
	for time.Now().Before(end) {
		_ = c.SetReadDeadline(end)
		if _, _, err := c.ReadFromUDP(buf); err != nil {
			return
		}
	}
}

func TestServerRejectsStaleOrReplayedHello(t *testing.T) {
	s, addr, c := start(t)
	// Too old.
	_, _ = c.WriteToUDP(hello(t, psk, 1, [16]byte{1}, time.Now().Add(-3*time.Minute)), addr)
	if _, ok := reply(c); ok {
		t.Fatal("replied to a 3-minute-old Hello")
	}
	if id, _ := s.Status(); id != 0 {
		t.Fatalf("stale Hello created session %d", id)
	}
	// Session A, then B replaces it; a replay of A's Hello must not bring A back.
	helloAck(t, c, addr, 10, [16]byte{0xA})
	helloAck(t, c, addr, 11, [16]byte{0xB})
	drain(c)
	_, _ = c.WriteToUDP(hello(t, psk, 10, [16]byte{0xA}, time.Now()), addr)
	time.Sleep(100 * time.Millisecond)
	if id, _ := s.Status(); id != 11 {
		t.Fatalf("active session %d after replaying the superseded Hello, want 11", id)
	}
}

func TestNewClientSessionReplacesOld(t *testing.T) {
	s, addr, c := start(t)
	r1 := helloAck(t, c, addr, 20, [16]byte{1})
	// The same client again (same session and rand): same answer.
	if r := helloAck(t, c, addr, 20, [16]byte{1}); r != r1 {
		t.Fatal("repeated Hello got a different ServerRand")
	}
	r2 := helloAck(t, c, addr, 21, [16]byte{2})
	if r2 == r1 {
		t.Fatal("new session reused the ServerRand")
	}
	if id, _ := s.Status(); id != 21 {
		t.Fatalf("active session %d, want 21", id)
	}
}

func TestServerIgnoresGarbage(t *testing.T) {
	s, addr, c := start(t)
	_, _ = c.WriteToUDP([]byte("hello there, not a frame at all"), addr)
	_, _ = c.WriteToUDP(hello(t, [32]byte{9}, 5, [16]byte{5}, time.Now()), addr) // wrong PSK
	if _, ok := reply(c); ok {
		t.Fatal("replied to garbage")
	}
	if id, _ := s.Status(); id != 0 {
		t.Fatalf("garbage created session %d", id)
	}
}
