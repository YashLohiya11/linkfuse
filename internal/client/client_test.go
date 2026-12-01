package client

import (
	"net"
	"net/netip"
	"testing"

	"golang.zx2c4.com/wireguard/tun/netstack"

	"github.com/YashLohiya11/linkfuse/internal/proto"
)

func TestIPv6Dropped(t *testing.T) {
	dev, _, err := netstack.CreateNetTUN([]netip.Addr{netip.MustParseAddr("10.77.0.2")}, nil, proto.MaxIPPacket)
	if err != nil {
		t.Fatal(err)
	}
	defer dev.Close()
	c, err := New(Config{PSK: [32]byte{1}, Server: &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 9}}, dev)
	if err != nil {
		t.Fatal(err)
	}
	v6 := make([]byte, 40)
	v6[0] = 0x60
	c.outbound(v6)
	v4 := make([]byte, 20)
	v4[0] = 0x45
	c.outbound(v4) // no link yet: not sent, but not counted as IPv6 either
	if st := c.Stats(); st.IPv6Dropped != 1 {
		t.Fatalf("IPv6Dropped = %d, want 1", st.IPv6Dropped)
	}
}
