// Package tunnel_test runs the real server and client over loopback UDP,
// with netstack TUN devices, and carries real TCP through them.
package tunnel_test

import (
	"bytes"
	"context"
	"io"
	"net"
	"net/netip"
	"testing"
	"time"

	"golang.zx2c4.com/wireguard/tun"
	"golang.zx2c4.com/wireguard/tun/netstack"

	"github.com/YashLohiya11/linkfuse/internal/client"
	"github.com/YashLohiya11/linkfuse/internal/proto"
	"github.com/YashLohiya11/linkfuse/internal/server"
)

var psk = [32]byte{1, 9, 9, 7}

type rig struct {
	cli          *client.Client
	cNet, sNet   *netstack.Net
	cDev, sDev   tun.Device
	srvAddr      *net.UDPAddr
	serverStatus func() (uint32, int)
}

func udp(t *testing.T) *net.UDPConn {
	t.Helper()
	c, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	return c
}

func newRig(t *testing.T, links int) *rig {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	mk := func(a string) (tun.Device, *netstack.Net) {
		d, n, err := netstack.CreateNetTUN([]netip.Addr{netip.MustParseAddr(a)}, nil, proto.MaxIPPacket)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { d.Close() })
		return d, n
	}
	sDev, sNet := mk("10.77.0.1")
	cDev, cNet := mk("10.77.0.2")
	srv, err := server.New(psk, sDev)
	if err != nil {
		t.Fatal(err)
	}
	sConn := udp(t)
	go srv.Serve(ctx, sConn)
	srvAddr := sConn.LocalAddr().(*net.UDPAddr)

	cli, err := client.New(client.Config{PSK: psk, Server: srvAddr}, cDev)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < links; i++ {
		cli.AddLink(client.Link{ID: uint8(i), Conn: udp(t), Name: "loop"})
	}
	go cli.Run(ctx)
	deadline := time.Now().Add(3 * time.Second)
	for {
		alive := 0
		for _, st := range cli.Status() {
			if st.Alive {
				alive++
			}
		}
		if alive == links {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("%d/%d links came up", alive, links)
		}
		time.Sleep(10 * time.Millisecond)
	}
	return &rig{cli: cli, cNet: cNet, sNet: sNet, cDev: cDev, sDev: sDev, srvAddr: srvAddr,
		serverStatus: func() (uint32, int) { id, l := srv.Status(); return id, len(l) }}
}

// payload is n bytes of a recognizable pattern.
func payload(n int) []byte {
	b := make([]byte, n)
	for i := range b {
		b[i] = byte(i*7 + i/251)
	}
	return b
}

// download sends want from the server to the client over TCP; during is
// called once 25% has arrived.
func download(t *testing.T, r *rig, want []byte, during func()) {
	t.Helper()
	ln, err := r.sNet.ListenTCP(&net.TCPAddr{Port: 9100})
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		_, _ = c.Write(want)
	}()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	conn, err := r.cNet.DialContextTCP(ctx, &net.TCPAddr{IP: net.IPv4(10, 77, 0, 1), Port: 9100})
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetReadDeadline(time.Now().Add(30 * time.Second))
	got := make([]byte, 0, len(want))
	buf := make([]byte, 32*1024)
	called := during == nil
	for len(got) < len(want) {
		n, err := conn.Read(buf)
		got = append(got, buf[:n]...)
		if !called && len(got) >= len(want)/4 {
			called = true
			during()
		}
		if err != nil {
			if err == io.EOF {
				break
			}
			t.Fatalf("read after %d bytes: %v", len(got), err)
		}
	}
	if !bytes.Equal(got, want) {
		t.Fatalf("received %d bytes, want %d identical bytes", len(got), len(want))
	}
}

func TestTunnelTCPDownload(t *testing.T) {
	r := newRig(t, 2)
	download(t, r, payload(2<<20), nil)
	if id, links := r.serverStatus(); id == 0 || links != 2 {
		t.Fatalf("server session %d with %d links, want one session with 2", id, links)
	}
}

func TestLinkAddressChange(t *testing.T) {
	r := newRig(t, 2)
	download(t, r, payload(2<<20), func() {
		// Link 1's socket goes away (the phone got a new IP); a new socket
		// takes over the same link.
		r.cli.AddLink(client.Link{ID: 1, Conn: udp(t), Name: "loop-new"})
	})
}
