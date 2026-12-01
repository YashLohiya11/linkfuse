// Package client runs the laptop side of LinkFuse: one engine, one UDP
// socket per network adapter (link), and a TUN device for the system's
// traffic.
package client

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"fmt"
	"log"
	"net"
	"sort"
	"sync"
	"sync/atomic"
	"time"

	"golang.zx2c4.com/wireguard/tun"

	"github.com/YashLohiya11/linkfuse/internal/engine"
	"github.com/YashLohiya11/linkfuse/internal/handshake"
	"github.com/YashLohiya11/linkfuse/internal/proto"
	"github.com/YashLohiya11/linkfuse/internal/tunio"
)

// Config says where the server is and how to authenticate.
type Config struct {
	PSK    [32]byte
	Server *net.UDPAddr
}

// Link is one path to the server: a UDP socket that sends out of one
// network adapter.
type Link struct {
	ID   uint8
	Conn net.PacketConn
	Name string
}

// Stats counts client-side events.
type Stats struct {
	IPv6Dropped uint64 // IPv6 packets blocked (IPv6 is not tunnelled yet)
}

// Client is one tunnel session.
type Client struct {
	cfg Config
	dev tun.Device
	eng *engine.Engine

	mu     sync.Mutex
	conns  map[uint8]net.PacketConn
	counts map[uint8]map[string]uint64 // datagrams per link: "raw" and each rejection reason

	ipv6Dropped atomic.Uint64
}

// New starts a session with a random session id and handshake random.
func New(cfg Config, dev tun.Device) (*Client, error) {
	var id [4]byte
	if _, err := rand.Read(id[:]); err != nil {
		return nil, err
	}
	cr, err := handshake.Rand16()
	if err != nil {
		return nil, err
	}
	c := &Client{cfg: cfg, dev: dev, conns: make(map[uint8]net.PacketConn), counts: make(map[uint8]map[string]uint64)}
	c.eng, err = engine.New(engine.Config{
		PSK: cfg.PSK, SessionID: binary.BigEndian.Uint32(id[:]), IsClient: true, ClientRand: cr,
		Deliver: func(ip []byte) { _ = tunio.Write(dev, ip) },
	})
	if err != nil {
		return nil, err
	}
	return c, nil
}

// connPath sends frames to the server through one link's socket.
type connPath struct {
	conn   net.PacketConn
	server *net.UDPAddr
}

func (p connPath) Send(f []byte) error {
	_, err := p.conn.WriteTo(f, p.server)
	return err
}

// AddLink starts using a link. Adding a link with an ID already in use
// replaces it (closing the old socket), e.g. when an adapter's IP changes.
func (c *Client) AddLink(l Link) {
	c.mu.Lock()
	old := c.conns[l.ID]
	c.conns[l.ID] = l.Conn
	c.mu.Unlock()
	if old != nil && old != l.Conn {
		_ = old.Close()
	}
	path := connPath{l.Conn, c.cfg.Server}
	go c.readLoop(l, path)
	c.eng.AddLink(l.ID, path)
	log.Printf("linkfuse: link %d (%s) via %v", l.ID, l.Name, l.Conn.LocalAddr())
}

func (c *Client) readLoop(l Link, path connPath) {
	buf := make([]byte, 65536)
	for {
		n, from, err := l.Conn.ReadFrom(buf)
		if err != nil {
			return // socket closed (link replaced or shutting down)
		}
		c.count(l.ID, "raw")
		if u, ok := from.(*net.UDPAddr); !ok || !u.IP.Equal(c.cfg.Server.IP) || u.Port != c.cfg.Server.Port {
			c.count(l.ID, "not-server")
			continue // only the server talks to us
		}
		if err := c.eng.HandleDatagram(append([]byte(nil), buf[:n]...), path); err != nil {
			c.count(l.ID, err.Error())
		}
	}
}

// count tallies datagrams per link and reason, for StatusLine.
func (c *Client) count(link uint8, what string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.counts[link] == nil {
		c.counts[link] = make(map[string]uint64)
	}
	c.counts[link][what]++
}

// outbound handles one packet the system sent into the tunnel.
func (c *Client) outbound(ip []byte) {
	if !tunio.IsIPv4(ip) {
		c.ipv6Dropped.Add(1) // blocked so IPv6 cannot leak around the tunnel
		return
	}
	_ = c.eng.SendPacket(ip) // no link yet or queue full: dropped, TCP resends
}

// Run moves traffic until ctx is done, logging a status line every 5s.
func (c *Client) Run(ctx context.Context) error {
	go c.eng.Run(ctx)
	go func() {
		t := time.NewTicker(5 * time.Second)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				log.Print(c.StatusLine())
			}
		}
	}()
	err := tunio.ReadLoop(ctx, c.dev, proto.MaxIPPacket, c.outbound)
	c.mu.Lock()
	for _, conn := range c.conns {
		_ = conn.Close()
	}
	c.mu.Unlock()
	return err
}

// Status returns each link's state.
func (c *Client) Status() []engine.LinkStatus { return c.eng.Status() }

// Stats returns client-side counters.
func (c *Client) Stats() Stats { return Stats{IPv6Dropped: c.ipv6Dropped.Load()} }

// StatusLine is a one-line summary for logs and `linkfuse status`.
func (c *Client) StatusLine() string {
	s := "linkfuse:"
	for _, l := range c.Status() {
		state := "down"
		if l.Alive {
			state = "up"
		}
		s += fmt.Sprintf(" [link %d %s rtt=%v rate=%.1fMbit/s loss=%.0f%% sent=%dMB tx=%d rx=%d",
			l.ID, state, l.RTT.Round(time.Millisecond), l.RateBps*8/1e6, l.Loss*100, l.BytesSent>>20,
			l.PacketsSent, l.PacketsRecv)
		c.mu.Lock()
		keys := make([]string, 0, len(c.counts[l.ID]))
		for k := range c.counts[l.ID] {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			s += fmt.Sprintf(" %s=%d", k, c.counts[l.ID][k])
		}
		c.mu.Unlock()
		s += "]"
	}
	return s
}
