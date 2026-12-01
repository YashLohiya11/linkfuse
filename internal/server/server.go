// Package server runs the relay side of LinkFuse: it accepts the client's
// handshake on a UDP socket, keeps one active session (one laptop per
// server), and moves packets between that session and a TUN device.
package server

import (
	"context"
	"crypto/cipher"
	"log"
	"net"
	"sync"
	"time"

	"golang.zx2c4.com/wireguard/tun"

	"github.com/YashLohiya11/linkfuse/internal/crypto"
	"github.com/YashLohiya11/linkfuse/internal/engine"
	"github.com/YashLohiya11/linkfuse/internal/handshake"
	"github.com/YashLohiya11/linkfuse/internal/proto"
	"github.com/YashLohiya11/linkfuse/internal/tunio"
)

type session struct {
	id         uint32
	clientRand [16]byte
	eng        *engine.Engine
	cancel     context.CancelFunc
}

// Server is the relay. Create it with New and start it with Serve.
type Server struct {
	psk   [32]byte
	hsKey cipher.AEAD
	dev   tun.Device

	mu         sync.Mutex
	ctx        context.Context
	active     *session
	superseded map[[16]byte]time.Time // client randoms of replaced sessions
}

// New returns a server that sends tunnel traffic to and from dev.
func New(psk [32]byte, dev tun.Device) (*Server, error) {
	k, err := handshake.Key(psk)
	if err != nil {
		return nil, err
	}
	return &Server{psk: psk, hsKey: k, dev: dev, superseded: make(map[[16]byte]time.Time)}, nil
}

// udpPath sends frames to one client address through the server socket.
type udpPath struct {
	conn net.PacketConn
	addr net.Addr
}

func (p udpPath) Send(f []byte) error {
	_, err := p.conn.WriteTo(f, p.addr)
	return err
}

// Serve handles datagrams on conn and packets from the TUN until ctx ends.
func (s *Server) Serve(ctx context.Context, conn net.PacketConn) error {
	s.mu.Lock()
	s.ctx = ctx
	s.mu.Unlock()
	go func() {
		_ = tunio.ReadLoop(ctx, s.dev, proto.MaxIPPacket, func(ip []byte) {
			if !tunio.IsIPv4(ip) {
				return
			}
			if a := s.current(); a != nil {
				_ = a.eng.SendPacket(ip) // no live link or queue full: dropped, TCP resends
			}
		})
	}()
	go func() {
		<-ctx.Done()
		s.mu.Lock()
		if s.active != nil {
			s.active.cancel()
		}
		s.mu.Unlock()
	}()
	buf := make([]byte, 65536)
	for {
		n, from, err := conn.ReadFrom(buf)
		if err != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			continue
		}
		s.handlePacket(append([]byte(nil), buf[:n]...), udpPath{conn, from})
	}
}

func (s *Server) current() *session {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.active
}

// handlePacket routes one datagram. Unauthenticated input gets no reply and
// creates no state; only a fresh, valid Hello from a new client run starts
// a session (replacing the old one).
func (s *Server) handlePacket(b []byte, from engine.PacketLink) {
	h, err := proto.ParseHeader(b)
	if err != nil {
		return
	}
	if h.Type == proto.TypeHello {
		_, pt, err := crypto.Open(s.hsKey, b)
		if err != nil {
			return
		}
		hello, err := handshake.UnmarshalHello(pt)
		if err != nil {
			return
		}
		if skew := time.Since(time.Unix(0, hello.TimeNanos)); skew > handshake.MaxClockSkew || skew < -handshake.MaxClockSkew {
			return
		}
		if a := s.sessionFor(h.SessionID, hello.ClientRand); a != nil {
			_ = a.eng.HandleDatagram(b, from)
		}
		return
	}
	if a := s.current(); a != nil && a.id == h.SessionID {
		_ = a.eng.HandleDatagram(b, from)
	}
}

// sessionFor returns the active session for (id, clientRand), creating it
// (and retiring the old one) for a new client run. It returns nil for a
// client run that was already replaced.
func (s *Server) sessionFor(id uint32, clientRand [16]byte) *session {
	s.mu.Lock()
	defer s.mu.Unlock()
	if a := s.active; a != nil && a.id == id && a.clientRand == clientRand {
		return a
	}
	if _, old := s.superseded[clientRand]; old || s.ctx == nil {
		return nil
	}
	serverRand, err := handshake.Rand16()
	if err != nil {
		return nil
	}
	eng, err := engine.New(engine.Config{
		PSK: s.psk, SessionID: id, ClientRand: clientRand, ServerRand: serverRand,
		Deliver: func(ip []byte) { _ = tunio.Write(s.dev, ip) },
	})
	if err != nil {
		return nil
	}
	now := time.Now()
	for r, at := range s.superseded {
		if now.Sub(at) > 2*handshake.MaxClockSkew {
			delete(s.superseded, r) // its Hellos are too old to be accepted anyway
		}
	}
	if a := s.active; a != nil {
		a.cancel()
		s.superseded[a.clientRand] = now
	}
	ctx, cancel := context.WithCancel(s.ctx)
	s.active = &session{id: id, clientRand: clientRand, eng: eng, cancel: cancel}
	go eng.Run(ctx)
	log.Printf("linkfuse: new session %08x", id)
	return s.active
}

// Status returns the active session id (0 if none) and its links.
func (s *Server) Status() (uint32, []engine.LinkStatus) {
	a := s.current()
	if a == nil {
		return 0, nil
	}
	return a.id, a.eng.Status()
}
