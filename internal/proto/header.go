// Package proto defines the LinkFuse wire format.
package proto

import (
	"encoding/binary"
	"errors"
)

// FrameType identifies what a frame carries.
type FrameType uint8

const (
	TypeHello      FrameType = 1
	TypeHelloAck   FrameType = 2
	TypeData       FrameType = 3
	TypeAck        FrameType = 4
	TypeProbe      FrameType = 5
	TypeProbeReply FrameType = 6
)

const (
	// HeaderLen is the size of the cleartext (but authenticated) header.
	HeaderLen = 14
	// MaxIPPacket is the tunnel MTU: the largest inner IP packet carried.
	MaxIPPacket = 1400
	// TagLen is the AEAD authentication tag size.
	TagLen = 16
)

// ErrShort is returned when a buffer is too small to hold what it claims.
var ErrShort = errors.New("proto: short frame")

// Header is the start of every frame.
// Seq is the per-direction packet counter: unique per frame, used as the
// AEAD nonce and for replay protection. It is not the data order.
type Header struct {
	Type      FrameType
	LinkID    uint8
	SessionID uint32
	Seq       uint64
}

// Put writes exactly HeaderLen bytes into b, big-endian.
func (h Header) Put(b []byte) {
	_ = b[HeaderLen-1]
	b[0] = byte(h.Type)
	b[1] = h.LinkID
	binary.BigEndian.PutUint32(b[2:6], h.SessionID)
	binary.BigEndian.PutUint64(b[6:14], h.Seq)
}

// ParseHeader reads a Header from the start of b.
func ParseHeader(b []byte) (Header, error) {
	if len(b) < HeaderLen {
		return Header{}, ErrShort
	}
	return Header{
		Type:      FrameType(b[0]),
		LinkID:    b[1],
		SessionID: binary.BigEndian.Uint32(b[2:6]),
		Seq:       binary.BigEndian.Uint64(b[6:14]),
	}, nil
}
