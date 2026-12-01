// Package handshake gives every session its own keys.
//
// The client sends Hello{ClientRand, time}; the server answers
// HelloAck{ClientRand, ServerRand}. Data keys come from the PSK with
// sessionID || ClientRand || ServerRand as salt, so keys (and therefore
// nonces) never repeat across sessions or restarts. Hello and HelloAck are
// themselves sealed with a fixed handshake key; because that key is shared
// by every session, their nonces are random rather than counters.
package handshake

import (
	"crypto/cipher"
	"crypto/rand"
	"encoding/binary"
	"time"

	"github.com/YashLohiya11/linkfuse/internal/crypto"
	"github.com/YashLohiya11/linkfuse/internal/proto"
)

// MaxClockSkew is how far a Hello's time may be from the server's clock.
const MaxClockSkew = 2 * time.Minute

// Hello is the client's handshake payload.
type Hello struct {
	ClientRand [16]byte
	TimeNanos  int64
}

// Marshal encodes the Hello (24 bytes).
func (h Hello) Marshal() []byte {
	b := make([]byte, 24)
	copy(b, h.ClientRand[:])
	binary.BigEndian.PutUint64(b[16:], uint64(h.TimeNanos))
	return b
}

// UnmarshalHello decodes a Hello.
func UnmarshalHello(b []byte) (Hello, error) {
	if len(b) < 24 {
		return Hello{}, proto.ErrShort
	}
	var h Hello
	copy(h.ClientRand[:], b)
	h.TimeNanos = int64(binary.BigEndian.Uint64(b[16:]))
	return h, nil
}

// HelloAck is the server's handshake payload.
type HelloAck struct {
	ClientRand, ServerRand [16]byte
}

// Marshal encodes the HelloAck (32 bytes).
func (a HelloAck) Marshal() []byte {
	b := make([]byte, 32)
	copy(b, a.ClientRand[:])
	copy(b[16:], a.ServerRand[:])
	return b
}

// UnmarshalHelloAck decodes a HelloAck.
func UnmarshalHelloAck(b []byte) (HelloAck, error) {
	if len(b) < 32 {
		return HelloAck{}, proto.ErrShort
	}
	var a HelloAck
	copy(a.ClientRand[:], b)
	copy(a.ServerRand[:], b[16:])
	return a, nil
}

// Key returns the AEAD used for Hello and HelloAck frames.
func Key(psk [32]byte) (cipher.AEAD, error) {
	return crypto.DeriveAEAD(psk, "linkfuse handshake")
}

// Seal seals a handshake frame with a random packet counter as nonce.
func Seal(aead cipher.AEAD, typ proto.FrameType, linkID uint8, sessionID uint32, pt []byte) ([]byte, error) {
	var r [8]byte
	if _, err := rand.Read(r[:]); err != nil {
		return nil, err
	}
	h := proto.Header{Type: typ, LinkID: linkID, SessionID: sessionID, Seq: binary.BigEndian.Uint64(r[:])}
	return crypto.Seal(aead, h, pt, nil), nil
}

// SessionKeys derives a session's data keys from both sides' randoms.
func SessionKeys(psk [32]byte, sessionID uint32, clientRand, serverRand [16]byte, isClient bool) (*crypto.Keys, error) {
	salt := make([]byte, 0, 36)
	salt = binary.BigEndian.AppendUint32(salt, sessionID)
	salt = append(salt, clientRand[:]...)
	salt = append(salt, serverRand[:]...)
	return crypto.DeriveKeysWithSalt(psk, salt, isClient)
}

// Rand16 returns 16 random bytes.
func Rand16() ([16]byte, error) {
	var r [16]byte
	_, err := rand.Read(r[:])
	return r, err
}
