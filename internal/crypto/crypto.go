// Package crypto derives session keys and seals/opens LinkFuse frames.
package crypto

import (
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"io"

	"golang.org/x/crypto/chacha20poly1305"
	"golang.org/x/crypto/hkdf"

	"github.com/YashLohiya11/linkfuse/internal/proto"
)

// ErrAuth is returned when a frame fails authentication.
var ErrAuth = errors.New("crypto: frame failed authentication")

// Keys holds one AEAD per direction.
type Keys struct {
	Send, Recv cipher.AEAD
}

// DeriveKeys derives per-direction keys for a session from the pre-shared key.
// The client sends with the c2s key and the server with the s2c key.
func DeriveKeys(psk [32]byte, sessionID uint32, isClient bool) (*Keys, error) {
	var salt [4]byte
	binary.BigEndian.PutUint32(salt[:], sessionID)
	c2s, err := deriveAEAD(psk, salt[:], "linkfuse c2s")
	if err != nil {
		return nil, err
	}
	s2c, err := deriveAEAD(psk, salt[:], "linkfuse s2c")
	if err != nil {
		return nil, err
	}
	if isClient {
		return &Keys{Send: c2s, Recv: s2c}, nil
	}
	return &Keys{Send: s2c, Recv: c2s}, nil
}

// DeriveKeysWithSalt is DeriveKeys with a caller-chosen salt (the handshake
// mixes both sides' random values into it, so keys never repeat).
func DeriveKeysWithSalt(psk [32]byte, salt []byte, isClient bool) (*Keys, error) {
	c2s, err := deriveAEAD(psk, salt, "linkfuse c2s")
	if err != nil {
		return nil, err
	}
	s2c, err := deriveAEAD(psk, salt, "linkfuse s2c")
	if err != nil {
		return nil, err
	}
	if isClient {
		return &Keys{Send: c2s, Recv: s2c}, nil
	}
	return &Keys{Send: s2c, Recv: c2s}, nil
}

// DeriveAEAD derives one AEAD from the PSK for a given purpose.
func DeriveAEAD(psk [32]byte, info string) (cipher.AEAD, error) {
	return deriveAEAD(psk, nil, info)
}

func deriveAEAD(psk [32]byte, salt []byte, info string) (cipher.AEAD, error) {
	key := make([]byte, chacha20poly1305.KeySize)
	if _, err := io.ReadFull(hkdf.New(sha256.New, psk[:], salt, []byte(info)), key); err != nil {
		return nil, err
	}
	return chacha20poly1305.New(key)
}

func nonce(seq uint64) []byte {
	n := make([]byte, chacha20poly1305.NonceSize)
	binary.BigEndian.PutUint64(n[4:], seq)
	return n
}

// Seal appends header || ciphertext+tag to dst and returns it.
// The header is authenticated as additional data; h.Seq is the nonce.
func Seal(aead cipher.AEAD, h proto.Header, plaintext []byte, dst []byte) []byte {
	start := len(dst)
	dst = append(dst, make([]byte, proto.HeaderLen)...)
	h.Put(dst[start:])
	hdr := dst[start : start+proto.HeaderLen]
	return aead.Seal(dst, nonce(h.Seq), plaintext, hdr)
}

// Open authenticates and decrypts a frame, returning its header and plaintext.
func Open(aead cipher.AEAD, frame []byte) (proto.Header, []byte, error) {
	if len(frame) < proto.HeaderLen+proto.TagLen {
		return proto.Header{}, nil, proto.ErrShort
	}
	h, err := proto.ParseHeader(frame)
	if err != nil {
		return proto.Header{}, nil, err
	}
	hdr := frame[:proto.HeaderLen]
	pt, err := aead.Open(nil, nonce(h.Seq), frame[proto.HeaderLen:], hdr)
	if err != nil {
		return proto.Header{}, nil, ErrAuth
	}
	return h, pt, nil
}

// GeneratePSK returns a new random 32-byte pre-shared key.
func GeneratePSK() ([32]byte, error) {
	var k [32]byte
	_, err := rand.Read(k[:])
	return k, err
}
