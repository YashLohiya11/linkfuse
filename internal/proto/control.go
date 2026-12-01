package proto

import "encoding/binary"

// AckEntry reports the peer's cumulative receive counters for one link.
// RecvNanos is the peer's clock when the last counted frame arrived, so the
// sender can measure delivery rate in the receiver's time, free of the
// jitter the ack itself picks up on the way back.
type AckEntry struct {
	LinkID    uint8
	Bytes     uint64
	Packets   uint64
	RecvNanos int64
}

// Ack is the payload of an Ack frame.
type Ack struct {
	Entries []AckEntry
}

const ackEntryLen = 25

// Marshal encodes the Ack as count(1) followed by 25 bytes per entry.
func (a Ack) Marshal() []byte {
	b := make([]byte, 1+ackEntryLen*len(a.Entries))
	b[0] = byte(len(a.Entries))
	for i, e := range a.Entries {
		o := 1 + i*ackEntryLen
		b[o] = e.LinkID
		binary.BigEndian.PutUint64(b[o+1:], e.Bytes)
		binary.BigEndian.PutUint64(b[o+9:], e.Packets)
		binary.BigEndian.PutUint64(b[o+17:], uint64(e.RecvNanos))
	}
	return b
}

// UnmarshalAck decodes an Ack payload.
func UnmarshalAck(b []byte) (Ack, error) {
	if len(b) < 1 {
		return Ack{}, ErrShort
	}
	n := int(b[0])
	if len(b) < 1+n*ackEntryLen {
		return Ack{}, ErrShort
	}
	a := Ack{Entries: make([]AckEntry, n)}
	for i := range a.Entries {
		o := 1 + i*ackEntryLen
		a.Entries[i] = AckEntry{
			LinkID:    b[o],
			Bytes:     binary.BigEndian.Uint64(b[o+1:]),
			Packets:   binary.BigEndian.Uint64(b[o+9:]),
			RecvNanos: int64(binary.BigEndian.Uint64(b[o+17:])),
		}
	}
	return a, nil
}

// Probe is the payload of Probe and ProbeReply frames.
type Probe struct {
	SentNanos int64
}

// Marshal encodes the probe as 8 bytes.
func (p Probe) Marshal() []byte {
	b := make([]byte, 8)
	binary.BigEndian.PutUint64(b, uint64(p.SentNanos))
	return b
}

// UnmarshalProbe decodes a Probe payload.
func UnmarshalProbe(b []byte) (Probe, error) {
	if len(b) < 8 {
		return Probe{}, ErrShort
	}
	return Probe{SentNanos: int64(binary.BigEndian.Uint64(b))}, nil
}

// PutData appends the Data plaintext (dataSeq || ip) to dst.
func PutData(dst []byte, dataSeq uint64, ip []byte) []byte {
	dst = binary.BigEndian.AppendUint64(dst, dataSeq)
	return append(dst, ip...)
}

// SplitData splits a Data plaintext into its data sequence number and IP packet.
func SplitData(b []byte) (uint64, []byte, error) {
	if len(b) < 8 {
		return 0, nil, ErrShort
	}
	return binary.BigEndian.Uint64(b), b[8:], nil
}
