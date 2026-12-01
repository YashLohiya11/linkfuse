// Package tunio reads and writes IP packets on a tun.Device (a real TUN or
// Wintun adapter, or netstack in tests).
package tunio

import (
	"context"

	"golang.zx2c4.com/wireguard/tun"
)

// Offset is the headroom left before each packet in TUN buffers; Linux TUN
// with offloads needs at least 10 bytes in front of the packet.
const Offset = 16

// Write writes one IP packet to dev.
func Write(dev tun.Device, ip []byte) error {
	buf := make([]byte, Offset+len(ip))
	copy(buf[Offset:], ip)
	_, err := dev.Write([][]byte{buf}, Offset)
	return err
}

// ReadLoop calls fn with each IP packet read from dev until ctx is done or
// the device fails. fn must not keep the slice.
func ReadLoop(ctx context.Context, dev tun.Device, mtu int, fn func(ip []byte)) error {
	n := max(dev.BatchSize(), 1)
	bufs := make([][]byte, n)
	for i := range bufs {
		bufs[i] = make([]byte, Offset+mtu+128)
	}
	sizes := make([]int, n)
	for ctx.Err() == nil {
		count, err := dev.Read(bufs, sizes, Offset)
		if err != nil {
			return err
		}
		for i := 0; i < count; i++ {
			fn(bufs[i][Offset : Offset+sizes[i]])
		}
	}
	return ctx.Err()
}

// IsIPv4 reports whether ip is an IPv4 packet.
func IsIPv4(ip []byte) bool { return len(ip) > 0 && ip[0]>>4 == 4 }
