//go:build windows

package winnet

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"syscall"

	"golang.org/x/sys/windows"
	"golang.zx2c4.com/wireguard/windows/tunnel/winipcfg"
)

// Adapters lists the machine's IPv4 adapters with their first address and
// default gateway.
func Adapters() ([]Adapter, error) {
	list, err := winipcfg.GetAdaptersAddresses(windows.AF_INET, winipcfg.GAAFlagIncludeGateways)
	if err != nil {
		return nil, err
	}
	var out []Adapter
	for _, a := range list {
		ad := Adapter{
			Name:     a.FriendlyName(),
			Index:    a.IfIndex,
			LUID:     uint64(a.LUID),
			Up:       a.OperStatus == winipcfg.IfOperStatusUp,
			Loopback: a.IfType == winipcfg.IfTypeSoftwareLoopback,
		}
		for u := a.FirstUnicastAddress; u != nil; u = u.Next {
			if ip, ok := netip.AddrFromSlice(u.Address.IP()); ok && ip.Unmap().Is4() {
				ad.Addr = ip.Unmap()
				break
			}
		}
		for g := a.FirstGatewayAddress; g != nil; g = g.Next {
			if ip, ok := netip.AddrFromSlice(g.Address.IP()); ok && ip.Unmap().Is4() {
				ad.Gateway = ip.Unmap()
				break
			}
		}
		out = append(out, ad)
	}
	return out, nil
}

const ipUnicastIF = 31 // IP_UNICAST_IF

// BoundSocket opens a UDP socket that sends out of adapter a only.
func BoundSocket(a Adapter) (net.PacketConn, error) {
	lc := net.ListenConfig{Control: func(_, _ string, c syscall.RawConn) error {
		var serr error
		err := c.Control(func(fd uintptr) {
			// IP_UNICAST_IF takes the interface index in network byte order.
			idx := (a.Index&0xff)<<24 | (a.Index&0xff00)<<8 | (a.Index>>8)&0xff00 | a.Index>>24
			serr = windows.SetsockoptInt(windows.Handle(fd), windows.IPPROTO_IP, ipUnicastIF, int(idx))
		})
		if err != nil {
			return err
		}
		return serr
	}}
	return lc.ListenPacket(context.Background(), "udp4", netip.AddrPortFrom(a.Addr, 0).String())
}

// RemoveStaleHostRoutes deletes every /32 route to server, e.g. ones left
// behind by a crash.
func RemoveStaleHostRoutes(server netip.Addr) error {
	rows, err := winipcfg.GetIPForwardTable2(windows.AF_INET)
	if err != nil {
		return err
	}
	want := netip.PrefixFrom(server, 32)
	for i := range rows {
		if rows[i].DestinationPrefix.Prefix() == want {
			if err := rows[i].Delete(); err != nil {
				return fmt.Errorf("delete stale route via %v: %w", rows[i].NextHop.Addr(), err)
			}
		}
	}
	return nil
}

// AddHostRoutes routes server/32 through each adapter's gateway, so the
// tunnel's own packets never go into the tunnel. undo removes them.
func AddHostRoutes(server netip.Addr, as []Adapter) (undo func(), err error) {
	dst := netip.PrefixFrom(server, 32)
	var added []Adapter
	undo = func() {
		for _, a := range added {
			_ = winipcfg.LUID(a.LUID).DeleteRoute(dst, a.Gateway)
		}
	}
	for _, a := range as {
		if err := winipcfg.LUID(a.LUID).AddRoute(dst, a.Gateway, 0); err != nil {
			undo()
			return nil, fmt.Errorf("route to %v via %s: %w", server, a.Name, err)
		}
		added = append(added, a)
	}
	return undo, nil
}

// SetupTunnel gives the Wintun adapter its address and DNS, and routes all
// IPv4 into it (0.0.0.0/1 + 128.0.0.0/1, which beat the normal default
// route without removing it). IPv6 is routed in too, where the client
// drops it, so it cannot leak around the tunnel.
func SetupTunnel(luid uint64, addr netip.Prefix, dns []netip.Addr) error {
	l := winipcfg.LUID(luid)
	if err := l.SetIPAddresses([]netip.Prefix{addr}); err != nil {
		return fmt.Errorf("tunnel address: %w", err)
	}
	if err := l.SetDNS(windows.AF_INET, dns, nil); err != nil {
		return fmt.Errorf("tunnel DNS: %w", err)
	}
	for _, p := range []string{"0.0.0.0/1", "128.0.0.0/1"} {
		if err := l.AddRoute(netip.MustParsePrefix(p), netip.IPv4Unspecified(), 0); err != nil {
			return fmt.Errorf("route %s: %w", p, err)
		}
	}
	for _, p := range []string{"::/1", "8000::/1"} {
		_ = l.AddRoute(netip.MustParsePrefix(p), netip.IPv6Unspecified(), 0) // fails if IPv6 is off: nothing to leak then
	}
	return nil
}
