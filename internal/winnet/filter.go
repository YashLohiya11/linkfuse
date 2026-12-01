// Package winnet is LinkFuse's Windows networking: finding the network
// adapters to bond, sockets bound to each adapter, routes, and the Wintun
// tunnel adapter. Only filter.go is portable.
package winnet

import (
	"net/netip"
	"sort"
)

// Adapter is one IPv4 network adapter.
type Adapter struct {
	Name     string
	Index    uint32
	LUID     uint64
	Addr     netip.Addr // its IPv4 address
	Gateway  netip.Addr // its IPv4 default gateway (invalid if none)
	Up       bool
	Loopback bool
}

// Usable keeps the adapters that can carry a link: up, not loopback, not
// our own tunnel, with an IPv4 address and a gateway. One per adapter
// (the first address), sorted by interface index.
func Usable(all []Adapter, tunnelLUID uint64) []Adapter {
	seen := make(map[uint32]bool)
	var out []Adapter
	for _, a := range all {
		if !a.Up || a.Loopback || (tunnelLUID != 0 && a.LUID == tunnelLUID) ||
			!a.Addr.Is4() || !a.Gateway.IsValid() || seen[a.Index] {
			continue
		}
		seen[a.Index] = true
		out = append(out, a)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Index < out[j].Index })
	return out
}
