package winnet

import (
	"net/netip"
	"testing"
)

func TestUsableFilters(t *testing.T) {
	gw := netip.MustParseAddr("192.168.1.1")
	a := func(name string, idx uint32, luid uint64, addr string, gateway netip.Addr, up, loop bool) Adapter {
		return Adapter{Name: name, Index: idx, LUID: luid, Addr: netip.MustParseAddr(addr), Gateway: gateway, Up: up, Loopback: loop}
	}
	all := []Adapter{
		a("tether", 9, 900, "10.186.145.121", netip.MustParseAddr("10.186.145.190"), true, false),
		a("wifi", 5, 500, "172.16.207.139", netip.MustParseAddr("172.16.200.1"), true, false),
		a("loopback", 1, 100, "127.0.0.1", gw, true, true),
		a("no gateway", 7, 700, "169.254.3.4", netip.Addr{}, true, false),
		a("down", 8, 800, "192.168.1.5", gw, false, false),
		a("our tunnel", 12, 1200, "10.77.0.2", gw, true, false),
		a("wifi second address", 5, 500, "172.16.207.140", netip.MustParseAddr("172.16.200.1"), true, false),
	}
	got := Usable(all, 1200)
	if len(got) != 2 || got[0].Name != "wifi" || got[1].Name != "tether" {
		names := []string{}
		for _, g := range got {
			names = append(names, g.Name)
		}
		t.Fatalf("usable = %v, want [wifi tether]", names)
	}
}
