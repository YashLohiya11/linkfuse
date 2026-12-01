//go:build windows

package winnet

import "testing"

// Read-only check against this machine's real adapters (no admin needed).
func TestAdaptersAndBoundSockets(t *testing.T) {
	all, err := Adapters()
	if err != nil {
		t.Fatal(err)
	}
	usable := Usable(all, 0)
	for _, a := range usable {
		t.Logf("usable: %s idx=%d addr=%v gw=%v", a.Name, a.Index, a.Addr, a.Gateway)
		c, err := BoundSocket(a)
		if err != nil {
			t.Fatalf("bind on %s: %v", a.Name, err)
		}
		t.Logf("  bound %v", c.LocalAddr())
		c.Close()
	}
	if len(usable) == 0 {
		t.Skip("no usable adapters on this machine")
	}
}
