package config

import (
	"os"
	"path/filepath"
	"testing"
)

func TestConfigRoundTrip(t *testing.T) {
	dir := t.TempDir()
	s, c, err := Generate("203.0.113.7")
	if err != nil {
		t.Fatal(err)
	}
	if c.Server != "203.0.113.7:51820" || s.Listen != ":51820" || s.TunAddr != "10.77.0.1/24" || c.TunAddr != "10.77.0.2/24" {
		t.Fatalf("defaults: %+v %+v", s, c)
	}
	if s.PSK != c.PSK {
		t.Fatal("server and client PSK differ")
	}
	sp, cp := filepath.Join(dir, "server.json"), filepath.Join(dir, "client.json")
	if err := Save(sp, s); err != nil {
		t.Fatal(err)
	}
	if err := Save(cp, c); err != nil {
		t.Fatal(err)
	}
	s2, err := LoadServer(sp)
	if err != nil || s2 != s {
		t.Fatalf("server: %+v %v", s2, err)
	}
	c2, err := LoadClient(cp)
	if err != nil || c2.Server != c.Server || c2.PSK != c.PSK || len(c2.DNS) != 2 {
		t.Fatalf("client: %+v %v", c2, err)
	}
	if fi, _ := os.Stat(sp); fi.Mode().Perm()&0o077 != 0 && os.PathSeparator == '/' {
		t.Fatalf("server.json readable by others: %v", fi.Mode())
	}
	if k, err := PSKBytes(c.PSK); err != nil || k == ([32]byte{}) {
		t.Fatalf("psk: %v", err)
	}
}

func TestPSKBytesRejectsBadLength(t *testing.T) {
	if _, err := PSKBytes("c2hvcnQ="); err == nil { // "short"
		t.Fatal("accepted a 5-byte key")
	}
	if _, err := PSKBytes("!!not base64!!"); err == nil {
		t.Fatal("accepted non-base64")
	}
}
