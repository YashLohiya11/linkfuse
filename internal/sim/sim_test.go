// Package sim runs real TCP through two bonded engines connected by
// simulated links, and checks the speed goals from the design.
package sim

import (
	"context"
	"io"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.zx2c4.com/wireguard/tun"
	"golang.zx2c4.com/wireguard/tun/netstack"

	"github.com/YashLohiya11/linkfuse/internal/engine"
	"github.com/YashLohiya11/linkfuse/internal/netsim"
	"github.com/YashLohiya11/linkfuse/internal/proto"
)

type LinkSpec struct {
	RateMbps float64
	Delay    time.Duration // one-way
	Loss     float64
}

type bonded struct {
	client, server *netstack.Net
	up, down       []*netsim.Link // per link: client->server, server->client
	cEng, sEng     *engine.Engine
}

// pump reads packets the TCP stack sends and hands them to the engine.
func pump(ctx context.Context, dev tun.Device, e *engine.Engine) {
	bufs := make([][]byte, dev.BatchSize())
	for i := range bufs {
		bufs[i] = make([]byte, proto.MaxIPPacket+64)
	}
	sizes := make([]int, len(bufs))
	for ctx.Err() == nil {
		n, err := dev.Read(bufs, sizes, 0)
		if err != nil {
			return
		}
		for i := 0; i < n; i++ {
			_ = e.SendPacket(bufs[i][:sizes[i]]) // full queue or no link: drop, TCP resends
		}
	}
}

func newTun(t *testing.T, addr string) (tun.Device, *netstack.Net) {
	t.Helper()
	dev, n, err := netstack.CreateNetTUN([]netip.Addr{netip.MustParseAddr(addr)}, nil, proto.MaxIPPacket)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { dev.Close() })
	return dev, n
}

func newBondedPair(t *testing.T, links []LinkSpec) *bonded {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)

	cDev, cNet := newTun(t, "10.77.0.2")
	sDev, sNet := newTun(t, "10.77.0.1")
	write := func(dev tun.Device) func([]byte) {
		return func(ip []byte) { _, _ = dev.Write([][]byte{append([]byte(nil), ip...)}, 0) }
	}
	psk := [32]byte{1, 2, 3}
	c, err := engine.New(engine.Config{PSK: psk, SessionID: 99, IsClient: true, ClientRand: [16]byte{1}, Deliver: write(cDev)})
	if err != nil {
		t.Fatal(err)
	}
	s, err := engine.New(engine.Config{PSK: psk, SessionID: 99, ClientRand: [16]byte{1}, ServerRand: [16]byte{2}, Deliver: write(sDev)})
	if err != nil {
		t.Fatal(err)
	}
	go c.Run(ctx)
	go s.Run(ctx)
	go pump(ctx, cDev, c)
	go pump(ctx, sDev, s)

	b := &bonded{client: cNet, server: sNet, cEng: c, sEng: s}
	for i, spec := range links {
		rate := spec.RateMbps * 1e6 / 8
		var up, down *netsim.Link
		up = netsim.NewLink(rate, spec.Delay, spec.Loss, func(f []byte) { _ = s.HandleDatagram(f, down) })
		down = netsim.NewLink(rate, spec.Delay, spec.Loss, func(f []byte) { _ = c.HandleDatagram(f, up) })
		t.Cleanup(up.Close)
		t.Cleanup(down.Close)
		b.up, b.down = append(b.up, up), append(b.down, down)
		c.AddLink(uint8(i), up)
	}
	deadline := time.Now().Add(3 * time.Second)
	for {
		alive := 0
		for _, st := range c.Status() {
			if st.Alive {
				alive++
			}
		}
		if alive == len(links) {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("only %d/%d links came up", alive, len(links))
		}
		time.Sleep(10 * time.Millisecond)
	}
	return b
}

// download streams from server to client for d and returns bytes received
// per 500ms bucket.
func (b *bonded) download(t *testing.T, d time.Duration) []int64 {
	t.Helper()
	ln, err := b.server.ListenTCP(&net.TCPAddr{Port: 9000})
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		buf := make([]byte, 64*1024)
		for {
			if _, err := conn.Write(buf); err != nil {
				return
			}
		}
	}()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	const bucket = 500 * time.Millisecond
	conn, err := b.client.DialContextTCP(ctx, &net.TCPAddr{IP: net.IPv4(10, 77, 0, 1), Port: 9000})
	if err != nil {
		// A link too bad to even connect over carries nothing: report
		// zeros and let each test's threshold judge that.
		t.Logf("could not connect: %v", err)
		return make([]int64, int(d/bucket))
	}
	defer conn.Close()

	buckets := make([]int64, int(d/bucket))
	var total atomic.Int64
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		buf := make([]byte, 64*1024)
		for {
			n, err := conn.Read(buf)
			total.Add(int64(n))
			if err != nil {
				if err != io.EOF {
					return
				}
				return
			}
		}
	}()
	var last int64
	for i := range buckets {
		time.Sleep(bucket)
		cur := total.Load()
		buckets[i], last = cur-last, cur
	}
	conn.Close()
	wg.Wait()
	return buckets
}

// mbps averages buckets [from, to) (500ms each) into Mbit/s.
func mbps(buckets []int64, from, to int) float64 {
	var sum int64
	for _, v := range buckets[from:to] {
		sum += v
	}
	return float64(sum) * 8 / (float64(to-from) * 0.5) / 1e6
}

const ms = time.Millisecond

// run downloads for 8s and returns Mbit/s after a 2s warm-up: the goal is
// how fast a running download goes, not how fast TCP ramps up.
func run(t *testing.T, links []LinkSpec) (float64, []int64, *bonded) {
	b := newBondedPair(t, links)
	buckets := b.download(t, 8*time.Second)
	got := mbps(buckets, 4, len(buckets))
	t.Logf("goodput %.2f Mbit/s, per 500ms: %v", got, buckets)
	for _, st := range b.sEng.Status() {
		t.Logf("server link %d: %+v", st.ID, st)
	}
	t.Logf("client stats: %+v, server stats: %+v", b.cEng.Stats(), b.sEng.Stats())
	return got, buckets, b
}

func TestSingleLinkBaseline(t *testing.T) {
	got, _, _ := run(t, []LinkSpec{{RateMbps: 15, Delay: 30 * ms}})
	if got < 12 {
		t.Fatalf("single link: %.2f Mbit/s, want >= 12", got)
	}
}

func TestBondedSpeed(t *testing.T) {
	got, _, _ := run(t, []LinkSpec{{RateMbps: 10, Delay: 20 * ms}, {RateMbps: 15, Delay: 40 * ms}})
	if got < 20 {
		t.Fatalf("bonded: %.2f Mbit/s, want >= 20 (80%% of 25)", got)
	}
}

// bestAlone measures each link on its own, through the same tunnel, and
// returns the fastest. "Never slower than the best single link" is judged
// against this, not a fixed number: a 300ms-RTT link alone cannot fill
// itself with one TCP flow in 8s either.
func bestAlone(t *testing.T, links []LinkSpec) float64 {
	best := 0.0
	for _, l := range links {
		t.Run("alone", func(t *testing.T) {
			got, _, _ := run(t, []LinkSpec{l})
			best = max(best, got)
		})
	}
	return best
}

func TestBondedHighRTTGap(t *testing.T) {
	links := []LinkSpec{{RateMbps: 10, Delay: 20 * ms}, {RateMbps: 15, Delay: 150 * ms}}
	alone := bestAlone(t, links)
	got, _, _ := run(t, links)
	if got < 0.9*alone {
		t.Fatalf("high RTT gap: bonded %.2f Mbit/s < 90%% of best link alone (%.2f)", got, alone)
	}
}

func TestLossyLinkExcluded(t *testing.T) {
	links := []LinkSpec{{RateMbps: 10, Delay: 20 * ms}, {RateMbps: 15, Delay: 40 * ms, Loss: 0.3}}
	alone := bestAlone(t, links)
	got, _, _ := run(t, links)
	if got < 0.8*alone {
		t.Fatalf("lossy link: bonded %.2f Mbit/s < 80%% of best link alone (%.2f)", got, alone)
	}
}

func TestFailover(t *testing.T) {
	survivor := LinkSpec{RateMbps: 10, Delay: 20 * ms}
	alone := bestAlone(t, []LinkSpec{survivor})
	b := newBondedPair(t, []LinkSpec{survivor, {RateMbps: 15, Delay: 40 * ms}})
	go func() {
		time.Sleep(3 * time.Second)
		b.up[1].SetDown(true)
		b.down[1].SetDown(true)
	}()
	buckets := b.download(t, 8*time.Second)
	t.Logf("per 500ms: %v", buckets)
	for _, st := range b.sEng.Status() {
		t.Logf("server link %d: %+v", st.ID, st)
	}
	t.Logf("client stats: %+v, server stats: %+v", b.cEng.Stats(), b.sEng.Stats())
	// No 2s window (4 buckets) after the failure at t=3s may be empty.
	for i := 6; i+4 <= len(buckets); i++ {
		if buckets[i]+buckets[i+1]+buckets[i+2]+buckets[i+3] == 0 {
			t.Fatalf("transfer stalled for 2s starting at t=%.1fs", float64(i)/2)
		}
	}
	// From t=5s to 8s the download should run about as fast as the
	// surviving link does on its own.
	if got := mbps(buckets, 10, 16); got < 0.8*alone {
		t.Fatalf("after failover: %.2f Mbit/s from t=5s to 8s, want >= 80%% of the survivor alone (%.2f)", got, alone)
	}
}
