# LinkFuse Bonding Core — Implementation Plan (Plan 1 of 3)

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Build the platform-independent bonding engine (framing, crypto,
scheduler, reordering, link health) and prove, in a simulated network
carrying real TCP, that two links of 10 + 15 Mbps give at least 20 Mbps.

**Architecture:** Pure Go packages under `internal/` with no OS-specific
code. An `engine.Engine` takes IP packets in and delivers IP packets out,
and talks to the network only through a small `PacketLink` interface. Tests
connect a client engine and a server engine through simulated links
(`internal/netsim`), and run real TCP over them with wireguard-go's
userspace network stack.

**Tech Stack:** Go 1.24 or newer, `golang.org/x/crypto` (chacha20poly1305,
hkdf), `golang.zx2c4.com/wireguard/tun/netstack` (tests only).

**Spec:** `docs/superpowers/specs/2026-12-01-linkfuse-design.md`

**Later plans (not in this one):**
- Plan 2: Linux TUN + NAT server, Windows Wintun client, routing and
  per-adapter sockets, `install-server.sh`, a real single-link and then a
  bonded tunnel to the Oracle VM.
- Plan 3: GitHub Actions CI and releases, README, real-world measurements.

## Global Constraints

- Module path: `github.com/YashLohiya11/linkfuse`. License MIT.
- Costs nothing: only free, open-source dependencies.
- Wire format: header is authenticated as AEAD additional data. Every
  frame is encrypted with ChaCha20-Poly1305 (16-byte tag).
- Tunnel MTU (largest inner IP packet): **1400** bytes.
- Both links always carry their full share. No backup or overflow mode.
- Never slower than the best single link: the scheduler drops a link that
  makes things worse (§5.3 step 4).
- ACK interval **50 ms**. Keepalive/probe interval **250 ms**. Link down
  after **1 s** without any authenticated frame on it.
- Reorder wait = `max(rttDiff + 10ms, 20ms)`, capped at **300 ms**.
- Pacing rate = **1.25 ×** measured delivery rate, minimum **125 000 B/s**
  (1 Mbps). This is the starting rate for a link with no measurement yet.
- Speed goal: **≥ 80%** of the combined link speed when both links are
  stable.
- All code must build and test on Windows and Linux (`go test ./...`).

## Review Focus

1. **Links with very different delay** (20 ms vs 150 ms). Expect: still at
   least as fast as the faster link alone. Test in Task 7
   (`TestBondedHighRTTGap`).
2. **One link dies mid-download.** Expect: the transfer keeps going on the
   other link within 2 s. Test in Task 7 (`TestFailover`).
3. **One link has heavy packet loss (30%).** Expect: no slower than the
   good link alone. Test in Task 7 (`TestLossyLinkExcluded`).
4. **Tampered, replayed or wrong-key packets.** Expect: dropped silently,
   with no reply and no crash. Tests in Task 2 and Task 6
   (`TestEngineDropsForgedFrames`).
5. **Packets larger than the MTU, or truncated datagrams.** Expect: an
   error from `SendPacket`, and a dropped datagram on receive, with no
   panic. Tests in Task 1 (`TestParseHeaderShort`) and Task 6
   (`TestSendPacketTooBig`).

---

## File Structure

```
go.mod
internal/proto/header.go        frame header, frame types, constants
internal/proto/control.go       ACK and PROBE payloads
internal/crypto/crypto.go       key derivation, seal/open
internal/crypto/replay.go       replay window
internal/reorder/reorder.go     in-order release buffer
internal/link/estimator.go      per-link RTT, delivery rate, loss, liveness
internal/sched/sched.go         link picker
internal/sched/pacer.go         token-bucket pacer
internal/engine/engine.go       the bonding session (both client and server)
internal/netsim/netsim.go       simulated link: rate, delay, loss, queue
internal/sim/sim_test.go        end-to-end TCP-over-bonding tests
```

---

### Task 1: Toolchain, module and frame header

**Files:**
- Create: `go.mod`, `internal/proto/header.go`, `internal/proto/control.go`
- Test: `internal/proto/proto_test.go`

**Interfaces:**
- Produces:
  - `type FrameType uint8` with `Hello=1, HelloAck=2, Data=3, Ack=4, Probe=5, ProbeReply=6`
  - `const HeaderLen = 14`, `const MaxIPPacket = 1400`, `const TagLen = 16`
  - `type Header struct { Type FrameType; LinkID uint8; SessionID uint32; Seq uint64 }`.
    `Seq` is the per-direction **packet counter**, unique for every frame,
    used as the AEAD nonce and for replay protection. It is not the data
    order.
  - `func (h Header) Put(b []byte)` writes exactly `HeaderLen` bytes, big-endian
  - `func ParseHeader(b []byte) (Header, error)`; `var ErrShort = errors.New("proto: short frame")`
  - `type AckEntry struct { LinkID uint8; Bytes, Packets uint64 }`;
    `type Ack struct { Entries []AckEntry }`;
    `func (a Ack) Marshal() []byte`; `func UnmarshalAck(b []byte) (Ack, error)`
  - `type Probe struct { SentNanos int64 }`; `func (p Probe) Marshal() []byte`; `func UnmarshalProbe(b []byte) (Probe, error)`
  - Data plaintext layout: `dataSeq uint64 (8 bytes) || IP packet`. Helpers:
    `func PutData(dst []byte, dataSeq uint64, ip []byte) []byte`,
    `func SplitData(b []byte) (dataSeq uint64, ip []byte, err error)`

- [ ] **Step 1: Install Go and create the module**

Run: `winget install --id GoLang.Go -e`, open a new terminal, then in the repo:
`go mod init github.com/YashLohiya11/linkfuse`
Expected: `go version` prints 1.24 or newer and `go.mod` exists.

- [ ] **Step 2: Write the failing tests** in `internal/proto/proto_test.go`

- `TestHeaderRoundTrip`: `Header{Type: Data, LinkID: 1, SessionID: 0xDEADBEEF, Seq: 1<<40 + 7}` → `Put` → `ParseHeader` gives the same struct. The byte layout is `[type][link][session x4][seq x8]`.
- `TestParseHeaderShort`: `ParseHeader(make([]byte, 13))` returns `ErrShort`, with no panic.
- `TestAckRoundTrip`: an Ack with 2 entries `{0, 12345, 10}`, `{1, 999999, 800}` survives Marshal → Unmarshal. Unmarshal of a truncated buffer returns an error.
- `TestProbeRoundTrip`: `SentNanos: -5` and `1<<62` both round-trip.
- `TestDataRoundTrip`: `SplitData(PutData(nil, 42, ip))` returns `42` and `ip`. `SplitData` of 7 bytes returns an error.

- [ ] **Step 3: Run to verify they fail**

Run: `go test ./internal/proto/`
Expected: FAIL (undefined symbols).

- [ ] **Step 4: Implement** `header.go` and `control.go` with the signatures above (`encoding/binary`, big-endian). Ack encoding: `count uint8`, then 17 bytes per entry.

- [ ] **Step 5: Run to verify they pass**

Run: `go test ./internal/proto/`
Expected: PASS

- [ ] **Step 6: Commit**

```bash
git add go.mod internal/proto
git commit -m "proto: frame header, ACK/PROBE payloads and data framing"
```

---

### Task 2: Keys, encryption and replay window

**Files:**
- Create: `internal/crypto/crypto.go`, `internal/crypto/replay.go`
- Test: `internal/crypto/crypto_test.go`

**Interfaces:**
- Consumes: `proto.Header`, `proto.HeaderLen`, `proto.ParseHeader`, `proto.TagLen`
- Produces:
  - `type Keys struct { Send, Recv cipher.AEAD }`
  - `func DeriveKeys(psk [32]byte, sessionID uint32, isClient bool) (*Keys, error)`.
    HKDF-SHA256 with secret = psk, salt = big-endian sessionID, info
    `"linkfuse c2s"` / `"linkfuse s2c"`. The client sends with c2s and the
    server with s2c.
  - `func Seal(aead cipher.AEAD, h proto.Header, plaintext []byte, dst []byte) []byte`
    returns `header || ciphertext+tag`. Nonce = 4 zero bytes followed by
    `h.Seq` big-endian (12 bytes). AD = the 14 header bytes.
  - `func Open(aead cipher.AEAD, frame []byte) (proto.Header, []byte, error)`
  - `type ReplayWindow struct` (zero value ready). `func (w *ReplayWindow) Accept(seq uint64) bool`
    uses a 2048-bit sliding window. It returns false for duplicates and for
    seq values older than the window. Call it only **after** `Open`
    succeeds.
  - `func GeneratePSK() ([32]byte, error)` (crypto/rand)

- [ ] **Step 1: Write the failing tests**

- `TestSealOpen`: client keys seal a frame, server keys open it and get the same header and plaintext.
- `TestOpenRejectsTamperedHeader`: flipping one bit in header byte 1 (link id) makes `Open` fail.
- `TestOpenRejectsTamperedBody`: flipping one bit in the last byte makes it fail.
- `TestOpenRejectsWrongKey`: a frame sealed with a different PSK fails.
- `TestOpenRejectsWrongDirection`: a frame sealed with client `Send` fails with client `Recv`.
- `TestReplayWindow`: `Accept(5)` true, `Accept(5)` false, `Accept(3)` true, `Accept(5000)` true, `Accept(100)` false (outside the window), `Accept(4999)` true.

- [ ] **Step 2: Run to verify they fail.** Run: `go test ./internal/crypto/` (Expected: FAIL)

- [ ] **Step 3: Implement** using `golang.org/x/crypto/chacha20poly1305` and `golang.org/x/crypto/hkdf`. Run `go get golang.org/x/crypto@latest`.

- [ ] **Step 4: Run to verify they pass.** Run: `go test ./internal/crypto/` (Expected: PASS)

- [ ] **Step 5: Commit** — `git commit -m "crypto: HKDF keys, ChaCha20-Poly1305 framing, replay window"`

---

### Task 3: Reorder buffer

**Files:**
- Create: `internal/reorder/reorder.go`
- Test: `internal/reorder/reorder_test.go`

**Interfaces:**
- Produces:
  - `func New(maxPackets int) *Buffer`. The engine uses `maxPackets = 4096`.
  - `func (b *Buffer) Push(seq uint64, pkt []byte, now time.Time) [][]byte`
    returns the packets that are now in order, oldest first. The first
    packet ever pushed sets the expected seq. Duplicates and seq values
    below the expected one are dropped.
  - `func (b *Buffer) Expire(now time.Time, wait time.Duration) [][]byte`.
    If the oldest buffered packet has waited ≥ `wait`, it skips the gap up
    to that packet and releases everything that is then in order. It
    repeats until nothing has waited long enough.
  - `func (b *Buffer) Deadline(wait time.Duration) (time.Time, bool)`
    returns the time the next `Expire` would release something.
  - `func WaitFor(rttDiff time.Duration) time.Duration` =
    `min(max(rttDiff+10ms, 20ms), 300ms)`
- When the buffer holds more than `maxPackets`, `Push` skips the gap at once
  (same as Expire).

- [ ] **Step 1: Write the failing tests**

- `TestInOrder`: pushing 1, 2, 3 releases each immediately.
- `TestGapFilled`: push 1 → [1]; push 3 → []; push 2 → [2, 3].
- `TestGapExpires`: push 1, then 3 at t0; `Expire(t0+19ms, 20ms)` → []; `Expire(t0+20ms, 20ms)` → [3]; a later push of 2 is dropped.
- `TestDuplicateDropped`: push 1, then 1 again → second returns [].
- `TestOverflowSkips`: with `New(4)`, push 1, then 3, 4, 5, 6, 7 → the push that exceeds 4 buffered releases [3..7].
- `TestWaitFor`: `WaitFor(0)=20ms`, `WaitFor(30ms)=40ms`, `WaitFor(time.Second)=300ms`.

- [ ] **Step 2: Run to verify they fail.** Run: `go test ./internal/reorder/`

- [ ] **Step 3: Implement.** Use a map from seq to `{pkt, arrived}` plus the expected seq, and track the smallest buffered seq. Packets are copied when stored.

- [ ] **Step 4: Run to verify they pass.**

- [ ] **Step 5: Commit** — `git commit -m "reorder: in-order release with adaptive gap timeout"`

---

### Task 4: Link estimator

**Files:**
- Create: `internal/link/estimator.go`
- Test: `internal/link/estimator_test.go`

**Interfaces:**
- Produces: `type Estimator struct` (create with `NewEstimator(now time.Time) *Estimator`)
  - `OnSent(bytes int, now time.Time)`: counts bytes and packets sent on this link.
  - `OnReceived(now time.Time)`: any authenticated frame arrived on this link (liveness).
  - `OnProbeReply(sentNanos int64, now time.Time)`: RTT sample. SRTT is an EWMA with α = 1/8; the first sample sets it directly.
  - `OnAck(e proto.AckEntry, now time.Time)`: peer's cumulative bytes and packets received on this link.
  - `RTT() time.Duration` (0 until the first sample)
  - `Rate() float64`: bytes/sec. It is the **max** over the last 1 s of
    per-ack delivery-rate samples, where each sample is
    `ΔBytes / Δtime` between consecutive acks. It is 0 until two acks have
    arrived.
  - `Loss() float64`: 0..1. `1 - ΔpeerPackets / ΔsentPackets` over the last
    1 s, where sent counts are taken as of `now - RTT` so packets still in
    flight are not counted. Clamped to [0, 1]. It is 0 until there is data.
  - `Alive(now time.Time) bool`: an authenticated frame arrived within the last 1 s.
  - `BytesSent() uint64` (shown in `status`; also the mobile data counter)

- [ ] **Step 1: Write the failing tests**

- `TestRTTEWMA`: replies with 100 ms then 200 ms → RTT 100 ms then 112.5 ms.
- `TestRateFromAcks`: acks at t=0 (0 bytes), t=100 ms (125 000 bytes), t=200 ms (187 500 bytes) → `Rate()` = 1 250 000 (the max of 1.25 MB/s and 0.625 MB/s).
- `TestRateWindowExpires`: after the samples above, an ack at t=1.5 s with +62 500 bytes over 1.3 s → `Rate()` ≈ 48 077, because the old samples left the window.
- `TestLoss`: 100 packets sent at t=0, RTT 50 ms, peer acks 70 packets at t=100 ms → `Loss()` = 0.3.
- `TestAlive`: alive at t=0.9 s after `OnReceived(0)`, dead at t=1.01 s.

- [ ] **Step 2: Run to verify they fail.** Run: `go test ./internal/link/`
- [ ] **Step 3: Implement** with the formulas above. Keep a ring of `(time, sentPackets)` samples for the `now - RTT` lookup.
- [ ] **Step 4: Run to verify they pass.**
- [ ] **Step 5: Commit** — `git commit -m "link: RTT, delivery rate, loss and liveness estimator"`

---

### Task 5: Scheduler and pacer

**Files:**
- Create: `internal/sched/sched.go`, `internal/sched/pacer.go`
- Test: `internal/sched/sched_test.go`

**Interfaces:**
- Produces:
  - `type LinkState struct { ID uint8; RTT time.Duration; Rate float64; Queued int; Loss float64; Alive bool }`
  - `const MinRate = 125000.0` (B/s); `const LossCutoff = 0.2`
  - `func Pick(links []LinkState, size int) (int, bool)` returns the index
    into `links`, or false if none can be used. Rules, in order:
    1. Only alive links.
    2. If at least one alive link has `Loss < LossCutoff`, drop the links
       with `Loss ≥ LossCutoff` (never slower than the best link).
    3. Use `rate = max(Rate, MinRate)`. Pick the minimum
       `(Queued+size)/rate + RTT/2`. On a tie, pick the lowest ID.
  - `type Pacer struct`; `func NewPacer() *Pacer` (rate starts at `MinRate * 1.25`)
    - `func (p *Pacer) SetRate(measured float64)` sets the pacing rate to `1.25 * max(measured, MinRate)`
    - `func (p *Pacer) Allow(n int, now time.Time) (time.Duration, bool)`.
      It is a token bucket with a burst of `max(rate*5ms, 3000)` bytes.
      It returns `0, true` and spends the tokens if `n` fits. Otherwise it
      returns the wait until `n` fits, and false.

- [ ] **Step 1: Write the failing tests**

- `TestPickPrefersFaster`: A {RTT 20 ms, Rate 1.25e6}, B {RTT 20 ms, Rate 1.875e6}, both Queued 0, size 1400 → B.
- `TestPickRespectsQueue`: same links, but B has Queued 60 000 → A.
- `TestPickRTTMatters`: A {RTT 20 ms, 1.25e6}, B {RTT 400 ms, 1.875e6}, empty queues → A.
- `TestPickSkipsDead`: B not alive → A. Both dead → `ok == false`.
- `TestPickDropsLossy`: B has Loss 0.3 and A has 0.01 → A even when B's queue is empty and A's has 100 000 bytes. If both have Loss 0.3, both are still eligible.
- `TestPickUnknownRate`: Rate 0 is treated as MinRate (no division by zero).
- `TestPacer`: rate 1e6 B/s, so the burst is 5 000 bytes. Spending 5 000 bytes is allowed at t0. The next 1 400 bytes say wait ≈ 1.4 ms. At t0+1.4 ms it is allowed.

- [ ] **Step 2: Run to verify they fail.** Run: `go test ./internal/sched/`
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run to verify they pass.**
- [ ] **Step 5: Commit** — `git commit -m "sched: earliest-arrival link picker and token-bucket pacer"`

---

### Task 6: Engine (the bonding session)

**Files:**
- Create: `internal/engine/engine.go`
- Test: `internal/engine/engine_test.go`

**Interfaces:**
- Consumes: everything from Tasks 1–5.
- Produces:
  - `type PacketLink interface { Send(frame []byte) error }`: one path to the
    peer. Plan 2 implements it with a UDP socket bound to an adapter (client)
    or a UDP address (server).
  - `type Config struct { PSK [32]byte; SessionID uint32; IsClient bool; Deliver func(ip []byte) }`
  - `func New(cfg Config) (*Engine, error)`
  - `func (e *Engine) AddLink(id uint8, l PacketLink)`: client side. It also sends `Hello` on that link.
  - `func (e *Engine) HandleDatagram(frame []byte, from PacketLink) error`.
    It parses, checks the session id, opens and checks replay, then sets the
    reply path for `hdr.LinkID` to `from` (this is how the server learns and
    updates links when NAT ports or IPs change), and calls
    `estimator.OnReceived`. Then it dispatches:
    - `Hello` → reply `HelloAck`
    - `Data` → reorder → `Deliver`
    - `Ack` → `OnAck` for each entry
    - `Probe` → `ProbeReply` on the same link
    - `ProbeReply` → `OnProbeReply`

    Any failure returns an error and sends nothing.
  - `func (e *Engine) SendPacket(ip []byte) error` returns
    `ErrTooBig` if `len(ip) > proto.MaxIPPacket`. It gives the packet the
    next data seq, queues it on the link `sched.Pick` chooses, and returns
    `ErrNoLink` if no link is usable. The per-link queue limit is 256
    packets; when full, drop the packet (TCP inside will resend).
  - `func (e *Engine) Run(ctx context.Context)`: one goroutine that runs until ctx ends:
    - drains each link's queue through its `Pacer`
    - every 50 ms sends one `Ack` (all links' receive counters) on every alive link
    - every 250 ms sends `Probe` on every link (Hello instead, on client links that have never had a reply)
    - every 50 ms updates each pacer from `Rate()`
    - fires `reorder.Expire` with `WaitFor(maxRTT - minRTT among alive links)`
  - `func (e *Engine) Status() []LinkStatus` with
    `type LinkStatus struct { ID uint8; Alive bool; RTT time.Duration; RateBps float64; Loss float64; BytesSent uint64 }`
  - Errors: `ErrTooBig`, `ErrNoLink`, `ErrBadSession`.
  - All public methods are safe for concurrent use (a single mutex is fine).

- [ ] **Step 1: Write the failing tests** using an in-memory `PacketLink`
  that hands frames straight to the other engine's `HandleDatagram`
  (run synchronously in a goroutine per direction).

- `TestEngineDeliversInOrder`: client and server joined by two loopback links. 1 000 packets of 1 000 bytes from the client arrive at the server's `Deliver` in order and unchanged. Repeat for server → client.
- `TestEngineDropsForgedFrames`: frames sealed with another PSK, with a wrong session id, replayed copies of valid frames, and 3-byte garbage all return an error from `HandleDatagram`, call `Deliver` zero times, and send zero frames back.
- `TestSendPacketTooBig`: 1 401 bytes → `ErrTooBig`. 1 400 bytes → nil.
- `TestServerLearnsNewPath`: after a frame on link 0 arrives `from` path X, then a frame on link 0 arrives `from` path Y, the server's next frame for link 0 goes to Y.
- `TestStatusShowsBothLinks`: after 1 s of `Run` with traffic, `Status()` has 2 alive links with RTT > 0.

- [ ] **Step 2: Run to verify they fail.** Run: `go test ./internal/engine/`
- [ ] **Step 3: Implement.** The data seq and packet `Seq` counters are per-direction `uint64` counters starting at 1. Server keys come from `DeriveKeys(psk, sessionID, false)`.
- [ ] **Step 4: Run to verify they pass.** Run: `go test -race ./internal/engine/`
- [ ] **Step 5: Commit** — `git commit -m "engine: bonded session with scheduling, acks, probes and reordering"`

---

### Task 7: Simulated network and the speed goal

**Files:**
- Create: `internal/netsim/netsim.go`, `internal/sim/sim_test.go`
- Test: `internal/netsim/netsim_test.go`, `internal/sim/sim_test.go`

**Interfaces:**
- Consumes: `engine.*`, `engine.PacketLink`
- Produces:
  - `type Link struct`; `func NewLink(rateBps float64, delay time.Duration, loss float64, deliver func(frame []byte)) *Link`
    is a one-way link. It is a FIFO served at `rateBps` bytes/sec, plus a
    fixed `delay`, plus random `loss`. Its queue limit is 100 ms worth of
    bytes, and it drops at the tail when full. It implements
    `engine.PacketLink`. `SetDown(bool)` drops everything while down.
    `Close()` stops it.
  - Test helper in `sim_test.go`: `newBondedPair(t, links []LinkSpec) (client, server *netstack.Net)`.
    It creates two engines and wires each `LinkSpec{RateMbps, Delay, Loss}`
    as a pair of netsim links (one per direction). Each engine's `Deliver`
    goes to a wireguard-go netstack TUN (`netstack.CreateNetTUN`, MTU
    1400, client 10.77.0.2, server 10.77.0.1). A goroutine reads that TUN
    and calls `SendPacket`.
  - Test helper `downloadMbps(t, client, server, d time.Duration) float64`:
    the server listens on TCP :9000 and writes zeros. The client reads for
    `d` and the result is the goodput in Mbit/s (ignore the first 1 s as
    warm-up).

- [ ] **Step 1: Write the failing netsim test**

`TestLinkRateAndDelay`: a 10 Mbps (1.25e6 B/s), 50 ms link. Sending 120 frames of 1 250 bytes at once: the first arrives at ≈ 51 ms (±10 ms). Between 99 and 101 frames arrive, because the queue holds 125 000 bytes (100 ms). The last arrives at ≈ 150 ms (±15 ms).

- [ ] **Step 2: Implement `netsim`, run** `go test ./internal/netsim/` → PASS.

- [ ] **Step 3: Write the end-to-end tests** in `internal/sim/sim_test.go` (run `go get golang.zx2c4.com/wireguard@latest`). Each test downloads for 8 s:

- `TestSingleLinkBaseline`: one link, 15 Mbps / 30 ms. Expect ≥ 12 Mbps. This checks the tunnel itself isn't the bottleneck.
- `TestBondedSpeed`: 10 Mbps / 20 ms + 15 Mbps / 40 ms. Expect **≥ 20 Mbps** (80% of 25).
- `TestBondedHighRTTGap`: 10 Mbps / 20 ms + 15 Mbps / 150 ms. Expect ≥ 15 Mbps × 0.8 = 12 Mbps (at least as fast as the best link alone, allowing for tunnel overhead).
- `TestFailover`: links as in `TestBondedSpeed`. At t = 3 s, `SetDown(true)` on both directions of the 15 Mbps link. Measure bytes per 500 ms. No 2 s window after t = 3 s may have zero bytes, and the average from t = 5 s to 8 s must be ≥ 8 Mbps.
- `TestLossyLinkExcluded`: 10 Mbps / 20 ms loss 0 + 15 Mbps / 40 ms **loss 0.3**. Expect ≥ 8 Mbps (no worse than the good link).

- [ ] **Step 4: Run** `go test ./internal/sim/ -v -timeout 5m`. Expected: all PASS. If `TestBondedSpeed` fails, tune only the constants the spec leaves to the builder (§8): reorder cap, ACK interval, pacer burst. Record any change in the spec's §8.

- [ ] **Step 5: Commit** — `git commit -m "sim: simulated links and end-to-end bonding speed tests"`

---

### Task 8: Wrap up Plan 1

**Files:**
- Modify: `README.md` (Status section)

- [ ] **Step 1:** Run `go vet ./...` and `go test -race ./...`. Expected: no findings, all PASS.
- [ ] **Step 2:** Update the README "Status" to say the bonding engine works in simulation. Include the numbers from `TestBondedSpeed` and `TestSingleLinkBaseline` (`go test ./internal/sim -v` prints them via `t.Logf`).
- [ ] **Step 3:** Commit and push: `git commit -m "docs: plan 1 results"` then `git push`.
