# LinkFuse — Design

Date: 2026-12-01
Status: Approved by the user on 2026-12-01

## 1. Intent

Combine two internet connections on one Windows laptop (home Wi‑Fi and a
phone hotspot or USB tether) into one faster connection, the way Speedify
does. Example: 10 Mbps + 15 Mbps should give one download close to 25 Mbps.

It must cost nothing to build or run, and it will be open source, so anyone
can run their own copy with a free server.

## 2. Goals, non-goals, anti-goals

**Goals**
- One download or stream gets close to the sum of both links. Target:
  **at least 80% of the combined speed** when both links are stable
  (about 20 of 25 Mbps).
- All apps on the laptop use the combined link, with no per-app setup.
- If one link drops, traffic keeps flowing on the other within about 2 seconds.
- Traffic between laptop and server is encrypted and authenticated.
- A new user sets up the server with one command on a fresh free VM, and
  the client with one config file.
- Costs nothing: free tools, free libraries, a free Oracle Cloud VM.

**Non-goals (for now)**
- macOS, Linux, Android or iOS clients. Only Windows 10/11 at first; the
  code is laid out so other clients can come later.
- A graphical app. Command line first; a tray icon may come later.
- More than two links. The design allows N links, but we only test two.
- Lower latency. Everything goes through the relay, so ping gets a little
  worse, not better.

**Anti-goals (failure even if it "works")**
- Slower than the faster link alone. If bonding hurts, it must fall back to
  the best single link.
- Leaking keys, or accepting packets from anyone who doesn't have the key.
- Breaking the laptop's internet when LinkFuse stops or crashes. Routes
  must be cleaned up on exit.
- Running up any bill: the server must fit Oracle's Always Free limits.

## 3. Constraints

- Laptop: Windows 10 Home, admin rights available.
- Server: Oracle Cloud Always Free VM. Preferred shape is Ampere A1 (ARM64,
  Ubuntu); fallback is E2.1.Micro (x86‑64), whose network is slower but
  still faster than 25 Mbps. Always Free includes 10 TB/month of outbound
  data.
- Oracle firewalls traffic twice: the VCN Security List (cloud console) and
  iptables inside Oracle's Ubuntu image. Both must allow our UDP port.
- The laptop needs two network connections at once: built-in Wi‑Fi plus
  either USB tethering (recommended) or a second USB Wi‑Fi adapter.
- Language: Go. It is free, cross-compiles to Windows and Linux ARM64 from
  one machine, and WireGuard's Windows libraries (Wintun, winipcfg) are
  written in Go.
- License: MIT.

## 4. Approaches considered

| | Approach | Trade-off |
|---|---|---|
| **A (chosen)** | **Packet-level tunnel.** A virtual network adapter on the laptop catches all IP packets. Each packet goes out on one of the two links over UDP. The server puts packets back in order and sends them to the internet. Downloads are split the same way in reverse. | Works for every app and every protocol, like Speedify. Hardest part is keeping packets in order when the two links have different delays. |
| B | **Proxy that splits TCP streams.** A local SOCKS5 proxy sends each connection's bytes across both links to the server, which joins them back into one TCP connection. | Simpler, and ordering is easy. But only apps that support a proxy use it, and UDP (games, calls, QUIC/YouTube) isn't covered. |
| C | **MPTCP / OpenMPTCProuter.** | Windows doesn't support MPTCP, and OpenMPTCProuter needs a separate router device. |

A is chosen because the goal is "my whole computer is faster", which only A
delivers.

## 5. Architecture

```
            Windows laptop                                Oracle VM (Ubuntu)
 ┌───────────────────────────────────┐            ┌──────────────────────────────┐
 │ apps ──► Wintun adapter "LinkFuse"│            │                              │
 │             │ IP packets          │  UDP over  │  UDP :51820                  │
 │             ▼                     │  Wi‑Fi     │     │                        │
 │      ┌──────────────┐  link 0 ────┼───────────►│  ┌──▼───────────┐            │
 │      │  scheduler   │             │            │  │ reorder +    │            │
 │      │  + crypto    │  link 1 ────┼───────────►│  │ decrypt      │──► TUN ──► NAT ──► Internet
 │      │  + reorder   │◄────────────┼────────────│  │ scheduler    │◄── TUN ◄── NAT ◄──
 │      └──────────────┘  (both      │  hotspot   │  └──────────────┘            │
 │             ▲            links)   │            │                              │
 │             │ ordered packets     │            │                              │
 │      Wintun ◄                     │            │                              │
 └───────────────────────────────────┘            └──────────────────────────────┘
```

Downloads are what the user cares about most, so the **server's** scheduler
(splitting downloads across the two links) and the **client's** reorder
buffer are the most important parts.

### 5.1 Components (Go packages)

| Package | Job |
|---|---|
| `internal/proto` | Frame format, encode/decode, sequence numbers. |
| `internal/crypto` | Key derivation and per-packet encryption (ChaCha20‑Poly1305 with a pre-shared key). |
| `internal/link` | One UDP socket per physical link. Measures RTT, loss and delivery rate. Sends keepalives and detects dead links. |
| `internal/sched` | Picks which link each outgoing packet uses. |
| `internal/reorder` | Holds packets that arrive early and releases them in sequence order. Gives up waiting after a short timeout. |
| `internal/tun` | One interface with two implementations: Wintun (Windows) and `/dev/net/tun` (Linux). |
| `internal/route` | Windows: adds routes so all traffic goes into Wintun except packets to the server, which go out the physical links. Removes them on exit. |
| `cmd/linkfuse` | Windows client CLI: `linkfuse up`, `linkfuse down`, `linkfuse status`. |
| `cmd/linkfused` | Linux server daemon. |
| `scripts/install-server.sh` | One-command server setup on a fresh Oracle VM. |

### 5.2 Wire format

Every UDP datagram, in either direction:

```
| type (1) | link id (1) | session id (4) | seq (8) | nonce-derived ... |
| encrypted payload + 16-byte auth tag                               |
```

- Types: `DATA` (one IP packet), `ACK` (per-link stats feedback),
  `PROBE`/`PROBE_REPLY` (RTT), `HELLO` (handshake, registers a link).
- One sequence space per direction, shared across links, so the receiver can
  restore the original order no matter which link a packet took.
- The header is authenticated as additional data. Total overhead is about
  30 bytes per packet, so the tunnel MTU is set to 1400.

### 5.3 Splitting packets (scheduler)

A fixed ratio (for example 40/60) breaks as soon as the hotspot's speed
changes, so the scheduler adapts:

1. Each link estimates its **delivery rate** (bytes the other side confirms
   per second, sent back in `ACK` frames every 50 ms) and its **RTT**.
2. For each packet, the scheduler picks the link where it is **expected to
   arrive first**: `now + queued_bytes / rate + RTT/2`. This sends more
   traffic down faster links and stops overloading a slow one.
3. Each link has a pacing limit just above its measured rate, so its queue
   doesn't build up and add delay.
4. If both links are much slower than the best link alone (for example one
   link has very high loss), it falls back to the best single link
   (anti-goal: never slower than the best link).

### 5.4 Putting packets back in order

- The receiver keeps a buffer ordered by sequence number.
- In-order packets are released right away.
- If there is a gap, it waits up to `max(RTT difference between links + 10 ms, 20 ms)`,
  capped at 300 ms, then skips the gap. The RTT difference is measured all
  the time, so the wait adapts when the mobile link's delay rises under
  load. Per-link pacing (§5.3) limits how much data is queued on each link,
  so one link's delay can't keep growing. The missing packet is treated as
  lost, and TCP inside the tunnel will resend it.
- This matters: without reordering, TCP sees out-of-order packets as loss
  and slows down, which would wipe out the speed gain.

### 5.5 Handshake, keys and security

- `install-server.sh` generates a random 32-byte key and prints a client
  config file (server IP, port, key) for the user to copy to the laptop.
- Per-direction keys are derived from the pre-shared key with HKDF, using a
  random session id from `HELLO`.
- Every frame is encrypted and authenticated. Frames that fail
  authentication are dropped without a reply, so port scanners see nothing.
- A replay window on the sequence numbers rejects duplicates.
- Known limit, written in the README: a pre-shared key gives no forward
  secrecy. A Noise handshake can be added later.

### 5.6 Links and failover

- At startup the client lists network adapters that have a default gateway
  (Wi‑Fi, USB tether, Ethernet), skipping its own Wintun adapter.
- Each link's UDP socket binds to that adapter's IP and sets
  `IP_UNICAST_IF`, so Windows really sends it out of that adapter.
- The server learns each link's public address from authenticated `HELLO`
  and `DATA` frames, so it works behind NAT and when the phone's IP changes.
- Keepalive every 250 ms. A link with no reply for 1 s is marked down and
  the scheduler stops using it. It comes back when replies resume. Adapters
  appearing or disappearing are re-checked every 2 s.

### 5.7 Windows routing

- Route to the server's IP via each physical adapter (so tunnel traffic
  doesn't loop back into the tunnel).
- Two half-default routes (`0.0.0.0/1` and `128.0.0.0/1`) into Wintun, so
  everything else uses the tunnel without deleting the normal default route.
- DNS on the Wintun adapter set to 1.1.1.1 and 8.8.8.8 so lookups go through
  the tunnel too.
- IPv6: blocked inside the tunnel at first to stop leaks; full IPv6 support
  later.
- All of this is undone on `linkfuse down`, Ctrl+C or crash recovery (the
  next start cleans up leftover routes).

### 5.8 Server

- Ubuntu on Oracle Always Free; one static Go binary (`linux/arm64` or
  `linux/amd64`).
- `install-server.sh`: copies the binary, creates a systemd service, turns
  on IP forwarding, adds NAT (MASQUERADE) and the UDP port to iptables, saves
  the rules, generates the key and prints the client config.
- The user opens the same UDP port in the Oracle console Security List; the
  README has screenshots/steps.

## 6. Testing

- **Unit tests:** frame encode/decode, crypto (including tampered and
  replayed frames), reorder buffer (gaps, timeouts, duplicates), scheduler
  (two simulated links with different rates and delays).
- **Simulated network test (runs on any PC):** an in-process fake network
  with two links of configurable rate, delay and loss, carrying real TCP
  traffic through the client and server code. This checks the speed goal
  without hardware: 10 + 15 Mbps simulated links should give ≥ 20 Mbps.
- **Real test:** laptop on Wi‑Fi + USB tether against the Oracle VM, using
  `iperf3` and a normal speed test. Compare each link alone vs. bonded.
- **CI:** GitHub Actions runs tests and builds Windows and Linux binaries
  for every push; tagged versions become GitHub Releases.

## 7. Milestones

1. Repo, frame format and crypto, with tests.
2. Server: Linux TUN + NAT + one link.
3. Client: Wintun + routing + one link → a working single-link VPN.
4. Second link, scheduler and reorder buffer → bonding.
5. Adaptive rates, failover, simulated network test hitting the 80% goal.
6. Install script, README, CI and releases.
7. Real-world measurements written up in the README.

## 8. Left to the builder

- Exact timing constants (ACK interval, reorder timeout cap, keepalive),
  tuned with the simulated network test.
- Logging format and the output of `linkfuse status`.
- Whether to vendor `wintun.dll` in releases (its license allows
  redistribution) or download it in the installer.

## 9. Calls made without asking the user

- Default use case is general use (browsing, downloads, streaming), tuned
  for throughput. The user hasn't said what they use it for most.
- Name "LinkFuse", Go, MIT license, UDP port 51820.
- Command line client first, no GUI.
- **One laptop per server** in v1. Each user runs their own free server, so
  the server is a simple point-to-point relay with one inner tunnel address
  pair (10.77.0.1 server, 10.77.0.2 client). The session id stays in the
  wire format so several clients can be added later without changing it.
- **Client runs in the foreground** in v1: `linkfuse up` runs until Ctrl+C.
  `linkfuse status` reads a small local status file the running process
  writes every second. If it crashes, the next `linkfuse up` (or
  `linkfuse down`) removes leftover routes first. A Windows service that
  starts at boot is a later feature.

## 10. Decided by the user

- **Both links always carry their full share** (user, 2026-12-01). No
  backup or overflow mode; the scheduler uses every link at full capacity.
  `linkfuse status` still shows data used per link, so mobile data use is
  visible.

## 11. Tuning decisions from the simulation tests (2026-12-01)

Building the engine against real TCP in simulation changed several details
of §5. These replace the earlier text where they differ:

- **Scheduling (§5.3):** one shared send queue in app order. Each packet
  in the backlog is assigned, in order, to the link where it would arrive
  first, given what is already assigned to each link at its pacing rate
  and half its RTT. A link sends the first packet assigned to it when its
  pacer allows. Looking only at the head packet starved the second link.
- **Delivery rate:** ACKs carry the receiver's clock time of the last
  frame counted; rate = bytes ÷ receiver time over at least 100 ms, max
  over 5 s. ACK timing at the sender was too jittery.
- **Pacing:** BBR-style. Startup at 2× until the rate stops growing while
  the link is busy, or queueing delay passes 10 ms. Then drain at 0.75×,
  then cycle 1.25×/0.85×/1×6, skipping the probe while queueing delay is
  over 30 ms. Pacing never drops below 4 Mbit/s, so lightly used links
  (the TCP-ACK direction) are not throttled when traffic moves onto them.
- **Probes:** every 50 ms (not 250 ms), giving a fast RTT and queueing
  signal. A link still counts as down after 1 s of silence, but it stops
  getting data after max(200 ms, 2×SRTT + 4×RTTVar).
- **New links:** 0.5 s probation before carrying data while another link
  is established; at session start only the single best link is used for
  the first 0.5 s.
- **Reordering (§5.4):** wait = RTT gap + 4 × the largest RTT variation,
  20–300 ms. A packet that turns up after its gap was skipped is delivered
  anyway (once).
- **Send queue:** limit = 150 ms at the pacing rate (64–256 packets). When
  full, the oldest packet is dropped, not the newest.

### Required before any real deployment (Plan 2, first task)

The final review of the engine found that keys depend only on (PSK,
session id, direction) and packet counters restart at 1 in every new
engine. If the server restarts while the client keeps its session id, or
two sessions pick the same random id, the same key and nonce would
encrypt different data, which breaks ChaCha20-Poly1305. The real
handshake must give every engine instance fresh keys: the client sends a
random value in Hello, the server answers with its own in HelloAck, and
both go into the HKDF salt. The replay window then starts fresh with the
new keys.

## 12. Open questions for the user

- Which Oracle region is the VM in? (Sets the delays we test against.)
