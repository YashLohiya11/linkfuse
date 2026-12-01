# LinkFuse Real Tunnel — Implementation Plan (Plan 2 of 3)

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Turn the bonding engine into a working tunnel: a Linux server on
the Oracle VM and a Windows client that bonds the laptop's Wi‑Fi and USB
tether, with fresh keys for every session.

**Architecture:** A handshake gives every session its own keys. `internal/server`
and `internal/client` connect the engine to UDP sockets and a
`tun.Device`. Because netstack also provides a `tun.Device`, both are
tested end to end over loopback UDP without admin rights. Thin OS layers
(`cmd/linkfused` for Linux, `internal/winnet` + `cmd/linkfuse` for Windows)
create the real TUN/Wintun adapter, routes, NAT and per-adapter sockets.

**Tech Stack:** Go, `golang.zx2c4.com/wireguard/tun` (Linux TUN, Windows
Wintun), `golang.zx2c4.com/wireguard/windows/tunnel/winipcfg` (Windows
routes/addresses/DNS), `wintun.dll` 0.14.1, iptables on Ubuntu 24.04.

**Spec:** `docs/superpowers/specs/2026-12-01-linkfuse-design.md` (§5.5–5.8,
§11, and "Required before any real deployment").

## Global Constraints

- Costs nothing; server stays inside Oracle Always Free.
- UDP port **51820**. Tunnel addresses **10.77.0.1** (server) and **10.77.0.2** (client), /24. Tunnel MTU **1400**.
- Client DNS on the tunnel adapter: **1.1.1.1, 8.8.8.8**.
- One laptop per server (v1). A new client session replaces the old one.
- **Keys and nonces must never repeat across engine instances** (spec, "Required before any real deployment").
- Unauthenticated input creates no state and gets no reply (except: a valid, fresh Hello).
- Routes: `0.0.0.0/1` and `128.0.0.0/1` to the tunnel; the server IP `/32` via each physical adapter's gateway. IPv6 is blocked through the tunnel (`::/1`, `8000::/1` to the tunnel, IPv6 packets dropped by the client).
- `linkfuse down`, Ctrl+C, and the next `linkfuse up` remove every route LinkFuse added on physical adapters.
- Both links always carry their full share.

## Review Focus

1. **Server restarts mid-session.** Expect: the client recovers by itself within 2 s (new HelloAck → new keys). Test: Task 1 `TestClientRecoversFromServerRestart`.
2. **Old Hello replayed to the server.** Expect: ignored, no reply, current session untouched. Test: Task 1 `TestServerRejectsStaleOrReplayedHello`.
3. **Client restarts (new session).** Expect: the server replaces the old session; traffic flows. Test: Task 2 `TestNewClientSessionReplacesOld`.
4. **One link's source address changes (phone gets a new IP).** Expect: the server follows it. Test: Task 3 `TestLinkAddressChange`.
5. **LinkFuse crashes leaving routes behind.** Expect: the next `up` removes them first. Manual check in Task 6.

---

## File Structure

```
internal/handshake/handshake.go   Hello/HelloAck payloads, handshake AEAD, session-key derivation
internal/engine/engine.go         (modify) keys from the handshake; rekey on a new server random
internal/server/server.go         UDP listener, single active session, TUN pump
internal/client/client.go         engine + one UDP PacketConn per link, TUN pump, IPv6 drop
internal/tunnel_test/tunnel_test.go  loopback server+client with netstack TUNs: real TCP
internal/config/config.go         server.json / client.json read+write
cmd/linkfused/main.go             Linux server: config, TUN, addresses, run
internal/winnet/*.go              Windows: adapter discovery, bound sockets, routes, Wintun setup (build tag windows)
cmd/linkfuse/main.go              Windows client CLI: up, down, status
scripts/install-server.sh         one-command server install (systemd, sysctl, iptables, keys)
```

---

### Task 1: Handshake with fresh keys

**Files:** Create `internal/handshake/handshake.go`, `internal/handshake/handshake_test.go`. Modify `internal/engine/engine.go`, `internal/engine/engine_test.go`.

**Interfaces:**
- Produces (`handshake`):
  - `type Hello struct { ClientRand [16]byte; TimeNanos int64 }`, `func (h Hello) Marshal() []byte`, `func UnmarshalHello([]byte) (Hello, error)`
  - `type HelloAck struct { ClientRand, ServerRand [16]byte }`, `Marshal`/`UnmarshalHelloAck`
  - `func Key(psk [32]byte) (cipher.AEAD, error)`: one AEAD for handshake frames, HKDF info `"linkfuse handshake"`.
  - `func Seal(aead, typ proto.FrameType, linkID uint8, sessionID uint32, pt []byte) ([]byte, error)`: header `Seq` = a **random** uint64 (the static key is shared by all sessions, so counters would repeat).
  - `func SessionKeys(psk [32]byte, sessionID uint32, clientRand, serverRand [16]byte, isClient bool) (*crypto.Keys, error)`: like `crypto.DeriveKeys`, but the salt is `sessionID || clientRand || serverRand`.
  - `const MaxClockSkew = 2 * time.Minute`
- Produces (`engine`), replacing `Config.PSK`-only keys:
  - `Config` gains `ClientRand [16]byte` (both sides) and `ServerRand [16]byte` (server side; the client learns it).
  - Server engine: data keys are derived in `New`. Client engine: no data keys until the first HelloAck. `SendPacket` returns `ErrNoLink` until then.
  - Hello/HelloAck frames are sealed with `handshake.Key` and skip the replay window. Every other frame uses the session keys.
  - Client on a HelloAck whose `ServerRand` differs from the current one: derive new keys, reset the replay window, packet and data counters, and the reorder buffer (the server restarted).
  - Server engine on a Hello: reply with a HelloAck only if `ClientRand` equals its own. Otherwise return `ErrBadSession`. (Session choice lives in `internal/server`.)
- [ ] Tests (handshake): `TestHelloRoundTrip`, `TestSessionKeysDifferPerRand` (any rand change gives a different key), `TestHandshakeSealRandomSeq` (two seals of the same input give different Seq).
- [ ] Tests (engine): `TestClientRecoversFromServerRestart`. Client + server over memPaths, data flows. Replace the server with a new engine (same SessionID and ClientRand, new ServerRand). Data flows again within 2 s, and the frames' Seq restarts without the client's replay window rejecting them. `TestEngineDropsForgedFrames` still passes with Hello frames sealed by the handshake key.
- [ ] Implement; run `go test ./internal/...` (sim excluded is fine: `go test ./internal/handshake ./internal/engine`); then run `go test ./internal/sim -v` once to confirm no speed regression. Commit.

### Task 2: Server

**Files:** Create `internal/server/server.go`, `internal/server/server_test.go`.

**Interfaces:**
- `type Server struct`; `func New(psk [32]byte, dev tun.Device) *Server`
- `func (s *Server) Serve(ctx context.Context, conn net.PacketConn) error`: reads datagrams and routes them to `handlePacket`. A second goroutine reads `dev` and passes each IPv4 packet to the active session's `SendPacket`.
- `handlePacket(b []byte, from net.Addr)`: parse the header. For `TypeHello`, open it with the handshake key and check that `|now - TimeNanos| <= MaxClockSkew` and that `ClientRand` was not seen in a superseded session. If `ClientRand` and SessionID match the active session, pass it on. Otherwise create a new session (random `ServerRand`, engine `Run` with its own ctx) and stop the old one. Every other frame type goes to the active session if its SessionID matches; otherwise drop it silently.
- The reply path is `udpPath{conn, addr}` implementing `engine.PacketLink`.
- `func (s *Server) Status() (sessionID uint32, links []engine.LinkStatus)`
- [ ] Tests: `TestServerRejectsStaleOrReplayedHello` (Hello with time −3 min: no reply, no session; a Hello from a superseded session: no reply, active session unchanged). `TestNewClientSessionReplacesOld`. `TestServerIgnoresGarbage` (random bytes and a valid-looking header with a wrong key: no reply, no session).
- [ ] Implement, run `go test ./internal/server`, commit.

### Task 3: Client and end-to-end loopback tunnel

**Files:** Create `internal/client/client.go`, `internal/tunnel_test/tunnel_test.go`.

**Interfaces:**
- `type Link struct { ID uint8; Conn net.PacketConn; Name string }` (the Windows layer gives one bound socket per adapter).
- `func Run(ctx context.Context, cfg Config, dev tun.Device, links []Link) error` with `type Config struct { PSK [32]byte; Server *net.UDPAddr }`. It picks a random SessionID and ClientRand, adds each link (`engine.AddLink` with a path that writes to `Server` through that link's Conn), reads each Conn into `HandleDatagram`, pumps `dev` ↔ engine, and **drops IPv6 packets** read from `dev`.
- `func (c *Client) Status() []engine.LinkStatus`; `Run` also logs one status line every 5 s.
- [ ] Tests in `internal/tunnel_test`: the server and the client each get a netstack TUN (10.77.0.1 / 10.77.0.2). The server listens on 127.0.0.1:0, and the client has 2 links, each a UDP socket on 127.0.0.1:0.
  - `TestTunnelTCPDownload`: 2 MB over TCP from server to client arrives intact.
  - `TestLinkAddressChange`: close link 1's socket mid-download, add a new socket with the same link ID. The download completes.
  - `TestIPv6Dropped`: an IPv6 packet written to the client TUN never reaches the server TUN.
- [ ] Implement, run `go test ./internal/client ./internal/tunnel_test`, commit.

### Task 4: Config and the Linux server program

**Files:** Create `internal/config/config.go` (+test), `cmd/linkfused/main.go`.

**Interfaces:**
- `type ServerFile struct { Listen string; PSK string /* base64 */; TunAddr string }`, `type ClientFile struct { Server string; PSK string; TunAddr string; DNS []string }`. `Load*(path)`, `Save*(path)` (0600), `PSKBytes() ([32]byte, error)`.
- `linkfused -config /etc/linkfuse/server.json`: `tun.CreateTUN("lf0", 1400)`, `ip addr add <TunAddr> dev lf0`, `ip link set lf0 up`, then `server.Serve` on a UDP listener. Logs a status line every 10 s. Exits cleanly on SIGTERM.
- `linkfused -genconfig -server-ip <public ip>`: writes `server.json` with a new PSK and prints the matching `client.json` to stdout.
- [ ] Test: `TestConfigRoundTrip`, `TestPSKBytesRejectsBadLength`. Build check: `GOOS=linux GOARCH=amd64 go build ./cmd/linkfused` succeeds. Commit.

### Task 5: Windows client program

**Files:** Create `internal/winnet/adapters.go`, `internal/winnet/routes.go`, `internal/winnet/socket.go` (all `//go:build windows`), `internal/winnet/filter.go` (portable) + test, `cmd/linkfuse/main.go`.

**Interfaces:**
- `type Adapter struct { Name string; Index uint32; LUID uint64; Addr netip.Addr; Gateway netip.Addr; Type uint32 }`
- `func Usable(all []Adapter, tunnelLUID uint64) []Adapter` (portable): keep up IPv4 adapters with a gateway, not loopback, not the tunnel, at most one per Index, sorted by Index.
- `func Adapters() ([]Adapter, error)` via `winipcfg.GetAdaptersAddresses(AF_INET, GAAFlagIncludeGateways)`.
- `func BoundSocket(a Adapter) (net.PacketConn, error)`: `ListenUDP` on `a.Addr:0`, plus `setsockopt(IPPROTO_IP, IP_UNICAST_IF=31, htonl(a.Index))`.
- `func AddHostRoutes(server netip.Addr, as []Adapter) (undo func(), err error)` and `func RemoveStaleHostRoutes(server netip.Addr) error` (deletes any `/32` route to the server, run before adding).
- `func SetupTunnel(dev tun.Device, addr netip.Prefix, dns []netip.Addr) error`: address, DNS, `0.0.0.0/1`, `128.0.0.0/1`, `::/1`, `8000::/1` on the Wintun LUID.
- `linkfuse up [-config client.json]`: needs admin (checks and says so). Creates Wintun `LinkFuse` (MTU 1400), removes stale routes, finds adapters, opens bound sockets, adds host routes, sets up the tunnel, then `client.Run`. Ctrl+C undoes routes and closes the adapter. `linkfuse down`: removes stale routes and the adapter if left over. `linkfuse status`: prints the last status line the running client wrote to `%ProgramData%\LinkFuse\status.txt`.
- [ ] Test: `TestUsableFilters` (drops loopback, no-gateway, down, tunnel; dedupes). Build check: `GOOS=windows go build ./cmd/linkfuse`. Commit.

### Task 6: Install on the Oracle server, first real run

**Files:** Create `scripts/install-server.sh`. Modify `README.md`, `docs/oracle-setup.md`.

- [ ] `install-server.sh <linkfused binary>`: copy to `/usr/local/bin`, `linkfused -genconfig` → `/etc/linkfuse/server.json`, sysctl `net.ipv4.ip_forward=1` (persisted in `/etc/sysctl.d/99-linkfuse.conf`), iptables: `INPUT -p udp --dport 51820 -j ACCEPT` (inserted at top), `FORWARD -i lf0 -j ACCEPT`, `FORWARD -o lf0 -m state --state RELATED,ESTABLISHED -j ACCEPT`, `nat POSTROUTING -s 10.77.0.0/24 -o <default iface> -j MASQUERADE`, `mangle FORWARD -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu`, `netfilter-persistent save`. Systemd unit `linkfused.service` enabled and started. Prints the client config. The script is safe to run twice.
- [ ] Deploy: cross-build, `scp`, run the script over SSH. Expected: `systemctl is-active linkfused` → `active`; `ss -ulnp` shows `:51820`.
- [ ] Client: download `wintun-0.14.1.zip` from wintun.net and check its SHA-256 against the value published on wintun.net. Put `amd64/wintun.dll` next to `linkfuse.exe`. The user approves the UAC prompt for `linkfuse up`.
- [ ] Checks: `curl https://ifconfig.me` shows the server's IP; ping 1.1.1.1 works; `linkfuse status` shows 2 alive links; Ctrl+C leaves no `/32` routes (`route print`).
- [ ] Speed: 3 × `curl -o NUL https://speed.cloudflare.com/__down?bytes=100000000` with only Wi‑Fi, with only the tether (plain, no tunnel), and bonded. Record the results in the README. Commit, push.
