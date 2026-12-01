# LinkFuse

Combine two internet connections (for example home Wi‑Fi and a phone
hotspot) into one faster connection, the way Speedify does. It's free and
open source, and you host the relay yourself on a free Oracle Cloud VM.

> **Status: the tunnel works end to end on real links; real-world tuning
> continues.** See the [design](docs/superpowers/specs/2026-12-01-linkfuse-design.md)
> and the plans for the [engine](docs/superpowers/plans/2026-12-01-bonding-core.md)
> and the [real tunnel](docs/superpowers/plans/2026-12-01-real-tunnel.md).

## Using it

1. **Server** (a free Oracle Cloud VM, see [docs/oracle-setup.md](docs/oracle-setup.md)):
   build `linkfused` for Linux, copy it and `scripts/install-server.sh` to the
   server, and run `sudo ./install-server.sh ./linkfused-linux-amd64`. It
   prints your `client.json`; keep it secret.
2. **Laptop** (Windows 10/11): put `linkfuse.exe`, `client.json` and
   `wintun.dll` (from [wintun.net](https://www.wintun.net), amd64) in one
   folder. In an **administrator** PowerShell there, run `.\linkfuse.exe up`.
   Every connected adapter with internet (Wi‑Fi, USB tether, Ethernet)
   becomes a link. Ctrl+C stops it and removes everything it added.
3. `.\linkfuse.exe status` shows the links; `.\linkfuse.exe down` cleans up
   after a crash.

## First real run (2026-12-01)

Laptop in India with home Wi‑Fi and a phone on USB tethering, server on an
Oracle Always Free VM in Mumbai, 25 MB downloads from Cloudflare:

| | Download |
|---|---|
| Wi‑Fi alone, no tunnel | 19.0 Mbit/s |
| Phone tether alone, no tunnel | 2.5 Mbit/s |
| LinkFuse, one download | 16.1 Mbit/s |
| LinkFuse, 4 downloads at once | 14.0 Mbit/s |

What works: all traffic goes through the server (the public IP becomes
the server's), DNS and ping work, the client reconnects by itself when
the server restarts, and each link gets its own route to the server.

Not there yet: the tether link was measured at about 33% loss in the
download direction and was therefore left out, so this run is Wi‑Fi through
the tunnel, at about 85% of Wi‑Fi alone. Whether that loss is real or a
measurement bug is the next thing to find out.

## How it works

```
laptop ──Wi‑Fi────┐
                  ├──► your relay server ──► internet
laptop ──hotspot──┘
```

A virtual network adapter on your Windows laptop catches all traffic and
splits it across both connections. Your relay server puts the pieces back in
order and sends them to the internet. Downloads come back the same way.

Under the hood, every packet is encrypted (ChaCha20-Poly1305) and sent on
the link where it is predicted to arrive first. Each link's speed, delay and
loss are measured continuously. The receiver puts packets back in order. A
link that dies or loses lots of packets stops getting traffic within a
fraction of a second.

## Results so far (simulation)

The engine is tested with two simulated links carrying a real TCP download
(through a userspace TCP/IP stack), for 8 seconds, measured after a
2-second warm-up:

| Setup | Download speed |
|---|---|
| One 15 Mbit/s link, through the tunnel | 13.7–13.8 Mbit/s |
| **10 + 15 Mbit/s links, bonded** | **21.8–23.0 Mbit/s** (goal: ≥ 20) |
| 10 Mbit/s (40 ms RTT) + 15 Mbit/s (300 ms RTT) | 17–21 Mbit/s, vs 8–9 for the best link alone |
| 10 Mbit/s + a 15 Mbit/s link losing 30% of packets | 8.1–9.1 Mbit/s, same as the good link alone (the bad link is dropped) |
| The 15 Mbit/s link dies after 3 s | keeps going on the other at 8.4–8.6 Mbit/s |

Run them yourself (takes about 2 minutes):

```
go test ./internal/sim/ -v
```

## Project layout

| Folder | What it does |
|---|---|
| `internal/proto` | Frame format |
| `internal/crypto` | Keys, encryption, replay protection |
| `internal/link` | Per-link speed, delay, loss and liveness measurement |
| `internal/sched` | Which link each packet takes; pacing |
| `internal/reorder` | Puts packets back in order |
| `internal/engine` | One bonded session (same code on client and server) |
| `internal/netsim`, `internal/sim` | Simulated links and end-to-end tests |

## Setting up the free server

See [docs/oracle-setup.md](docs/oracle-setup.md).

## License

MIT
