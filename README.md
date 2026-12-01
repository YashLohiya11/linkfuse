# LinkFuse

Combine two internet connections (for example home Wi‑Fi and a phone
hotspot) into one faster connection, the way Speedify does. It's free and
open source, and you host the relay yourself on a free Oracle Cloud VM.

> **Status: the bonding engine works in simulation; the real tunnel is next.**
> There is no app to install yet. See the
> [design](docs/superpowers/specs/2026-12-01-linkfuse-design.md) and the
> [plan for the engine](docs/superpowers/plans/2026-12-01-bonding-core.md).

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
