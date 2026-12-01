# LinkFuse

Combine two internet connections (for example home Wi‑Fi and a phone
hotspot) into one faster connection, the way Speedify does. It's free and
open source, and you host the relay yourself on a free Oracle Cloud VM.

> **Status: early design.** Nothing works yet. See the
> [design document](docs/superpowers/specs/2026-12-01-linkfuse-design.md).

## How it works

```
laptop ──Wi‑Fi────┐
                  ├──► your relay server ──► internet
laptop ──hotspot──┘
```

A virtual network adapter on your Windows laptop catches all traffic and
splits it across both connections. Your relay server puts the pieces back in
order and sends them to the internet. Downloads come back the same way.

## License

MIT
