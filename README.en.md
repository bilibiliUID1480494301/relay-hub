# relay-hub · Self-hosted LLM Gateway

**English** · [简体中文](README.md)

![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)
![Python](https://img.shields.io/badge/python-3.10%2B-blue.svg)
![Dependencies](https://img.shields.io/badge/dependencies-none-brightgreen.svg)

A single-file, **zero-dependency** (Python standard library only) gateway that sits between
your clients and LLM providers. It speaks OpenAI / Anthropic / Gemini on the way in and
translates to whichever dialect your upstream uses, with quotas, routing, caching,
accounting and a public user panel built in.

Designed for one operator running a small station: readable source, auditable behaviour,
`pip install` and go — no Node runtime, no database server, no Docker required.

---

## What it does

| Area | Capability |
|---|---|
| Protocols | OpenAI Chat / Responses, Anthropic Messages, Gemini `generateContent` (in and out, cross-translated) |
| Routing | Multi-channel pool, priority + weights, cooldown, failover, per-model windows |
| Limits | Per-token quota, RPM, daily caps, model allowlists, IP allowlists (v4 + v6), device/IP blocklists |
| Accounting | Per-request usage log, cache accounting, balance, redeem codes |
| Caching | Response cache + semantic cache with fingerprint loop protection |
| Panels | Public user panel (`/panel`) and admin console — both responsive |
| Auth | Downstream tokens, panel accounts (user/VIP/admin), email verification codes, TOIP enrollment |
| Interop | Station-to-station pairing: read-only balance/pricing, optional byte passthrough |
| Safety | Optional request inspection (regex + small-model classifier), **off by default** |

## Install

```bash
pip install hubrelay
relayhub --help
```

Requires Python 3.10+. No third-party packages at runtime.

## Quick start

```bash
# 1) start with the built-in demo pool (no upstream needed)
relayhub.gateway serve --port 8799 --api-key sk-demo

# 2) create a downstream token
relayhub.gateway tokens add --name laptop --quota 1000000

# 3) call it like any OpenAI endpoint
curl http://127.0.0.1:8799/v1/chat/completions \
  -H "Authorization: Bearer <token>" -H "Content-Type: application/json" \
  -d '{"model":"deepseek-v4-flash","messages":[{"role":"user","content":"hi"}]}'
```

For production, point it at a real pool (`--pool pool.json`) and put
`relayhub.gateway admin` behind your reverse proxy.

## Performance (measured, this machine)

16 concurrent connections, upstream latency ≈ 0, gateway overhead only:

| Scenario | RPS | p50 | RSS peak | CPU |
|---|---:|---:|---:|---:|
| Non-stream `/v1/messages` | 968 | 14.2 ms | 34.5 MB | 237% |
| Streaming SSE | 811 | 18.0 ms | 34.2 MB | 262% |

Reproduce with `python scripts/bench_full.py` and `python scripts/bench_mem.py`.
Full conditions, caveats and station-to-station comparison: [docs/PERF.md](docs/PERF.md).

## Documentation

All documents are Chinese-first; the table below is the English index.

| Doc | Content |
|---|---|
| [docs/API.md](docs/API.md) | Public API surface |
| [docs/ADMIN.md](docs/ADMIN.md) | Admin console, operations, upgrades |
| [docs/PANEL.md](docs/PANEL.md) | Public user panel behaviour |
| [docs/BILLING.md](docs/BILLING.md) | Quota, pricing, accounting rules |
| [docs/PRICING.md](docs/PRICING.md) | Price configuration |
| [docs/TOIP.md](docs/TOIP.md) | One-time enrollment for plugins |
| [docs/PEER.md](docs/PEER.md) | Station pairing, balance/pricing, byte passthrough |
| [docs/SECURITY.md](docs/SECURITY.md) | Request inspection (regex + model), off by default |
| [docs/E2E-ENCRYPTION.md](docs/E2E-ENCRYPTION.md) | Envelope encryption |
| [docs/CLIENT-SDK.md](docs/CLIENT-SDK.md) | Client SDK notes |
| [docs/PERF.md](docs/PERF.md) | Benchmarks, conditions, findings |
| [docs/PROTOCOL-ROADMAP.md](docs/PROTOCOL-ROADMAP.md) | Protocol support roadmap |

## Translation status

- `README.md` (Chinese) is the source of truth. This file mirrors its structure in English.
- `docs/**` are **not translated yet**. Translating them without a reviewer tends to produce
  confident-sounding wrong instructions, which is worse than no translation — so they stay
  Chinese until someone can maintain them.
- Code comments are Chinese by design; they record *why*, often citing a real failure.

If you want to help translate, start with `docs/API.md` and `docs/PANEL.md`: they change
least often.

## Development

```bash
python -m pytest tests -q
python scripts/doc_audit.py --strict   # fails if docs reference endpoints/flags that don't exist
python scripts/bench_full.py --mode all
```

## License

MIT.
