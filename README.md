# vat

**Brain-in-a-Vat runtime** that turns unmodified, stateful Agent CLIs into a stateless Anthropic Messages API.

Read [`SOUL.md`](./SOUL.md) for the core architectural commitments.

## Architecture

```
Downstream Client (Stateless Anthropic Messages API)
        │  POST /v1/messages
        ▼
┌──────────────────────────────────────────────────────────┐
│  vat (Host Gateway, Observatory UI & Prefix Router)      │
│  ├── Prefix Tree Router (Wake / Resume / Fork / Replay)  │
│  ├── Per-Vat Oracle Socket Server + Parallel Barrier     │
│  ├── DualClock (pause deduction + idle UTC alignment)    │
│  ├── Fail-Closed L3/L4 Egress Proxy (zero TLS MITM)      │
│  └── Local `.jsonl` Transcript Observer & Snapshots      │
└──────────────────────────┬───────────────────────────────┘
                           │ OS Boundary (Linux userns / Process)
                           │ + Virtual Workspace (`CLAUDE.md`, `.oracle/`)
                           ▼
┌──────────────────────────────────────────────────────────┐
│  Unmodified Guest Agent CLI                              │
│  ├── Discovers downstream system prompt & tools on disk  │
│  ├── Invokes `vat-oracle --tool ...` (blocks on socket)  │
│  └── Writes native session transcript `.jsonl` locally   │
└──────────────────────────────────────────────────────────┘
```

## Workspace Layout

- `crates/vat-core`: Dual time domains (`clock`), normalized prefix-tree router (`prefix`), workspace materialization (`fs_layout`), parallel barrier broker & Unix socket server/client (`oracle`, `oracle_server`, `oracle_client`), fail-closed L3/L4 egress proxy (`egress`), native `.jsonl` transcript observer & cold-replay synthesizer (`transcript`), and orchestration runtime (`runtime`).
- `crates/vat`: Single-binary HTTP gateway (`POST /v1/messages`, `GET /v1/vats`, `GET /healthz`, embedded Observatory Web UI at `GET /`), with multicall `vat-oracle` fallback (`argv[0] == vat-oracle` or `vat oracle ...`).
- `crates/vat-oracle`: Standalone minimal guest Oracle CLI that blocks on `VAT_ORACLE_SOCKET` / `--socket` until the host delivers the downstream tool result.

## Quick Start

```bash
# Build release binaries
cargo build --workspace --release --locked

# Start the gateway (serves Anthropic /v1/messages + Observatory UI at http://127.0.0.1:8787/)
./target/release/vat \
  --listen 127.0.0.1:8787 \
  --guest-cmd claude \
  --isolation auto
```

### CLI Options (`vat`)

| Flag | Default | Description |
| --- | --- | --- |
| `--listen <addr>` | `127.0.0.1:8787` | HTTP gateway & Observatory UI bind address |
| `--data-dir <path>` | `$TMPDIR/vat-runtime` | Root directory for per-vat workspaces & idle snapshots |
| `--oracle-bin <path>` | sibling `vat-oracle` or self | Oracle binary exposed at `.oracle/bin/vat-oracle` |
| `--guest-cmd <bin>` | `claude` | Unmodified guest Agent CLI executable |
| `--guest-arg <arg>` | *(repeatable)* | Extra arguments passed to the guest CLI |
| `--driver <mode>` | `persistent` | `persistent` (stream-json stdin) or `per-turn` (`-p` + `--resume`) |
| `--isolation <mode>` | `auto` | `auto`, `process`, or `linux-userns` (`unshare` user+PID ns) |
| `--egress-allow <h:p>` | Anthropic domains | Repeatable `host:port` allowlist for L3/L4 CONNECT proxy |
| `--no-egress` | off | Disable the host egress proxy |
| `--parallel-settle-ms` | `80` | Parallel tool-call barrier settle window (ms) |
| `--turn-timeout-ms` | `120000` | Maximum turn wait time (ms) |
| `--passthrough-env <k>` | *(repeatable)* | Explicitly forward selected host env vars into the vat |

## Verification

```bash
cargo fmt --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked
```

Integration tests in `crates/vat/tests/e2e.rs` spawn the real compiled `vat` + `vat-oracle` binaries against `POST /v1/messages` and verify:

1. Full Anthropic `/v1/messages` lifecycle: `ColdReplay` → parallel `vat-oracle` barrier convergence (`tool_use` blocks) → `DualClock` pause deduction → `WakeSuspended` (`tool_result` blocks) → idle safe-point snapshot & UTC alignment → `ResumeIdle` → isolated `ForkSnapshot`.
2. Cold-replay multi-turn native `.jsonl` synthesis and single `tool_use` / `tool_result` suspension & wake.
3. `PerTurn` `--resume` driver mode and volatile `x-anthropic-billing-header` prefix stability.
4. Fail-closed L3/L4 `EgressProxy` tunneling opaque bytes for allowlisted targets while returning `403` for unlisted destinations.
5. Linux unprivileged `unshare` user+PID namespace isolation and clean environment enforcement.
