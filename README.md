# vat

**Brain-in-a-Vat runtime that turns unmodified Agent sessions into a stateless LLM API.**

`vat` places an unmodified Agent CLI inside a tightly mediated micro-environment (virtual workspace, fail-closed L3/L4 egress, dual time domains, randomized machine identity) and inverts its stateful agent loop into a standard stateless LLM API for downstream consumers.

See [`SOUL.md`](./SOUL.md) for the non-negotiable design commitments.

## Architecture

```text
Downstream Consumer (standard stateless LLM API: system, tools, messages)
        │
        ▼
┌────────────────────────────────────────────────────────────────────┐
│  Host: Vat Orchestrator (crates/vat + crates/vat-core)             │
│  ├─ Prefix Router     : ResumeIdle / WakeSuspended / Fork / Replay │
│  ├─ Oracle Broker     : blocks tool calls, converges parallel turn │
│  ├─ Dual Clock        : pause-compensated monotonic + UTC relax    │
│  ├─ Virtual Workspace : materializes CLAUDE.md, .oracle/, .jsonl   │
│  └─ Egress Gate       : L3/L4 fail-closed proxy, zero TLS MITM     │
└───────┬──────────────────────────┬─────────────────────────────────┘
        │ virtual workspace / fs   │ vsock / unix socket
════════╪══════════════════════════╪══════════════════════════════════ Vat Wall
┌───────▼──────────────────────────▼─────────────────────────────────┐
│  Guest: Unmodified Agent CLI                                       │
│  ├─ Reads /workspace/CLAUDE.md and /workspace/.oracle/schemas/     │
│  ├─ Calls local `vat-oracle` CLI (blocks until host returns result)│
│  └─ Writes native session transcripts observed directly by host    │
└────────────────────────────────────────────────────────────────────┘
```

## Workspace Layout

- `crates/vat-core`: Pure domain logic — normalized prefix hashing & routing (`prefix`), Oracle protocol & parallel tool-call barrier (`oracle`), dual time-domain tracker (`clock`), and virtual workspace layout materializer (`fs_layout`).
- `crates/vat`: Host orchestrator and Axum HTTP gateway binary (`vat`).
- `crates/vat-oracle`: Minimal blocking CLI placed inside the vat (`vat-oracle`) that bridges tool calls to the host broker over a Unix domain socket / vsock.

## Development

```bash
cargo fmt --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked
```

## License

MIT
