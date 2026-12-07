# vat — Brain-in-a-Vat Runtime for Unmodified Agent CLIs

**`vat`** turns an unmodified, stateful Agent CLI (such as Claude Code) into a stateless **Anthropic Messages API (`POST /v1/messages`)** server by hosting each session inside a hardware-isolated **Linux KVM MicroVM** where filesystem, egress, time, and external tools are mediated exclusively by the host.

Read [`SOUL.md`](./SOUL.md) for the non-negotiable architectural invariants.

## Architecture

```
Downstream Client (Anthropic Messages API)
        │  POST /v1/messages
        ▼
┌─────────────────────────────────────────────────────────────────────────┐
│ Host: vat gateway + Observatory UI (GET /) + Prefix Router              │
│                                                                         │
│  ┌─────────────────────┐  ┌────────────────────┐  ┌──────────────────┐  │
│  │ OracleBroker        │  │ EgressProxy (L3/4) │  │ QMP Controller   │  │
│  │ (parallel barrier)  │  │ allowlist +        │  │ stop / cont      │  │
│  └─────────▲───────────┘  │ dedicated upstream │  │ (hardware clock  │  │
│            │ AF_VSOCK     │ HTTP/HTTPS Proxy   │  │  freeze)         │  │
│            │              └─────────▲──────────┘  └────────┬─────────┘  │
│            │                        │ AF_VSOCK             │ QMP        │
│            │     virtiofsd          │                      │            │
│            │   (--cache never)      │                      │            │
│  ┌─────────┴──────────────┬─────────┴──────────────────────▼─────────┐  │
│  │ Linux KVM MicroVM      │  -enable-kvm -nic none (ONLY `lo`)       │  │
│  │  /vat/workspace ◄──────┘  CLAUDE.md + .oracle/schemas/*.json      │  │
│  │  /vat/home/.claude/...    Native .jsonl observed zero-copy        │  │
│  │  vat vm-init (PID 1)      127.0.0.1:18080 & /run/vat/oracle.sock  │  │
│  │  Unmodified Agent CLI     Invokes `vat-oracle` -> blocks on host  │  │
│  └───────────────────────────────────────────────────────────────────┘  │
└───────────────────────────────────┬─────────────────────────────────────┘
                                    │ CONNECT api.anthropic.com:443
                                    │ (optional HTTPS Proxy + Basic Auth,
                                    │  zero TLS MITM, fail-closed)
                                    ▼
                        Dedicated Upstream HTTPS Proxy
                                    │
                                    ▼
                           api.anthropic.com:443
```

### Key Capabilities

- **True Linux KVM MicroVM Isolation (`--isolation linux-kvm`)**:
  - Launches QEMU with `-enable-kvm -nic none` — the guest kernel has **zero external NICs** (only `lo`), making direct Internet, host-loopback, or LAN bypass impossible (`ENETUNREACH`).
  - **VirtIO-vsock (`AF_VSOCK`)** carries control, fail-closed egress tunneling, and blocking `vat-oracle` RPC exclusively between host CID `2` and each VM's unique `guest_cid`.
  - **VirtIO-FS (`virtiofsd --sandbox none --cache never`)** exposes `/vat/workspace` (`CLAUDE.md`, `.oracle/schemas/*.json`) and `/vat/home` for zero-latency native `.jsonl` transcript observation and idle safe-point snapshots.
  - **Hardware Time Freeze**: QMP `stop` freezes all guest vCPUs and `kvmclock` while a Vat is `Suspended` awaiting downstream `tool_result`; QMP `cont` resumes instantaneously on `WakeSuspended`, and idle safe points align guest `CLOCK_REALTIME` to host UTC.
- **Dedicated Upstream HTTP/HTTPS Proxy Egress (`--upstream-proxy`)**:
  - Supports `http://[user:pass@]host:port` and `https://[user:pass@]host:port` (or `VAT_UPSTREAM_PROXY` env var) with `Proxy-Authorization: Basic`.
  - **Zero TLS MITM / Zero custom CA in guest**: host chains `CONNECT api.anthropic.com:443` through the dedicated upstream proxy and bridges opaque end-to-end TLS bytes verbatim.
  - **Strictly Fail-Closed**: unlisted hosts return `403 Forbidden`; upstream proxy failures return `502 Bad Gateway` with **zero direct fallback**.
- **Pure Anthropic Messages Surface & Built-in Observatory GUI**:
  - `POST /v1/messages` — stateless Anthropic Messages API with `x-vat-route` (`cold_replay` / `wake_suspended` / `resume_idle` / `fork_snapshot`), `x-vat-id`, and `x-vat-session-id`.
  - `GET /` — built-in Web Observatory displaying live Vats, MicroVM CID/status/NICs, Dual Clock telemetry, Egress & Upstream Proxy stats, and an interactive `/v1/messages` playground.
  - `GET /v1/vats` and `GET /healthz` — machine-readable runtime and egress telemetry.

## Quickstart on Linux (with KVM)

### 1. Host Prerequisites (Debian / Ubuntu)

```bash
sudo apt-get update
sudo apt-get install -y qemu-system-x86 virtiofsd busybox-static cpio
sudo usermod -aG kvm "$USER"   # re-login or run under `sg kvm`
```

### 2. Build `vat` and the Minimal Guest Initramfs

```bash
cargo build --workspace --release --locked
./scripts/build-guest-initramfs.sh \
  --vat-bin target/release/vat \
  --output /var/lib/vat/guest-initramfs.cpio.gz
```

*(Optionally attach a read-only ext4 rootfs image containing Node.js & `claude` via `--kvm-rootfs /path/to/rootfs.ext4`.)*

### 3. Run the Gateway with KVM + Dedicated Upstream HTTPS Proxy

```bash
./target/release/vat \
  --listen 127.0.0.1:8787 \
  --data-dir /var/lib/vat/runtime \
  --isolation linux-kvm \
  --kvm-initrd /var/lib/vat/guest-initramfs.cpio.gz \
  --upstream-proxy 'https://user:pass@proxy.corp.example:8443' \
  --guest-cmd claude
```

Open `http://127.0.0.1:8787/` for the live Observatory UI, or call `POST /v1/messages`:

```bash
curl -sS http://127.0.0.1:8787/v1/messages \
  -H 'content-type: application/json' \
  -H 'anthropic-version: 2023-06-01' \
  -d '{
    "model": "claude-sonnet-4-5",
    "max_tokens": 1024,
    "system": "Be concise.",
    "tools": [
      {
        "name": "get_weather",
        "description": "Fetch weather for a city",
        "input_schema": {
          "type": "object",
          "properties": { "city": { "type": "string" } },
          "required": ["city"]
        }
      }
    ],
    "messages": [
      { "role": "user", "content": "What is the weather in Tokyo?" }
    ]
  }'
```

## Verification & KVM End-to-End Test

```bash
# Standard checks (run on any Linux host without KVM)
cargo fmt --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked

# Real Linux KVM MicroVM end-to-end test (requires /dev/kvm + /dev/vhost-vsock)
cargo build --release --bin vat --example kvm_mock_guest
./scripts/build-guest-initramfs.sh \
  --vat-bin target/release/vat \
  --extra-bin target/release/examples/kvm_mock_guest \
  --output /tmp/vat-test-initramfs.cpio.gz
VAT_TEST_KVM_INITRD=/tmp/vat-test-initramfs.cpio.gz \
  cargo test -p vat --test e2e e2e_linux_kvm_microvm_full_lifecycle_and_upstream_https_proxy -- --nocapture
```

## CLI Flags

| Flag | Default | Description |
| --- | --- | --- |
| `--listen <host:port>` | `127.0.0.1:8787` | Gateway bind address |
| `--data-dir <path>` | `$TMPDIR/vat-runtime` | Per-vat workspaces, virtiofs shares, and snapshots |
| `--isolation <mode>` | `auto` | `auto` \| `linux-kvm` \| `linux-userns` \| `process` |
| `--driver <mode>` | `persistent` | `persistent` (stream-json) \| `per-turn` (`--resume`) |
| `--upstream-proxy <url>` | `$VAT_UPSTREAM_PROXY` | Dedicated upstream `http(s)://[user:pass@]host:port` proxy |
| `--upstream-proxy-insecure` | `false` | Skip TLS cert verification for the upstream HTTPS proxy hop only |
| `--egress-allow <host:port>` | Anthropic defaults | Repeatable L3/L4 `CONNECT` allowlist override |
| `--kvm-kernel <path>` | `/boot/vmlinuz-$(uname -r)` | Linux kernel image for KVM MicroVMs |
| `--kvm-initrd <path>` | none | Guest initramfs built with `scripts/build-guest-initramfs.sh` |
| `--kvm-rootfs <path>` | none | Optional read-only ext4 disk image mounted at `/mnt/rootfs` |
| `--kvm-mem-mb <mb>` | `512` | Guest RAM per MicroVM |
| `--kvm-vcpus <n>` | `1` | Guest vCPUs per MicroVM |
| `--guest-cmd <prog>` | `claude` | Unmodified guest CLI command |
| `--guest-arg <arg>` | none | Repeatable extra guest CLI argument |

## License

MIT
