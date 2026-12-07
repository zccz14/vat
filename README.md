# vat — 面向未魔改 Agent CLI 的「缸中之脑」隔离运行时

**`vat`** 将未魔改的有状态 Agent CLI（例如 Claude Code）关进硬件隔离的 **Linux KVM MicroVM** 中，由宿主机全面介导文件系统、出站网络、时间与外部工具，并将其控制反转为无状态的 **Anthropic Messages API（`POST /v1/messages`）** 服务。

架构不变量与设计原则见 [`SOUL.md`](./SOUL.md)。

## 整体架构

```
下游调用方（Anthropic Messages API）
        │  POST /v1/messages
        ▼
┌─────────────────────────────────────────────────────────────────────────┐
│ 宿主机：vat 网关 + Observatory 控制台 (GET /) + 前缀树路由                 │
│                                                                         │
│  ┌─────────────────────┐  ┌────────────────────┐  ┌──────────────────┐  │
│  │ OracleBroker        │  │ EgressProxy (L3/4) │  │ QMP 控制器        │  │
│  │ （并发工具栅栏）      │  │ 白名单 +            │  │ stop / cont      │  │
│  └─────────▲───────────┘  │ 专用上游 HTTP/HTTPS │  │ （硬件级冻结时钟） │  │
│            │ AF_VSOCK     │ Proxy 出口          │  └────────┬─────────┘  │
│            │              └─────────▲──────────┘           │            │
│            │                        │ AF_VSOCK             │ QMP        │
│            │     virtiofsd          │                      │            │
│            │   (--cache never)      │                      │            │
│  ┌─────────┴──────────────┬─────────┴──────────────────────▼─────────┐  │
│  │ Linux KVM MicroVM      │  -enable-kvm -nic none（客机仅有 `lo`）    │  │
│  │  /vat/workspace ◄──────┘  CLAUDE.md + .oracle/schemas/*.json      │  │
│  │  /vat/home/.claude/...    原生 .jsonl 会话记录零拷贝实时观测         │  │
│  │  vat vm-init (PID 1)      127.0.0.1:18080 & /run/vat/oracle.sock  │  │
│  │  未魔改 Agent CLI          调用 `vat-oracle` -> 在宿主机阻塞挂起     │  │
│  └───────────────────────────────────────────────────────────────────┘  │
└───────────────────────────────────┬─────────────────────────────────────┘
                                    │ CONNECT api.anthropic.com:443
                                    │ （可选 HTTPS Proxy + Basic 认证，
                                    │  零 TLS MITM，严格 Fail-Closed）
                                    ▼
                         专用上游 HTTPS Proxy
                                    │
                                    ▼
                           api.anthropic.com:443
```

### 核心特性

- **真 Linux KVM MicroVM 强隔离（`--isolation linux-kvm`）**：
  - 使用 `-enable-kvm -nic none` 启动 QEMU MicroVM——客机内核**没有任何外网/虚拟网卡**（仅有 `lo`），从内核与硬件层杜绝直连公网、宿主机回环或内网绕过（直接 `ENETUNREACH`）。
  - **VirtIO-vsock（`AF_VSOCK`）**：仅在宿主机 CID `2` 与每台 VM 唯一 `guest_cid` 之间建立三条鉴权通道，分别承载控制面、出站代理隧道与阻塞式 `vat-oracle` RPC。
  - **VirtIO-FS（`virtiofsd --sandbox none --cache never`）**：向客机暴露 `/vat/workspace`（`CLAUDE.md`、`.oracle/schemas/*.json`）与 `/vat/home`，宿主机零延迟观测原生 `.jsonl` 对话轨迹，并在 `Idle` 安全点生成分支快照。
  - **硬件级时间冻结**：当 Vat 处于 `Suspended`（等待下游返回 `tool_result`）时，通过 QMP `stop` 直接冻结全部 vCPU 与 `kvmclock`；收到 `WakeSuspended` 后由 QMP `cont` 瞬时解冻，并在 `Idle` 安全点将客机 `CLOCK_REALTIME` 对齐至宿主机 UTC。
- **专用上游 HTTP/HTTPS Proxy 出口（`--upstream-proxy`）**：
  - 支持 `http://[user:pass@]host:port` 与 `https://[user:pass@]host:port`（也可通过环境变量 `VAT_UPSTREAM_PROXY` 配置），支持 `Proxy-Authorization: Basic` 鉴权。
  - **零 TLS MITM / 客机零自定义 CA**：宿主机仅建立到上游代理的传输层连接，随后透传 `CONNECT api.anthropic.com:443` 的端到端密文字节流。
  - **严格 Fail-Closed**：未在白名单中的目标一律返回 `403 Forbidden`；上游代理不可用时直接返回 `502 Bad Gateway`，**绝不回退直连**。
- **纯 Anthropic Messages 接口与内置 Observatory 控制台**：
  - `POST /v1/messages`：无状态 Anthropic Messages API，响应头附带 `x-vat-route`（`cold_replay` / `wake_suspended` / `resume_idle` / `fork_snapshot`）、`x-vat-id` 与 `x-vat-session-id`。
  - `GET /`：内置 Web Observatory，实时查看 Vat 生命周期、MicroVM CID/状态/网卡、双时钟状态、出站与上游代理统计，并提供交互式 `/v1/messages` 调试面板。
  - `GET /v1/vats` 与 `GET /healthz`：机器可读的运行时与出站代理遥测接口。

## Linux（KVM）快速开始

### 1. 安装宿主机依赖（Debian / Ubuntu）

```bash
sudo apt-get update
sudo apt-get install -y qemu-system-x86 virtiofsd busybox-static cpio
sudo usermod -aG kvm "$USER"   # 重新登录生效，或使用 `sg kvm` 运行
```

### 2. 编译 `vat` 并构建最小客机 Initramfs

```bash
cargo build --workspace --release --locked
./scripts/build-guest-initramfs.sh \
  --vat-bin target/release/vat \
  --output /var/lib/vat/guest-initramfs.cpio.gz
```

*(如需在 KVM 内运行真实的 `claude` CLI，可通过 `--kvm-rootfs /path/to/rootfs.ext4` 挂载包含 Node.js、`claude` 二进制与系统 CA 证书的只读 ext4 镜像。)*

### 3. 配置 Claude 账户凭据

每个 Vat 都会分配完全隔离的独立家目录（`HOME=/vat/home`、`CLAUDE_CONFIG_DIR=/vat/home/.claude`），并清空默认环境变量，仅放行 `--passthrough-env` 显式指定的变量：

- **方式一：Claude Pro / Max 订阅账户（长期 OAuth Token）**
  1. 在任意已安装 `claude` CLI 的机器上执行一次浏览器授权，签发长期 Token：
     ```bash
     claude setup-token
     # 输出形如 sk-ant-oat01-... 的长期 OAuth Token
     ```
  2. 在启动 `vat` 前导出环境变量，并配合 `--passthrough-env CLAUDE_CODE_OAUTH_TOKEN` 透传进客机：
     ```bash
     export CLAUDE_CODE_OAUTH_TOKEN="sk-ant-oat01-..."
     ```
- **方式二：Anthropic Console API Key**
  ```bash
  export ANTHROPIC_API_KEY="sk-ant-api03-..."
  # 启动时传入 --passthrough-env ANTHROPIC_API_KEY
  ```

### 4. 启动网关（KVM + 专用上游 HTTPS Proxy）

```bash
export CLAUDE_CODE_OAUTH_TOKEN="sk-ant-oat01-..."

./target/release/vat \
  --listen 127.0.0.1:8787 \
  --data-dir /var/lib/vat/runtime \
  --isolation linux-kvm \
  --kvm-initrd /var/lib/vat/guest-initramfs.cpio.gz \
  --upstream-proxy 'https://user:pass@proxy.corp.example:8443' \
  --passthrough-env CLAUDE_CODE_OAUTH_TOKEN \
  --guest-cmd claude
```

浏览器打开 `http://127.0.0.1:8787/` 即可访问 Observatory 控制台，也可直接调用 `POST /v1/messages`：

```bash
curl -sS http://127.0.0.1:8787/v1/messages \
  -H 'content-type: application/json' \
  -H 'anthropic-version: 2023-06-01' \
  -d '{
    "model": "claude-sonnet-4-5",
    "max_tokens": 1024,
    "system": "请简明回答。",
    "tools": [
      {
        "name": "get_weather",
        "description": "查询指定城市天气",
        "input_schema": {
          "type": "object",
          "properties": { "city": { "type": "string" } },
          "required": ["city"]
        }
      }
    ],
    "messages": [
      { "role": "user", "content": "东京今天天气怎么样？" }
    ]
  }'
```

## 验证与真机 KVM 端到端测试

```bash
# 常规静态检查与单元测试（无需 KVM 的任意 Linux 宿主机均可运行）
cargo fmt --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked

# 真机 Linux KVM MicroVM 全链路端到端测试（需具备 /dev/kvm 与 /dev/vhost-vsock）
cargo build --release --bin vat --example kvm_mock_guest
./scripts/build-guest-initramfs.sh \
  --vat-bin target/release/vat \
  --extra-bin target/release/examples/kvm_mock_guest \
  --output /tmp/vat-test-initramfs.cpio.gz
VAT_TEST_KVM_INITRD=/tmp/vat-test-initramfs.cpio.gz \
  cargo test -p vat --test e2e e2e_linux_kvm_microvm_full_lifecycle_and_upstream_https_proxy -- --nocapture
```

## 命令行参数

| 参数 | 默认值 | 说明 |
| --- | --- | --- |
| `--listen <host:port>` | `127.0.0.1:8787` | 网关监听地址 |
| `--data-dir <path>` | `$TMPDIR/vat-runtime` | 各 Vat 的工作区、virtiofs 共享目录与快照存储根路径 |
| `--isolation <mode>` | `auto` | 隔离模式：`auto` \| `linux-kvm` \| `linux-userns` \| `process` |
| `--driver <mode>` | `persistent` | 驱动模式：`persistent`（常驻 `stream-json`）\| `per-turn`（按轮 `--resume`） |
| `--upstream-proxy <url>` | `$VAT_UPSTREAM_PROXY` | 专用上游代理 `http(s)://[user:pass@]host:port` |
| `--upstream-proxy-insecure` | `false` | 仅跳过上游 HTTPS 代理跳的 TLS 证书校验（不影响 Anthropic 端到端校验） |
| `--egress-allow <host:port>` | Anthropic 默认域名 | 可重复传入，覆盖 L3/L4 `CONNECT` 域名白名单 |
| `--passthrough-env <name>` | 无 | 可重复传入，显式透传给客机的环境变量名（如 `CLAUDE_CODE_OAUTH_TOKEN`、`ANTHROPIC_API_KEY`） |
| `--kvm-kernel <path>` | `/boot/vmlinuz-$(uname -r)` | KVM MicroVM 启动使用的 Linux 内核镜像 |
| `--kvm-initrd <path>` | 无 | 由 `scripts/build-guest-initramfs.sh` 构建的客机 initramfs |
| `--kvm-rootfs <path>` | 无 | 可选只读 ext4 根文件系统镜像（挂载至 `/mnt/rootfs`） |
| `--kvm-mem-mb <mb>` | `512` | 单台 MicroVM 分配内存（MB） |
| `--kvm-vcpus <n>` | `1` | 单台 MicroVM 分配 vCPU 核数 |
| `--guest-cmd <prog>` | `claude` | 客机内运行的未魔改 Agent CLI 命令 |
| `--guest-arg <arg>` | 无 | 可重复传入，追加给客机 CLI 的额外启动参数 |

## 开源协议

MIT
