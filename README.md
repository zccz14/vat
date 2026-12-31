# vat — 面向未魔改 Agent CLI 的「缸中之脑」隔离运行时

<p align="center">
  <img src="./docs/vat-hero.webp" alt="vat — Claude Code, Codex, and Antigravity isolated in individual glass vats atop a unified vat runtime" width="100%" />
</p>

**`vat`** 将未魔改的有状态 Agent CLI（现已原生支持 **Claude Code**、**OpenAI Codex CLI** 与 **Google Antigravity CLI (`agy`)**）关进硬件隔离的 **Linux KVM MicroVM** 中，由宿主机全面介导文件系统、出站网络、时间、账户凭据与外部工具，并将其控制反转为**各自厂商原生无状态 API** 服务（Claude Code → **Anthropic Messages `POST /v1/messages`**、OpenAI Codex → **OpenAI Responses `POST /v1/responses`**、Google Antigravity → **Google Gemini `POST /v1beta/models/{model}:generateContent` / `:streamGenerateContent?alt=sse`**）。`vat` 严格不做跨协议转换，任何跨客机协议混用或不支持的特性均直接拒绝，协议转换交由上层网关（如 `Norm`）承担。

架构不变量与设计原则见 [`SOUL.md`](./SOUL.md)。

## 核心诉求：为什么是「缸中之脑」，而不是协议代理？

市面上将订阅制 AI CLI（Claude Code、Codex CLI、Antigravity 等）转为标准 API 的方案——如 **CLIProxyAPI**、**Sub2API** 等——大多走的是**协议层模拟（Protocol Emulation）**路线：本地并不运行官方 CLI，而是由代理进程直接接管 OAuth 凭据，逆向复刻各厂商的私有请求头、信封格式、签名、身份句与 WebSocket/HTTP 传输协议后直接转发上游。

**`vat` 的核心诉求与它们完全正交**：`vat` 走的是 **OS/硬件边界的系统层控制反转（Execution Inversion in a Sandbox）** 路线——始终在隔离环境中运行**未魔改的真实官方 Agent CLI 二进制**，宁可承担 MicroVM 的运行时开销，也不在协议保真度与安全边界上妥协：

1. **零协议模拟、零 TLS MITM、告别永无止境的逆向追赶**  
   协议模拟代理必须持续跟进上游每一处未公开细节（TLS/HTTP 指纹、私有 Header、身份伪装、CCA 信封、推理签名校验与重放、压缩与心跳）；上游一旦收紧客户端完整性校验或调整内部格式，代理侧极易失真、中断甚至触发风控。  
   `vat` 从不注入自定义根 CA、不解密 HTTPS、不篡改官方 `BASE_URL`，也不魔改客机二进制——网络上发出的每一个字节、每一次 TLS 握手与伴随交互都 100% 出自官方原版客户端本身；配合客机标准去指纹环境（`/home/user`、零 `VAT_*` 环境变量），上游升级时只需更新只读 ext4 rootfs 中的官方 CLI 即可天然对齐。
2. **对有状态 Agent 做无损控制反转，不向上游暴露陌生工具面**  
   协议代理通常直接把下游自定义 `tools` schema 翻译并塞入上游请求体。`vat` 则通过虚拟工作区将下游系统提示与工具目录物化为本地文件（`CLAUDE.md` / `AGENTS.md`、`.oracle/schemas/`），让官方 CLI 经阻塞式本地 `vat-oracle` RPC 触发并发工具栅栏；同时用 **QMP 硬件级冻结 vCPU 与 `kvmclock`** 解耦宿主机与客机时间域（避免等待外部工具引发超时风暴），再借**前缀树路由与空闲安全点快照**实现断点唤醒、增量续跑、分支 Fork 与冷重放。
3. **硬件级封闭边界与可观测的零越权运行**  
   `vat` 将每个客机关进 `-enable-kvm -nic none` 的 Linux KVM MicroVM（客机仅有 `lo`，物理杜绝直连公网、宿主机回环或内网逃逸）：所有出站必须经过按 Profile 隔离的 Fail-Closed L3/L4 `AF_VSOCK` 白名单代理（支持链式专用上游 HTTPS Proxy，绝不回退直连），宿主机集中托管凭据并剥离客机副本 `refresh_token`，全程通过本地 `.jsonl` 零拷贝观测与独立 OTLP 通道核算 Token 与成本，并在 Observatory 控制台实时呈现放行/拦截、工具阻塞与时间暂停。

### 核心 Trade-off：智能同构，而非「干净的裸 API 代理」

`vat` 做了一个有意识的架构取舍：**追求模型在智能水平上的同构（coding、推理与把事情做对的能力），主动放弃充当「干净的裸模型 API 代理」**：

- **不为了“干净”而破坏原版 CLI 行为**：裸模型 API 假定拥有空白 `system prompt` 以及对所有底层采样/传输参数的完全控制。真要在官方 Agent CLI 上强行伪装成“干净裸 API”，就势必去篡改或剥离原版 `system prompt` 与内置行为——这不仅违背未魔改原则，而且保留原版 CLI 的原生行为本身并不会削弱模型的核心智能。
- **借生态原生协议的壳，只承诺智能同构的核心子集，并保留拒绝权**：另起一套私有 `vat` 协议虽然语义最纯粹，但会丧失整个生态（各家 SDK、Agent Harness、上层网关）的开箱接入能力。因此 `vat` 将三家客机分别 1:1 挂在各自原生协议端点上（Claude → `/v1/messages`、Codex → `/v1/responses`、Antigravity → `/v1beta/models/{model}:generateContent`），仅忠实兑现对话、工作区指导、函数工具调用、流式与 Token 统计等核心智能原语；对跨协议混用及客机无法原生兑现的裸 API 特性直接返回 `400` 拒绝，绝不做隐式兼容或跨协议转译（跨协议统一出口交由上层网关如 `Norm` 承担）。

### 与同类方案的本质区别（协议模拟代理 vs 隔离桌面工作台 vs `vat`）

除 **CLIProxyAPI / Sub2API** 这类不运行官方 CLI 的**协议模拟代理**外，社区还存在以 **[Claude-Cage](https://github.com/Lee-xeo/Claude-Cage)** 为代表的**面向人类用户的隔离桌面工作台**。后者与 `vat` 在「运行未魔改官方客户端 + Fail-Closed 隔离网络」上起点同源，但产品形态与控制流方向截然不同：`Claude-Cage` 是把人请进安全笼子里直接操作官方桌面/CLI（正向控制，借 MCP 向宿主机伸手）；`vat` 则是把有状态官方 Agent 彻底**控制反转**为面向程序与上层 Agent Harness 的无状态原生 API 算力原语。

| 维度 | `vat`（缸中之脑运行时） | 隔离桌面工作台（Claude-Cage 等） | 协议模拟代理（CLIProxyAPI / Sub2API 等） |
| :--- | :--- | :--- | :--- |
| **目标用户与形态** | 面向**程序 / Agent Harness** 的无头服务端运行时，暴露 1:1 厂商原生无状态 API（`/v1/messages`、`/v1/responses`、Gemini） | 面向**人类用户**的跨平台隔离桌面工作台（GUI、终端、浏览器、Claude Desktop、手机端与远程 VPS），不输出无状态 LLM API | 面向程序/团队的轻量级 API 网关（多协议互转、多账号池化与拼车计费） |
| **底层路线与控制流** | 运行**未魔改的真实官方 CLI**，靠 OS/硬件边界与前缀树快照实现**控制反转（IoC）**——外部调用方掌握主循环 | 运行**未魔改的真实官方 CLI / Desktop / 浏览器**，**正向控制**——官方 Agent 掌握主循环，人直接交互 | **不运行官方 CLI**，由代理进程直接逆向复刻并转发上游私有协议 |
| **上游流量保真** | **100% 官方原生二进制直发**，零 TLS MITM，零协议伪装；升级只读 rootfs 中二进制即可对齐上游变更 | **100% 官方原生客户端直发**，配套完整浏览器/桌面与客机硬件身份随机化；需维护完整桌面系统镜像 | 依赖代码拼装 Header、信封、签名与客户端身份模拟，需持续逆向追踪上游私有字段与风控变更 |
| **外部工具接管** | 工作区物化（`CLAUDE.md`/`AGENTS.md` + `.oracle/schemas/`）+ `vat-oracle` 阻塞栅栏 + **QMP 硬件冻结时钟**，不向上游暴露外源 MCP 前缀 | 开放 **MCP 插件市场**（经 `computer` MCP 受控调用宿主机键鼠、Office、命令等能力），配合宿主机弹窗审批 | 协议层直接翻译并透传 `tools` 定义至上游 |
| **虚拟化与网络边界** | 极简无网卡 **Linux KVM MicroVM（`-nic none`，仅有 `lo`）** + 4 条 `AF_VSOCK` 硬件通道 + 按 Profile 隔离的 Fail-Closed L3/L4 白名单代理 + 剥离 `refresh_token` | 完整 Debian 13 桌面型 VM（Lima / VZ / QEMU / WSL2）或容器 + `gvisor-tap-vsock` + 内置 **Mihomo 代理核心** + 出口检查与时区/语言同步 | 进程级反向代理，凭据与宿主机网络环境同域 |
| **生态覆盖与取舍** | 原生支持 **Claude Code / Codex CLI / Antigravity (`agy`)** 三客机；**保真、强隔离与可编程控制反转优先**，单会话内存与 Linux KVM 运维门槛较高 | 深度特化 **Anthropic（Claude Code + Desktop + 浏览器）**；**人类开箱即用的个人防风控工作体验优先**，属重量级持久化个人环境 | 覆盖多厂商与 API Key 混排；**轻量、高并发吞吐与多账号池化优先**，承担逆向维护与协议失真风险 |

## 整体架构

```
下游调用方 / 上层协议网关（如 Norm）
        │  Claude      -> POST /v1/messages (x-api-key)
        │  Codex       -> POST /v1/responses (Authorization: Bearer)
        │  Antigravity -> POST /v1beta/models/{model}:(stream)generateContent (x-goog-api-key)
        ▼
┌─────────────────────────────────────────────────────────────────────────┐
│ 宿主机：vat 网关 + Observatory 控制台 (GET /) + 前缀树路由 + 凭据托管      │
│                                                                         │
│  ┌─────────────────────┐  ┌────────────────────┐  ┌──────────────────┐  │
│  │ OracleBroker        │  │ EgressProxy (L3/4) │  │ QMP + 生命周期回收│  │
│  │ （并发工具栅栏）      │  │ 白名单 +            │  │ stop / cont 冻结 │  │
│  └─────────▲───────────┘  │ 专用上游 HTTP/HTTPS │  │ Idle TTL / LRU   │  │
│            │ AF_VSOCK     │ Proxy 出口          │  └────────┬─────────┘  │
│            │              └─────────▲──────────┘           │            │
│            │                        │ AF_VSOCK             │ QMP        │
│            │     virtiofsd          │                      │            │
│            │   (--cache never)      │                      │            │
│  ┌─────────┴──────────────┬─────────┴──────────────────────▼─────────┐  │
│  │ Linux KVM MicroVM      │  -enable-kvm -nic none（客机仅有 `lo`）    │  │
│  │  /mnt/rootfs (只读)    │  ext4: claude / codex CLI + OS 根 CA     │  │
│  │  /vat/workspace ◄──────┘  CLAUDE.md / AGENTS.md + .oracle/schemas │  │
│  │  /vat/home/...            防弹窗配置 & .jsonl / rollout 零拷贝观测  │  │
│  │  vat vm-init (PID 1)      127.0.0.1:18080 & /run/vat/oracle.sock  │  │
│  │  未魔改 claude / codex    调用 `vat-oracle` -> 在宿主机阻塞挂起     │  │
│  └───────────────────────────────────────────────────────────────────┘  │
└───────────────────────────────────┬─────────────────────────────────────┘
                                    │ CONNECT api.anthropic.com:443 /
                                    │         api.openai.com:443 / chatgpt.com:443
                                    │ （可选 HTTPS Proxy + Basic 认证，
                                    │  零 TLS MITM，严格 Fail-Closed）
                                    ▼
                         专用上游 HTTPS Proxy
                                    │
                                    ▼
                     上游 LLM 端点（零自定义根 CA）
```

### 核心特性

- **三客机原生支持（Claude Code / OpenAI Codex CLI / Google Antigravity CLI，`--guest-kind auto|claude|codex|antigravity`）**：
  - **Claude Code（`claude`）**：工作区自动物化 `CLAUDE.md` 与 `.oracle/schemas/*.json`，自动生成 UUID v4 `--session-id`，注入 `--print --dangerously-skip-permissions --output-format stream-json --verbose`（常驻模式自动加 `--input-format stream-json`）与 `--model`，实时 tail `.claude/projects/.../*.jsonl` 提取回复、工具栅栏与精确 `TokenUsage`。
  - **OpenAI Codex CLI（`codex`）**：工作区自动物化 `AGENTS.md` 与 `.oracle/schemas/*.json`，默认切换为 `per-turn` 模式，自动以 `codex exec --dangerously-bypass-approvals-and-sandbox --skip-git-repo-check --json -m <model>` 与 `codex exec ... resume <thread_id>` 驱动；零拷贝扫描 `$CODEX_HOME/sessions/**/rollout-*.jsonl`，动态绑定真实 `thread_id` 并按 `event_msg:token_count` 增量去重统计 `input_tokens`、`cache_read_input_tokens`（映射 `cached_input_tokens`）、`output_tokens` 与 `reasoning_output_tokens`——**全程无需解码 HTTPS**。
  - **Google Antigravity CLI（`antigravity` / `agy`）**：工作区自动物化 `AGENTS.md` 与 `.oracle/schemas/*.json`，默认采用单进程常驻 `persistent` 模式（`--dangerously-skip-permissions --no-server --disable-slash-commands --input-format stream-json --output-format stream-json --model <model>`，并支持 `--driver per-turn` 与 `--conversation <id>` 恢复）；自动注入 `SSH_*` 环境变量强制走文件凭据存储、预置 `~/.gemini/antigravity-cli/settings.json` 与 `cache/onboarding.json`，将 `stream-json` 输出落盘至隔离目录供 `TranscriptCursor` 增量解析（动态绑定 `conversation_id`、增量去重 `usage` 含 `thinking_tokens` / `cache_read_tokens`，并透传 `status: "ERROR"`）。
  - **按客机自动收紧默认出站白名单**：Claude 模式仅放行 Anthropic 域名；Codex 模式仅放行 OpenAI/ChatGPT 域名；Antigravity 模式仅放行 Google Antigravity/Gemini API 与 OAuth 域名（排除遥测域名 `play.googleapis.com`）。
- **真 Linux KVM MicroVM 强隔离（`--isolation linux-kvm`）**：
  - 使用 `-enable-kvm -nic none` 启动 QEMU MicroVM——客机内核**没有任何外网/虚拟网卡**（仅有 `lo`），从内核与硬件层杜绝直连公网、宿主机回环或内网绕过（直接 `ENETUNREACH`）。
  - **VirtIO-vsock（`AF_VSOCK`）**：仅在宿主机 CID `2` 与每台 VM 唯一 `guest_cid` 之间建立三条鉴权通道，分别承载控制面、出站代理隧道与阻塞式 `vat-oracle` RPC。
  - **只读 Rootfs（`--kvm-rootfs`）**：由 `scripts/build-claude-rootfs.sh` 或 `scripts/build-codex-rootfs.sh` 免 root 构建只读 ext4 镜像挂载至 `/mnt/rootfs`，`vm-init` 自动衔接 `PATH`、`LD_LIBRARY_PATH` 与系统根 CA 证书（`/etc/ssl/certs/ca-certificates.crt`）。
  - **硬件级时间冻结与自动回收**：`Suspended` 时通过 QMP `stop` 冻结全部 vCPU 与 `kvmclock`；支持空闲 TTL（`--idle-ttl-secs`）与最大并发 VM 上限（`--max-vats` LRU 回收），回收后仍保留空闲安全点快照，后续请求无感命中 `fork_snapshot`。
  - **KVM 硬件与系统身份去特征化（按档案持久化与一键轮换）**：每个客机档案在宿主机 SQLite（`guest_profiles.guest_identity_json`）中自动生成并持久化一套真实主流 PC 风格的硬件与系统身份——包括非默认 `hostname`（取代 `devbox`）、QEMU `-uuid`、SMBIOS Type 1/2/3（真实 OEM 厂商/主板/序列号）以及 32 位十六进制 `/etc/machine-id`；启动 KVM 时通过 `-uuid`、`-smbios` 与内核启动参数安全下发至 PID 1 与 `vm-init`，并支持通过 `POST /v1/profiles/{id}/identity/rotate` 或控制面板一键轮换。
- **统一宿主机 Server 与 SQLite 唯一配置入口（零宿主机环境变量凭据模式）**：
  - `vat` 默认直接作为宿主机 Server 启动，**不再从宿主机环境变量读取网关密钥、上游代理或客机账户凭据**；所有系统级配置（`app_meta` 中的 `gateway.api_key`、`gateway.admin_key`、`egress.upstream_proxy`、`egress.upstream_proxy_insecure`、`kvm.rootfs_dir`）与按档案托管的客机凭据（`guest_auth`）均统一落盘于宿主机 SQLite WAL 数据库（`0600` 权限，GET 永不回显明文），可通过内置控制面板或 REST API 在线管理：
    - Claude：`oauth_token`（`claude setup-token`）、`api_key` 或 `credentials_json`（`~/.claude/.credentials.json`，自动预置 `.claude.json` & `.claude/settings.json`，剥离客机副本 `refreshToken`）。
    - Codex：`api_key`、`codex_auth_json`（`~/.codex/auth.json`）或控制面板内嵌 PKCE OAuth / 设备码登录（自动预置 `$CODEX_HOME/config.toml` 并固定 `cli_auth_credentials_store = "file"`、`approval_policy = "never"`、`sandbox_mode = "danger-full-access"`，剥离客机副本 `tokens.refresh_token` 防并发刷新竞争）。
    - Antigravity：`api_key`（自动在 `settings.json` 写入 `"modelProvider": "gemini"`）、`oauth_token` 或 `credentials_json`（`~/.gemini/antigravity-cli/antigravity-oauth-token`，支持 `antigravity-oauth-token-unified` 打包 JSON，自动注入 `SSH_*` 避免无 D-Bus 环境的 Keyring 失败）。
- **专用上游 HTTP/HTTPS Proxy 出口、Fail-Closed 出口预检门禁与时区/Locale 自动对齐**：
  - 支持在 SQLite `app_meta`（`egress.upstream_proxy`）、按档案 `upstream_proxy_url` 或 `--upstream-proxy` 配置 `http://[user:pass@]host:port` 与 `https://[user:pass@]host:port`，纯 Rust `rustls` 建立到上游代理的加密隧道，**零 TLS MITM**，**严格 Fail-Closed 绝不回退直连**。
  - **出口预检门禁（`egress_preflight_required`）与时区/Locale 对齐（`auto_align_timezone`）**：通过 `POST /v1/profiles/{id}/egress/preflight` 或控制面板严格经上游代理隧道采样实际出口 IP、国家与 IANA 时区（更换上游代理自动使旧预检失效）；开启门禁后，预检未通过前客机出站代理返回 `403` 并在访问监控记录 `preflight_gate_closed`；预检通过后自动放行，并按出口地域（或手动覆盖的 `guest_timezone`/`guest_locale`）向客机注入 `TZ`、`LANG` 与 `LC_ALL`。
- **原生 OpenTelemetry（OTLP/HTTP JSON）Token 与成本账本（零 MITM）**：
  - 宿主机默认内置轻量 OTLP/HTTP JSON 接收端（在 KVM 模式下经第 4 条按 `peer_cid` 硬件归属的 `AF_VSOCK` 通道映射至客机 `127.0.0.1:18082`，无需向客机注入任何自定义根 CA，不修改官方 `BASE_URL`）。
  - Claude 模式自动注入 `CLAUDE_CODE_ENABLE_TELEMETRY=1`、`OTEL_EXPORTER_OTLP_PROTOCOL=http/json`；Codex 模式自动在 `$CODEX_HOME/config.toml` 写入 `[otel]` `otlp-http`（`protocol = "json"`、`log_user_prompt = false`）。
  - 与本地 `.jsonl` / `rollout-*.jsonl` 账本互补，实时回收后台小模型调用、subagent、重试/错误与分模型消耗，通过 `GET /v1/telemetry` 与 Observatory 控制台实时展示（可传 `--no-otel` 关闭）。
- **三客机 1:1 原生 API 前端（零协议转换，跨协议直接拒绝）与网关鉴权**：
  - **Claude Code → `POST /v1/messages`**（Anthropic Messages）：支持非流式 JSON 与 `stream: true` 标准 Anthropic SSE，仅允许路由至 `claude` 客机档案。
  - **OpenAI Codex → `POST /v1/responses`**（OpenAI Responses）：支持非流式 JSON 与 `stream: true` 标准 Responses SSE（`output` / `output_text` / `function_call`），仅允许路由至 `codex` 客机档案。
  - **Google Antigravity → `POST /v1beta/models/{model}:generateContent` / `:streamGenerateContent?alt=sse` 与 `GET /v1beta/models`**（Google Gemini）：支持 `systemInstruction`、`contents`、`functionDeclarations` / `functionCall` / `functionResponse` 与 `usageMetadata`，仅允许路由至 `antigravity` 客机档案（不支持的多模态或内置工具直接返回 `400 INVALID_ARGUMENT`）。
  - 三个端点均返回 `x-vat-route` / `x-vat-id` / `x-vat-session-id` / `x-vat-profile-id` / `x-vat-guest-kind` 响应头，且任何跨协议调用均返回 `400` 明确拒绝（`vat` 不承担协议转换职责）。
  - SQLite `app_meta`（`gateway.api_key` / `gateway.admin_key`）或 `--api-key` / `--admin-key`：对推理端点强制常量时间 `x-api-key` / `Authorization: Bearer` / `x-goog-api-key` 校验，与控制面管理密钥分离。

## 客机驱动模式：为什么同时存在 `persistent` 与 `per-turn`？

`vat` 内部通过两种进程驱动模式（`driver_mode`）操纵隔离容器内的官方 Agent CLI。该参数属于**运行时内部实现细节**：控制面板刻意不向普通用户暴露此概念，而是按 Agent 类型自动选择最优默认模式。

### 1. 两种模式分别是什么

| 驱动模式 | 进程生命周期 | 通信方式 | 默认适用的客机 |
| :--- | :--- | :--- | :--- |
| **`persistent`（常驻进程）** | 每个会话在 MicroVM 内只拉起**一次** CLI 进程，跨多轮对话持续驻留 | 通过 `stdin` / `stdout` 双向 `stream-json` 长连接持续投递新消息、接收增量事件 | Claude Code（`claude`）、Google Antigravity（`agy`） |
| **`per-turn`（按轮拉起）** | 每收到一轮新的推理请求，启动一次短命 CLI 子进程，本轮结束即退出 | 首轮执行单次命令（如 `codex exec --json`），后续轮次自动附加会话恢复参数（如 `codex exec resume <thread_id>`）续接历史状态 | OpenAI Codex CLI（`codex`） |

### 2. 为什么必须同时存在这两种模式

根本原因在于 `vat` 的核心设计原则——**绝不魔改官方 CLI，也绝不对上游 HTTPS 流量做 MITM**。宿主机只能顺应各家官方 CLI 自身原生提供的非交互接口：

- **支持双向流式协议的 CLI 走 `persistent`**：Claude Code 与 Antigravity CLI 原生提供 `--input-format stream-json --output-format stream-json`，进程常驻可省去每轮重复启动 Node/运行时、重新解析配置与重新加载会话历史的冷启动延迟。
- **仅提供单轮批处理命令的 CLI 走 `per-turn`**：OpenAI Codex CLI 的官方非交互模式是面向单轮执行的 `codex exec` / `codex exec resume`，并不暴露稳定的双向常驻 JSON 输入流。强行用伪终端（PTY）去模拟人工敲键盘不仅脆弱、容易在提示符与换行边界失同步，还会破坏确定性状态机；采用原生 `per-turn` 按轮恢复，反而最干净、最稳定。
- **对外语义完全统一**：无论底层采用 `persistent` 还是 `per-turn`，`vat` 在宿主机层都将两者抽象为完全一致的会话语义——工具调用阻塞（`vat-oracle`）、时间暂停、空闲快照分叉（`fork`）以及冷回放（`cold replay`）对下游调用方完全透明。仅在高级 CLI 调试场景下保留 `--driver persistent|per-turn` 覆盖参数。

## 架构权衡：为什么刻意只将 Linux KVM 作为一等虚拟化方案？

`vat` **刻意不为 macOS 或 Windows 维护一等虚拟化后端**，而是将 **Linux KVM（`--isolation linux-kvm`）** 定为唯一的生产级强隔离运行时（`linux-userns` 与 `process` 仅作无 KVM 环境下的降级、本地开发与测试用途）。这是一项基于底层边界能力与产品形态的主动工程取舍：

### 1. 底层边界能力对比

「缸中之脑」要求在不修改官方 CLI 的前提下，同时把**网络、硬件指纹、时钟、文件系统**四道边界锁死在 Hypervisor 层，横向对比如下：

| 底层边界能力 | **Linux KVM + QEMU（一等支持）** | macOS (`Virtualization.framework` / HVF) | Windows (Hyper-V / WHPX) | Linux 容器 (`userns` / Docker) |
| :--- | :--- | :--- | :--- | :--- |
| **真零网卡 (`-nic none`) + `AF_VSOCK` 多通道** | 原生完整（内核 `vhost-vsock`，按 `peer_cid` 硬件鉴权） | 高层框架封装受限，难以做无盘微虚拟机精细通道编排 | 体系偏重，缺乏轻量无盘 MicroVM 编排生态 | 仅软件 `netns` 隔离，共享宿主机协议栈实现 |
| **硬件级 SMBIOS / UUID 去特征化** | 原生支持（`-uuid` + `-smbios type=1/2/3` + PID 1 `/etc/machine-id`） | **不支持**（封闭框架不暴露自定义 DMI/SMBIOS） | 定制链路重且不统一 | **不支持**（共享宿主机内核与 DMI/硬件信息） |
| **硬件级时间冻结 (`kvmclock` + QMP `stop`/`cont`)** | 原生精准冻结，挂起期间客机单调时钟不漂移 | 无 QMP 级轻量秒级冻结与时钟同步控制 | 不适配微虚拟机高频挂起/唤醒 | 仅 `SIGSTOP` 冻结进程，单调时钟仍持续前进 |
| **细粒度共享工作区与透明 VFS** | 原生 `virtiofsd --cache never` + 客机 `/dev/fuse` 透明 VFS | VirtioFS 可用但受框架权限与挂载策略约束 | 缺乏轻量原生 `virtiofsd` 生态 | 共享宿主机内核与 VFS 边界 |
| **宿主机通用性与长期成本** | **最低**（任意 x86/ARM Linux 物理机、低功耗 N100 小主机或 Nested KVM 云主机） | 绑定苹果硬件，难以云端低成本横向部署 | 内存占用与系统授权成本高 | 最低，但无硬件级隔离边界 |

### 2. 产品形态决定 Linux 部署门槛完全可接受

- **服务端 API 定位，而非桌面客户端**：`vat` 对外交付的是**标准无状态 HTTP API**（`/v1/messages`、`/v1/responses`、`/v1beta/models/*`）与 Web 控制面板，下游 IDE、Agent 框架或业务服务通过网络远程调用即可，不需要、也不鼓励装在开发者的日常 macOS/Windows 笔记本上。
- **对宿主机算力与机房位置无强绑定**：真正决定出口 IP、国家、时区与 Locale 的是每个 Profile 配置的上游网络代理；`vat` 本身是轻量 Rust 服务，跑在任意低成本 Linux 物理小主机（如 x86 N100）或支持 Nested KVM 的 Linux 云主机上即可获得完整的硬件级隔离与低运维成本。

因此，集中精力把 **Linux KVM** 一条路线打穿（而非在多套能力残缺的桌面虚拟化框架上做最低公分母妥协），是 `vat` 最清晰且长期可维护的架构选择。

## Linux（KVM）快速开始

### 1. 安装宿主机依赖（Debian / Ubuntu）

```bash
sudo apt-get update
sudo apt-get install -y qemu-system-x86 virtiofsd busybox-static cpio e2fsprogs ca-certificates
sudo usermod -aG kvm "$USER"   # 重新登录生效，或使用 `sg kvm` 运行
```

### 2. 编译 `vat`、构建客机 Initramfs 与只读 Rootfs

```bash
cargo build --workspace --release --locked

# 1) 构建最小客机 initramfs（含 vat、vat-oracle、busybox、vsock 模块与系统根 CA）
./scripts/build-guest-initramfs.sh \
  --vat-bin target/release/vat \
  --output /var/lib/vat/guest-initramfs.cpio.gz

# 2A) 构建只读 Claude ext4 rootfs（免 root；支持原生 claude 二进制或 Node 版 claude）
./scripts/build-claude-rootfs.sh \
  --claude-bin "$(command -v claude)" \
  --output /var/lib/vat/claude-rootfs.ext4

# 2B) 或构建只读 Codex ext4 rootfs（免 root；推荐直接使用 openai/codex 官方静态 musl 二进制）
./scripts/build-codex-rootfs.sh \
  --codex-bin "$(command -v codex)" \
  --output /var/lib/vat/codex-rootfs.ext4

# 2C) 或构建只读 Antigravity ext4 rootfs（免 root；自动打包 agy 及其 glibc 依赖与系统根 CA）
./scripts/build-antigravity-rootfs.sh \
  --agy-bin "$(command -v agy)" \
  --output /var/lib/vat/antigravity-rootfs.ext4
```

### 3. 直接启动宿主机网关（统一 SQLite 配置入口）

直接启动单个 `vat` 宿主机服务，不再需要预先导出环境变量配置密钥、代理或客机凭据：

```bash
./target/release/vat \
  --listen 127.0.0.1:8787 \
  --data-dir /var/lib/vat/runtime \
  --isolation linux-kvm \
  --kvm-initrd /var/lib/vat/guest-initramfs.cpio.gz \
  --kvm-rootfs /var/lib/vat/claude-rootfs.ext4 \
  --idle-ttl-secs 600 \
  --max-vats 16
```

### 4. 在内置控制面板完成客机档案、凭据、硬件身份与出口预检配置

打开 `http://127.0.0.1:8787/`（所有配置实时持久化至宿主机 SQLite `<data-dir>/default.sqlite3`，权限 `0600`）：

1. **创建/管理多客机档案（客机档案页）**：在同一个 `vat` 实例内同时添加 Claude Code、OpenAI Codex CLI、Google Antigravity CLI 档案，各自指定 `kvm_rootfs_path`、独立 `upstream_proxy_url`、是否开启 Fail-Closed 出口预检门禁（`egress_preflight_required`）与时区自动对齐（`auto_align_timezone`）。
2. **托管客机凭据**：点击档案的「凭据」按钮（或调用 `PUT /v1/profiles/{id}/auth`）录入 `oauth_token` / `api_key` / `credentials_json` / `codex_auth_json`，或在面板中直接发起 Codex PKCE OAuth / 设备码登录。
3. **核验硬件身份与执行出口预检**：点击档案的「身份与预检」查看该档案持久化的 PC 风格 `hostname` / SMBIOS / UUID / `machine-id`（可一键轮换），并点击「立即执行预检」验证上游代理出口 IP、打开门禁并自动对齐客机 `TZ` / `LANG`。
4. **配置宿主机服务级密钥与默认代理（SQLite 与密钥页）**：按需写入 `app_meta` 内建键（`gateway.api_key`、`gateway.admin_key`、`egress.upstream_proxy`、`kvm.rootfs_dir`），重启宿主机服务即自动加载生效。

三家客机原生协议流式调用示例（Claude → `/v1/messages`、Codex → `/v1/responses`、Antigravity → `/v1beta/models/{model}:streamGenerateContent?alt=sse`）：

```bash
# Codex (OpenAI Responses)
curl -N -sS http://127.0.0.1:8787/v1/responses \
  -H 'content-type: application/json' \
  -H "authorization: Bearer $VAT_API_KEY" \
  -d '{"model":"gpt-5.4-vat","stream":true,"instructions":"请简明回答。","input":"你好"}'

# Antigravity (Google Gemini)
curl -N -sS 'http://127.0.0.1:8787/v1beta/models/gemini-3.1-pro-preview-vat:streamGenerateContent?alt=sse' \
  -H 'content-type: application/json' \
  -H "x-goog-api-key: $VAT_API_KEY" \
  -d '{"systemInstruction":{"parts":[{"text":"请简明回答。"}]},"contents":[{"role":"user","parts":[{"text":"你好"}]}]}'
```

Claude（Anthropic Messages）流式调用示例：

```bash
curl -N -sS http://127.0.0.1:8787/v1/messages \
  -H 'content-type: application/json' \
  -H 'anthropic-version: 2023-06-01' \
  -H "x-api-key: $VAT_API_KEY" \
  -d '{
    "model": "claude-sonnet-4-5",
    "max_tokens": 1024,
    "stream": true,
    "system": "请简明回答。",
    "messages": [
      { "role": "user", "content": "东京今天天气怎么样？" }
    ]
  }'
```

### 5. systemd 生产部署

仓库已内置生产模板 `deploy/vat.service`（宿主机密钥、上游代理与客机凭据统一持久化在 `/var/lib/vat/runtime/default.sqlite3`，无需明文 `EnvironmentFile`）：

```bash
sudo useradd -r -s /usr/sbin/nologin -G kvm vat || true
sudo install -Dm755 target/release/vat /usr/local/bin/vat
sudo install -Dm644 deploy/vat.service /etc/systemd/system/vat.service
sudo systemctl daemon-reload
sudo systemctl enable --now vat
```

## 验证与真机 KVM 端到端测试

```bash
# 常规门禁（Sutra 契约 + 格式 + Clippy + 全套单测与 E2E）
sutra check
cargo fmt --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked

# 真机 Linux KVM MicroVM + 只读 Rootfs 全链路实测（需 /dev/kvm 与 /dev/vhost-vsock）
cargo build --release --bin vat --example kvm_mock_guest
./scripts/build-guest-initramfs.sh \
  --vat-bin target/release/vat \
  --output /tmp/vat-test-initramfs.cpio.gz
./scripts/build-claude-rootfs.sh \
  --extra-bin target/release/examples/kvm_mock_guest \
  --size-mb 64 \
  --output /tmp/vat-test-rootfs.ext4
VAT_TEST_KVM_INITRD=/tmp/vat-test-initramfs.cpio.gz \
VAT_TEST_KVM_ROOTFS=/tmp/vat-test-rootfs.ext4 \
  cargo test -p vat --test e2e e2e_linux_kvm_microvm_full_lifecycle_and_upstream_https_proxy -- --nocapture
```

## 命令行参数

| 参数 | 默认值 | 说明 |
| --- | --- | --- |
| `--listen <host:port>` | `127.0.0.1:8787` | 网关监听地址 |
| `--api-key <key>` | SQLite `app_meta.gateway.api_key` | 网关推理面访问密钥（覆盖 SQLite；启用后校验 `x-api-key` / `Bearer` / `x-goog-api-key`） |
| `--admin-key <key>` | SQLite `app_meta.gateway.admin_key` | 控制面独立管理密钥（覆盖 SQLite；校验 `x-admin-key`） |
| `--data-dir <path>` | `$TMPDIR/vat-runtime` | 各 Vat 工作区、凭据库、virtiofs 共享目录与快照根路径 |
| `--db <path>` | `<data-dir>/default.sqlite3` | 宿主机 SQLite WAL 唯一配置与凭据库，持久化多客机档案（`guest_profiles`）、独立凭据（`guest_auth`）与服务级键值（`app_meta`） |
| `--guest-kind <kind>` | `auto` | 客机 CLI 家族：`auto` \| `claude` \| `codex` \| `antigravity`（按客机自动默认二进制名、驱动模式与出站白名单） |
| `--guest-cmd <prog>` | 按 `guest-kind` 推导 | 客机内运行的未魔改 Agent CLI 命令（`claude` / `codex` 或自定义路径） |
| `--guest-arg <arg>` | 无 | 可重复传入，追加给客机 CLI 的额外启动参数 |
| `--isolation <mode>` | `auto` | 隔离模式：`auto` \| `linux-kvm` \| `linux-userns` \| `process` |
| `--driver <mode>` | Claude=`persistent` / Codex=`per-turn` | 驱动模式：`persistent`（常驻 `stream-json`）\| `per-turn`（按轮恢复会话） |
| `--idle-ttl-secs <n>` | `600` | 空闲 Vat 自动回收 TTL（秒，`0` 关闭；回收时保留安全点快照） |
| `--max-vats <n>` | `16` | 最大并发活跃 Vat 上限（`0` 不限制；超限时按 LRU 回收最旧空闲 Vat） |
| `--upstream-proxy <url>` | SQLite `app_meta.egress.upstream_proxy` | 专用上游代理 `http(s)://[user:pass@]host:port`（可覆盖 SQLite 默认值，也可按档案单独配置） |
| `--upstream-proxy-insecure` | `false` | 仅跳过上游 HTTPS 代理跳的 TLS 证书校验 |
| `--no-otel` | 关闭（默认开启 OTLP） | 禁用宿主机内置 OTLP/HTTP JSON 遥测接收端 |
| `--egress-allow <host:port>` | 按 `guest-kind` 默认白名单 | 可重复传入，覆盖 L3/L4 `CONNECT` 域名白名单 |
| `--passthrough-env <name>` | 无 | 可重复传入，显式透传给客机的额外环境变量名 |
| `--kvm-kernel <path>` | `/boot/vmlinuz-$(uname -r)` | KVM MicroVM 启动使用的 Linux 内核镜像 |
| `--kvm-initrd <path>` | 无 | 由 `scripts/build-guest-initramfs.sh` 构建的客机 initramfs |
| `--kvm-rootfs <path>` | 无 | 由 `build-claude-rootfs.sh` 或 `build-codex-rootfs.sh` 构建的只读 ext4 镜像（挂载至 `/mnt/rootfs`） |
| `--kvm-mem-mb <mb>` | `512` | 单台 MicroVM 分配内存（MB） |
| `--kvm-vcpus <n>` | `1` | 单台 MicroVM 分配 vCPU 核数 |

## 单实例多客机混跑与控制面板

单个 `vat` 实例可在宿主机 SQLite 数据库（WAL 模式，默认 `<data-dir>/default.sqlite3`，可用 `--db` 覆盖）中持久化管理多组异构客机档案（同时混跑 Claude Code、OpenAI Codex CLI、Google Antigravity CLI 或多账号配置）：

- **严格原生客机家族路由（零跨协议转换）**：在对应协议所绑定的客机家族内执行 ① `<profile_id>/<model>` 显式定向路由 → ② 精确匹配 `exposed_models` → ③ 最长通配前缀匹配 `model_patterns` → ④ 同客机家族默认已启用档案回落；任何命中其他客机家族或跨厂商默认模型模式的请求直接返回 `400` 拒绝。`/v1/models` 同时标注每个暴露模型的 `protocol` 与 `endpoint`，响应头携带 `x-vat-profile-id` 与 `x-vat-guest-kind`。
- **按档案硬隔离**：每组档案各自绑定独立的 `guest_auth` 凭据行、独立的 Fail-Closed L3/L4 出站代理（绝不合并三家白名单）、按 `profile_id` 隔离的前缀树命名空间，以及可选的独立 KVM ext4 `kvm_rootfs_path`。
- **控制面 API**：提供 `GET/POST /v1/profiles`、`GET/PUT/DELETE /v1/profiles/{id}`、`GET/PUT/DELETE /v1/profiles/{id}/auth`、`POST /v1/profiles/{id}/identity/rotate`、`POST /v1/profiles/{id}/egress/preflight`、`GET /v1/meta`、`PUT/DELETE /v1/meta/{key}` 与聚合多档案模型的 `GET /v1/models`。
- **对外访问与阻塞监控**：提供 `GET /v1/monitor` 与 `DELETE /v1/monitor/events`，统一实时追踪网络出站隧道（放行/流量与 Fail-Closed 拦截）、文件边界与外部工具调用，并在控制面板「访问监控」页及顶栏高亮呈现「正在阻塞中」与「时间暂停中」（含实时冻结计时、时钟漂移与阻塞调用明细）。
- **内嵌控制面板**：打开网关根路径 `http://<listen>/` 即可使用内置的 React 控制面板（支持中英双语切换、客机档案增删改、凭据/OAuth 配置、KVM 硬件身份观测与轮换、出口预检门禁与时区对齐、实时对外访问与阻塞监控、活跃 Vat / 模型路由观测、多模型在线调试台与 SQLite `app_meta` 管理）。前端源码位于 `web/`，由 `pnpm --dir web build` 编译为单文件并经 `crates/vat/build.rs` 自动内嵌至二进制。

## 开源协议

MIT
