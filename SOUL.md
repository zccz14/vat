# Vat — Soul

Vat is a Brain-in-a-Vat runtime that turns unmodified, stateful Agent sessions into a stateless LLM API.

## Statements

1. **Unmodified guest binary.** Vat never patches, injects code into, or tampers with the guest Agent binary or its runtime process. Everything the guest experiences is shaped solely at the OS and hardware boundary.
2. **Closed vat, explicit boundary.** Filesystem, network, clock, and machine identity are mediated by the host. The guest has no path to host files, host loopback, LAN, or direct internet fallback.
3. **Fail-closed L3/L4 egress without TLS MITM.** Outbound traffic passes through an isolated per-vat L3/L4 proxy with DNS over the same route and no direct fallback. Vat never breaks TLS or injects custom CA certificates into the guest.
4. **Oracle over the filesystem.** Downstream system prompts, tool catalogs, and large inputs are materialized into the guest's virtual workspace (`CLAUDE.md` and `.oracle/`). The guest discovers and invokes external tools through a local Oracle client that blocks until the host supplies the result; Vat does not expose downstream tool definitions as foreign MCP prefixes in upstream traffic.
5. **Observe local state, not intercepted streams.** Guest outputs and session progress are observed from the local session files written by the guest (via filesystem interception or polling), never from decrypted network streams.
6. **Dual time domains.** Host wall time and guest runtime time are decoupled: Vat records pause durations so blocked tool waits or snapshots do not trigger guest timeout storms, and relaxes guest wall clock back toward UTC at idle safe points.
7. **Inversion of control via prefix tree.** Every downstream LLM API call is routed by normalized prefix hash: matching a suspended tool call wakes the blocked Oracle; matching an idle session continues incrementally; branches fork from idle-point snapshots; misses cold-replay by materializing a native session history.
8. **No silent state corruption.** Snapshots are taken only at idle safe points, never across live sockets or mid-tool execution. Parallel tool calls in a single model turn are converged at a barrier before returning to the downstream consumer.
9. **Single-binary deployment.** Vat ships as self-contained native binaries (Linux `x86_64` / `arm64`, macOS `arm64`) without requiring Docker or external runtime managers.
