export type AccessKind = "network" | "file" | "tool";
export type AccessStatus = "blocking" | "allowed" | "denied" | "error";

export interface AccessEvent {
  id: number;
  kind: AccessKind;
  status: AccessStatus;
  action: string;
  target: string;
  profile_id?: string | null;
  guest_kind?: string | null;
  vat_id?: string | null;
  call_id?: string | null;
  time_paused: boolean;
  reason?: string | null;
  started_at_ms: number;
  ended_at_ms?: number | null;
  duration_ms?: number | null;
  bytes_sent?: number | null;
  bytes_received?: number | null;
}

export interface BlockedVatView {
  vat_id: string;
  profile_id: string;
  guest_kind: string;
  session_id: string;
  state: string;
  is_blocked: boolean;
  time_paused: boolean;
  vcpu_frozen: boolean;
  paused_elapsed_ms: number;
  accumulated_pause_ms: number;
  guest_wall_ms: number;
  host_now_ms: number;
  wall_drift_ms: number;
  pending_calls: AccessEvent[];
}

export interface MonitorSummary {
  host_now_ms: number;
  total_events: number;
  active_blocking_count: number;
  paused_vats_count: number;
  network_allowed: number;
  network_denied: number;
  network_blocking: number;
  file_events: number;
  file_blocking: number;
  tool_events: number;
  tool_blocking: number;
  blocked_vats: BlockedVatView[];
  events: AccessEvent[];
}

export type GuestKind = "claude" | "codex" | "antigravity";
export type DriverMode = "persistent" | "per-turn";
export type AuthMode =
  | "none"
  | "api_key"
  | "oauth_token"
  | "credentials_json"
  | "codex_auth_json";

export interface AuthStatus {
  mode: AuthMode;
  source: string;
  configured: boolean;
  masked_preview?: string | null;
  label?: string | null;
  expires_at_ms?: number | null;
  expired: boolean;
  onboarding_seeded: boolean;
  updated_at_ms: number;
}

export interface GuestIdentity {
  hostname: string;
  vm_uuid: string;
  machine_id: string;
  manufacturer: string;
  product_name: string;
  board_product: string;
  system_serial: string;
  board_serial: string;
  chassis_serial: string;
  generated_at_ms: number;
}

export type PreflightState = "unverified" | "passed" | "failed";

export interface EgressPreflightStatus {
  state: PreflightState;
  checked_at_ms: number;
  via_upstream_proxy: boolean;
  proxy_redacted?: string | null;
  exit_ip?: string | null;
  country_code?: string | null;
  timezone?: string | null;
  locale?: string | null;
  probe_endpoint?: string | null;
  latency_ms?: number | null;
  error?: string | null;
  route_hops?: string[] | null;
}

export interface RouteHopView {
  id: string;
  label: string;
  edge_rtt_ms?: number | null;
}

export interface ResolvedRouteView {
  target_id: string;
  hops: RouteHopView[];
  estimated_rtt_ms?: number | null;
  direct: boolean;
  reachable: boolean;
  alternate_routes_count: number;
}

export interface TopologyNodeView {
  id: string;
  label: string;
  proxy_hint: string;
  relay_enabled: boolean;
}

export interface TopologyEdgeView {
  from_id: string;
  from_label: string;
  to_id: string;
  to_label: string;
  reachable: boolean;
  ewma_rtt_ms?: number | null;
  last_rtt_ms?: number | null;
  consecutive_failures: number;
  total_successes: number;
  total_failures: number;
  last_checked_ms: number;
  last_error?: string | null;
  in_cooldown: boolean;
}

export interface ProxyTopologySnapshot {
  nodes: TopologyNodeView[];
  edges: TopologyEdgeView[];
  routes: ResolvedRouteView[];
  last_sweep_ms: number;
  sweep_in_progress: boolean;
}

export interface EgressProxyView {
  id: string;
  label: string;
  proxy_hint: string;
  insecure_skip_verify: boolean;
  relay_enabled: boolean;
  probe_status?: EgressPreflightStatus | null;
  active_route?: ResolvedRouteView | null;
  profiles_count: number;
  created_at_ms: number;
  updated_at_ms: number;
}

export interface EgressProxiesListResponse {
  db_path: string;
  proxies: EgressProxyView[];
}

export interface EgressProxyInput {
  id?: string | null;
  label?: string | null;
  proxy_url: string;
  insecure_skip_verify?: boolean;
  relay_enabled?: boolean;
}

export interface EgressProxyUpdateInput {
  label?: string | null;
  proxy_url?: string | null;
  insecure_skip_verify?: boolean;
  relay_enabled?: boolean;
}

export interface ProfileView {
  id: string;
  label: string;
  guest_kind: GuestKind;
  enabled: boolean;
  is_default: boolean;
  guest_program: string;
  guest_args: string[];
  driver_mode: DriverMode;
  model_patterns: string[];
  exposed_models: string[];
  kvm_rootfs_path?: string | null;
  egress_allow: string[];
  egress_proxy_id?: string | null;
  upstream_proxy_url?: string | null;
  guest_identity?: GuestIdentity | null;
  egress_preflight_required: boolean;
  auto_align_timezone: boolean;
  guest_timezone?: string | null;
  guest_locale?: string | null;
  egress_preflight_status?: EgressPreflightStatus | null;
  created_at_ms: number;
  updated_at_ms: number;
  effective_model_patterns: string[];
  effective_exposed_models: string[];
  effective_timezone?: string | null;
  effective_locale?: string | null;
  egress_gate_open: boolean;
  egress_proxy?: EgressProxyView | null;
  auth: AuthStatus;
}

export interface GuestProfileInput {
  id: string;
  label?: string | null;
  guest_kind: GuestKind;
  enabled: boolean;
  is_default: boolean;
  guest_program?: string | null;
  guest_args: string[];
  driver_mode?: DriverMode | null;
  model_patterns: string[];
  exposed_models: string[];
  kvm_rootfs_path?: string | null;
  egress_allow: string[];
  egress_proxy_id?: string | null;
  upstream_proxy_url?: string | null;
  egress_preflight_required: boolean;
  auto_align_timezone: boolean;
  guest_timezone?: string | null;
  guest_locale?: string | null;
}

export interface EgressStats {
  listen_addr: string;
  allowed_connections: number;
  denied_connections: number;
  upstream_forwarded_connections: number;
  upstream_proxy?: string | null;
  allow_hosts: string[];
  allow_private_ips: boolean;
  gate_open: boolean;
}

export interface TokenUsage {
  input_tokens: number;
  output_tokens: number;
  cache_creation_input_tokens: number;
  cache_read_input_tokens: number;
  reasoning_output_tokens: number;
}

export interface OtelSummary {
  listen_addr: string;
  ingested_batches: number;
  api_requests: number;
  api_errors: number;
  token_usage: TokenUsage;
  estimated_cost_usd: number;
}

export interface VatSummary {
  vat_id: string;
  session_id: string;
  profile_id: string;
  guest_kind: string;
  state: string;
  pending_oracle_calls: number;
  history_len: number;
  prefix_hash?: string | null;
  clock?: {
    wall_ms?: number;
    virtual_ms?: number;
    last_active_wall_ms?: number;
  };
}

export interface SnapshotSummary {
  snapshot_id: string;
  source_vat_id: string;
  session_id: string;
  profile_id: string;
  guest_kind: string;
  prefix_hash: string;
  history_len: number;
  created_at_ms: number;
}

export type IsolationStrength = "hardware" | "namespace" | "weak-process";

export interface RuntimeOverview {
  guest_kind: string;
  isolation_mode: string;
  isolation_strength?: IsolationStrength;
  isolation_warning?: string | null;
  virtual_fs: boolean;
  model_suffix: string;
  driver_mode: DriverMode;
  db_path: string;
  active_vats: number;
  suspended_vats: number;
  idle_vats: number;
  snapshots_count: number;
  pending_oracle_calls: number;
  reaped_vats: number;
  max_vats: number;
  idle_ttl_secs: number;
  auth: AuthStatus;
  egress?: EgressStats | null;
  egress_by_profile?: Record<string, EgressStats>;
  otel?: OtelSummary | null;
  profiles: ProfileView[];
  vats: VatSummary[];
  snapshots: SnapshotSummary[];
}

export interface HealthResponse {
  status: string;
  auth_required?: boolean;
  version?: string;
  db_path?: string;
  profiles_count?: number;
  enabled_profiles_count?: number;
  guest_kind?: string;
  isolation_mode?: string;
  isolation_strength?: IsolationStrength;
  isolation_warning?: string | null;
  virtual_fs?: boolean;
  model_suffix?: string;
  active_vats?: number;
  max_vats?: number;
  reaped_vats?: number;
  pending_oracle_calls?: number;
  gateway_auth_enabled?: boolean;
  admin_auth_enabled?: boolean;
  guest_auth_configured?: boolean;
  otel_enabled?: boolean;
}

export type PlaygroundProtocol = "messages" | "responses" | "gemini";

export function nativeProtocolForGuest(guestKind: string): PlaygroundProtocol {
  if (guestKind === "codex") return "responses";
  if (guestKind === "antigravity") return "gemini";
  return "messages";
}

export interface ModelItem {
  id: string;
  explicit_id: string;
  upstream_model: string;
  guest_kind: string;
  protocol?: string;
  endpoint?: string;
  profile_id: string;
  is_default: boolean;
}

export interface ModelsResponse {
  object: string;
  model_suffix: string;
  data: ModelItem[];
}

export interface ProfilesListResponse {
  db_path: string;
  profiles: ProfileView[];
}

export interface MetaListResponse {
  db_path: string;
  entries: Record<string, string>;
}

export interface AuthUpdatePayload {
  mode: AuthMode;
  secret?: string | null;
  label?: string | null;
}

export interface OAuthStartResponse {
  session_id: string;
  authorize_url: string;
  redirect_uri: string;
  expires_at_ms: number;
}

export interface DeviceAuthStartResponse {
  session_id: string;
  verification_url: string;
  user_code: string;
  interval_secs: number;
  expires_at_ms: number;
}

export interface DeviceAuthStatusResponse {
  session_id: string;
  status: "pending" | "completed" | "expired" | "error";
  verification_url: string;
  user_code: string;
  expires_at_ms: number;
  error?: string | null;
  auth?: AuthStatus | null;
}

const API_KEY_STORAGE = "vat_gateway_api_key";
const ADMIN_KEY_STORAGE = "vat_admin_api_key";

export class HttpError extends Error {
  status: number;
  constructor(status: number, message: string) {
    super(`${status}: ${message}`);
    this.name = "HttpError";
    this.status = status;
  }
}

type AuthRequiredListener = (reason: string) => void;
const authListeners = new Set<AuthRequiredListener>();

export function onAuthRequired(listener: AuthRequiredListener): () => void {
  authListeners.add(listener);
  return () => {
    authListeners.delete(listener);
  };
}

export function notifyAuthRequired(reason: string) {
  for (const listener of authListeners) {
    listener(reason);
  }
}

export function getStoredApiKey(): string {
  try {
    return localStorage.getItem(API_KEY_STORAGE) ?? sessionStorage.getItem(API_KEY_STORAGE) ?? "";
  } catch {
    return "";
  }
}

export function setStoredApiKey(key: string) {
  try {
    const trimmed = key.trim();
    if (trimmed) {
      localStorage.setItem(API_KEY_STORAGE, trimmed);
      sessionStorage.setItem(API_KEY_STORAGE, trimmed);
    } else {
      localStorage.removeItem(API_KEY_STORAGE);
      sessionStorage.removeItem(API_KEY_STORAGE);
    }
  } catch {
    // ignore storage restriction
  }
}

export function getStoredAdminKey(): string {
  try {
    return localStorage.getItem(ADMIN_KEY_STORAGE) ?? sessionStorage.getItem(ADMIN_KEY_STORAGE) ?? "";
  } catch {
    return "";
  }
}

export function setStoredAdminKey(key: string) {
  try {
    const trimmed = key.trim();
    if (trimmed) {
      localStorage.setItem(ADMIN_KEY_STORAGE, trimmed);
      sessionStorage.setItem(ADMIN_KEY_STORAGE, trimmed);
    } else {
      localStorage.removeItem(ADMIN_KEY_STORAGE);
      sessionStorage.removeItem(ADMIN_KEY_STORAGE);
    }
  } catch {
    // ignore storage restriction
  }
}

function adminHeaders(extra?: Record<string, string>): Record<string, string> {
  const headers: Record<string, string> = { ...extra };
  const adminKey = getStoredAdminKey();
  if (adminKey) {
    headers["x-admin-key"] = adminKey;
  } else {
    const key = getStoredApiKey();
    if (key) {
      headers["x-api-key"] = key;
    }
  }
  return headers;
}

function inferenceHeaders(
  protocol: PlaygroundProtocol,
  extra?: Record<string, string>,
): Record<string, string> {
  const headers: Record<string, string> = { ...extra };
  const key = getStoredApiKey() || getStoredAdminKey();
  if (key) {
    if (protocol === "gemini") {
      headers["x-goog-api-key"] = key;
    } else if (protocol === "responses") {
      headers["Authorization"] = `Bearer ${key}`;
    } else {
      headers["x-api-key"] = key;
    }
  }
  return headers;
}

async function requestJson<T>(path: string, init?: RequestInit): Promise<T> {
  const res = await fetch(path, {
    ...init,
    headers: adminHeaders({
      "Content-Type": "application/json",
      ...(init?.headers as Record<string, string> | undefined),
    }),
  });
  const text = await res.text();
  let parsed: unknown = null;
  if (text) {
    try {
      parsed = JSON.parse(text);
    } catch {
      parsed = text;
    }
  }
  if (!res.ok) {
    const errObj = parsed as { error?: { message?: string; type?: string } } | null;
    const msg = errObj?.error?.message || (typeof parsed === "string" ? parsed : res.statusText);
    if (
      res.status === 401 ||
      (res.status === 403 && msg.toLowerCase().includes("admin key"))
    ) {
      notifyAuthRequired(msg);
    }
    throw new HttpError(res.status, msg);
  }
  return parsed as T;
}


export type SyntropyProbeKind = "fn_entry" | "branch" | "guardrail" | "hypothesis";
export type SyntropyProbeStatus =
  | "live"
  | "dead"
  | "guardrail_triggered"
  | "guardrail_silent"
  | "hypothesis_active"
  | "hypothesis_expired";

export interface SyntropyReportSummary {
  total_probes: number;
  live_probes: number;
  dead_candidates: number;
  expired_hypotheses: number;
  active_hypotheses: number;
  triggered_guardrails: number;
  silent_guardrails: number;
  snapshots_loaded: number;
  observation_span_hours: number;
  observation_sufficient: boolean;
}

export interface SyntropyFileLiveness {
  file: string;
  total_probes: number;
  live_probes: number;
  dead_candidates: number;
  triggered_guardrails: number;
  silent_guardrails: number;
  active_hypotheses: number;
  expired_hypotheses: number;
}

export interface SyntropyProbeView {
  probe_hex: string;
  kind: SyntropyProbeKind;
  status: SyntropyProbeStatus;
  file: string;
  fn_name: string;
  branch_path: string;
  label?: string | null;
  explicit_id?: string | null;
  line?: number | null;
  hit_snapshots: number;
  last_seen_unix?: number | null;
  reason?: string | null;
  since?: string | null;
  ttl?: string | null;
  owner?: string | null;
  expires_at_unix?: number | null;
}

export interface SyntropyGuardrailStatus {
  probe_hex: string;
  file: string;
  fn_name: string;
  branch_path: string;
  label?: string | null;
  explicit_id?: string | null;
  line?: number | null;
  reason?: string | null;
}

export interface SyntropyHypothesisStatus {
  probe_hex: string;
  file: string;
  fn_name: string;
  branch_path: string;
  label?: string | null;
  line?: number | null;
  since: string;
  ttl: string;
  expires_at_unix: number;
  hit_in_window: boolean;
  reason?: string | null;
}

export interface SyntropyExpiredHypothesis {
  probe_hex: string;
  file: string;
  fn_name: string;
  branch_path: string;
  label?: string | null;
  explicit_id?: string | null;
  line?: number | null;
  since: string;
  ttl: string;
  expired_at_unix: number;
  hit_in_window: boolean;
  reason?: string | null;
  owner?: string | null;
}

export interface SyntropyReport {
  schema_version: number;
  generated_at_unix: number;
  window_days: number;
  summary: SyntropyReportSummary;
  files: SyntropyFileLiveness[];
  probes: SyntropyProbeView[];
  expired_hypotheses: SyntropyExpiredHypothesis[];
  active_hypotheses: SyntropyHypothesisStatus[];
  triggered_guardrails: SyntropyGuardrailStatus[];
  silent_guardrails: SyntropyGuardrailStatus[];
}

export interface SyntropyApiResponse {
  available: boolean;
  manifest_path?: string | null;
  manifest_build_sha?: string | null;
  manifest_generated_at_unix?: number | null;
  snapshots_dir: string;
  disk_snapshot_files: number;
  skipped_snapshot_files: number;
  live_peek_included: boolean;
  live_peek_active_probes: number;
  error?: string | null;
  report?: SyntropyReport | null;
}

export const vatApi = {
  health: () => requestJson<HealthResponse>("/healthz"),
  overview: () => requestJson<RuntimeOverview>("/v1/vats"),
  monitor: () => requestJson<MonitorSummary>("/v1/monitor"),
  syntropy: (params?: { windowDays?: number; minObservationHours?: number }) => {
    const qs = new URLSearchParams();
    if (params?.windowDays !== undefined) qs.set("window_days", String(params.windowDays));
    if (params?.minObservationHours !== undefined) qs.set("min_observation_hours", String(params.minObservationHours));
    const suffix = qs.toString() ? `?${qs.toString()}` : "";
    return requestJson<SyntropyApiResponse>(`/v1/syntropy${suffix}`);
  },
  clearMonitorEvents: () =>
    requestJson<{ cleared: number }>("/v1/monitor/events", { method: "DELETE" }),
  models: () => requestJson<ModelsResponse>("/v1/models"),
  listEgressProxies: () => requestJson<EgressProxiesListResponse>("/v1/egress-proxies"),
  createEgressProxy: (input: EgressProxyInput) =>
    requestJson<EgressProxyView>("/v1/egress-proxies", {
      method: "POST",
      body: JSON.stringify(input),
    }),
  updateEgressProxy: (id: string, input: EgressProxyUpdateInput) =>
    requestJson<EgressProxyView>(`/v1/egress-proxies/${encodeURIComponent(id)}`, {
      method: "PUT",
      body: JSON.stringify(input),
    }),
  deleteEgressProxy: (id: string) =>
    requestJson<{ deleted: boolean; id: string }>(
      `/v1/egress-proxies/${encodeURIComponent(id)}`,
      { method: "DELETE" },
    ),
  probeEgressProxyUrl: (payload: { proxy_url: string; insecure_skip_verify?: boolean }) =>
    requestJson<EgressPreflightStatus>("/v1/egress-proxies/probe", {
      method: "POST",
      body: JSON.stringify(payload),
    }),
  probeEgressProxy: (id: string) =>
    requestJson<EgressProxyView>(`/v1/egress-proxies/${encodeURIComponent(id)}/probe`, {
      method: "POST",
      body: JSON.stringify({}),
    }),
  getEgressProxyTopology: () =>
    requestJson<ProxyTopologySnapshot>("/v1/egress-proxies/topology"),
  refreshEgressProxyTopology: () =>
    requestJson<ProxyTopologySnapshot>("/v1/egress-proxies/topology/refresh", {
      method: "POST",
      body: JSON.stringify({}),
    }),
  verifyAdminKey: async (candidateKey: string): Promise<boolean> => {
    const res = await fetch("/v1/profiles", {
      headers: { "x-admin-key": candidateKey.trim() },
    });
    if (res.ok) return true;
    const text = await res.text();
    let msg = res.statusText;
    try {
      const parsed = JSON.parse(text) as { error?: { message?: string } };
      if (parsed?.error?.message) msg = parsed.error.message;
    } catch {
      if (text) msg = text;
    }
    throw new HttpError(res.status, msg);
  },
  listProfiles: () => requestJson<ProfilesListResponse>("/v1/profiles"),
  createProfile: (input: GuestProfileInput) =>
    requestJson<ProfileView>("/v1/profiles", {
      method: "POST",
      body: JSON.stringify(input),
    }),
  updateProfile: (id: string, input: GuestProfileInput) =>
    requestJson<ProfileView>(`/v1/profiles/${encodeURIComponent(id)}`, {
      method: "PUT",
      body: JSON.stringify(input),
    }),
  deleteProfile: (id: string) =>
    requestJson<{ deleted: boolean; id: string }>(
      `/v1/profiles/${encodeURIComponent(id)}`,
      { method: "DELETE" },
    ),
  getProfileAuth: (id: string) =>
    requestJson<AuthStatus>(`/v1/profiles/${encodeURIComponent(id)}/auth`),
  updateProfileAuth: (id: string, payload: AuthUpdatePayload) =>
    requestJson<AuthStatus>(`/v1/profiles/${encodeURIComponent(id)}/auth`, {
      method: "PUT",
      body: JSON.stringify(payload),
    }),
  clearProfileAuth: (id: string) =>
    requestJson<AuthStatus>(`/v1/profiles/${encodeURIComponent(id)}/auth`, {
      method: "DELETE",
    }),
  rotateProfileIdentity: (id: string) =>
    requestJson<ProfileView>(
      `/v1/profiles/${encodeURIComponent(id)}/identity/rotate`,
      { method: "POST" },
    ),
  runProfilePreflight: (id: string) =>
    requestJson<ProfileView>(
      `/v1/profiles/${encodeURIComponent(id)}/egress/preflight`,
      {
        method: "POST",
        body: JSON.stringify({}),
      },
    ),
  startOAuth: (label?: string) =>
    requestJson<OAuthStartResponse>("/v1/auth/oauth/start", {
      method: "POST",
      body: JSON.stringify({ label }),
    }),
  completeProfileOAuth: (
    profileId: string,
    payload: { session_id?: string; callback_url?: string; code?: string; label?: string },
  ) =>
    requestJson<AuthStatus>(
      `/v1/profiles/${encodeURIComponent(profileId)}/auth/oauth/callback`,
      {
        method: "POST",
        body: JSON.stringify(payload),
      },
    ),
  startDeviceAuth: (label?: string, profileId?: string) =>
    requestJson<DeviceAuthStartResponse>("/v1/auth/device/start", {
      method: "POST",
      body: JSON.stringify({ label, profile_id: profileId }),
    }),
  startProfileDeviceAuth: (profileId: string, label?: string) =>
    requestJson<DeviceAuthStartResponse>(
      `/v1/profiles/${encodeURIComponent(profileId)}/auth/device/start`,
      {
        method: "POST",
        body: JSON.stringify({ label }),
      },
    ),
  pollDeviceAuth: (sessionId: string, profileId: string) =>
    requestJson<DeviceAuthStatusResponse>(
      `/v1/auth/device/${encodeURIComponent(sessionId)}?profile_id=${encodeURIComponent(profileId)}`,
    ),
  listMeta: () => requestJson<MetaListResponse>("/v1/meta"),
  setMeta: (key: string, value: string) =>
    requestJson<{ key: string; value: string }>(
      `/v1/meta/${encodeURIComponent(key)}`,
      {
        method: "PUT",
        body: JSON.stringify({ value }),
      },
    ),
  deleteMeta: (key: string) =>
    requestJson<{ deleted: boolean; key: string }>(
      `/v1/meta/${encodeURIComponent(key)}`,
      { method: "DELETE" },
    ),
  async runPlayground(params: {
    protocol: PlaygroundProtocol;
    model: string;
    system?: string;
    prompt: string;
  }): Promise<{
    status: number;
    headers: Record<string, string>;
    body: unknown;
  }> {
    const trimmedModel = params.model.trim();
    const endpoint =
      params.protocol === "messages"
        ? "/v1/messages"
        : params.protocol === "responses"
          ? "/v1/responses"
          : `/v1beta/models/${encodeURIComponent(trimmedModel)}:generateContent`;
    const payload =
      params.protocol === "messages"
        ? {
            model: trimmedModel,
            ...(params.system?.trim() ? { system: params.system.trim() } : {}),
            messages: [{ role: "user", content: params.prompt }],
          }
        : params.protocol === "responses"
          ? {
              model: trimmedModel,
              ...(params.system?.trim() ? { instructions: params.system.trim() } : {}),
              input: params.prompt,
            }
          : {
              ...(params.system?.trim()
                ? { systemInstruction: { parts: [{ text: params.system.trim() }] } }
                : {}),
              contents: [{ role: "user", parts: [{ text: params.prompt }] }],
            };
    const res = await fetch(endpoint, {
      method: "POST",
      headers: inferenceHeaders(params.protocol, { "Content-Type": "application/json" }),
      body: JSON.stringify(payload),
    });
    const hdrs: Record<string, string> = {};
    for (const key of [
      "x-vat-route",
      "x-vat-profile-id",
      "x-vat-guest-kind",
      "x-vat-id",
      "x-vat-session-id",
    ]) {
      const val = res.headers.get(key);
      if (val) hdrs[key] = val;
    }
    const text = await res.text();
    let body: unknown = text;
    try {
      body = JSON.parse(text);
    } catch {
      // keep raw text
    }
    return { status: res.status, headers: hdrs, body };
  },
};
