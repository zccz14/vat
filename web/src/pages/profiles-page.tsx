import { useMemo, useState } from "react";
import { Link } from "react-router-dom";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { type ColumnDef } from "@tanstack/react-table";
import { Fingerprint, Globe, KeyRound, Pencil, Plus, RefreshCw, ShieldCheck, Star, Trash2 } from "lucide-react";
import {
  vatApi,
  type AuthMode,
  type DeviceAuthStartResponse,
  type DeviceAuthStatusResponse,
  type DriverMode,
  type GuestKind,
  type GuestProfileInput,
  type OAuthStartResponse,
  type ProfileView,
} from "@/lib/api";
import { useI18n } from "@/lib/i18n";
import { formatLines, parseListInput } from "@/lib/utils";
import { Alert } from "@/components/ui/alert";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { DataTable } from "@/components/ui/data-table";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import { Input } from "@/components/ui/input";
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "@/components/ui/select";
import { Switch } from "@/components/ui/switch";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { Textarea } from "@/components/ui/textarea";

const AGENT_OPTIONS: { kind: GuestKind; title: string; subtitle: string }[] = [
  { kind: "claude", title: "Claude Code", subtitle: "Anthropic" },
  { kind: "codex", title: "Codex", subtitle: "OpenAI" },
  { kind: "antigravity", title: "Antigravity", subtitle: "Google" },
];

function agentTitle(kind: GuestKind): string {
  return AGENT_OPTIONS.find((o) => o.kind === kind)?.title ?? kind;
}

function generateProfileId(kind: GuestKind, label: string): string {
  const slug = label
    .trim()
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, "-")
    .replace(/^-+|-+$/g, "")
    .slice(0, 20);
  const rand = Math.random().toString(36).slice(2, 6);
  return slug ? `${kind}-${slug}-${rand}` : `${kind}-${rand}`;
}

function detectAuthMode(guestKind: GuestKind, raw: string): AuthMode {
  const trimmed = raw.trim();
  if (trimmed.startsWith("{")) {
    try {
      const obj = JSON.parse(trimmed) as Record<string, unknown>;
      if ("claudeAiOauth" in obj) return "credentials_json";
      if ("tokens" in obj || "OPENAI_API_KEY" in obj || "auth_mode" in obj) {
        return "codex_auth_json";
      }
    } catch {
      // fall through
    }
    return guestKind === "codex" ? "codex_auth_json" : "credentials_json";
  }
  if (trimmed.startsWith("sk-ant-oat")) return "oauth_token";
  return "api_key";
}

interface ProfileFormState {
  id: string;
  label: string;
  guest_kind: GuestKind;
  enabled: boolean;
  is_default: boolean;
  guest_program: string;
  guest_args: string;
  driver_mode: DriverMode;
  model_patterns: string;
  exposed_models: string;
  kvm_rootfs_path: string;
  egress_allow: string;
  egress_proxy_id: string;
  upstream_proxy_url: string;
  egress_preflight_required: boolean;
  auto_align_timezone: boolean;
  guest_timezone: string;
  guest_locale: string;
}

function defaultFormForKind(kind: GuestKind): ProfileFormState {
  const defaultProgram =
    kind === "codex" ? "codex" : kind === "antigravity" ? "agy" : "claude";
  const defaultDriver: DriverMode = kind === "codex" ? "per-turn" : "persistent";
  return {
    id: "",
    label: "",
    guest_kind: kind,
    enabled: true,
    is_default: false,
    guest_program: defaultProgram,
    guest_args: "",
    driver_mode: defaultDriver,
    model_patterns: "",
    exposed_models: "",
    kvm_rootfs_path: "",
    egress_allow: "",
    egress_proxy_id: "",
    upstream_proxy_url: "",
    egress_preflight_required: false,
    auto_align_timezone: true,
    guest_timezone: "",
    guest_locale: "",
  };
}

function profileToForm(p: ProfileView): ProfileFormState {
  return {
    id: p.id,
    label: p.label,
    guest_kind: p.guest_kind,
    enabled: p.enabled,
    is_default: p.is_default,
    guest_program: p.guest_program,
    guest_args: formatLines(p.guest_args),
    driver_mode: p.driver_mode,
    model_patterns: formatLines(p.model_patterns),
    exposed_models: formatLines(p.exposed_models),
    kvm_rootfs_path: p.kvm_rootfs_path ?? "",
    egress_allow: formatLines(p.egress_allow),
    egress_proxy_id: p.egress_proxy_id ?? "",
    upstream_proxy_url: p.upstream_proxy_url ?? "",
    egress_preflight_required: Boolean(p.egress_preflight_required),
    auto_align_timezone: p.auto_align_timezone ?? true,
    guest_timezone: p.guest_timezone ?? "",
    guest_locale: p.guest_locale ?? "",
  };
}

function formToPayload(form: ProfileFormState): GuestProfileInput {
  const proxyId = form.egress_proxy_id.trim() || null;
  const id = form.id.trim() || generateProfileId(form.guest_kind, form.label);
  return {
    id,
    label: form.label.trim() || agentTitle(form.guest_kind),
    guest_kind: form.guest_kind,
    enabled: form.enabled,
    is_default: form.is_default,
    guest_program: form.guest_program.trim() || null,
    guest_args: parseListInput(form.guest_args),
    driver_mode: form.driver_mode,
    model_patterns: parseListInput(form.model_patterns),
    exposed_models: parseListInput(form.exposed_models),
    kvm_rootfs_path: form.kvm_rootfs_path.trim() || null,
    egress_allow: parseListInput(form.egress_allow),
    egress_proxy_id: proxyId,
    upstream_proxy_url: proxyId ? null : (form.upstream_proxy_url.trim() || null),
    egress_preflight_required: Boolean(proxyId),
    auto_align_timezone: true,
    guest_timezone: form.guest_timezone.trim() || null,
    guest_locale: form.guest_locale.trim() || null,
  };
}

export function ProfilesPage() {
  const { t } = useI18n();
  const queryClient = useQueryClient();
  const [search, setSearch] = useState("");
  const [pageError, setPageError] = useState<string | null>(null);

  // Edit / Create dialog state
  const [editorOpen, setEditorOpen] = useState(false);
  const [editingId, setEditingId] = useState<string | null>(null);
  const [form, setForm] = useState<ProfileFormState>(() =>
    defaultFormForKind("claude"),
  );
  const [editorError, setEditorError] = useState<string | null>(null);

  // Auth dialog state
  const [authProfile, setAuthProfile] = useState<ProfileView | null>(null);
  const [authSecret, setAuthSecret] = useState("");
  const [authError, setAuthError] = useState<string | null>(null);
  const [oauthStart, setOauthStart] = useState<OAuthStartResponse | null>(null);
  const [oauthCallback, setOauthCallback] = useState("");
  const [deviceStart, setDeviceStart] =
    useState<DeviceAuthStartResponse | null>(null);
  const [deviceStatus, setDeviceStatus] =
    useState<DeviceAuthStatusResponse | null>(null);

  // Identity & Preflight dialog state
  const [inspectProfile, setInspectProfile] = useState<ProfileView | null>(
    null,
  );
  const [inspectError, setInspectError] = useState<string | null>(null);

  // Delete dialog state
  const [deletingProfile, setDeletingProfile] = useState<ProfileView | null>(
    null,
  );

  const profilesQuery = useQuery({
    queryKey: ["profiles"],
    queryFn: vatApi.listProfiles,
    refetchInterval: 8_000,
  });

  const proxiesQuery = useQuery({
    queryKey: ["egress-proxies"],
    queryFn: vatApi.listEgressProxies,
  });
  const managedProxies = proxiesQuery.data?.proxies ?? [];

  const invalidateAll = () => {
    queryClient.invalidateQueries({ queryKey: ["profiles"] });
    queryClient.invalidateQueries({ queryKey: ["overview"] });
    queryClient.invalidateQueries({ queryKey: ["models"] });
    queryClient.invalidateQueries({ queryKey: ["health"] });
  };

  const saveMutation = useMutation({
    mutationFn: async (input: { isEdit: boolean; payload: GuestProfileInput }) =>
      input.isEdit
        ? vatApi.updateProfile(input.payload.id, input.payload)
        : vatApi.createProfile(input.payload),
    onSuccess: () => {
      setEditorOpen(false);
      setEditorError(null);
      setPageError(null);
      invalidateAll();
    },
    onError: (err: Error) => {
      setEditorError(err.message);
    },
  });

  const quickUpdateMutation = useMutation({
    mutationFn: async (p: ProfileView) =>
      vatApi.updateProfile(p.id, formToPayload(profileToForm(p))),
    onSuccess: () => {
      setPageError(null);
      invalidateAll();
    },
    onError: (err: Error) => setPageError(err.message),
  });

  const deleteMutation = useMutation({
    mutationFn: (id: string) => vatApi.deleteProfile(id),
    onSuccess: () => {
      setDeletingProfile(null);
      setPageError(null);
      invalidateAll();
    },
    onError: (err: Error) => {
      setDeletingProfile(null);
      setPageError(err.message);
    },
  });

  const saveAuthMutation = useMutation({
    mutationFn: (vars: {
      id: string;
      mode: AuthMode;
      secret: string;
      label: string;
    }) =>
      vatApi.updateProfileAuth(vars.id, {
        mode: vars.mode,
        secret: vars.secret.trim() || null,
        label: vars.label.trim() || null,
      }),
    onSuccess: () => {
      setAuthSecret("");
      setAuthError(null);
      setAuthProfile(null);
      invalidateAll();
    },
    onError: (err: Error) => setAuthError(err.message),
  });

  const clearAuthMutation = useMutation({
    mutationFn: (id: string) => vatApi.clearProfileAuth(id),
    onSuccess: () => {
      setAuthError(null);
      setAuthProfile(null);
      invalidateAll();
    },
    onError: (err: Error) => setAuthError(err.message),
  });

  const rotateIdentityMutation = useMutation({
    mutationFn: (id: string) => vatApi.rotateProfileIdentity(id),
    onSuccess: (updated) => {
      setInspectError(null);
      setPageError(null);
      setInspectProfile((prev) => (prev?.id === updated.id ? updated : prev));
      invalidateAll();
    },
    onError: (err: Error) => {
      setInspectError(err.message);
      setPageError(err.message);
    },
  });

  const preflightMutation = useMutation({
    mutationFn: (id: string) => vatApi.runProfilePreflight(id),
    onSuccess: (updated) => {
      setInspectError(null);
      setPageError(null);
      setInspectProfile((prev) => (prev?.id === updated.id ? updated : prev));
      invalidateAll();
    },
    onError: (err: Error) => {
      setInspectError(err.message);
      setPageError(err.message);
    },
  });

  const filteredProfiles = useMemo(() => {
    const list = profilesQuery.data?.profiles ?? [];
    const q = search.trim().toLowerCase();
    if (!q) return list;
    return list.filter(
      (p) =>
        p.id.toLowerCase().includes(q) ||
        p.label.toLowerCase().includes(q) ||
        p.guest_kind.toLowerCase().includes(q) ||
        p.effective_model_patterns.some((m) => m.toLowerCase().includes(q)),
    );
  }, [profilesQuery.data, search]);

  const openCreate = () => {
    setEditingId(null);
    const defaultProxyId =
      managedProxies.find((px) => px.probe_status?.state === "passed")?.id ??
      managedProxies[0]?.id ??
      "";
    setForm({ ...defaultFormForKind("claude"), egress_proxy_id: defaultProxyId });
    setEditorError(null);
    setEditorOpen(true);
  };

  const openEdit = (p: ProfileView) => {
    setEditingId(p.id);
    setForm(profileToForm(p));
    setEditorError(null);
    setEditorOpen(true);
  };

  const openAuth = (p: ProfileView) => {
    setAuthProfile(p);
    setAuthSecret("");
    setAuthError(null);
    setOauthStart(null);
    setOauthCallback("");
    setDeviceStart(null);
    setDeviceStatus(null);
  };

  const columns = useMemo<ColumnDef<ProfileView>[]>(
    () => [
      {
        accessorKey: "id",
        header: t("profilesColId"),
        cell: ({ row }) => {
          const p = row.original;
          return (
            <div className="space-y-0.5 min-w-[120px]">
              <div className="flex items-center gap-1.5 flex-wrap">
                <span className="font-mono text-xs font-semibold">{p.id}</span>
                {p.is_default && (
                  <Badge variant="default" className="text-[10px] whitespace-nowrap shrink-0">
                    {t("statusDefault")}
                  </Badge>
                )}
              </div>
              <div className="text-xs text-muted-foreground truncate max-w-[160px]">{p.label}</div>
            </div>
          );
        },
      },
      {
        accessorKey: "guest_kind",
        header: t("profilesTypeLabel"),
        cell: ({ row }) => (
          <Badge variant="secondary" className="text-xs whitespace-nowrap">
            {agentTitle(row.original.guest_kind)}
          </Badge>
        ),
      },
      {
        id: "auth",
        header: t("profilesColAuth"),
        cell: ({ row }) => {
          const a = row.original.auth;
          return (
            <div className="space-y-0.5">
              <Badge
                variant={a.configured ? "default" : "muted"}
                className="text-[11px] whitespace-nowrap"
              >
                {a.configured
                  ? a.expired
                    ? t("statusExpired")
                    : t("statusConfigured")
                  : t("statusUnconfigured")}
              </Badge>
              {a.masked_preview && (
                <div className="font-mono text-[11px] text-muted-foreground truncate max-w-[110px]">
                  {a.masked_preview}
                </div>
              )}
            </div>
          );
        },
      },
      {
        id: "egress",
        header: t("profilesColEgress"),
        cell: ({ row }) => {
          const p = row.original;
          const pf = p.egress_preflight_status;
          return (
            <div className="space-y-0.5 min-w-[130px]">
              <div className="flex items-center gap-1 flex-wrap">
                <Badge
                  variant={p.egress_gate_open ? "secondary" : "default"}
                  className="text-[10px] whitespace-nowrap"
                >
                  {p.egress_gate_open
                    ? t("egressGateOpen")
                    : t("egressGateClosed")}
                </Badge>
                {pf?.country_code && (
                  <Badge variant="outline" className="font-mono text-[10px] whitespace-nowrap">
                    {pf.country_code}
                  </Badge>
                )}
              </div>
              {p.egress_proxy && (
                <div className="text-[11px] font-medium truncate max-w-[170px]" title={p.egress_proxy.proxy_hint}>
                  {p.egress_proxy.label}
                </div>
              )}
              <div className="font-mono text-[11px] text-muted-foreground truncate max-w-[170px]">
                {pf?.exit_ip ?? p.effective_timezone ?? "—"}
                {pf?.exit_ip && p.effective_timezone
                  ? ` · ${p.effective_timezone}`
                  : ""}
              </div>
            </div>
          );
        },
      },
      {
        id: "status",
        header: t("profilesColStatus"),
        cell: ({ row }) => {
          const p = row.original;
          return (
            <div className="flex items-center gap-1.5 whitespace-nowrap">
              <Switch
                checked={p.enabled}
                onCheckedChange={(checked) =>
                  quickUpdateMutation.mutate({ ...p, enabled: checked })
                }
                aria-label={t("fieldEnabled")}
              />
            </div>
          );
        },
      },
      {
        id: "actions",
        header: t("profilesColActions"),
        cell: ({ row }) => {
          const p = row.original;
          return (
            <div className="flex items-center gap-1 whitespace-nowrap">
              <Button
                variant="ghost"
                size="icon"
                disabled={p.is_default}
                title={p.is_default ? t("statusDefault") : t("profilesSetDefault")}
                onClick={() =>
                  quickUpdateMutation.mutate({
                    ...p,
                    is_default: true,
                    enabled: true,
                  })
                }
              >
                <Star className={p.is_default ? "h-3.5 w-3.5 fill-current" : "h-3.5 w-3.5"} />
              </Button>
              <Button
                variant="outline"
                size="sm"
                onClick={() => openAuth(p)}
              >
                <KeyRound className="h-3.5 w-3.5" />
                <span>{t("profilesAuth")}</span>
              </Button>
              <Button
                variant="ghost"
                size="icon"
                title={t("identityInspect")}
                aria-label={t("identityInspect")}
                onClick={() => {
                  setInspectError(null);
                  setInspectProfile(p);
                }}
              >
                <Fingerprint className="h-3.5 w-3.5" />
              </Button>
              <Button
                variant="ghost"
                size="icon"
                title={t("profilesEdit")}
                aria-label={t("profilesEdit")}
                onClick={() => openEdit(p)}
              >
                <Pencil className="h-3.5 w-3.5" />
              </Button>
              <Button
                variant="ghost"
                size="icon"
                title={t("profilesDelete")}
                aria-label={t("profilesDelete")}
                onClick={() => setDeletingProfile(p)}
              >
                <Trash2 className="h-3.5 w-3.5" />
              </Button>
            </div>
          );
        },
      },
    ],
    [t, quickUpdateMutation],
  );

  return (
    <div className="space-y-4">
      <div className="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
        <div>
          <h2 className="text-lg font-semibold tracking-tight">
            {t("profilesTitle")}
          </h2>
          <p className="text-sm text-muted-foreground">{t("profilesDesc")}</p>
        </div>
        <Button onClick={openCreate} className="w-full sm:w-auto shrink-0">
          <Plus className="h-4 w-4" />
          <span>{t("profilesAdd")}</span>
        </Button>
      </div>

      {(pageError || profilesQuery.isError) && (
        <Alert variant="error">
          {pageError ?? (profilesQuery.error as Error).message}
        </Alert>
      )}

      <div className="flex items-center gap-3">
        <Input
          className="sm:max-w-sm"
          value={search}
          onChange={(e) => setSearch(e.target.value)}
          placeholder={t("profilesSearchPlaceholder")}
        />
      </div>

      {/* Desktop table */}
      <div className="hidden md:block">
        <DataTable
          columns={columns}
          data={filteredProfiles}
          emptyMessage={t("loading")}
        />
      </div>

      {/* Mobile card list */}
      <div className="space-y-3 md:hidden">
        {filteredProfiles.length === 0 ? (
          <div className="rounded-xl border border-border bg-background px-4 py-8 text-center text-sm text-muted-foreground">
            {t("loading")}
          </div>
        ) : (
          filteredProfiles.map((p) => {
            const pf = p.egress_preflight_status;
            return (
              <div
                key={p.id}
                className="rounded-xl border border-border bg-background p-4 space-y-3"
              >
                <div className="flex items-start justify-between gap-2">
                  <div className="min-w-0 space-y-0.5">
                    <div className="flex items-center gap-1.5 flex-wrap">
                      <span className="font-mono text-sm font-semibold">{p.id}</span>
                      {p.is_default && (
                        <Badge variant="default" className="text-[10px] whitespace-nowrap">
                          {t("statusDefault")}
                        </Badge>
                      )}
                      <Badge variant="secondary" className="font-mono text-[11px] whitespace-nowrap">
                        {p.guest_kind}
                      </Badge>
                    </div>
                    <div className="text-xs text-muted-foreground">
                      {p.label} · <span className="font-mono">{p.guest_program}</span> ({p.driver_mode})
                    </div>
                  </div>
                  <Switch
                    checked={p.enabled}
                    onCheckedChange={(checked) =>
                      quickUpdateMutation.mutate({ ...p, enabled: checked })
                    }
                    aria-label={t("fieldEnabled")}
                  />
                </div>

                <div className="flex flex-wrap items-center gap-1.5">
                  <Badge
                    variant={p.auth.configured ? "default" : "muted"}
                    className="text-[11px] whitespace-nowrap"
                  >
                    {p.auth.configured
                      ? p.auth.expired
                        ? t("statusExpired")
                        : t("statusConfigured")
                      : t("statusUnconfigured")}
                  </Badge>
                  <Badge
                    variant={p.egress_gate_open ? "secondary" : "default"}
                    className="text-[11px] whitespace-nowrap"
                  >
                    {p.egress_gate_open ? t("egressGateOpen") : t("egressGateClosed")}
                  </Badge>
                  {p.egress_proxy && (
                    <Badge variant="outline" className="text-[11px] max-w-full truncate">
                      {p.egress_proxy.label}
                    </Badge>
                  )}
                  {pf?.country_code && (
                    <Badge variant="outline" className="font-mono text-[11px] whitespace-nowrap">
                      {pf.country_code}
                    </Badge>
                  )}
                </div>

                <div className="flex flex-wrap items-center gap-2 pt-2 border-t border-border">
                  <Button
                    variant="outline"
                    size="sm"
                    onClick={() => openAuth(p)}
                  >
                    <KeyRound className="h-3.5 w-3.5" />
                    <span>{t("profilesAuth")}</span>
                  </Button>
                  <Button
                    variant="outline"
                    size="sm"
                    onClick={() => {
                      setInspectError(null);
                      setInspectProfile(p);
                    }}
                  >
                    <Fingerprint className="h-3.5 w-3.5" />
                    <span>{t("identityInspect")}</span>
                  </Button>
                  <Button
                    variant="outline"
                    size="sm"
                    onClick={() => openEdit(p)}
                  >
                    <Pencil className="h-3.5 w-3.5" />
                    <span>{t("profilesEdit")}</span>
                  </Button>
                  {!p.is_default && (
                    <Button
                      variant="ghost"
                      size="icon"
                      title={t("profilesSetDefault")}
                      onClick={() =>
                        quickUpdateMutation.mutate({
                          ...p,
                          is_default: true,
                          enabled: true,
                        })
                      }
                    >
                      <Star className="h-3.5 w-3.5" />
                    </Button>
                  )}
                  <Button
                    variant="ghost"
                    size="icon"
                    title={t("profilesDelete")}
                    onClick={() => setDeletingProfile(p)}
                  >
                    <Trash2 className="h-3.5 w-3.5" />
                  </Button>
                </div>
              </div>
            );
          })
        )}
      </div>

      {/* Create / Edit Guest Profile Dialog */}
      <Dialog open={editorOpen} onOpenChange={setEditorOpen}>
        <DialogContent className="max-w-md">
          <DialogHeader>
            <DialogTitle>
              {editingId ? t("profilesDialogEdit") : t("profilesDialogCreate")}
            </DialogTitle>
            <DialogDescription>{t("profilesAutoDefaultsHint")}</DialogDescription>
          </DialogHeader>

          {editorError && <Alert variant="error">{editorError}</Alert>}

          <div className="space-y-4">
            {!editingId ? (
              <div className="space-y-1.5">
                <label className="text-xs font-medium">
                  {t("profilesTypeLabel")}
                </label>
                <div className="grid grid-cols-3 gap-2">
                  {AGENT_OPTIONS.map((opt) => {
                    const selected = form.guest_kind === opt.kind;
                    const defaultProg =
                      opt.kind === "codex"
                        ? "codex"
                        : opt.kind === "antigravity"
                          ? "agy"
                          : "claude";
                    const defaultDrv: DriverMode =
                      opt.kind === "codex" ? "per-turn" : "persistent";
                    return (
                      <button
                        key={opt.kind}
                        type="button"
                        onClick={() =>
                          setForm({
                            ...form,
                            guest_kind: opt.kind,
                            guest_program: defaultProg,
                            driver_mode: defaultDrv,
                          })
                        }
                        className={`rounded-lg border px-3 py-2.5 text-left transition-colors cursor-pointer ${
                          selected
                            ? "border-primary bg-primary text-primary-foreground"
                            : "border-border bg-background hover:bg-muted"
                        }`}
                      >
                        <div className="text-xs font-semibold leading-tight">
                          {opt.title}
                        </div>
                        <div
                          className={`mt-0.5 text-[11px] ${
                            selected
                              ? "text-primary-foreground/75"
                              : "text-muted-foreground"
                          }`}
                        >
                          {opt.subtitle}
                        </div>
                      </button>
                    );
                  })}
                </div>
              </div>
            ) : (
              <div className="flex items-center justify-between rounded-md border bg-muted/30 px-3 py-2 text-xs">
                <span className="text-muted-foreground">
                  {t("profilesTypeLabel")}
                </span>
                <Badge variant="secondary">{agentTitle(form.guest_kind)}</Badge>
              </div>
            )}

            <div className="space-y-1.5">
              <label className="text-xs font-medium">{t("fieldLabel")}</label>
              <Input
                value={form.label}
                onChange={(e) => setForm({ ...form, label: e.target.value })}
                placeholder={t("profilesNamePlaceholder")}
              />
            </div>

            <div className="space-y-1.5">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <label className="text-xs font-medium">
                  {t("profilesFieldEgressProxy")}
                </label>
                <Link
                  to="/proxies"
                  onClick={() => setEditorOpen(false)}
                  className="text-xs underline text-muted-foreground hover:text-foreground"
                >
                  {t("profilesManageProxiesLink")}
                </Link>
              </div>
              <Select
                value={form.egress_proxy_id || "__none__"}
                onValueChange={(val) =>
                  setForm({
                    ...form,
                    egress_proxy_id: val === "__none__" ? "" : val,
                  })
                }
              >
                <SelectTrigger>
                  <SelectValue placeholder={t("profilesNoEgressProxy")} />
                </SelectTrigger>
                <SelectContent>
                  <SelectItem value="__none__">
                    {t("profilesNoEgressProxy")}
                  </SelectItem>
                  {managedProxies.map((px) => {
                    const st = px.probe_status;
                    const suffix =
                      st?.state === "passed" && st.exit_ip
                        ? ` · ${st.exit_ip}${st.country_code ? ` (${st.country_code})` : ""}`
                        : "";
                    return (
                      <SelectItem key={px.id} value={px.id}>
                        {px.label}
                        {suffix}
                      </SelectItem>
                    );
                  })}
                </SelectContent>
              </Select>
            </div>
          </div>

          <DialogFooter>
            <Button variant="outline" onClick={() => setEditorOpen(false)}>
              {t("actionCancel")}
            </Button>
            <Button
              disabled={saveMutation.isPending}
              onClick={() =>
                saveMutation.mutate({
                  isEdit: Boolean(editingId),
                  payload: formToPayload(form),
                })
              }
            >
              {t("actionSave")}
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>

      {/* Profile Credentials Dialog */}
      <Dialog
        open={Boolean(authProfile)}
        onOpenChange={(open) => !open && setAuthProfile(null)}
      >
        <DialogContent>
          <DialogHeader>
            <DialogTitle>
              {t("authDialogTitle")} ·{" "}
              <span className="font-mono">{authProfile?.id}</span>
            </DialogTitle>
            <DialogDescription>
              {authProfile?.label} ({authProfile?.guest_kind})
            </DialogDescription>
          </DialogHeader>

          {authError && <Alert variant="error">{authError}</Alert>}

          {authProfile && (
            <div className="space-y-2">
              <div className="flex flex-wrap items-center justify-between gap-2 rounded-md border bg-muted/40 px-3 py-2 text-xs">
                <span>{t("authCurrentStatus")}</span>
                <div className="flex items-center gap-2 font-mono">
                  <Badge
                    variant={authProfile.auth.configured ? "default" : "muted"}
                  >
                    {authProfile.auth.configured
                      ? authProfile.auth.mode
                      : t("statusUnconfigured")}
                  </Badge>
                  {authProfile.auth.masked_preview && (
                    <span>{authProfile.auth.masked_preview}</span>
                  )}
                </div>
              </div>

              {authProfile.egress_proxy ? (
                <div className="rounded-md border bg-muted/30 px-3 py-2 text-xs space-y-1.5">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <span>
                      {t("authProxyBannerBound")}{" "}
                      <span className="font-medium">{authProfile.egress_proxy.label}</span>{" "}
                      <span className="font-mono text-muted-foreground">
                        ({authProfile.egress_proxy.proxy_hint})
                      </span>
                    </span>
                    {authProfile.egress_proxy.probe_status?.state === "passed" ? (
                      <Badge variant="default" className="font-mono text-[10px]">
                        {authProfile.egress_proxy.probe_status.exit_ip}
                        {authProfile.egress_proxy.probe_status.country_code
                          ? ` (${authProfile.egress_proxy.probe_status.country_code})`
                          : ""}
                      </Badge>
                    ) : (
                      <Button
                        size="sm"
                        variant="outline"
                        disabled={preflightMutation.isPending}
                        onClick={async () => {
                          try {
                            setAuthError(null);
                            const updated = await vatApi.runProfilePreflight(authProfile.id);
                            setAuthProfile(updated);
                            invalidateAll();
                          } catch (err) {
                            setAuthError((err as Error).message);
                          }
                        }}
                      >
                        {t("authProxyProbeNow")}
                      </Button>
                    )}
                  </div>
                  {authProfile.egress_proxy.probe_status?.state !== "passed" && (
                    <div className="text-[11px] text-muted-foreground">
                      {t("authProxyBannerUnverified")}
                    </div>
                  )}
                </div>
              ) : (
                <Alert variant="error" className="flex flex-col gap-2 sm:flex-row sm:items-center sm:justify-between">
                  <span className="text-xs leading-relaxed">{t("authProxyBannerUnbound")}</span>
                  <Button
                    asChild
                    size="sm"
                    variant="outline"
                    className="shrink-0"
                    onClick={() => setAuthProfile(null)}
                  >
                    <Link to="/proxies">{t("authProxyGoBind")}</Link>
                  </Button>
                </Alert>
              )}
            </div>
          )}

          {authProfile?.guest_kind === "codex" ? (
            <Tabs defaultValue="codex_oauth">
              <TabsList>
                <TabsTrigger value="codex_oauth">
                  {t("authOneClickTab")}
                </TabsTrigger>
                <TabsTrigger value="manual">
                  {t("authManualPasteTab")}
                </TabsTrigger>
              </TabsList>

              <TabsContent value="codex_oauth" className="space-y-4">
                <div className="flex flex-wrap gap-2">
                  <Button
                    onClick={async () => {
                      try {
                        setAuthError(null);
                        const started = await vatApi.startProfileDeviceAuth(
                          authProfile.id,
                          authProfile.label,
                        );
                        setDeviceStart(started);
                        setDeviceStatus(null);
                      } catch (err) {
                        setAuthError((err as Error).message);
                      }
                    }}
                  >
                    {t("authDeviceStart")}
                  </Button>
                  <Button
                    variant="outline"
                    onClick={async () => {
                      try {
                        setAuthError(null);
                        const started = await vatApi.startOAuth(
                          authProfile.label,
                        );
                        setOauthStart(started);
                      } catch (err) {
                        setAuthError((err as Error).message);
                      }
                    }}
                  >
                    {t("authOAuthStart")}
                  </Button>
                </div>

                {deviceStart && (
                  <div className="space-y-2 rounded-md border p-3 text-xs">
                    <div>
                      <span className="text-muted-foreground">
                        {t("authDeviceCode")}:{" "}
                      </span>
                      <span className="font-mono text-sm font-bold">
                        {deviceStart.user_code}
                      </span>
                    </div>
                    <a
                      href={deviceStart.verification_url}
                      target="_blank"
                      rel="noreferrer"
                      className="block break-all font-mono underline"
                    >
                      {deviceStart.verification_url}
                    </a>
                    <div className="flex items-center gap-2 pt-1">
                      <Button
                        size="sm"
                        variant="outline"
                        onClick={async () => {
                          try {
                            const st = await vatApi.pollDeviceAuth(
                              deviceStart.session_id,
                              authProfile.id,
                            );
                            setDeviceStatus(st);
                            if (st.status === "completed") {
                              invalidateAll();
                            }
                          } catch (err) {
                            setAuthError((err as Error).message);
                          }
                        }}
                      >
                        {t("refresh")}
                      </Button>
                      {deviceStatus && (
                        <Badge variant="outline" className="font-mono">
                          {deviceStatus.status}
                        </Badge>
                      )}
                    </div>
                  </div>
                )}

                {oauthStart && (
                  <div className="space-y-3 rounded-md border p-3 text-xs">
                    <a
                      href={oauthStart.authorize_url}
                      target="_blank"
                      rel="noreferrer"
                      className="block break-all font-mono underline"
                    >
                      {oauthStart.authorize_url}
                    </a>
                    <Input
                      value={oauthCallback}
                      onChange={(e) => setOauthCallback(e.target.value)}
                      placeholder={t("authOAuthCallbackUrl")}
                    />
                    <Button
                      size="sm"
                      onClick={async () => {
                        try {
                          setAuthError(null);
                          await vatApi.completeProfileOAuth(authProfile.id, {
                            session_id: oauthStart.session_id,
                            callback_url: oauthCallback.trim(),
                            label: authProfile.label,
                          });
                          setAuthProfile(null);
                          invalidateAll();
                        } catch (err) {
                          setAuthError((err as Error).message);
                        }
                      }}
                    >
                      {t("authOAuthComplete")}
                    </Button>
                  </div>
                )}
              </TabsContent>

              <TabsContent value="manual" className="space-y-4">
                <div className="space-y-1.5">
                  <label className="text-xs font-medium">
                    {t("authAutoPasteLabel")}
                  </label>
                  <Textarea
                    className="font-mono text-xs min-h-[110px]"
                    value={authSecret}
                    onChange={(e) => setAuthSecret(e.target.value)}
                    placeholder={t("authAutoPastePlaceholder")}
                  />
                </div>
                <DialogFooter>
                  {authProfile.auth.configured && (
                    <Button
                      variant="destructive"
                      disabled={clearAuthMutation.isPending}
                      onClick={() => clearAuthMutation.mutate(authProfile.id)}
                    >
                      {t("authClear")}
                    </Button>
                  )}
                  <Button
                    disabled={saveAuthMutation.isPending || !authSecret.trim()}
                    onClick={() =>
                      saveAuthMutation.mutate({
                        id: authProfile.id,
                        mode: detectAuthMode(authProfile.guest_kind, authSecret),
                        secret: authSecret,
                        label: authProfile.label,
                      })
                    }
                  >
                    {t("authSave")}
                  </Button>
                </DialogFooter>
              </TabsContent>
            </Tabs>
          ) : (
            authProfile && (
              <div className="space-y-4">
                <div className="space-y-1.5">
                  <label className="text-xs font-medium">
                    {t("authAutoPasteLabel")}
                  </label>
                  <Textarea
                    className="font-mono text-xs min-h-[110px]"
                    value={authSecret}
                    onChange={(e) => setAuthSecret(e.target.value)}
                    placeholder={t("authAutoPastePlaceholder")}
                  />
                </div>
                <DialogFooter>
                  {authProfile.auth.configured && (
                    <Button
                      variant="destructive"
                      disabled={clearAuthMutation.isPending}
                      onClick={() => clearAuthMutation.mutate(authProfile.id)}
                    >
                      {t("authClear")}
                    </Button>
                  )}
                  <Button
                    disabled={saveAuthMutation.isPending || !authSecret.trim()}
                    onClick={() =>
                      saveAuthMutation.mutate({
                        id: authProfile.id,
                        mode: detectAuthMode(authProfile.guest_kind, authSecret),
                        secret: authSecret,
                        label: authProfile.label,
                      })
                    }
                  >
                    {t("authSave")}
                  </Button>
                </DialogFooter>
              </div>
            )
          )}
        </DialogContent>
      </Dialog>

      {/* Hardware Identity & Egress Preflight Dialog */}
      <Dialog
        open={Boolean(inspectProfile)}
        onOpenChange={(open) => !open && setInspectProfile(null)}
      >
        <DialogContent className="max-w-2xl">
          <DialogHeader>
            <DialogTitle>
              {t("identityDialogTitle")} ·{" "}
              <span className="font-mono">{inspectProfile?.id}</span>
            </DialogTitle>
            <DialogDescription>
              {inspectProfile?.label} ({inspectProfile?.guest_kind})
            </DialogDescription>
          </DialogHeader>

          {inspectError && <Alert variant="error">{inspectError}</Alert>}

          {inspectProfile && (
            <div className="space-y-5 text-xs">
              <div className="rounded-md border p-4 space-y-3">
                <div className="flex items-center justify-between gap-2">
                  <div className="flex items-center gap-2 font-medium text-sm">
                    <Fingerprint className="h-4 w-4" />
                    <span>{t("identitySectionTitle")}</span>
                  </div>
                  <Button
                    size="sm"
                    variant="outline"
                    disabled={rotateIdentityMutation.isPending}
                    onClick={() =>
                      rotateIdentityMutation.mutate(inspectProfile.id)
                    }
                  >
                    <RefreshCw className="h-3.5 w-3.5" />
                    <span>
                      {rotateIdentityMutation.isPending
                        ? t("identityRotating")
                        : t("identityRotate")}
                    </span>
                  </Button>
                </div>

                {inspectProfile.guest_identity ? (
                  <div className="grid gap-2.5 sm:grid-cols-2 font-mono">
                    <div>
                      <div className="font-sans text-muted-foreground">
                        {t("identityHostname")}
                      </div>
                      <div className="mt-0.5 font-medium">
                        {inspectProfile.guest_identity.hostname}
                      </div>
                    </div>
                    <div>
                      <div className="font-sans text-muted-foreground">
                        {t("identityHardware")}
                      </div>
                      <div className="mt-0.5">
                        {inspectProfile.guest_identity.manufacturer} ·{" "}
                        {inspectProfile.guest_identity.product_name} (
                        {inspectProfile.guest_identity.board_product})
                      </div>
                    </div>
                    <div>
                      <div className="font-sans text-muted-foreground">
                        {t("identityUuid")}
                      </div>
                      <div className="mt-0.5 break-all">
                        {inspectProfile.guest_identity.vm_uuid}
                      </div>
                    </div>
                    <div>
                      <div className="font-sans text-muted-foreground">
                        {t("identityMachineId")}
                      </div>
                      <div className="mt-0.5 break-all">
                        {inspectProfile.guest_identity.machine_id}
                      </div>
                    </div>
                    <div className="sm:col-span-2">
                      <div className="font-sans text-muted-foreground">
                        {t("identitySerials")}
                      </div>
                      <div className="mt-0.5 break-all">
                        {inspectProfile.guest_identity.system_serial} /{" "}
                        {inspectProfile.guest_identity.board_serial} /{" "}
                        {inspectProfile.guest_identity.chassis_serial}
                      </div>
                    </div>
                  </div>
                ) : (
                  <div className="text-muted-foreground">—</div>
                )}
              </div>

              <div className="rounded-md border p-4 space-y-3">
                <div className="flex items-center justify-between gap-2">
                  <div className="flex items-center gap-2 font-medium text-sm">
                    <Globe className="h-4 w-4" />
                    <span>{t("egressPreflightSectionTitle")}</span>
                  </div>
                  <Button
                    size="sm"
                    disabled={preflightMutation.isPending}
                    onClick={() => preflightMutation.mutate(inspectProfile.id)}
                  >
                    <ShieldCheck className="h-3.5 w-3.5" />
                    <span>
                      {preflightMutation.isPending
                        ? t("egressPreflightRunning")
                        : t("egressPreflightRun")}
                    </span>
                  </Button>
                </div>

                <div className="flex flex-wrap items-center gap-2">
                  <Badge
                    variant={
                      inspectProfile.egress_gate_open ? "secondary" : "default"
                    }
                  >
                    {inspectProfile.egress_gate_open
                      ? t("egressGateOpen")
                      : t("egressGateClosed")}
                  </Badge>
                  <Badge variant="outline">
                    {inspectProfile.egress_preflight_status?.state === "passed"
                      ? t("egressPreflightPassed")
                      : inspectProfile.egress_preflight_status?.state ===
                          "failed"
                        ? t("egressPreflightFailed")
                        : t("egressPreflightUnverified")}
                  </Badge>
                </div>

                <div className="grid gap-2.5 sm:grid-cols-2 font-mono">
                  <div>
                    <div className="font-sans text-muted-foreground">
                      {t("egressExitIp")}
                    </div>
                    <div className="mt-0.5">
                      {inspectProfile.egress_preflight_status?.exit_ip ?? "—"}
                      {inspectProfile.egress_preflight_status?.country_code
                        ? ` (${inspectProfile.egress_preflight_status.country_code})`
                        : ""}
                    </div>
                  </div>
                  <div>
                    <div className="font-sans text-muted-foreground">
                      {t("egressEffectiveTz")}
                    </div>
                    <div className="mt-0.5">
                      {inspectProfile.effective_timezone ?? "—"} /{" "}
                      {inspectProfile.effective_locale ?? "—"}
                    </div>
                  </div>
                  <div>
                    <div className="font-sans text-muted-foreground">
                      {t("egressViaProxy")}
                    </div>
                    <div className="mt-0.5 break-all">
                      {inspectProfile.egress_preflight_status?.proxy_redacted ??
                        (inspectProfile.upstream_proxy_url
                          ? inspectProfile.upstream_proxy_url
                          : "direct")}
                    </div>
                  </div>
                  <div>
                    <div className="font-sans text-muted-foreground">
                      {t("egressLatency")}
                    </div>
                    <div className="mt-0.5">
                      {inspectProfile.egress_preflight_status?.latency_ms !=
                      null
                        ? `${inspectProfile.egress_preflight_status.latency_ms} ms`
                        : "—"}
                    </div>
                  </div>
                </div>

                {inspectProfile.egress_preflight_status?.error && (
                  <Alert variant="error">
                    {inspectProfile.egress_preflight_status.error}
                  </Alert>
                )}
              </div>
            </div>
          )}
        </DialogContent>
      </Dialog>

      {/* Delete Confirmation Dialog */}
      <Dialog
        open={Boolean(deletingProfile)}
        onOpenChange={(open) => !open && setDeletingProfile(null)}
      >
        <DialogContent className="max-w-md">
          <DialogHeader>
            <DialogTitle>
              {t("profilesDelete")} ·{" "}
              <span className="font-mono">{deletingProfile?.id}</span>
            </DialogTitle>
            <DialogDescription>{t("profilesDeleteConfirm")}</DialogDescription>
          </DialogHeader>
          <DialogFooter>
            <Button
              variant="outline"
              onClick={() => setDeletingProfile(null)}
            >
              {t("actionCancel")}
            </Button>
            <Button
              variant="destructive"
              disabled={deleteMutation.isPending}
              onClick={() =>
                deletingProfile && deleteMutation.mutate(deletingProfile.id)
              }
            >
              {t("actionConfirmDelete")}
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>
    </div>
  );
}
