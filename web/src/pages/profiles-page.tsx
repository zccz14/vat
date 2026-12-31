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
  return {
    id: form.id.trim(),
    label: form.label.trim() || null,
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
    egress_proxy_id: form.egress_proxy_id.trim() || null,
    upstream_proxy_url: form.egress_proxy_id.trim() ? null : (form.upstream_proxy_url.trim() || null),
    egress_preflight_required: form.egress_preflight_required,
    auto_align_timezone: form.auto_align_timezone,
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
  const [authMode, setAuthMode] = useState<AuthMode>("api_key");
  const [authSecret, setAuthSecret] = useState("");
  const [authLabel, setAuthLabel] = useState("");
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
    setForm(defaultFormForKind("claude"));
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
    setAuthMode(
      p.guest_kind === "codex"
        ? "codex_auth_json"
        : p.auth.mode !== "none"
          ? p.auth.mode
          : "api_key",
    );
    setAuthSecret("");
    setAuthLabel(p.auth.label ?? "");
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
        id: "program",
        header: t("profilesColProgram"),
        cell: ({ row }) => (
          <div className="space-y-1">
            <div className="flex items-center gap-1.5">
              <Badge variant="secondary" className="font-mono text-[11px] whitespace-nowrap">
                {row.original.guest_kind}
              </Badge>
              <span className="font-mono text-xs">{row.original.guest_program}</span>
            </div>
            <div className="font-mono text-[11px] text-muted-foreground">
              {row.original.driver_mode}
            </div>
          </div>
        ),
      },
      {
        id: "routing",
        header: t("profilesColRouting"),
        cell: ({ row }) => (
          <div className="flex flex-wrap gap-1 max-w-[175px]">
            {row.original.effective_model_patterns.map((pat) => (
              <Badge
                key={pat}
                variant="outline"
                className="font-mono text-[11px] whitespace-nowrap"
              >
                {pat}
              </Badge>
            ))}
          </div>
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

                <div className="flex flex-wrap gap-1">
                  {p.effective_model_patterns.map((pat) => (
                    <Badge
                      key={pat}
                      variant="outline"
                      className="font-mono text-[11px] whitespace-nowrap"
                    >
                      {pat}
                    </Badge>
                  ))}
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
        <DialogContent>
          <DialogHeader>
            <DialogTitle>
              {editingId ? t("profilesDialogEdit") : t("profilesDialogCreate")}
            </DialogTitle>
            <DialogDescription>{t("profilesDesc")}</DialogDescription>
          </DialogHeader>

          {editorError && <Alert variant="error">{editorError}</Alert>}

          <div className="grid gap-4 sm:grid-cols-2">
            <div className="space-y-1.5">
              <label className="text-xs font-medium">{t("fieldId")}</label>
              <Input
                value={form.id}
                disabled={Boolean(editingId)}
                onChange={(e) => setForm({ ...form, id: e.target.value })}
                placeholder="codex-prod"
              />
              <p className="text-[11px] text-muted-foreground">
                {t("fieldIdHint")}
              </p>
            </div>

            <div className="space-y-1.5">
              <label className="text-xs font-medium">{t("fieldLabel")}</label>
              <Input
                value={form.label}
                onChange={(e) => setForm({ ...form, label: e.target.value })}
                placeholder="OpenAI Codex Production"
              />
            </div>

            <div className="space-y-1.5">
              <label className="text-xs font-medium">
                {t("fieldGuestKind")}
              </label>
              <Select
                value={form.guest_kind}
                onValueChange={(val: GuestKind) => {
                  const defaultProg =
                    val === "codex"
                      ? "codex"
                      : val === "antigravity"
                        ? "agy"
                        : "claude";
                  const defaultDrv: DriverMode =
                    val === "codex" ? "per-turn" : "persistent";
                  setForm({
                    ...form,
                    guest_kind: val,
                    guest_program: editingId ? form.guest_program : defaultProg,
                    driver_mode: editingId ? form.driver_mode : defaultDrv,
                  });
                }}
              >
                <SelectTrigger>
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  <SelectItem value="claude">claude (Claude Code)</SelectItem>
                  <SelectItem value="codex">codex (OpenAI Codex CLI)</SelectItem>
                  <SelectItem value="antigravity">
                    antigravity (Google Antigravity CLI)
                  </SelectItem>
                </SelectContent>
              </Select>
            </div>

            <div className="space-y-1.5">
              <label className="text-xs font-medium">
                {t("fieldDriverMode")}
              </label>
              <Select
                value={form.driver_mode}
                onValueChange={(val: DriverMode) =>
                  setForm({ ...form, driver_mode: val })
                }
              >
                <SelectTrigger>
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  <SelectItem value="persistent">persistent</SelectItem>
                  <SelectItem value="per-turn">per-turn</SelectItem>
                </SelectContent>
              </Select>
            </div>

            <div className="space-y-1.5">
              <label className="text-xs font-medium">
                {t("fieldGuestProgram")}
              </label>
              <Input
                value={form.guest_program}
                onChange={(e) =>
                  setForm({ ...form, guest_program: e.target.value })
                }
                placeholder="claude / codex / agy"
              />
            </div>

            <div className="space-y-1.5">
              <label className="text-xs font-medium">
                {t("fieldKvmRootfs")}
              </label>
              <Input
                value={form.kvm_rootfs_path}
                onChange={(e) =>
                  setForm({ ...form, kvm_rootfs_path: e.target.value })
                }
                placeholder="/var/lib/vat/rootfs-codex.ext4"
              />
            </div>

            <div className="space-y-1.5">
              <label className="text-xs font-medium">
                {t("fieldModelPatterns")}
              </label>
              <Textarea
                value={form.model_patterns}
                onChange={(e) =>
                  setForm({ ...form, model_patterns: e.target.value })
                }
                placeholder="gpt-*, o3*"
              />
            </div>

            <div className="space-y-1.5">
              <label className="text-xs font-medium">
                {t("fieldExposedModels")}
              </label>
              <Textarea
                value={form.exposed_models}
                onChange={(e) =>
                  setForm({ ...form, exposed_models: e.target.value })
                }
                placeholder="gpt-6.3-astra, gpt-5.4"
              />
            </div>

            <div className="space-y-1.5">
              <label className="text-xs font-medium">
                {t("fieldEgressAllow")}
              </label>
              <Textarea
                value={form.egress_allow}
                onChange={(e) =>
                  setForm({ ...form, egress_allow: e.target.value })
                }
                placeholder="api.openai.com:443"
              />
            </div>

            <div className="space-y-1.5">
              <label className="text-xs font-medium">
                {t("fieldGuestArgs")}
              </label>
              <Textarea
                value={form.guest_args}
                onChange={(e) =>
                  setForm({ ...form, guest_args: e.target.value })
                }
                placeholder="--verbose"
              />
            </div>

            <div className="space-y-1.5 sm:col-span-2">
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
                        {px.label} ({px.proxy_hint}){suffix}
                      </SelectItem>
                    );
                  })}
                </SelectContent>
              </Select>
              {!form.egress_proxy_id && form.upstream_proxy_url && (
                <div className="pt-1">
                  <Input
                    value={form.upstream_proxy_url}
                    onChange={(e) =>
                      setForm({ ...form, upstream_proxy_url: e.target.value })
                    }
                    placeholder="http://127.0.0.1:7890"
                  />
                </div>
              )}
            </div>

            <div className="space-y-1.5">
              <label className="text-xs font-medium">
                {t("fieldGuestTimezone")}
              </label>
              <Input
                value={form.guest_timezone}
                onChange={(e) =>
                  setForm({ ...form, guest_timezone: e.target.value })
                }
                placeholder="America/Los_Angeles"
              />
            </div>

            <div className="space-y-1.5">
              <label className="text-xs font-medium">
                {t("fieldGuestLocale")}
              </label>
              <Input
                value={form.guest_locale}
                onChange={(e) =>
                  setForm({ ...form, guest_locale: e.target.value })
                }
                placeholder="en_US.UTF-8"
              />
            </div>

            <div className="flex items-center justify-between rounded-md border px-3 py-2 sm:col-span-2">
              <span className="text-xs font-medium">
                {t("fieldEgressPreflightRequired")}
              </span>
              <Switch
                checked={form.egress_preflight_required}
                onCheckedChange={(v) =>
                  setForm({ ...form, egress_preflight_required: v })
                }
              />
            </div>

            <div className="flex items-center justify-between rounded-md border px-3 py-2 sm:col-span-2">
              <span className="text-xs font-medium">
                {t("fieldAutoAlignTimezone")}
              </span>
              <Switch
                checked={form.auto_align_timezone}
                onCheckedChange={(v) =>
                  setForm({ ...form, auto_align_timezone: v })
                }
              />
            </div>

            <div className="flex items-center justify-between rounded-md border px-3 py-2">
              <span className="text-xs font-medium">{t("fieldEnabled")}</span>
              <Switch
                checked={form.enabled}
                onCheckedChange={(v) => setForm({ ...form, enabled: v })}
              />
            </div>

            <div className="flex items-center justify-between rounded-md border px-3 py-2">
              <span className="text-xs font-medium">{t("fieldIsDefault")}</span>
              <Switch
                checked={form.is_default}
                onCheckedChange={(v) => setForm({ ...form, is_default: v })}
              />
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

          <Tabs defaultValue="manual">
            <TabsList>
              <TabsTrigger value="manual">{t("authOAuthTab")}</TabsTrigger>
              {authProfile?.guest_kind === "codex" && (
                <TabsTrigger value="codex_oauth">
                  {t("authCodexOAuthTab")}
                </TabsTrigger>
              )}
            </TabsList>

            <TabsContent value="manual" className="space-y-4">
              <div className="space-y-1.5">
                <label className="text-xs font-medium">{t("authMode")}</label>
                <Select
                  value={authMode}
                  onValueChange={(v: AuthMode) => setAuthMode(v)}
                >
                  <SelectTrigger>
                    <SelectValue />
                  </SelectTrigger>
                  <SelectContent>
                    <SelectItem value="api_key">api_key</SelectItem>
                    <SelectItem value="oauth_token">oauth_token</SelectItem>
                    <SelectItem value="credentials_json">
                      credentials_json
                    </SelectItem>
                    <SelectItem value="codex_auth_json">
                      codex_auth_json
                    </SelectItem>
                  </SelectContent>
                </Select>
              </div>

              <div className="space-y-1.5">
                <label className="text-xs font-medium">{t("authSecret")}</label>
                <Textarea
                  className="font-mono text-xs min-h-[110px]"
                  value={authSecret}
                  onChange={(e) => setAuthSecret(e.target.value)}
                  placeholder={t("authSecretPlaceholder")}
                />
              </div>

              <div className="space-y-1.5">
                <label className="text-xs font-medium">{t("authLabel")}</label>
                <Input
                  value={authLabel}
                  onChange={(e) => setAuthLabel(e.target.value)}
                  placeholder="Account label"
                />
              </div>

              <DialogFooter>
                {authProfile?.auth.configured && (
                  <Button
                    variant="destructive"
                    disabled={clearAuthMutation.isPending}
                    onClick={() =>
                      authProfile && clearAuthMutation.mutate(authProfile.id)
                    }
                  >
                    {t("authClear")}
                  </Button>
                )}
                <Button
                  disabled={saveAuthMutation.isPending || !authProfile}
                  onClick={() =>
                    authProfile &&
                    saveAuthMutation.mutate({
                      id: authProfile.id,
                      mode: authMode,
                      secret: authSecret,
                      label: authLabel,
                    })
                  }
                >
                  {t("authSave")}
                </Button>
              </DialogFooter>
            </TabsContent>

            <TabsContent value="codex_oauth" className="space-y-4">
              <div className="flex flex-wrap gap-2">
                <Button
                  variant="outline"
                  onClick={async () => {
                    try {
                      setAuthError(null);
                      const started = await vatApi.startOAuth(
                        authLabel || authProfile?.label,
                      );
                      setOauthStart(started);
                    } catch (err) {
                      setAuthError((err as Error).message);
                    }
                  }}
                >
                  {t("authOAuthStart")}
                </Button>
                <Button
                  variant="outline"
                  onClick={async () => {
                    try {
                      setAuthError(null);
                      if (!authProfile) return;
                      const started = await vatApi.startProfileDeviceAuth(
                        authProfile.id,
                        authLabel || authProfile.label,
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
              </div>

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
                      if (!authProfile) return;
                      try {
                        setAuthError(null);
                        await vatApi.completeProfileOAuth(authProfile.id, {
                          session_id: oauthStart.session_id,
                          callback_url: oauthCallback.trim(),
                          label: authLabel || authProfile.label,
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
                        if (!authProfile) return;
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
            </TabsContent>
          </Tabs>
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
