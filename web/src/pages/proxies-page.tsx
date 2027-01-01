import { useMemo, useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { type ColumnDef } from "@tanstack/react-table";
import {
  ArrowRight,
  CheckCircle2,
  Globe,
  Loader2,
  Network,
  Pencil,
  Plus,
  Radar,
  RefreshCw,
  ShieldAlert,
  Trash2,
} from "lucide-react";
import {
  type EgressPreflightStatus,
  type EgressProxyView,
  type ResolvedRouteView,
  vatApi,
} from "@/lib/api";
import { useI18n } from "@/lib/i18n";
import { Alert } from "@/components/ui/alert";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import {
  Card,
  CardContent,
  CardDescription,
  CardHeader,
  CardTitle,
} from "@/components/ui/card";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import { DataTable } from "@/components/ui/data-table";
import { Input } from "@/components/ui/input";
import { Switch } from "@/components/ui/switch";

interface ProxyFormState {
  id: string;
  label: string;
  proxy_url: string;
  insecure_skip_verify: boolean;
  relay_enabled: boolean;
}

const emptyForm: ProxyFormState = {
  id: "",
  label: "",
  proxy_url: "",
  insecure_skip_verify: false,
  relay_enabled: true,
};

function RouteSummary({
  route,
  t,
}: {
  route?: ResolvedRouteView | null;
  t: (key: never) => string;
}) {
  if (!route || !route.reachable) {
    return (
      <span className="text-xs text-muted-foreground">
        {t("proxiesRouteUnreachable" as never)}
      </span>
    );
  }
  return (
    <div className="space-y-1">
      <div className="flex flex-wrap items-center gap-1 text-xs">
        {route.direct ? (
          <Badge variant="secondary" className="font-normal text-[11px]">
            {t("proxiesRouteDirect" as never)}
          </Badge>
        ) : (
          route.hops.map((hop, idx) => (
            <span key={`${hop.id}-${idx}`} className="inline-flex items-center gap-1">
              {idx > 0 && <ArrowRight className="h-3 w-3 text-muted-foreground shrink-0" />}
              <Badge
                variant={idx === route.hops.length - 1 ? "default" : "outline"}
                className="font-normal text-[11px] max-w-[140px] truncate"
                title={hop.label}
              >
                {hop.label}
              </Badge>
            </span>
          ))
        )}
      </div>
      <div className="flex items-center gap-2 font-mono text-[11px] text-muted-foreground">
        {route.estimated_rtt_ms != null && <span>~{route.estimated_rtt_ms}ms</span>}
        {route.alternate_routes_count > 0 && (
          <span>
            +{route.alternate_routes_count} {t("proxiesRouteAlternates" as never)}
          </span>
        )}
      </div>
    </div>
  );
}

export function ProxiesPage() {
  const { t } = useI18n();
  const queryClient = useQueryClient();

  const [errorMsg, setErrorMsg] = useState<string | null>(null);
  const [editorOpen, setEditorOpen] = useState(false);
  const [editingProxy, setEditingProxy] = useState<EgressProxyView | null>(null);
  const [form, setForm] = useState<ProxyFormState>(emptyForm);
  const [probePreview, setProbePreview] = useState<EgressPreflightStatus | null>(null);
  const [probingId, setProbingId] = useState<string | null>(null);
  const [deletingProxy, setDeletingProxy] = useState<EgressProxyView | null>(null);

  const proxiesQuery = useQuery({
    queryKey: ["egress-proxies"],
    queryFn: vatApi.listEgressProxies,
    refetchInterval: 15_000,
  });

  const topologyQuery = useQuery({
    queryKey: ["egress-proxies-topology"],
    queryFn: vatApi.getEgressProxyTopology,
    refetchInterval: 15_000,
  });

  const invalidateAll = () => {
    queryClient.invalidateQueries({ queryKey: ["egress-proxies"] });
    queryClient.invalidateQueries({ queryKey: ["egress-proxies-topology"] });
    queryClient.invalidateQueries({ queryKey: ["profiles"] });
    queryClient.invalidateQueries({ queryKey: ["overview"] });
  };

  const refreshTopologyMutation = useMutation({
    mutationFn: vatApi.refreshEgressProxyTopology,
    onSuccess: (snapshot) => {
      queryClient.setQueryData(["egress-proxies-topology"], snapshot);
      queryClient.invalidateQueries({ queryKey: ["egress-proxies"] });
      setErrorMsg(null);
    },
    onError: (err: Error) => setErrorMsg(err.message),
  });

  const probeUrlMutation = useMutation({
    mutationFn: () =>
      vatApi.probeEgressProxyUrl({
        proxy_url: form.proxy_url.trim(),
        insecure_skip_verify: form.insecure_skip_verify,
      }),
    onSuccess: (status) => {
      setProbePreview(status);
      setErrorMsg(null);
    },
    onError: (err: Error) => {
      setProbePreview(null);
      setErrorMsg(err.message);
    },
  });

  const saveMutation = useMutation({
    mutationFn: async () => {
      if (editingProxy) {
        return vatApi.updateEgressProxy(editingProxy.id, {
          label: form.label.trim() || undefined,
          proxy_url: form.proxy_url.trim() || undefined,
          relay_enabled: form.relay_enabled,
        });
      }
      return vatApi.createEgressProxy({
        label: form.label.trim() || undefined,
        proxy_url: form.proxy_url.trim(),
        insecure_skip_verify: false,
        relay_enabled: form.relay_enabled,
      });
    },
    onSuccess: () => {
      setEditorOpen(false);
      setEditingProxy(null);
      setProbePreview(null);
      setErrorMsg(null);
      invalidateAll();
    },
    onError: (err: Error) => setErrorMsg(err.message),
  });

  const probeSavedMutation = useMutation({
    mutationFn: (id: string) => {
      setProbingId(id);
      return vatApi.probeEgressProxy(id);
    },
    onSuccess: () => {
      setProbingId(null);
      setErrorMsg(null);
      invalidateAll();
    },
    onError: (err: Error) => {
      setProbingId(null);
      setErrorMsg(err.message);
    },
  });

  const deleteMutation = useMutation({
    mutationFn: (id: string) => vatApi.deleteEgressProxy(id),
    onSuccess: () => {
      setDeletingProxy(null);
      setErrorMsg(null);
      invalidateAll();
    },
    onError: (err: Error) => setErrorMsg(err.message),
  });

  const openCreate = () => {
    setEditingProxy(null);
    setForm(emptyForm);
    setProbePreview(null);
    setErrorMsg(null);
    setEditorOpen(true);
  };

  const openEdit = (px: EgressProxyView) => {
    setEditingProxy(px);
    setForm({
      id: px.id,
      label: px.label,
      proxy_url: "",
      insecure_skip_verify: px.insecure_skip_verify,
      relay_enabled: px.relay_enabled,
    });
    setProbePreview(px.probe_status ?? null);
    setErrorMsg(null);
    setEditorOpen(true);
  };

  const columns = useMemo<ColumnDef<EgressProxyView>[]>(
    () => [
      {
        accessorKey: "label",
        header: t("proxiesColLabel"),
        cell: ({ row }) => (
          <div className="min-w-0">
            <div className="flex items-center gap-1.5">
              <span className="font-medium text-sm truncate">{row.original.label}</span>
              {!row.original.relay_enabled && (
                <Badge variant="outline" className="font-normal text-[10px] shrink-0">
                  {t("proxiesExitOnlyBadge")}
                </Badge>
              )}
            </div>
            <div className="font-mono text-[11px] text-muted-foreground">
              {row.original.id}
            </div>
          </div>
        ),
      },
      {
        accessorKey: "proxy_hint",
        header: t("proxiesColEndpoint"),
        cell: ({ row }) => (
          <div className="space-y-1">
            <span className="font-mono text-xs break-all">
              {row.original.proxy_hint}
            </span>
            {row.original.insecure_skip_verify && (
              <div>
                <Badge variant="outline" className="font-mono text-[10px]">
                  insecure-tls
                </Badge>
              </div>
            )}
          </div>
        ),
      },
      {
        id: "route",
        header: t("proxiesColRoute"),
        cell: ({ row }) => (
          <RouteSummary route={row.original.active_route} t={t as never} />
        ),
      },
      {
        id: "status",
        header: t("proxiesColStatus"),
        cell: ({ row }) => {
          const st = row.original.probe_status;
          if (!st || st.state === "unverified") {
            return (
              <Badge variant="muted" className="font-normal whitespace-nowrap">
                {t("egressPreflightUnverified")}
              </Badge>
            );
          }
          if (st.state === "passed") {
            return (
              <div className="space-y-1">
                <div className="flex items-center gap-1.5">
                  <Badge variant="default" className="gap-1 font-normal whitespace-nowrap">
                    <CheckCircle2 className="h-3 w-3" />
                    <span>{t("egressPreflightPassed")}</span>
                  </Badge>
                  {st.latency_ms != null && (
                    <span className="font-mono text-[11px] text-muted-foreground">
                      {st.latency_ms}ms
                    </span>
                  )}
                </div>
                {st.route_hops && st.route_hops.length > 1 && (
                  <div className="font-mono text-[10px] text-muted-foreground truncate max-w-[200px]">
                    {st.route_hops.join(" → ")}
                  </div>
                )}
              </div>
            );
          }
          return (
            <div className="space-y-1 max-w-xs">
              <Badge variant="outline" className="gap-1 font-normal whitespace-nowrap">
                <ShieldAlert className="h-3 w-3" />
                <span>{t("egressPreflightFailed")}</span>
              </Badge>
              {st.error && (
                <div className="text-[11px] text-muted-foreground truncate" title={st.error}>
                  {st.error}
                </div>
              )}
            </div>
          );
        },
      },
      {
        id: "exit",
        header: t("proxiesColExit"),
        cell: ({ row }) => {
          const st = row.original.probe_status;
          if (!st || st.state !== "passed") {
            return <span className="text-xs text-muted-foreground">—</span>;
          }
          return (
            <div className="font-mono text-xs space-y-0.5">
              <div>
                {st.exit_ip ?? "—"}
                {st.country_code ? ` (${st.country_code})` : ""}
              </div>
              {st.timezone && (
                <div className="text-[11px] text-muted-foreground">
                  {st.timezone}
                  {st.locale ? ` · ${st.locale}` : ""}
                </div>
              )}
            </div>
          );
        },
      },
      {
        accessorKey: "profiles_count",
        header: t("proxiesColProfiles"),
        cell: ({ row }) => (
          <Badge variant="secondary" className="font-mono">
            {row.original.profiles_count}
          </Badge>
        ),
      },
      {
        id: "actions",
        header: t("colAction"),
        cell: ({ row }) => {
          const px = row.original;
          const busy = probingId === px.id && probeSavedMutation.isPending;
          return (
            <div className="flex items-center gap-1">
              <Button
                variant="outline"
                size="sm"
                disabled={busy}
                onClick={() => probeSavedMutation.mutate(px.id)}
              >
                {busy ? (
                  <Loader2 className="h-3.5 w-3.5 animate-spin" />
                ) : (
                  <Radar className="h-3.5 w-3.5" />
                )}
                <span>{busy ? t("proxiesTesting") : t("proxiesProbeNow")}</span>
              </Button>
              <Button
                variant="ghost"
                size="icon"
                onClick={() => openEdit(px)}
                aria-label={t("actionEdit")}
              >
                <Pencil className="h-3.5 w-3.5" />
              </Button>
              <Button
                variant="ghost"
                size="icon"
                onClick={() => setDeletingProxy(px)}
                aria-label={t("actionDelete")}
              >
                <Trash2 className="h-3.5 w-3.5" />
              </Button>
            </div>
          );
        },
      },
    ],
    [t, probingId, probeSavedMutation],
  );

  const proxies = proxiesQuery.data?.proxies ?? [];
  const topology = topologyQuery.data;
  const topologyBusy =
    refreshTopologyMutation.isPending || Boolean(topology?.sweep_in_progress);
  const reachableEdgesCount =
    topology?.edges.filter((e) => e.reachable && !e.in_cooldown).length ?? 0;

  return (
    <div className="space-y-6">
      <div className="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
        <div className="min-w-0">
          <h2 className="text-lg font-semibold tracking-tight">
            {t("proxiesTitle")}
          </h2>
          <p className="text-sm text-muted-foreground">{t("proxiesDesc")}</p>
        </div>
        <div className="flex items-center gap-2 shrink-0">
          <Button
            variant="outline"
            disabled={topologyBusy || proxies.length === 0}
            onClick={() => refreshTopologyMutation.mutate()}
          >
            {topologyBusy ? (
              <Loader2 className="h-4 w-4 animate-spin" />
            ) : (
              <RefreshCw className="h-4 w-4" />
            )}
            <span>
              {topologyBusy
                ? t("proxiesTopologyRefreshing")
                : t("proxiesTopologyRefresh")}
            </span>
          </Button>
          <Button onClick={openCreate}>
            <Plus className="h-4 w-4" />
            <span>{t("proxiesAdd")}</span>
          </Button>
        </div>
      </div>

      <Alert className="flex items-start gap-2.5">
        <Globe className="mt-0.5 h-4 w-4 shrink-0" />
        <span className="text-xs leading-relaxed">
          {t("proxiesWorkflowBanner")}
        </span>
      </Alert>

      {(errorMsg || proxiesQuery.isError) && (
        <Alert variant="error">
          {errorMsg ?? (proxiesQuery.error as Error).message}
        </Alert>
      )}

      {/* Desktop table */}
      <div className="hidden md:block">
        <DataTable
          columns={columns}
          data={proxies}
          emptyMessage={t("proxiesEmpty")}
        />
      </div>

      {/* Mobile card list */}
      <div className="space-y-3 md:hidden">
        {proxies.length === 0 ? (
          <div className="rounded-xl border border-border bg-background px-4 py-8 text-center text-sm text-muted-foreground">
            {t("proxiesEmpty")}
          </div>
        ) : (
          proxies.map((px) => {
            const st = px.probe_status;
            const busy = probingId === px.id && probeSavedMutation.isPending;
            return (
              <div
                key={px.id}
                className="rounded-xl border border-border bg-background p-4 space-y-3"
              >
                <div className="flex items-start justify-between gap-2">
                  <div className="min-w-0">
                    <div className="flex items-center gap-1.5">
                      <span className="font-medium text-sm truncate">{px.label}</span>
                      {!px.relay_enabled && (
                        <Badge variant="outline" className="font-normal text-[10px]">
                          {t("proxiesExitOnlyBadge")}
                        </Badge>
                      )}
                    </div>
                    <div className="font-mono text-[11px] text-muted-foreground">
                      {px.id}
                    </div>
                  </div>
                  <Badge variant="secondary" className="font-mono shrink-0 whitespace-nowrap">
                    {t("proxiesColProfiles")}: {px.profiles_count}
                  </Badge>
                </div>

                <div className="rounded-md bg-muted/40 px-2.5 py-1.5 font-mono text-xs break-all">
                  {px.proxy_hint}
                </div>

                <div className="space-y-1">
                  <div className="text-[11px] font-medium text-muted-foreground">
                    {t("proxiesColRoute")}
                  </div>
                  <RouteSummary route={px.active_route} t={t as never} />
                </div>

                <div className="flex flex-wrap items-center gap-1.5">
                  {!st || st.state === "unverified" ? (
                    <Badge variant="muted" className="font-normal whitespace-nowrap">
                      {t("egressPreflightUnverified")}
                    </Badge>
                  ) : st.state === "passed" ? (
                    <>
                      <Badge variant="default" className="gap-1 font-normal whitespace-nowrap">
                        <CheckCircle2 className="h-3 w-3" />
                        <span>{t("egressPreflightPassed")}</span>
                      </Badge>
                      {st.exit_ip && (
                        <Badge variant="outline" className="font-mono text-[11px] whitespace-nowrap">
                          {st.exit_ip}
                          {st.country_code ? ` (${st.country_code})` : ""}
                        </Badge>
                      )}
                      {st.timezone && (
                        <span className="font-mono text-[11px] text-muted-foreground">
                          {st.timezone}
                        </span>
                      )}
                    </>
                  ) : (
                    <Badge variant="outline" className="gap-1 font-normal whitespace-nowrap">
                      <ShieldAlert className="h-3 w-3" />
                      <span>{t("egressPreflightFailed")}</span>
                    </Badge>
                  )}
                  {px.insecure_skip_verify && (
                    <Badge variant="outline" className="font-mono text-[10px] whitespace-nowrap">
                      insecure-tls
                    </Badge>
                  )}
                </div>

                {st?.state === "failed" && st.error && (
                  <p className="text-[11px] text-muted-foreground break-words">
                    {st.error}
                  </p>
                )}

                <div className="flex items-center gap-2 pt-2 border-t border-border">
                  <Button
                    variant="outline"
                    size="sm"
                    className="flex-1"
                    disabled={busy}
                    onClick={() => probeSavedMutation.mutate(px.id)}
                  >
                    {busy ? (
                      <Loader2 className="h-3.5 w-3.5 animate-spin" />
                    ) : (
                      <Radar className="h-3.5 w-3.5" />
                    )}
                    <span>{busy ? t("proxiesTesting") : t("proxiesProbeNow")}</span>
                  </Button>
                  <Button
                    variant="outline"
                    size="sm"
                    onClick={() => openEdit(px)}
                    aria-label={t("actionEdit")}
                  >
                    <Pencil className="h-3.5 w-3.5" />
                    <span>{t("actionEdit")}</span>
                  </Button>
                  <Button
                    variant="ghost"
                    size="icon"
                    onClick={() => setDeletingProxy(px)}
                    aria-label={t("actionDelete")}
                  >
                    <Trash2 className="h-3.5 w-3.5" />
                  </Button>
                </div>
              </div>
            );
          })
        )}
      </div>

      {/* Directed proxy mesh topology quality overview */}
      {proxies.length > 0 && (
        <Card>
          <CardHeader className="pb-3">
            <div className="flex flex-col gap-2 sm:flex-row sm:items-center sm:justify-between">
              <div className="space-y-1">
                <CardTitle className="text-sm font-semibold flex items-center gap-2">
                  <Network className="h-4 w-4 text-muted-foreground" />
                  <span>{t("proxiesTopologyTitle")}</span>
                  {topology && topology.edges.length > 0 && (
                    <Badge variant="secondary" className="font-mono text-[11px]">
                      {reachableEdgesCount}/{topology.edges.length}
                    </Badge>
                  )}
                </CardTitle>
                <CardDescription className="text-xs">
                  {t("proxiesTopologyDesc")}
                </CardDescription>
              </div>
              {topology && topology.last_sweep_ms > 0 && (
                <div className="font-mono text-[11px] text-muted-foreground shrink-0">
                  {t("proxiesTopologyLastSweep")}:{" "}
                  {new Date(topology.last_sweep_ms).toLocaleTimeString()}
                </div>
              )}
            </div>
          </CardHeader>
          <CardContent>
            {!topology || topology.edges.length === 0 ? (
              <p className="text-xs text-muted-foreground py-2">
                {t("proxiesTopologyEmpty")}
              </p>
            ) : (
              <div className="overflow-x-auto">
                <table className="w-full text-xs">
                  <thead>
                    <tr className="border-b text-left text-muted-foreground">
                      <th className="py-2 pr-4 font-medium">
                        {t("proxiesTopologyEdgeColLink")}
                      </th>
                      <th className="py-2 pr-4 font-medium">
                        {t("proxiesTopologyEdgeColStatus")}
                      </th>
                      <th className="py-2 pr-4 font-medium">
                        {t("proxiesTopologyEdgeColRtt")}
                      </th>
                      <th className="py-2 font-medium">
                        {t("proxiesTopologyEdgeColStats")}
                      </th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-border/60">
                    {topology.edges.map((edge) => (
                      <tr key={`${edge.from_id}->${edge.to_id}`}>
                        <td className="py-2 pr-4">
                          <div className="flex items-center gap-1.5 font-medium">
                            <span>{edge.from_label}</span>
                            <ArrowRight className="h-3 w-3 text-muted-foreground shrink-0" />
                            <span>{edge.to_label}</span>
                          </div>
                          {edge.last_error && (
                            <div
                              className="font-mono text-[11px] text-muted-foreground truncate max-w-md"
                              title={edge.last_error}
                            >
                              {edge.last_error}
                            </div>
                          )}
                        </td>
                        <td className="py-2 pr-4 whitespace-nowrap">
                          {edge.reachable && !edge.in_cooldown ? (
                            <Badge variant="default" className="font-normal text-[11px]">
                              {t("proxiesTopologyReachable")}
                            </Badge>
                          ) : edge.in_cooldown ? (
                            <Badge variant="outline" className="font-normal text-[11px]">
                              {t("proxiesTopologyCooldown")}
                            </Badge>
                          ) : (
                            <Badge variant="muted" className="font-normal text-[11px]">
                              {t("proxiesTopologyUnreachable")}
                            </Badge>
                          )}
                        </td>
                        <td className="py-2 pr-4 font-mono whitespace-nowrap">
                          {edge.ewma_rtt_ms != null ? `${edge.ewma_rtt_ms}ms` : "—"}
                          {edge.last_rtt_ms != null && (
                            <span className="text-muted-foreground">
                              {" "}
                              / {edge.last_rtt_ms}ms
                            </span>
                          )}
                        </td>
                        <td className="py-2 font-mono whitespace-nowrap text-muted-foreground">
                          {edge.total_successes} / {edge.total_failures}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </CardContent>
        </Card>
      )}

      <Dialog open={editorOpen} onOpenChange={setEditorOpen}>
        <DialogContent>
          <DialogHeader>
            <DialogTitle>
              {editingProxy ? t("proxiesDialogEdit") : t("proxiesDialogCreate")}
            </DialogTitle>
            <DialogDescription>{t("proxiesDialogDesc")}</DialogDescription>
          </DialogHeader>

          <div className="space-y-4">
            <div className="space-y-1.5">
              <label className="text-xs font-medium">{t("proxiesFieldLabel")}</label>
              <Input
                value={form.label}
                onChange={(e) => setForm({ ...form, label: e.target.value })}
                placeholder="US Residential Proxy / HK Relay"
              />
            </div>

            <div className="space-y-1.5">
              <label className="text-xs font-medium">{t("proxiesFieldUrl")}</label>
              <Input
                type="password"
                className="font-mono text-xs"
                value={form.proxy_url}
                onChange={(e) => setForm({ ...form, proxy_url: e.target.value })}
                placeholder={
                  editingProxy
                    ? t("proxiesFieldUrlKeepHint")
                    : "https://user:pass@us.ntnl.io:50443 or socks5://127.0.0.1:1080"
                }
              />
              {editingProxy && (
                <div className="font-mono text-[11px] text-muted-foreground">
                  {editingProxy.proxy_hint}
                </div>
              )}
            </div>

            <div className="flex items-start justify-between gap-3 rounded-lg border border-border p-3">
              <div className="space-y-0.5">
                <div className="text-xs font-medium">{t("proxiesRelayEnabled")}</div>
                <p className="text-[11px] text-muted-foreground leading-relaxed">
                  {t("proxiesRelayEnabledDesc")}
                </p>
              </div>
              <Switch
                checked={form.relay_enabled}
                onCheckedChange={(checked) =>
                  setForm({ ...form, relay_enabled: checked })
                }
              />
            </div>

            {form.proxy_url.trim() && (
              <div className="space-y-2">
                <Button
                  type="button"
                  variant="outline"
                  size="sm"
                  disabled={probeUrlMutation.isPending}
                  onClick={() => probeUrlMutation.mutate()}
                >
                  {probeUrlMutation.isPending ? (
                    <Loader2 className="h-3.5 w-3.5 animate-spin" />
                  ) : (
                    <Radar className="h-3.5 w-3.5" />
                  )}
                  <span>
                    {probeUrlMutation.isPending
                      ? t("proxiesTesting")
                      : t("proxiesTestBeforeSave")}
                  </span>
                </Button>
              </div>
            )}

            {probePreview && (
              <div className="rounded-md border bg-muted/40 p-3 text-xs space-y-1 font-mono">
                <div className="flex items-center justify-between">
                  <span className="font-sans font-medium">
                    {probePreview.state === "passed"
                      ? t("egressPreflightPassed")
                      : t("egressPreflightFailed")}
                  </span>
                  {probePreview.latency_ms != null && (
                    <span className="text-muted-foreground">
                      {probePreview.latency_ms}ms
                    </span>
                  )}
                </div>
                {probePreview.route_hops && probePreview.route_hops.length > 1 && (
                  <div className="text-[11px] text-muted-foreground">
                    {probePreview.route_hops.join(" → ")}
                  </div>
                )}
                {probePreview.state === "passed" ? (
                  <div className="text-muted-foreground">
                    {probePreview.exit_ip ?? "—"}
                    {probePreview.country_code ? ` (${probePreview.country_code})` : ""}
                    {probePreview.timezone ? ` · ${probePreview.timezone}` : ""}
                    {probePreview.locale ? ` · ${probePreview.locale}` : ""}
                  </div>
                ) : (
                  <div className="text-muted-foreground break-all">
                    {probePreview.error ?? "probe failed"}
                  </div>
                )}
              </div>
            )}
          </div>

          <DialogFooter className="gap-2">
            <Button variant="outline" onClick={() => setEditorOpen(false)}>
              {t("actionCancel")}
            </Button>
            <Button
              disabled={
                saveMutation.isPending ||
                (!editingProxy && !form.proxy_url.trim())
              }
              onClick={() => saveMutation.mutate()}
            >
              {t("actionSave")}
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>

      <Dialog
        open={Boolean(deletingProxy)}
        onOpenChange={(open) => !open && setDeletingProxy(null)}
      >
        <DialogContent className="max-w-md">
          <DialogHeader>
            <DialogTitle>
              {t("actionDelete")} · {deletingProxy?.label}
            </DialogTitle>
            <DialogDescription>{t("proxiesDeleteConfirm")}</DialogDescription>
          </DialogHeader>
          <DialogFooter className="gap-2">
            <Button variant="outline" onClick={() => setDeletingProxy(null)}>
              {t("actionCancel")}
            </Button>
            <Button
              disabled={deleteMutation.isPending}
              onClick={() =>
                deletingProxy && deleteMutation.mutate(deletingProxy.id)
              }
            >
              {t("actionDelete")}
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>
    </div>
  );
}
