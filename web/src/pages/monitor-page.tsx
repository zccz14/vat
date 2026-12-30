import { useMemo, useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { type ColumnDef } from "@tanstack/react-table";
import {
  FileText,
  Globe,
  PauseCircle,
  Radio,
  ShieldAlert,
  Trash2,
  Wrench,
} from "lucide-react";
import {
  vatApi,
  type AccessEvent,
  type AccessKind,
  type AccessStatus,
} from "@/lib/api";
import { useI18n } from "@/lib/i18n";
import { formatBytes, formatDurationMs, formatTimeMs } from "@/lib/utils";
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
import { DataTable } from "@/components/ui/data-table";
import { Input } from "@/components/ui/input";
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "@/components/ui/select";
import { Switch } from "@/components/ui/switch";
import { Tabs, TabsList, TabsTrigger } from "@/components/ui/tabs";

export function MonitorPage() {
  const { t } = useI18n();
  const queryClient = useQueryClient();
  const [livePoll, setLivePoll] = useState(true);
  const [kindFilter, setKindFilter] = useState<"all" | AccessKind>("all");
  const [statusFilter, setStatusFilter] = useState<"all" | AccessStatus>("all");
  const [search, setSearch] = useState("");
  const [actionError, setActionError] = useState<string | null>(null);

  const monitorQuery = useQuery({
    queryKey: ["monitor"],
    queryFn: vatApi.monitor,
    refetchInterval: livePoll ? 1_500 : false,
  });

  const clearMutation = useMutation({
    mutationFn: vatApi.clearMonitorEvents,
    onSuccess: () => {
      setActionError(null);
      queryClient.invalidateQueries({ queryKey: ["monitor"] });
    },
    onError: (err: Error) => setActionError(err.message),
  });

  const data = monitorQuery.data;

  const filteredEvents = useMemo(() => {
    const list = data?.events ?? [];
    const q = search.trim().toLowerCase();
    return list.filter((ev) => {
      if (kindFilter !== "all" && ev.kind !== kindFilter) return false;
      if (statusFilter !== "all" && ev.status !== statusFilter) return false;
      if (!q) return true;
      return (
        ev.target.toLowerCase().includes(q) ||
        ev.action.toLowerCase().includes(q) ||
        (ev.profile_id ?? "").toLowerCase().includes(q) ||
        (ev.vat_id ?? "").toLowerCase().includes(q) ||
        (ev.reason ?? "").toLowerCase().includes(q)
      );
    });
  }, [data, kindFilter, statusFilter, search]);

  const kindMeta = (kind: AccessKind) => {
    if (kind === "network") {
      return { icon: Globe, label: t("monitorTabNetwork") };
    }
    if (kind === "file") {
      return { icon: FileText, label: t("monitorTabFile") };
    }
    return { icon: Wrench, label: t("monitorTabTool") };
  };

  const renderStatusBadges = (ev: AccessEvent) => {
    if (ev.status === "blocking") {
      return (
        <div className="flex flex-col items-start gap-1 whitespace-nowrap">
          <Badge variant="default" className="gap-1.5 whitespace-nowrap font-mono text-[11px]">
            <span className="inline-block h-1.5 w-1.5 rounded-full bg-background animate-pulse" />
            {t("monitorBadgeBlocking")}
          </Badge>
          {ev.time_paused && (
            <Badge variant="outline" className="gap-1 whitespace-nowrap font-mono text-[11px]">
              <PauseCircle className="h-3 w-3" />
              {t("monitorBadgeTimePaused")}
            </Badge>
          )}
        </div>
      );
    }
    if (ev.status === "denied") {
      return (
        <Badge variant="default" className="whitespace-nowrap font-mono text-[11px]">
          {t("monitorBadgeDenied")}
        </Badge>
      );
    }
    if (ev.status === "error") {
      return (
        <Badge variant="outline" className="border-foreground whitespace-nowrap font-mono text-[11px]">
          {t("monitorBadgeError")}
        </Badge>
      );
    }
    return (
      <Badge variant="secondary" className="whitespace-nowrap font-mono text-[11px]">
        {t("monitorBadgeAllowed")}
      </Badge>
    );
  };

  const columns = useMemo<ColumnDef<AccessEvent>[]>(
    () => [
      {
        accessorKey: "started_at_ms",
        header: t("monitorColTime"),
        cell: ({ row }) => (
          <span
            className="font-mono text-xs text-muted-foreground whitespace-nowrap"
            title={formatTimeMs(row.original.started_at_ms)}
          >
            {new Date(row.original.started_at_ms).toLocaleTimeString()}
          </span>
        ),
      },
      {
        accessorKey: "kind",
        header: t("monitorColKind"),
        cell: ({ row }) => {
          const { icon: Icon, label } = kindMeta(row.original.kind);
          return (
            <span className="inline-flex items-center gap-1.5 text-xs font-medium whitespace-nowrap">
              <Icon className="h-3.5 w-3.5 text-muted-foreground" />
              {label}
            </span>
          );
        },
      },
      {
        accessorKey: "status",
        header: t("monitorColStatus"),
        cell: ({ row }) => renderStatusBadges(row.original),
      },
      {
        id: "target",
        header: t("monitorColTarget"),
        cell: ({ row }) => (
          <div className="max-w-[260px] space-y-0.5">
            <div className="font-mono text-xs font-semibold">
              {row.original.action}
            </div>
            <div className="truncate font-mono text-xs text-muted-foreground" title={row.original.target}>
              {row.original.target}
            </div>
          </div>
        ),
      },
      {
        id: "source",
        header: t("monitorColSource"),
        cell: ({ row }) => (
          <div className="space-y-0.5 font-mono text-xs">
            <div className="flex items-center gap-1.5">
              <span>{row.original.profile_id ?? "—"}</span>
              {row.original.guest_kind && (
                <Badge variant="secondary" className="text-[10px]">
                  {row.original.guest_kind}
                </Badge>
              )}
            </div>
            {row.original.vat_id && (
              <div className="text-[11px] text-muted-foreground truncate max-w-[130px]">
                {row.original.vat_id}
              </div>
            )}
          </div>
        ),
      },
      {
        id: "metrics",
        header: t("monitorColMetrics"),
        cell: ({ row }) => {
          const ev = row.original;
          return (
            <div className="space-y-0.5 font-mono text-xs tabular-nums whitespace-nowrap">
              <div>{formatDurationMs(ev.duration_ms)}</div>
              {(ev.bytes_sent !== undefined && ev.bytes_sent !== null) && (
                <div className="text-[11px] text-muted-foreground">
                  ↑{formatBytes(ev.bytes_sent)} / ↓{formatBytes(ev.bytes_received)}
                </div>
              )}
            </div>
          );
        },
      },
      {
        accessorKey: "reason",
        header: t("monitorColReason"),
        cell: ({ row }) => (
          <span className="text-xs text-muted-foreground">
            {row.original.reason ?? "—"}
          </span>
        ),
      },
    ],
    [t],
  );

  const blockedVats = data?.blocked_vats ?? [];

  return (
    <div className="space-y-5">
      <div className="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
        <div>
          <h2 className="text-lg font-semibold tracking-tight">
            {t("monitorTitle")}
          </h2>
          <p className="text-sm text-muted-foreground">{t("monitorDesc")}</p>
        </div>

        <div className="flex items-center gap-3">
          <div className="flex shrink-0 items-center gap-2 whitespace-nowrap rounded-md border px-3 py-1.5 text-xs">
            <Radio
              className={
                livePoll ? "h-3.5 w-3.5 animate-pulse" : "h-3.5 w-3.5 text-muted-foreground"
              }
            />
            <span>{t("monitorLivePolling")}</span>
            <Switch
              checked={livePoll}
              onCheckedChange={setLivePoll}
              aria-label={t("monitorLivePolling")}
            />
          </div>

          <Button
            variant="outline"
            size="sm"
            disabled={clearMutation.isPending}
            onClick={() => clearMutation.mutate()}
          >
            <Trash2 className="h-3.5 w-3.5" />
            <span>{t("monitorClearDone")}</span>
          </Button>
        </div>
      </div>

      {(actionError || monitorQuery.isError) && (
        <Alert variant="error">
          {actionError ?? (monitorQuery.error as Error).message}
        </Alert>
      )}

      {/* Top 4 KPI cards */}
      <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
        <Card className={data && data.active_blocking_count > 0 ? "border-foreground" : undefined}>
          <CardHeader className="pb-2">
            <CardDescription>{t("monitorMetricBlocking")}</CardDescription>
            <CardTitle className="text-2xl font-mono tabular-nums">
              {data ? data.active_blocking_count : "—"}
            </CardTitle>
          </CardHeader>
          <CardContent className="text-xs text-muted-foreground">
            {t("monitorMetricBlockingHint")}
          </CardContent>
        </Card>

        <Card className={data && data.paused_vats_count > 0 ? "border-foreground" : undefined}>
          <CardHeader className="pb-2">
            <CardDescription>{t("monitorMetricPaused")}</CardDescription>
            <CardTitle className="text-2xl font-mono tabular-nums">
              {data ? data.paused_vats_count : "—"}
            </CardTitle>
          </CardHeader>
          <CardContent className="text-xs text-muted-foreground">
            {t("monitorMetricPausedHint")}
          </CardContent>
        </Card>

        <Card>
          <CardHeader className="pb-2">
            <CardDescription>{t("monitorMetricNetwork")}</CardDescription>
            <CardTitle className="text-2xl font-mono tabular-nums">
              {data ? `${data.network_allowed} / ${data.network_denied}` : "—"}
            </CardTitle>
          </CardHeader>
          <CardContent className="text-xs text-muted-foreground">
            {t("monitorMetricNetworkHint")}
          </CardContent>
        </Card>

        <Card>
          <CardHeader className="pb-2">
            <CardDescription>{t("monitorMetricFileTool")}</CardDescription>
            <CardTitle className="text-2xl font-mono tabular-nums">
              {data ? `${data.file_events} / ${data.tool_events}` : "—"}
            </CardTitle>
          </CardHeader>
          <CardContent className="text-xs text-muted-foreground">
            {t("monitorMetricFileToolHint")}
          </CardContent>
        </Card>
      </div>

      {/* Live Blocked & Time-Paused Vats Panel */}
      <Card className={blockedVats.length > 0 ? "border-foreground" : undefined}>
        <CardHeader className="pb-3">
          <div className="flex items-center justify-between gap-2">
            <div className="flex items-center gap-2">
              {blockedVats.length > 0 ? (
                <PauseCircle className="h-4 w-4" />
              ) : (
                <ShieldAlert className="h-4 w-4 text-muted-foreground" />
              )}
              <CardTitle>{t("monitorBlockedSection")}</CardTitle>
            </div>
            {blockedVats.length > 0 && (
              <Badge variant="default" className="gap-1.5 font-mono text-xs">
                <span className="inline-block h-1.5 w-1.5 rounded-full bg-background animate-pulse" />
                {t("monitorBadgeTimePaused")} ({blockedVats.length})
              </Badge>
            )}
          </div>
        </CardHeader>
        <CardContent>
          {blockedVats.length === 0 ? (
            <p className="text-sm text-muted-foreground">
              {t("monitorNoBlocked")}
            </p>
          ) : (
            <div className="space-y-3">
              {blockedVats.map((vat) => (
                <div
                  key={vat.vat_id}
                  className="rounded-lg border border-foreground bg-foreground text-background p-4 space-y-3"
                >
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div className="flex flex-wrap items-center gap-2">
                      <span className="font-mono text-sm font-semibold">
                        {vat.vat_id}
                      </span>
                      <span className="rounded bg-background/15 px-2 py-0.5 font-mono text-xs">
                        {vat.profile_id} · {vat.guest_kind}
                      </span>
                      {vat.is_blocked && (
                        <span className="inline-flex items-center gap-1.5 rounded bg-background px-2 py-0.5 font-mono text-xs font-semibold text-foreground">
                          <span className="inline-block h-1.5 w-1.5 rounded-full bg-foreground animate-pulse" />
                          {t("monitorBadgeBlocking")}
                        </span>
                      )}
                      {vat.time_paused && (
                        <span className="inline-flex items-center gap-1 rounded border border-background/40 px-2 py-0.5 font-mono text-xs">
                          <PauseCircle className="h-3 w-3" />
                          {t("monitorBadgeTimePaused")}
                        </span>
                      )}
                      {vat.vcpu_frozen && (
                        <span className="rounded border border-background/40 px-2 py-0.5 font-mono text-xs">
                          {t("monitorBadgeVcpuFrozen")}
                        </span>
                      )}
                    </div>

                    <div className="flex flex-wrap items-center gap-4 font-mono text-xs tabular-nums">
                      <span>
                        {t("monitorPausedFor")}:{" "}
                        <strong>{formatDurationMs(vat.paused_elapsed_ms)}</strong>
                      </span>
                      <span className="opacity-80">
                        {t("monitorTotalPaused")}:{" "}
                        {formatDurationMs(vat.accumulated_pause_ms)}
                      </span>
                      <span className="opacity-80">
                        {t("monitorWallDrift")}: {vat.wall_drift_ms} ms
                      </span>
                    </div>
                  </div>

                  {vat.pending_calls.length > 0 && (
                    <div className="space-y-1.5 border-t border-background/20 pt-2.5">
                      <div className="text-[11px] uppercase tracking-wider opacity-75">
                        {t("monitorPendingCalls")} ({vat.pending_calls.length})
                      </div>
                      <div className="grid gap-1.5">
                        {vat.pending_calls.map((call) => (
                          <div
                            key={call.id}
                            className="flex flex-wrap items-center justify-between gap-2 rounded bg-background/10 px-3 py-1.5 font-mono text-xs"
                          >
                            <div className="flex items-center gap-2 min-w-0">
                              <span className="rounded bg-background/20 px-1.5 py-0.5 text-[10px] uppercase">
                                {call.kind}
                              </span>
                              <span className="font-semibold">{call.action}</span>
                              <span className="truncate opacity-85">
                                {call.target}
                              </span>
                            </div>
                            <span className="tabular-nums opacity-85">
                              {formatDurationMs(call.duration_ms)}
                            </span>
                          </div>
                        ))}
                      </div>
                    </div>
                  )}
                </div>
              ))}
            </div>
          )}
        </CardContent>
      </Card>

      {/* Filters & Event Stream Table */}
      <div className="flex flex-col gap-3 lg:flex-row lg:items-center lg:justify-between">
        <Tabs
          value={kindFilter}
          onValueChange={(v) => setKindFilter(v as "all" | AccessKind)}
        >
          <TabsList>
            <TabsTrigger value="all">
              {t("monitorTabAll")} ({data?.events.length ?? 0})
            </TabsTrigger>
            <TabsTrigger value="network">
              {t("monitorTabNetwork")} (
              {(data?.events ?? []).filter((e) => e.kind === "network").length})
            </TabsTrigger>
            <TabsTrigger value="file">
              {t("monitorTabFile")} (
              {(data?.events ?? []).filter((e) => e.kind === "file").length})
            </TabsTrigger>
            <TabsTrigger value="tool">
              {t("monitorTabTool")} (
              {(data?.events ?? []).filter((e) => e.kind === "tool").length})
            </TabsTrigger>
          </TabsList>
        </Tabs>

        <div className="flex flex-col gap-2 sm:flex-row sm:items-center">
          <div className="w-44">
            <Select
              value={statusFilter}
              onValueChange={(v) => setStatusFilter(v as "all" | AccessStatus)}
            >
              <SelectTrigger>
                <SelectValue />
              </SelectTrigger>
              <SelectContent>
                <SelectItem value="all">{t("monitorStatusAll")}</SelectItem>
                <SelectItem value="blocking">
                  {t("monitorBadgeBlocking")}
                </SelectItem>
                <SelectItem value="denied">{t("monitorBadgeDenied")}</SelectItem>
                <SelectItem value="allowed">
                  {t("monitorBadgeAllowed")}
                </SelectItem>
                <SelectItem value="error">{t("monitorBadgeError")}</SelectItem>
              </SelectContent>
            </Select>
          </div>

          <Input
            className="w-full sm:w-72"
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            placeholder={t("monitorSearchPlaceholder")}
          />
        </div>
      </div>

      <DataTable
        columns={columns}
        data={filteredEvents}
        emptyMessage={t("monitorEmptyEvents")}
      />
    </div>
  );
}
