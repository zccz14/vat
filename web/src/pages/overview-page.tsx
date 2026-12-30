import { useMemo } from "react";
import { Link } from "react-router-dom";
import { useQuery } from "@tanstack/react-query";
import { type ColumnDef } from "@tanstack/react-table";
import { ArrowRight, Cpu, Shield, Terminal } from "lucide-react";
import { vatApi, type EgressStats } from "@/lib/api";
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
import { DataTable } from "@/components/ui/data-table";

interface EgressRow {
  profileId: string;
  stats: EgressStats;
}

export function OverviewPage() {
  const { t } = useI18n();
  const overviewQuery = useQuery({
    queryKey: ["overview"],
    queryFn: vatApi.overview,
    refetchInterval: 5_000,
  });

  const data = overviewQuery.data;

  const egressRows = useMemo<EgressRow[]>(() => {
    const map = data?.egress_by_profile ?? {};
    return Object.entries(map).map(([profileId, stats]) => ({
      profileId,
      stats,
    }));
  }, [data]);

  const totalAllowed = egressRows.reduce(
    (sum, r) => sum + r.stats.allowed_connections,
    0,
  );
  const totalDenied = egressRows.reduce(
    (sum, r) => sum + r.stats.denied_connections,
    0,
  );

  const egressColumns = useMemo<ColumnDef<EgressRow>[]>(
    () => [
      {
        accessorKey: "profileId",
        header: t("colProfile"),
        cell: ({ row }) => (
          <span className="font-mono text-xs font-medium">
            {row.original.profileId}
          </span>
        ),
      },
      {
        id: "listen",
        header: t("colEgressProxy"),
        cell: ({ row }) => (
          <span className="font-mono text-xs text-muted-foreground">
            {row.original.stats.listen_addr}
          </span>
        ),
      },
      {
        id: "counts",
        header: `${t("colEgressAllowed")} / ${t("colEgressBlocked")}`,
        cell: ({ row }) => (
          <span className="font-mono text-xs tabular-nums">
            {row.original.stats.allowed_connections} /{" "}
            {row.original.stats.denied_connections}
          </span>
        ),
      },
      {
        id: "hosts",
        header: t("colEgressPolicy"),
        cell: ({ row }) => (
          <div className="flex flex-wrap gap-1 max-w-md">
            {row.original.stats.allow_hosts.slice(0, 4).map((h) => (
              <Badge key={h} variant="secondary" className="font-mono text-[11px]">
                {h}
              </Badge>
            ))}
            {row.original.stats.allow_hosts.length > 4 && (
              <Badge variant="outline" className="font-mono text-[11px]">
                +{row.original.stats.allow_hosts.length - 4}
              </Badge>
            )}
          </div>
        ),
      },
      {
        id: "upstream",
        header: t("colEgressUpstream"),
        cell: ({ row }) => (
          <span className="font-mono text-xs text-muted-foreground">
            {row.original.stats.upstream_proxy ?? "direct"}
          </span>
        ),
      },
      {
        id: "gate",
        header: t("colEgressGate"),
        cell: ({ row }) => (
          <Badge
            variant={row.original.stats.gate_open ? "secondary" : "default"}
            className="text-[11px]"
          >
            {row.original.stats.gate_open
              ? t("egressGateOpen")
              : t("egressGateClosed")}
          </Badge>
        ),
      },
    ],
    [t],
  );

  const enabledProfiles =
    data?.profiles.filter((p) => p.enabled).length ?? 0;

  return (
    <div className="space-y-6">
      {overviewQuery.isError && (
        <Alert variant="error">
          {(overviewQuery.error as Error).message}
        </Alert>
      )}

      <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
        <Card>
          <CardHeader className="pb-2">
            <CardDescription>{t("metricProfiles")}</CardDescription>
            <CardTitle className="text-2xl font-mono tabular-nums">
              {data ? `${enabledProfiles} / ${data.profiles.length}` : "—"}
            </CardTitle>
          </CardHeader>
          <CardContent className="text-xs text-muted-foreground">
            {t("metricProfilesHint")}
          </CardContent>
        </Card>

        <Card>
          <CardHeader className="pb-2">
            <CardDescription>{t("metricActiveVats")}</CardDescription>
            <CardTitle className="text-2xl font-mono tabular-nums">
              {data ? `${data.active_vats} / ${data.max_vats}` : "—"}
            </CardTitle>
          </CardHeader>
          <CardContent className="text-xs text-muted-foreground">
            {t("metricActiveVatsHint")}
          </CardContent>
        </Card>

        <Card>
          <CardHeader className="pb-2">
            <CardDescription>{t("metricIsolation")}</CardDescription>
            <CardTitle className="flex items-center gap-2 text-xl font-mono truncate">
              <span className="truncate">{data?.isolation_mode ?? "—"}</span>
              {data?.isolation_strength && (
                <Badge
                  variant={
                    data.isolation_strength === "weak-process"
                      ? "default"
                      : "secondary"
                  }
                  className="shrink-0 font-mono text-[10px]"
                >
                  {data.isolation_strength === "hardware"
                    ? t("isolationStrengthHardware")
                    : data.isolation_strength === "namespace"
                      ? t("isolationStrengthNamespace")
                      : t("isolationStrengthWeak")}
                </Badge>
              )}
            </CardTitle>
          </CardHeader>
          <CardContent className="text-xs text-muted-foreground">
            suffix: <span className="font-mono">{data?.model_suffix || "(none)"}</span>
          </CardContent>
        </Card>

        <Card>
          <CardHeader className="pb-2">
            <CardDescription>{t("metricEgressBlocked")}</CardDescription>
            <CardTitle className="text-2xl font-mono tabular-nums">
              {data ? `${totalAllowed} / ${totalDenied}` : "—"}
            </CardTitle>
          </CardHeader>
          <CardContent className="text-xs text-muted-foreground">
            {t("metricEgressHint")}
          </CardContent>
        </Card>
      </div>

      <div className="grid gap-4 lg:grid-cols-3">
        <Card className="lg:col-span-2">
          <CardHeader>
            <CardTitle>{t("overviewRuntimeTitle")}</CardTitle>
            <CardDescription>{t("overviewDbPath")}</CardDescription>
          </CardHeader>
          <CardContent className="space-y-4">
            <div className="rounded-md border bg-muted/40 px-3 py-2 font-mono text-xs break-all">
              {data?.db_path ?? t("loading")}
            </div>

            {data && (
              <div className="flex flex-wrap gap-2">
                {data.profiles.map((p) => (
                  <div
                    key={p.id}
                    className="flex items-center gap-2 rounded-md border px-3 py-1.5 text-xs"
                  >
                    <span className="font-mono font-medium">{p.id}</span>
                    <Badge variant="secondary" className="font-mono text-[11px]">
                      {p.guest_kind}
                    </Badge>
                    {p.is_default && (
                      <Badge variant="default" className="text-[10px]">
                        {t("statusDefault")}
                      </Badge>
                    )}
                    <Badge
                      variant={p.auth.configured ? "outline" : "muted"}
                      className="text-[10px]"
                    >
                      {p.auth.configured
                        ? t("statusConfigured")
                        : t("statusUnconfigured")}
                    </Badge>
                  </div>
                ))}
              </div>
            )}
          </CardContent>
        </Card>

        <Card>
          <CardHeader>
            <CardTitle>{t("overviewQuickActions")}</CardTitle>
            <CardDescription>{t("appSubtitle")}</CardDescription>
          </CardHeader>
          <CardContent className="space-y-2.5">
            <Button asChild className="w-full justify-between">
              <Link to="/profiles">
                <span className="inline-flex items-center gap-2">
                  <Cpu className="h-4 w-4" />
                  {t("overviewManageProfiles")}
                </span>
                <ArrowRight className="h-4 w-4" />
              </Link>
            </Button>
            <Button asChild variant="outline" className="w-full justify-between">
              <Link to="/playground">
                <span className="inline-flex items-center gap-2">
                  <Terminal className="h-4 w-4" />
                  {t("overviewOpenPlayground")}
                </span>
                <ArrowRight className="h-4 w-4" />
              </Link>
            </Button>
          </CardContent>
        </Card>
      </div>

      <Card>
        <CardHeader>
          <div className="flex items-center gap-2">
            <Shield className="h-4 w-4" />
            <CardTitle>{t("overviewEgressTitle")}</CardTitle>
          </div>
        </CardHeader>
        <CardContent>
          <DataTable
            columns={egressColumns}
            data={egressRows}
            emptyMessage={t("overviewEgressEmpty")}
          />
        </CardContent>
      </Card>

      <Card>
        <CardHeader>
          <CardTitle>{t("overviewOtelTitle")}</CardTitle>
        </CardHeader>
        <CardContent>
          {data?.otel ? (
            <div className="grid gap-4 sm:grid-cols-4 font-mono text-xs">
              <div>
                <div className="text-muted-foreground">OTLP Endpoint</div>
                <div className="mt-1 font-medium">{data.otel.listen_addr}</div>
              </div>
              <div>
                <div className="text-muted-foreground">Requests / Errors</div>
                <div className="mt-1 font-medium tabular-nums">
                  {data.otel.api_requests} / {data.otel.api_errors}
                </div>
              </div>
              <div>
                <div className="text-muted-foreground">Input / Output Tokens</div>
                <div className="mt-1 font-medium tabular-nums">
                  {data.otel.token_usage.input_tokens} /{" "}
                  {data.otel.token_usage.output_tokens}
                </div>
              </div>
              <div>
                <div className="text-muted-foreground">Est. Cost (USD)</div>
                <div className="mt-1 font-medium tabular-nums">
                  ${data.otel.estimated_cost_usd.toFixed(4)}
                </div>
              </div>
            </div>
          ) : (
            <p className="text-sm text-muted-foreground">
              {t("overviewOtelEmpty")}
            </p>
          )}
        </CardContent>
      </Card>
    </div>
  );
}
