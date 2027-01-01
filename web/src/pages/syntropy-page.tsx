import { useMemo, useState } from "react";
import { useQuery } from "@tanstack/react-query";
import { type ColumnDef } from "@tanstack/react-table";
import {
  ChevronDown,
  ChevronLeft,
  ChevronRight,
  ChevronUp,
  Clock,
  FileCode2,
  GitBranch,
  RefreshCw,
  Search,
  X,
} from "lucide-react";
import {
  vatApi,
  type SyntropyFileLiveness,
  type SyntropyProbeView,
} from "@/lib/api";
import { useI18n } from "@/lib/i18n";
import {
  computeSquarifiedTreemap,
  formatUnixShort,
  livenessRatio,
  shortFileName,
  tileToneClasses,
} from "@/lib/syntropy-treemap";
import { cn } from "@/lib/utils";
import {
  SyntropyContractsGrid,
  SyntropyKindBadge,
  SyntropyStatusBadge,
} from "@/components/syntropy-contracts";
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
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";

interface FunctionGroup {
  key: string;
  file: string;
  fn_name: string;
  minLine: number;
  probes: SyntropyProbeView[];
  liveCount: number;
  deadCount: number;
}

const FILE_PAGE_SIZE = 10;
const FN_PAGE_SIZE = 25;
const PROBE_PAGE_SIZE = 50;

export function SyntropyPage() {
  const { t } = useI18n();

  const [windowDays, setWindowDays] = useState("30");
  const [autoRefresh, setAutoRefresh] = useState(true);
  const [selectedFile, setSelectedFile] = useState<string | null>(null);
  const [hoveredFile, setHoveredFile] = useState<SyntropyFileLiveness | null>(null);

  const [searchQuery, setSearchQuery] = useState("");
  const [statusFilter, setStatusFilter] = useState("all");
  const [kindFilter, setKindFilter] = useState("all");

  const [filePage, setFilePage] = useState(0);
  const [fnPage, setFnPage] = useState(0);
  const [probePage, setProbePage] = useState(0);
  const [expandedFns, setExpandedFns] = useState<Record<string, boolean>>({});

  const syntropyQuery = useQuery({
    queryKey: ["syntropy", windowDays],
    queryFn: () =>
      vatApi.syntropy({ windowDays: Number(windowDays), minObservationHours: 168 }),
    refetchInterval: autoRefresh ? 15_000 : false,
  });

  const payload = syntropyQuery.data;
  const report = payload?.report ?? null;
  const summary = report?.summary ?? null;

  const treemapTiles = useMemo(
    () => computeSquarifiedTreemap(report?.files ?? []),
    [report?.files],
  );

  const deadBreakdown = useMemo(() => {
    let fnDead = 0;
    let branchDead = 0;
    for (const p of report?.probes ?? []) {
      if (p.status === "dead") {
        if (p.kind === "fn_entry") fnDead += 1;
        else if (p.kind === "branch") branchDead += 1;
      }
    }
    return { fnDead, branchDead };
  }, [report?.probes]);

  const filteredProbes = useMemo(() => {
    const all = report?.probes ?? [];
    const q = searchQuery.trim().toLowerCase();
    return all.filter((p) => {
      if (selectedFile && p.file !== selectedFile) return false;
      if (statusFilter !== "all" && p.status !== statusFilter) return false;
      if (kindFilter !== "all" && p.kind !== kindFilter) return false;
      if (q) {
        const hay = `${p.file} ${p.fn_name} ${p.branch_path} ${p.label ?? ""} ${p.reason ?? ""} ${p.probe_hex}`.toLowerCase();
        if (!hay.includes(q)) return false;
      }
      return true;
    });
  }, [report?.probes, selectedFile, statusFilter, kindFilter, searchQuery]);

  const functionGroups = useMemo<FunctionGroup[]>(() => {
    const map = new Map<string, FunctionGroup>();
    for (const p of filteredProbes) {
      const key = `${p.file}::${p.fn_name}`;
      let g = map.get(key);
      if (!g) {
        g = {
          key,
          file: p.file,
          fn_name: p.fn_name,
          minLine: p.line ?? Number.MAX_SAFE_INTEGER,
          probes: [],
          liveCount: 0,
          deadCount: 0,
        };
        map.set(key, g);
      }
      g.probes.push(p);
      if (p.line != null && p.line < g.minLine) g.minLine = p.line;
      if (
        p.status === "live" ||
        p.status === "guardrail_triggered" ||
        (p.status === "hypothesis_active" && p.hit_snapshots > 0)
      ) {
        g.liveCount += 1;
      }
      if (p.status === "dead") g.deadCount += 1;
    }
    const list = Array.from(map.values());
    for (const g of list) {
      g.probes.sort((a, b) => (a.line ?? 0) - (b.line ?? 0));
    }
    list.sort((a, b) => {
      if (b.liveCount !== a.liveCount) return b.liveCount - a.liveCount;
      if (b.probes.length !== a.probes.length) return b.probes.length - a.probes.length;
      return a.key.localeCompare(b.key);
    });
    return list;
  }, [filteredProbes]);

  const totalFilePages = Math.max(
    1,
    Math.ceil((report?.files.length ?? 0) / FILE_PAGE_SIZE),
  );
  const clampedFilePage = Math.min(filePage, totalFilePages - 1);
  const pagedFiles = useMemo(() => {
    const all = report?.files ?? [];
    return all.slice(clampedFilePage * FILE_PAGE_SIZE, (clampedFilePage + 1) * FILE_PAGE_SIZE);
  }, [report?.files, clampedFilePage]);

  const totalFnPages = Math.max(1, Math.ceil(functionGroups.length / FN_PAGE_SIZE));
  const clampedFnPage = Math.min(fnPage, totalFnPages - 1);
  const pagedFunctions = useMemo(
    () => functionGroups.slice(clampedFnPage * FN_PAGE_SIZE, (clampedFnPage + 1) * FN_PAGE_SIZE),
    [functionGroups, clampedFnPage],
  );

  const totalProbePages = Math.max(1, Math.ceil(filteredProbes.length / PROBE_PAGE_SIZE));
  const clampedProbePage = Math.min(probePage, totalProbePages - 1);
  const pagedProbes = useMemo(
    () =>
      filteredProbes.slice(
        clampedProbePage * PROBE_PAGE_SIZE,
        (clampedProbePage + 1) * PROBE_PAGE_SIZE,
      ),
    [filteredProbes, clampedProbePage],
  );

  const selectFileAndReset = (file: string | null) => {
    setSelectedFile((prev) => (prev === file ? null : file));
    setFnPage(0);
    setProbePage(0);
  };

  const fileColumns = useMemo<ColumnDef<SyntropyFileLiveness>[]>(
    () => [
      {
        accessorKey: "file",
        header: t("syntropyColFile"),
        cell: ({ row }) => {
          const isSel = selectedFile === row.original.file;
          return (
            <button
              type="button"
              onClick={() => selectFileAndReset(row.original.file)}
              className={cn(
                "flex items-center gap-2 text-left font-mono text-xs hover:underline cursor-pointer",
                isSel ? "font-semibold text-foreground" : "text-foreground/90",
              )}
            >
              <FileCode2 className="h-3.5 w-3.5 shrink-0 text-muted-foreground" />
              <span className="truncate max-w-md">{row.original.file}</span>
              {isSel && (
                <Badge variant="default" className="text-[10px] px-1.5 py-0">
                  ✓
                </Badge>
              )}
            </button>
          );
        },
      },
      {
        id: "liveness",
        header: t("syntropyColLiveness"),
        cell: ({ row }) => {
          const pct =
            Math.round(livenessRatio(row.original.live_probes, row.original.total_probes) * 1000) /
            10;
          return (
            <div className="flex items-center gap-3 min-w-[160px]">
              <div className="h-2 flex-1 overflow-hidden rounded-full bg-muted">
                <div
                  className="h-full bg-primary transition-all"
                  style={{ width: `${Math.min(100, pct)}%` }}
                />
              </div>
              <span className="w-24 text-right font-mono text-xs tabular-nums">
                {row.original.live_probes}/{row.original.total_probes} ({pct.toFixed(1)}%)
              </span>
            </div>
          );
        },
      },
      {
        accessorKey: "dead_candidates",
        header: t("syntropyColDead"),
        cell: ({ row }) => (
          <span className="font-mono text-xs tabular-nums text-muted-foreground">
            {row.original.dead_candidates}
          </span>
        ),
      },
      {
        id: "contracts",
        header: t("syntropyColContracts"),
        cell: ({ row }) => {
          const gTotal = row.original.triggered_guardrails + row.original.silent_guardrails;
          const hTotal = row.original.active_hypotheses + row.original.expired_hypotheses;
          if (gTotal === 0 && hTotal === 0) {
            return <span className="text-xs text-muted-foreground">—</span>;
          }
          return (
            <div className="flex items-center gap-1.5 font-mono text-[11px]">
              {gTotal > 0 && (
                <Badge
                  variant={row.original.triggered_guardrails > 0 ? "default" : "outline"}
                  className="font-mono text-[10px]"
                >
                  G {row.original.triggered_guardrails}/{gTotal}
                </Badge>
              )}
              {hTotal > 0 && (
                <Badge
                  variant={row.original.expired_hypotheses > 0 ? "default" : "secondary"}
                  className="font-mono text-[10px]"
                >
                  H {row.original.expired_hypotheses}/{hTotal}
                </Badge>
              )}
            </div>
          );
        },
      },
    ],
    [t, selectedFile],
  );

  const probeColumns = useMemo<ColumnDef<SyntropyProbeView>[]>(
    () => [
      {
        accessorKey: "status",
        header: t("syntropyColStatus"),
        cell: ({ row }) => <SyntropyStatusBadge status={row.original.status} />,
      },
      {
        accessorKey: "kind",
        header: t("syntropyColKind"),
        cell: ({ row }) => <SyntropyKindBadge kind={row.original.kind} />,
      },
      {
        id: "location",
        header: t("syntropyColLocation"),
        cell: ({ row }) => (
          <span className="font-mono text-xs text-muted-foreground whitespace-nowrap">
            {row.original.file}
            {row.original.line != null ? `:${row.original.line}` : ""}
          </span>
        ),
      },
      {
        accessorKey: "fn_name",
        header: t("syntropyColFunction"),
        cell: ({ row }) => (
          <span className="font-mono text-xs font-medium">{row.original.fn_name}</span>
        ),
      },
      {
        id: "branch",
        header: t("syntropyColBranch"),
        cell: ({ row }) => (
          <div className="max-w-md space-y-0.5">
            <div className="font-mono text-xs">{row.original.branch_path}</div>
            {(row.original.label || row.original.reason) && (
              <div className="truncate text-[11px] text-muted-foreground">
                {row.original.reason ?? row.original.label}
              </div>
            )}
          </div>
        ),
      },
      {
        accessorKey: "hit_snapshots",
        header: t("syntropyColHits"),
        cell: ({ row }) => (
          <span className="font-mono text-xs tabular-nums">{row.original.hit_snapshots}</span>
        ),
      },
      {
        accessorKey: "last_seen_unix",
        header: t("syntropyColLastSeen"),
        cell: ({ row }) => (
          <span className="font-mono text-xs text-muted-foreground whitespace-nowrap">
            {formatUnixShort(row.original.last_seen_unix)}
          </span>
        ),
      },
    ],
    [t],
  );

  const livenessPct = summary ? livenessRatio(summary.live_probes, summary.total_probes) * 100 : 0;
  const totalGuardrails = summary ? summary.triggered_guardrails + summary.silent_guardrails : 0;
  const totalHypotheses = summary ? summary.expired_hypotheses + summary.active_hypotheses : 0;

  return (
    <div className="space-y-6">
      <div className="flex flex-col gap-3 sm:flex-row sm:items-end sm:justify-between">
        <div className="space-y-1 min-w-0">
          <div className="flex items-center gap-2">
            <GitBranch className="h-5 w-5 shrink-0" />
            <h2 className="text-xl font-semibold tracking-tight">{t("syntropyTitle")}</h2>
          </div>
          <p className="text-sm text-muted-foreground">{t("syntropySubtitle")}</p>
        </div>

        <div className="flex flex-wrap items-center gap-2 shrink-0">
          <div className="flex items-center gap-2 rounded-md border bg-card px-2.5 h-9">
            <span className="text-xs text-muted-foreground">{t("syntropyAutoRefresh")}</span>
            <Switch checked={autoRefresh} onCheckedChange={setAutoRefresh} />
          </div>

          <Select value={windowDays} onValueChange={setWindowDays}>
            <SelectTrigger className="w-[130px]">
              <SelectValue placeholder={t("syntropyWindowLabel")} />
            </SelectTrigger>
            <SelectContent>
              <SelectItem value="1">{t("syntropyWindow1d")}</SelectItem>
              <SelectItem value="7">{t("syntropyWindow7d")}</SelectItem>
              <SelectItem value="30">{t("syntropyWindow30d")}</SelectItem>
              <SelectItem value="90">{t("syntropyWindow90d")}</SelectItem>
            </SelectContent>
          </Select>

          <Button
            variant="outline"
            size="sm"
            className="h-9 gap-1.5"
            onClick={() => syntropyQuery.refetch()}
            disabled={syntropyQuery.isFetching}
          >
            <RefreshCw className={cn("h-3.5 w-3.5", syntropyQuery.isFetching && "animate-spin")} />
            {t("refresh")}
          </Button>
        </div>
      </div>

      {syntropyQuery.isError && (
        <Alert variant="error">
          {(syntropyQuery.error as Error)?.message ?? t("statusError")}
        </Alert>
      )}

      {payload && !payload.available && (
        <Alert className="space-y-1.5">
          <div className="font-semibold">{t("syntropyUnavailableTitle")}</div>
          <p className="text-xs text-muted-foreground">
            {payload.error ?? t("syntropyUnavailableDesc")}
          </p>
        </Alert>
      )}

      {payload?.available && report && summary && (
        <>
          <Alert className="flex flex-col gap-2 sm:flex-row sm:items-center sm:justify-between">
            <div className="flex flex-wrap items-center gap-2 text-xs">
              <Badge variant="outline" className="font-mono text-[11px]">
                build {payload.manifest_build_sha ?? "dev"}
              </Badge>
              <Badge variant="secondary" className="font-mono text-[11px]">
                {t("syntropySnapshotsMeta")}: {payload.disk_snapshot_files}
              </Badge>
              {payload.live_peek_included && (
                <Badge variant="default" className="font-mono text-[11px]">
                  {t("syntropyLivePeekBadge")} ({payload.live_peek_active_probes})
                </Badge>
              )}
              <span className="font-mono text-muted-foreground">
                {t("syntropyObsSpanMeta")}: {summary.observation_span_hours}h
              </span>
            </div>
            <div className="flex items-center gap-1.5 text-xs font-medium shrink-0">
              <Clock className="h-3.5 w-3.5 text-muted-foreground" />
              <span>
                {summary.observation_sufficient
                  ? t("syntropyObsSufficient")
                  : t("syntropyObsWarmup")}
              </span>
            </div>
          </Alert>

          <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 lg:grid-cols-4">
            <Card className="flex flex-col justify-between">
              <CardHeader className="pb-2">
                <CardDescription>{t("syntropyMetricLiveness")}</CardDescription>
                <CardTitle className="text-2xl font-mono tabular-nums">
                  {livenessPct.toFixed(1)}%
                </CardTitle>
              </CardHeader>
              <CardContent className="space-y-2">
                <div className="h-1.5 w-full overflow-hidden rounded-full bg-muted">
                  <div
                    className="h-full bg-primary transition-all"
                    style={{ width: `${Math.min(100, livenessPct)}%` }}
                  />
                </div>
                <div className="flex items-center justify-between text-xs text-muted-foreground font-mono tabular-nums">
                  <span>{t("syntropyMetricLivenessHint")}</span>
                  <span>
                    {summary.live_probes} / {summary.total_probes}
                  </span>
                </div>
              </CardContent>
            </Card>

            <Card className="flex flex-col justify-between">
              <CardHeader className="pb-2">
                <CardDescription>{t("syntropyMetricDead")}</CardDescription>
                <CardTitle className="text-2xl font-mono tabular-nums">
                  {summary.dead_candidates}
                </CardTitle>
              </CardHeader>
              <CardContent>
                <div className="flex items-center justify-between text-xs text-muted-foreground font-mono tabular-nums">
                  <span>{t("syntropyMetricDeadHint")}</span>
                  <span>
                    {deadBreakdown.fnDead} / {deadBreakdown.branchDead}
                  </span>
                </div>
              </CardContent>
            </Card>

            <Card className="flex flex-col justify-between">
              <CardHeader className="pb-2">
                <CardDescription>{t("syntropyMetricGuardrails")}</CardDescription>
                <CardTitle className="text-2xl font-mono tabular-nums">
                  {summary.triggered_guardrails} / {totalGuardrails}
                </CardTitle>
              </CardHeader>
              <CardContent>
                <div className="flex items-center justify-between text-xs text-muted-foreground font-mono tabular-nums">
                  <span>{t("syntropyMetricGuardrailsHint")}</span>
                  <span>
                    {summary.triggered_guardrails} / {summary.silent_guardrails}
                  </span>
                </div>
              </CardContent>
            </Card>

            <Card className="flex flex-col justify-between">
              <CardHeader className="pb-2">
                <CardDescription>{t("syntropyMetricHypotheses")}</CardDescription>
                <CardTitle className="text-2xl font-mono tabular-nums">
                  {summary.expired_hypotheses} / {totalHypotheses}
                </CardTitle>
              </CardHeader>
              <CardContent>
                <div className="flex items-center justify-between text-xs text-muted-foreground font-mono tabular-nums">
                  <span>{t("syntropyMetricHypothesesHint")}</span>
                  <span>
                    {summary.expired_hypotheses} / {summary.active_hypotheses}
                  </span>
                </div>
              </CardContent>
            </Card>
          </div>

          <Card>
            <CardHeader className="pb-3">
              <div className="flex flex-col gap-2 sm:flex-row sm:items-start sm:justify-between">
                <div className="space-y-1">
                  <CardTitle className="text-base">{t("syntropyHeatmapTitle")}</CardTitle>
                  <CardDescription>{t("syntropyHeatmapDesc")}</CardDescription>
                </div>
                {selectedFile && (
                  <Button
                    variant="outline"
                    size="sm"
                    onClick={() => selectFileAndReset(null)}
                    className="gap-1.5 shrink-0 font-mono text-xs"
                  >
                    <X className="h-3.5 w-3.5" />
                    {t("syntropyClearFilter")}
                  </Button>
                )}
              </div>
            </CardHeader>
            <CardContent>
              <Tabs defaultValue="treemap">
                <div className="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
                  <TabsList>
                    <TabsTrigger value="treemap">{t("syntropyTabTreemap")}</TabsTrigger>
                    <TabsTrigger value="files">
                      {t("syntropyTabFiles")} ({report.files.length})
                    </TabsTrigger>
                  </TabsList>

                  <div className="flex items-center gap-2 text-[11px] text-muted-foreground font-mono">
                    <span>{t("syntropyLegendCold")}</span>
                    <div className="flex items-center gap-0.5">
                      <span className="h-3 w-4 rounded-xs border bg-zinc-50" />
                      <span className="h-3 w-4 rounded-xs bg-zinc-200" />
                      <span className="h-3 w-4 rounded-xs bg-zinc-400" />
                      <span className="h-3 w-4 rounded-xs bg-zinc-600" />
                      <span className="h-3 w-4 rounded-xs bg-zinc-900" />
                    </div>
                    <span>{t("syntropyLegendHot")}</span>
                  </div>
                </div>

                <TabsContent value="treemap" className="space-y-3">
                  <div className="relative h-[340px] w-full overflow-hidden rounded-lg border bg-zinc-100">
                    {treemapTiles.map((tile) => {
                      const ratio = livenessRatio(tile.file.live_probes, tile.file.total_probes);
                      const pct = (ratio * 100).toFixed(0);
                      const isSel = selectedFile === tile.file.file;
                      const showLabel = tile.w >= 8 && tile.h >= 11;
                      const showCounts = tile.w >= 11 && tile.h >= 18;
                      const hasContracts =
                        tile.file.triggered_guardrails > 0 || tile.file.expired_hypotheses > 0;

                      return (
                        <button
                          key={tile.file.file}
                          type="button"
                          onClick={() => selectFileAndReset(tile.file.file)}
                          onMouseEnter={() => setHoveredFile(tile.file)}
                          onMouseLeave={() => setHoveredFile(null)}
                          style={{
                            left: `${tile.x}%`,
                            top: `${tile.y}%`,
                            width: `${tile.w}%`,
                            height: `${tile.h}%`,
                          }}
                          title={`${tile.file.file} — ${tile.file.live_probes}/${tile.file.total_probes} (${pct}%)`}
                          className={cn(
                            "absolute flex flex-col justify-between overflow-hidden border border-background/80 p-2 text-left transition-all cursor-pointer",
                            tileToneClasses(ratio),
                            isSel && "z-10 ring-2 ring-inset ring-foreground",
                          )}
                        >
                          {showLabel && (
                            <div className="flex items-start justify-between gap-1 min-w-0">
                              <span className="truncate font-mono text-[11px] font-semibold leading-tight">
                                {shortFileName(tile.file.file)}
                              </span>
                              {hasContracts && (
                                <span
                                  className="h-2 w-2 shrink-0 rounded-full bg-current opacity-85"
                                  aria-hidden="true"
                                />
                              )}
                            </div>
                          )}
                          {showCounts && (
                            <div className="flex items-baseline justify-between gap-1 font-mono text-[10px] opacity-85 tabular-nums">
                              <span>{pct}%</span>
                              <span>
                                {tile.file.live_probes}/{tile.file.total_probes}
                              </span>
                            </div>
                          )}
                        </button>
                      );
                    })}
                  </div>

                  <div className="flex min-h-9 flex-wrap items-center justify-between gap-2 rounded-md border bg-muted/30 px-3 py-1.5 text-xs font-mono">
                    {(() => {
                      const active =
                        hoveredFile ??
                        (selectedFile
                          ? report.files.find((f) => f.file === selectedFile) ?? null
                          : null);
                      if (!active) {
                        return (
                          <span className="text-muted-foreground">
                            {report.files.length} files · {summary.total_probes} probes
                          </span>
                        );
                      }
                      const pct = (livenessRatio(active.live_probes, active.total_probes) * 100).toFixed(1);
                      return (
                        <>
                          <span className="truncate font-semibold">{active.file}</span>
                          <div className="flex flex-wrap items-center gap-3 tabular-nums text-muted-foreground">
                            <span>
                              live {active.live_probes}/{active.total_probes} ({pct}%)
                            </span>
                            <span>cold {active.dead_candidates}</span>
                            <span>
                              guardrails {active.triggered_guardrails}/
                              {active.triggered_guardrails + active.silent_guardrails}
                            </span>
                            <span>
                              hyp {active.expired_hypotheses}/
                              {active.expired_hypotheses + active.active_hypotheses}
                            </span>
                          </div>
                        </>
                      );
                    })()}
                  </div>
                </TabsContent>

                <TabsContent value="files" className="space-y-3">
                  <DataTable
                    columns={fileColumns}
                    data={pagedFiles}
                    emptyMessage={t("syntropyEmptyProbes")}
                  />
                  {totalFilePages > 1 && (
                    <div className="flex items-center justify-between text-xs text-muted-foreground">
                      <span className="font-mono tabular-nums">
                        {t("syntropyPageInfo")} {clampedFilePage + 1} / {totalFilePages}
                      </span>
                      <div className="flex items-center gap-1.5">
                        <Button
                          variant="outline"
                          size="sm"
                          disabled={clampedFilePage === 0}
                          onClick={() => setFilePage((p) => Math.max(0, p - 1))}
                        >
                          <ChevronLeft className="h-3.5 w-3.5" />
                          {t("syntropyPrevPage")}
                        </Button>
                        <Button
                          variant="outline"
                          size="sm"
                          disabled={clampedFilePage >= totalFilePages - 1}
                          onClick={() => setFilePage((p) => Math.min(totalFilePages - 1, p + 1))}
                        >
                          {t("syntropyNextPage")}
                          <ChevronRight className="h-3.5 w-3.5" />
                        </Button>
                      </div>
                    </div>
                  )}
                </TabsContent>
              </Tabs>
            </CardContent>
          </Card>

          <SyntropyContractsGrid report={report} onSelectFile={selectFileAndReset} />

          <Card>
            <CardHeader className="pb-3">
              <div className="flex flex-col gap-2 sm:flex-row sm:items-start sm:justify-between">
                <div className="space-y-1">
                  <CardTitle className="text-base">{t("syntropyExplorerTitle")}</CardTitle>
                  <CardDescription>{t("syntropyExplorerDesc")}</CardDescription>
                </div>
                <div className="flex items-center gap-2 font-mono text-xs text-muted-foreground tabular-nums shrink-0">
                  <span>
                    {filteredProbes.length} {t("syntropyMatches")}
                  </span>
                  <span>·</span>
                  <span>
                    {functionGroups.length} {t("syntropyFunctionsCount")}
                  </span>
                </div>
              </div>
            </CardHeader>
            <CardContent className="space-y-4">
              <div className="flex flex-col gap-2 md:flex-row md:items-center">
                <div className="relative flex-1 min-w-0">
                  <Search className="pointer-events-none absolute left-3 top-1/2 h-4 w-4 -translate-y-1/2 text-muted-foreground" />
                  <Input
                    value={searchQuery}
                    onChange={(e) => {
                      setSearchQuery(e.target.value);
                      setFnPage(0);
                      setProbePage(0);
                    }}
                    placeholder={t("syntropySearchPlaceholder")}
                    className="pl-9"
                  />
                </div>

                <Select
                  value={statusFilter}
                  onValueChange={(v) => {
                    setStatusFilter(v);
                    setFnPage(0);
                    setProbePage(0);
                  }}
                >
                  <SelectTrigger className="w-full md:w-[170px]">
                    <SelectValue />
                  </SelectTrigger>
                  <SelectContent>
                    <SelectItem value="all">{t("syntropyFilterStatusAll")}</SelectItem>
                    <SelectItem value="live">{t("syntropyStatusLive")}</SelectItem>
                    <SelectItem value="dead">{t("syntropyStatusDead")}</SelectItem>
                    <SelectItem value="guardrail_triggered">
                      {t("syntropyStatusGuardTriggered")}
                    </SelectItem>
                    <SelectItem value="guardrail_silent">
                      {t("syntropyStatusGuardSilent")}
                    </SelectItem>
                    <SelectItem value="hypothesis_active">
                      {t("syntropyStatusHypActive")}
                    </SelectItem>
                    <SelectItem value="hypothesis_expired">
                      {t("syntropyStatusHypExpired")}
                    </SelectItem>
                  </SelectContent>
                </Select>

                <Select
                  value={kindFilter}
                  onValueChange={(v) => {
                    setKindFilter(v);
                    setFnPage(0);
                    setProbePage(0);
                  }}
                >
                  <SelectTrigger className="w-full md:w-[150px]">
                    <SelectValue />
                  </SelectTrigger>
                  <SelectContent>
                    <SelectItem value="all">{t("syntropyFilterKindAll")}</SelectItem>
                    <SelectItem value="fn_entry">{t("syntropyKindFnEntry")}</SelectItem>
                    <SelectItem value="branch">{t("syntropyKindBranch")}</SelectItem>
                    <SelectItem value="guardrail">{t("syntropyKindGuardrail")}</SelectItem>
                    <SelectItem value="hypothesis">{t("syntropyKindHypothesis")}</SelectItem>
                  </SelectContent>
                </Select>
              </div>

              {selectedFile && (
                <div className="flex items-center gap-2 text-xs">
                  <span className="text-muted-foreground">{t("syntropySelectedFile")}:</span>
                  <Badge variant="default" className="gap-1.5 font-mono">
                    {selectedFile}
                    <button
                      type="button"
                      onClick={() => selectFileAndReset(null)}
                      aria-label={t("syntropyClearFilter")}
                      className="cursor-pointer hover:opacity-75"
                    >
                      <X className="h-3 w-3" />
                    </button>
                  </Badge>
                </div>
              )}

              <Tabs defaultValue="fn-tree">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <TabsList>
                    <TabsTrigger value="fn-tree">
                      {t("syntropyTabFnTree")} ({functionGroups.length})
                    </TabsTrigger>
                    <TabsTrigger value="probe-table">
                      {t("syntropyTabProbeTable")} ({filteredProbes.length})
                    </TabsTrigger>
                  </TabsList>

                  <div className="flex items-center gap-1.5">
                    <Button
                      variant="ghost"
                      size="sm"
                      className="h-8 text-xs"
                      onClick={() => {
                        const next = { ...expandedFns };
                        for (const g of pagedFunctions) next[g.key] = true;
                        setExpandedFns(next);
                      }}
                    >
                      {t("syntropyExpandPage")}
                    </Button>
                    <Button
                      variant="ghost"
                      size="sm"
                      className="h-8 text-xs"
                      onClick={() => {
                        const next = { ...expandedFns };
                        for (const g of pagedFunctions) next[g.key] = false;
                        setExpandedFns(next);
                      }}
                    >
                      {t("syntropyCollapsePage")}
                    </Button>
                  </div>
                </div>

                <TabsContent value="fn-tree" className="space-y-2.5">
                  {pagedFunctions.length === 0 ? (
                    <div className="rounded-lg border py-12 text-center text-sm text-muted-foreground">
                      {t("syntropyEmptyProbes")}
                    </div>
                  ) : (
                    pagedFunctions.map((group) => {
                      const isOpen = !!expandedFns[group.key];
                      const pct = (livenessRatio(group.liveCount, group.probes.length) * 100).toFixed(
                        0,
                      );
                      return (
                        <div key={group.key} className="overflow-hidden rounded-lg border bg-card">
                          <button
                            type="button"
                            onClick={() =>
                              setExpandedFns((prev) => ({
                                ...prev,
                                [group.key]: !prev[group.key],
                              }))
                            }
                            className="flex w-full items-center justify-between gap-3 px-4 py-3 text-left transition-colors hover:bg-muted/40 cursor-pointer"
                          >
                            <div className="flex items-center gap-2.5 min-w-0">
                              {isOpen ? (
                                <ChevronUp className="h-4 w-4 shrink-0 text-muted-foreground" />
                              ) : (
                                <ChevronDown className="h-4 w-4 shrink-0 text-muted-foreground" />
                              )}
                              <div className="min-w-0">
                                <div className="truncate font-mono text-xs font-semibold">
                                  {group.fn_name}
                                </div>
                                <div className="truncate font-mono text-[11px] text-muted-foreground">
                                  {group.file}
                                  {group.minLine < Number.MAX_SAFE_INTEGER
                                    ? `:${group.minLine}`
                                    : ""}
                                </div>
                              </div>
                            </div>

                            <div className="flex items-center gap-3 shrink-0">
                              <div className="hidden sm:flex items-center gap-2 w-32">
                                <div className="h-1.5 flex-1 overflow-hidden rounded-full bg-muted">
                                  <div className="h-full bg-primary" style={{ width: `${pct}%` }} />
                                </div>
                                <span className="w-8 text-right font-mono text-[11px] tabular-nums text-muted-foreground">
                                  {pct}%
                                </span>
                              </div>
                              <Badge
                                variant={group.liveCount > 0 ? "default" : "muted"}
                                className="font-mono text-[11px] tabular-nums"
                              >
                                {group.liveCount}/{group.probes.length}
                              </Badge>
                            </div>
                          </button>

                          {isOpen && (
                            <div className="border-t bg-muted/20 divide-y">
                              {group.probes.map((p) => (
                                <div
                                  key={p.probe_hex}
                                  className="flex flex-col gap-1.5 px-4 py-2.5 sm:flex-row sm:items-center sm:justify-between"
                                >
                                  <div className="flex items-start gap-2.5 min-w-0">
                                    <div className="pt-0.5 w-24 shrink-0">
                                      <SyntropyStatusBadge status={p.status} />
                                    </div>
                                    <div className="min-w-0 space-y-0.5">
                                      <div className="flex flex-wrap items-center gap-2 font-mono text-xs">
                                        <span className="font-medium">{p.branch_path}</span>
                                        {p.line != null && (
                                          <span className="text-[11px] text-muted-foreground">
                                            L{p.line}
                                          </span>
                                        )}
                                      </div>
                                      {(p.label || p.reason) && (
                                        <div className="break-all font-mono text-[11px] text-muted-foreground">
                                          {p.reason ?? p.label}
                                        </div>
                                      )}
                                    </div>
                                  </div>

                                  <div className="flex items-center gap-3 font-mono text-[11px] text-muted-foreground tabular-nums shrink-0 pl-1 sm:pl-0">
                                    <span>hits: {p.hit_snapshots}</span>
                                    <span>{formatUnixShort(p.last_seen_unix)}</span>
                                  </div>
                                </div>
                              ))}
                            </div>
                          )}
                        </div>
                      );
                    })
                  )}

                  {totalFnPages > 1 && (
                    <div className="flex items-center justify-between pt-2 text-xs text-muted-foreground">
                      <span className="font-mono tabular-nums">
                        {t("syntropyPageInfo")} {clampedFnPage + 1} / {totalFnPages}
                      </span>
                      <div className="flex items-center gap-1.5">
                        <Button
                          variant="outline"
                          size="sm"
                          disabled={clampedFnPage === 0}
                          onClick={() => setFnPage((p) => Math.max(0, p - 1))}
                        >
                          <ChevronLeft className="h-3.5 w-3.5" />
                          {t("syntropyPrevPage")}
                        </Button>
                        <Button
                          variant="outline"
                          size="sm"
                          disabled={clampedFnPage >= totalFnPages - 1}
                          onClick={() => setFnPage((p) => Math.min(totalFnPages - 1, p + 1))}
                        >
                          {t("syntropyNextPage")}
                          <ChevronRight className="h-3.5 w-3.5" />
                        </Button>
                      </div>
                    </div>
                  )}
                </TabsContent>

                <TabsContent value="probe-table" className="space-y-3">
                  <DataTable
                    columns={probeColumns}
                    data={pagedProbes}
                    emptyMessage={t("syntropyEmptyProbes")}
                  />
                  {totalProbePages > 1 && (
                    <div className="flex items-center justify-between text-xs text-muted-foreground">
                      <span className="font-mono tabular-nums">
                        {t("syntropyPageInfo")} {clampedProbePage + 1} / {totalProbePages}
                      </span>
                      <div className="flex items-center gap-1.5">
                        <Button
                          variant="outline"
                          size="sm"
                          disabled={clampedProbePage === 0}
                          onClick={() => setProbePage((p) => Math.max(0, p - 1))}
                        >
                          <ChevronLeft className="h-3.5 w-3.5" />
                          {t("syntropyPrevPage")}
                        </Button>
                        <Button
                          variant="outline"
                          size="sm"
                          disabled={clampedProbePage >= totalProbePages - 1}
                          onClick={() => setProbePage((p) => Math.min(totalProbePages - 1, p + 1))}
                        >
                          {t("syntropyNextPage")}
                          <ChevronRight className="h-3.5 w-3.5" />
                        </Button>
                      </div>
                    </div>
                  )}
                </TabsContent>
              </Tabs>
            </CardContent>
          </Card>
        </>
      )}
    </div>
  );
}
