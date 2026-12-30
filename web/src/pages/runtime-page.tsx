import { useMemo } from "react";
import { useQuery } from "@tanstack/react-query";
import { type ColumnDef } from "@tanstack/react-table";
import {
  vatApi,
  type ModelItem,
  type SnapshotSummary,
  type VatSummary,
} from "@/lib/api";
import { useI18n } from "@/lib/i18n";
import { formatTimeMs } from "@/lib/utils";
import { Alert } from "@/components/ui/alert";
import { Badge } from "@/components/ui/badge";
import { DataTable } from "@/components/ui/data-table";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";

export function RuntimePage() {
  const { t } = useI18n();
  const overviewQuery = useQuery({
    queryKey: ["overview"],
    queryFn: vatApi.overview,
    refetchInterval: 5_000,
  });
  const modelsQuery = useQuery({
    queryKey: ["models"],
    queryFn: vatApi.models,
    refetchInterval: 10_000,
  });

  const vatColumns = useMemo<ColumnDef<VatSummary>[]>(
    () => [
      {
        accessorKey: "vat_id",
        header: t("colVatId"),
        cell: ({ row }) => (
          <span className="font-mono text-xs">{row.original.vat_id}</span>
        ),
      },
      {
        id: "profile",
        header: t("colProfile"),
        cell: ({ row }) => (
          <div className="flex items-center gap-1.5">
            <span className="font-mono text-xs font-medium">
              {row.original.profile_id}
            </span>
            <Badge variant="secondary" className="font-mono text-[11px]">
              {row.original.guest_kind}
            </Badge>
          </div>
        ),
      },
      {
        accessorKey: "session_id",
        header: t("colSession"),
        cell: ({ row }) => (
          <span className="font-mono text-xs text-muted-foreground">
            {row.original.session_id}
          </span>
        ),
      },
      {
        accessorKey: "history_len",
        header: t("colTurns"),
        cell: ({ row }) => (
          <span className="font-mono text-xs tabular-nums">
            {row.original.history_len}
          </span>
        ),
      },
      {
        accessorKey: "state",
        header: t("colState"),
        cell: ({ row }) => (
          <Badge variant="outline" className="font-mono text-[11px]">
            {row.original.state}
          </Badge>
        ),
      },
      {
        id: "lastActive",
        header: t("colLastActive"),
        cell: ({ row }) => (
          <span className="text-xs text-muted-foreground">
            {formatTimeMs(row.original.clock?.last_active_wall_ms)}
          </span>
        ),
      },
    ],
    [t],
  );

  const snapshotColumns = useMemo<ColumnDef<SnapshotSummary>[]>(
    () => [
      {
        accessorKey: "snapshot_id",
        header: t("colSnapshotId"),
        cell: ({ row }) => (
          <span className="font-mono text-xs">{row.original.snapshot_id}</span>
        ),
      },
      {
        id: "profile",
        header: t("colProfile"),
        cell: ({ row }) => (
          <div className="flex items-center gap-1.5">
            <span className="font-mono text-xs font-medium">
              {row.original.profile_id}
            </span>
            <Badge variant="secondary" className="font-mono text-[11px]">
              {row.original.guest_kind}
            </Badge>
          </div>
        ),
      },
      {
        accessorKey: "session_id",
        header: t("colSession"),
        cell: ({ row }) => (
          <span className="font-mono text-xs text-muted-foreground">
            {row.original.session_id}
          </span>
        ),
      },
      {
        accessorKey: "history_len",
        header: t("colTurns"),
        cell: ({ row }) => (
          <span className="font-mono text-xs tabular-nums">
            {row.original.history_len}
          </span>
        ),
      },
      {
        accessorKey: "created_at_ms",
        header: t("colLastActive"),
        cell: ({ row }) => (
          <span className="text-xs text-muted-foreground">
            {formatTimeMs(row.original.created_at_ms)}
          </span>
        ),
      },
    ],
    [t],
  );

  const modelColumns = useMemo<ColumnDef<ModelItem>[]>(
    () => [
      {
        accessorKey: "id",
        header: t("colModelId"),
        cell: ({ row }) => (
          <span className="font-mono text-xs font-medium">
            {row.original.id}
          </span>
        ),
      },
      {
        accessorKey: "explicit_id",
        header: t("colExplicitRoute"),
        cell: ({ row }) => (
          <span className="font-mono text-xs text-muted-foreground">
            {row.original.explicit_id}
          </span>
        ),
      },
      {
        accessorKey: "upstream_model",
        header: t("colUpstreamModel"),
        cell: ({ row }) => (
          <span className="font-mono text-xs">{row.original.upstream_model}</span>
        ),
      },
      {
        id: "profile",
        header: t("colProfile"),
        cell: ({ row }) => (
          <div className="flex items-center gap-1.5">
            <span className="font-mono text-xs font-medium">
              {row.original.profile_id}
            </span>
            <Badge variant="secondary" className="font-mono text-[11px]">
              {row.original.guest_kind}
            </Badge>
            {row.original.is_default && (
              <Badge variant="default" className="text-[10px]">
                {t("statusDefault")}
              </Badge>
            )}
          </div>
        ),
      },
    ],
    [t],
  );

  const errMsg = overviewQuery.isError
    ? (overviewQuery.error as Error).message
    : modelsQuery.isError
      ? (modelsQuery.error as Error).message
      : null;

  return (
    <div className="space-y-4">
      <div>
        <h2 className="text-lg font-semibold tracking-tight">
          {t("runtimeTitle")}
        </h2>
        <p className="text-sm text-muted-foreground">{t("runtimeDesc")}</p>
      </div>

      {errMsg && <Alert variant="error">{errMsg}</Alert>}

      <Tabs defaultValue="models">
        <TabsList>
          <TabsTrigger value="models">
            {t("tabModels")} ({modelsQuery.data?.data.length ?? 0})
          </TabsTrigger>
          <TabsTrigger value="vats">
            {t("tabVats")} ({overviewQuery.data?.vats.length ?? 0})
          </TabsTrigger>
          <TabsTrigger value="snapshots">
            {t("tabSnapshots")} ({overviewQuery.data?.snapshots.length ?? 0})
          </TabsTrigger>
        </TabsList>

        <TabsContent value="models">
          <DataTable
            columns={modelColumns}
            data={modelsQuery.data?.data ?? []}
            emptyMessage={t("emptyModels")}
          />
        </TabsContent>

        <TabsContent value="vats">
          <DataTable
            columns={vatColumns}
            data={overviewQuery.data?.vats ?? []}
            emptyMessage={t("emptyVats")}
          />
        </TabsContent>

        <TabsContent value="snapshots">
          <DataTable
            columns={snapshotColumns}
            data={overviewQuery.data?.snapshots ?? []}
            emptyMessage={t("emptySnapshots")}
          />
        </TabsContent>
      </Tabs>
    </div>
  );
}
