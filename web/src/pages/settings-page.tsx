import { useMemo, useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { type ColumnDef } from "@tanstack/react-table";
import { Plus, Trash2 } from "lucide-react";
import {
  getStoredAdminKey,
  getStoredApiKey,
  setStoredAdminKey,
  setStoredApiKey,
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
import { DataTable } from "@/components/ui/data-table";
import { Input } from "@/components/ui/input";

interface MetaRow {
  key: string;
  value: string;
}

export function SettingsPage() {
  const { t } = useI18n();
  const queryClient = useQueryClient();

  const [adminKeyInput, setAdminKeyInput] = useState(getStoredAdminKey);
  const [apiKeyInput, setApiKeyInput] = useState(getStoredApiKey);
  const [metaKey, setMetaKey] = useState("");
  const [metaVal, setMetaVal] = useState("");
  const [errorMsg, setErrorMsg] = useState<string | null>(null);

  const metaQuery = useQuery({
    queryKey: ["meta"],
    queryFn: vatApi.listMeta,
  });

  const setMetaMutation = useMutation({
    mutationFn: (vars: { key: string; value: string }) =>
      vatApi.setMeta(vars.key, vars.value),
    onSuccess: () => {
      setMetaKey("");
      setMetaVal("");
      setErrorMsg(null);
      queryClient.invalidateQueries({ queryKey: ["meta"] });
    },
    onError: (err: Error) => setErrorMsg(err.message),
  });

  const deleteMetaMutation = useMutation({
    mutationFn: (key: string) => vatApi.deleteMeta(key),
    onSuccess: () => {
      setErrorMsg(null);
      queryClient.invalidateQueries({ queryKey: ["meta"] });
    },
    onError: (err: Error) => setErrorMsg(err.message),
  });

  const rows = useMemo<MetaRow[]>(() => {
    const entries = metaQuery.data?.entries ?? {};
    return Object.entries(entries).map(([key, value]) => ({ key, value }));
  }, [metaQuery.data]);

  const columns = useMemo<ColumnDef<MetaRow>[]>(
    () => [
      {
        accessorKey: "key",
        header: t("settingsMetaKey"),
        cell: ({ row }) => (
          <span className="font-mono text-xs font-medium">
            {row.original.key}
          </span>
        ),
      },
      {
        accessorKey: "value",
        header: t("settingsMetaValue"),
        cell: ({ row }) => (
          <span className="font-mono text-xs text-muted-foreground break-all">
            {row.original.value}
          </span>
        ),
      },
      {
        id: "action",
        header: t("colAction"),
        cell: ({ row }) => (
          <Button
            variant="ghost"
            size="sm"
            onClick={() => deleteMetaMutation.mutate(row.original.key)}
          >
            <Trash2 className="h-3.5 w-3.5" />
          </Button>
        ),
      },
    ],
    [t, deleteMetaMutation],
  );

  return (
    <div className="space-y-6">
      <div>
        <h2 className="text-lg font-semibold tracking-tight">
          {t("settingsTitle")}
        </h2>
        <p className="text-sm text-muted-foreground">{t("settingsDesc")}</p>
      </div>

      {(errorMsg || metaQuery.isError) && (
        <Alert variant="error">
          {errorMsg ?? (metaQuery.error as Error).message}
        </Alert>
      )}

      <Card>
        <CardHeader>
          <CardTitle>{t("settingsAdminKeyTitle")}</CardTitle>
          <CardDescription>{t("settingsAdminKeyHint")}</CardDescription>
        </CardHeader>
        <CardContent>
          <div className="flex flex-col gap-2 sm:flex-row">
            <Input
              type="password"
              className="max-w-md font-mono text-xs"
              value={adminKeyInput}
              onChange={(e) => setAdminKeyInput(e.target.value)}
              placeholder={t("settingsAdminKeyPlaceholder")}
            />
            <div className="flex gap-2">
              <Button
                onClick={() => {
                  setStoredAdminKey(adminKeyInput);
                  queryClient.invalidateQueries();
                }}
              >
                {t("settingsGatewayKeySave")}
              </Button>
              <Button
                variant="outline"
                onClick={() => {
                  setAdminKeyInput("");
                  setStoredAdminKey("");
                  queryClient.invalidateQueries();
                }}
              >
                {t("settingsGatewayKeyClear")}
              </Button>
            </div>
          </div>
        </CardContent>
      </Card>

      <Card>
        <CardHeader>
          <CardTitle>{t("settingsGatewayKeyTitle")}</CardTitle>
          <CardDescription>{t("settingsGatewayKeyHint")}</CardDescription>
        </CardHeader>
        <CardContent>
          <div className="flex flex-col gap-2 sm:flex-row">
            <Input
              type="password"
              className="max-w-md font-mono text-xs"
              value={apiKeyInput}
              onChange={(e) => setApiKeyInput(e.target.value)}
              placeholder={t("settingsGatewayKeyPlaceholder")}
            />
            <div className="flex gap-2">
              <Button
                onClick={() => {
                  setStoredApiKey(apiKeyInput);
                  queryClient.invalidateQueries();
                }}
              >
                {t("settingsGatewayKeySave")}
              </Button>
              <Button
                variant="outline"
                onClick={() => {
                  setApiKeyInput("");
                  setStoredApiKey("");
                  queryClient.invalidateQueries();
                }}
              >
                {t("settingsGatewayKeyClear")}
              </Button>
            </div>
          </div>
        </CardContent>
      </Card>

      <Card>
        <CardHeader>
          <CardTitle>{t("settingsMetaTitle")}</CardTitle>
          {metaQuery.data?.db_path && (
            <CardDescription className="font-mono">
              {metaQuery.data.db_path}
            </CardDescription>
          )}
        </CardHeader>
        <CardContent className="space-y-4">
          <div className="rounded-md border bg-muted/40 p-3 text-xs space-y-2">
            <div className="font-medium">{t("settingsSqliteBannerTitle")}</div>
            <p className="text-muted-foreground">{t("settingsSqliteBannerDesc")}</p>
            <div className="flex flex-wrap items-center gap-1.5 pt-0.5">
              <span className="text-muted-foreground">{t("settingsKnownKeysLabel")}</span>
              {[
                "gateway.api_key",
                "gateway.admin_key",
                "egress.upstream_proxy",
                "egress.upstream_proxy_insecure",
                "kvm.rootfs_dir",
              ].map((k) => (
                <button
                  key={k}
                  type="button"
                  onClick={() => setMetaKey(k)}
                  className="cursor-pointer"
                >
                  <Badge variant="outline" className="font-mono text-[11px] hover:bg-accent">
                    {k}
                  </Badge>
                </button>
              ))}
            </div>
          </div>

          <div className="grid gap-2 sm:grid-cols-[1fr_1.5fr_auto]">
            <Input
              className="font-mono text-xs"
              value={metaKey}
              onChange={(e) => setMetaKey(e.target.value)}
              placeholder="cluster.name"
            />
            <Input
              className="font-mono text-xs"
              value={metaVal}
              onChange={(e) => setMetaVal(e.target.value)}
              placeholder="prod-eu-1"
            />
            <Button
              disabled={setMetaMutation.isPending || !metaKey.trim()}
              onClick={() =>
                setMetaMutation.mutate({
                  key: metaKey.trim(),
                  value: metaVal,
                })
              }
            >
              <Plus className="h-4 w-4" />
              <span>{t("settingsMetaAdd")}</span>
            </Button>
          </div>

          <DataTable
            columns={columns}
            data={rows}
            emptyMessage={t("settingsMetaEmpty")}
          />
        </CardContent>
      </Card>
    </div>
  );
}
