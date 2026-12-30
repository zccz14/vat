import { type ReactNode } from "react";
import { Link, NavLink, useLocation } from "react-router-dom";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import {
  Activity,
  Box,
  Cpu,
  Database,
  Languages,
  PauseCircle,
  Radar,
  RefreshCw,
  ShieldAlert,
  Terminal,
} from "lucide-react";
import { vatApi } from "@/lib/api";
import { useI18n, type I18nKey } from "@/lib/i18n";
import { cn } from "@/lib/utils";
import { Alert } from "@/components/ui/alert";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuTrigger,
} from "@/components/ui/dropdown-menu";

interface NavItem {
  to: string;
  labelKey: I18nKey;
  icon: typeof Activity;
}

const navGroups: { labelKey: I18nKey; items: NavItem[] }[] = [
  {
    labelKey: "navGroupCore",
    items: [
      { to: "/", labelKey: "navOverview", icon: Activity },
      { to: "/monitor", labelKey: "navMonitor", icon: Radar },
      { to: "/profiles", labelKey: "navProfiles", icon: Cpu },
      { to: "/runtime", labelKey: "navRuntime", icon: Box },
      { to: "/playground", labelKey: "navPlayground", icon: Terminal },
    ],
  },
  {
    labelKey: "navGroupConfig",
    items: [{ to: "/settings", labelKey: "navSettings", icon: Database }],
  },
];

export function AppShell({ children }: { children: ReactNode }) {
  const { locale, setLocale, t } = useI18n();
  const location = useLocation();
  const queryClient = useQueryClient();

  const healthQuery = useQuery({
    queryKey: ["health"],
    queryFn: vatApi.health,
    refetchInterval: 10_000,
  });

  const liveMonitorQuery = useQuery({
    queryKey: ["monitor"],
    queryFn: vatApi.monitor,
    refetchInterval: 3_000,
  });
  const activeBlocking = liveMonitorQuery.data?.active_blocking_count ?? 0;
  const pausedVats = liveMonitorQuery.data?.paused_vats_count ?? 0;

  const activeNav = navGroups
    .flatMap((g) => g.items)
    .find((item) =>
      item.to === "/"
        ? location.pathname === "/"
        : location.pathname.startsWith(item.to),
    );

  return (
    <div className="flex min-h-screen bg-background text-foreground">
      <aside className="flex w-60 shrink-0 flex-col border-r bg-background">
        <div className="flex h-14 items-center gap-2.5 border-b px-4">
          <div className="flex h-7 w-7 items-center justify-center rounded-md bg-primary text-primary-foreground font-mono text-xs font-bold">
            vat
          </div>
          <div className="min-w-0">
            <div className="truncate text-sm font-semibold leading-tight">
              {t("appTitle")}
            </div>
            <div className="truncate text-[11px] text-muted-foreground leading-tight">
              {t("appSubtitle")}
            </div>
          </div>
        </div>

        <nav className="flex-1 space-y-5 px-3 py-4">
          {navGroups.map((group) => (
            <div key={group.labelKey} className="space-y-1">
              <div className="px-2 pb-1 text-[11px] font-medium uppercase tracking-wider text-muted-foreground">
                {t(group.labelKey)}
              </div>
              {group.items.map((item) => {
                const Icon = item.icon;
                return (
                  <NavLink
                    key={item.to}
                    to={item.to}
                    end={item.to === "/"}
                    className={({ isActive }) =>
                      cn(
                        "flex items-center gap-2.5 rounded-md px-2.5 py-2 text-sm font-medium transition-colors",
                        isActive
                          ? "bg-primary text-primary-foreground"
                          : "text-muted-foreground hover:bg-muted hover:text-foreground",
                      )
                    }
                  >
                    <Icon className="h-4 w-4 shrink-0" />
                    <span className="truncate">{t(item.labelKey)}</span>
                  </NavLink>
                );
              })}
            </div>
          ))}
        </nav>

        <div className="border-t p-3 text-xs text-muted-foreground">
          <div className="flex items-center justify-between gap-2">
            <span className="font-mono">
              v{healthQuery.data?.version ?? "0.1.0"}
            </span>
            <Badge
              variant={healthQuery.isError ? "outline" : "secondary"}
              className="font-normal"
            >
              {healthQuery.isError ? t("statusError") : t("statusHealthy")}
            </Badge>
          </div>
          {healthQuery.data?.isolation_mode && (
            <div className="mt-1.5 flex items-center justify-between gap-1.5">
              <span className="truncate font-mono text-[11px]">
                {healthQuery.data.isolation_mode}
              </span>
              {healthQuery.data.isolation_strength && (
                <Badge
                  variant={
                    healthQuery.data.isolation_strength === "weak-process"
                      ? "default"
                      : "outline"
                  }
                  className="shrink-0 font-mono text-[10px]"
                >
                  {healthQuery.data.isolation_strength}
                </Badge>
              )}
            </div>
          )}
        </div>
      </aside>

      <div className="flex min-w-0 flex-1 flex-col">
        <header className="sticky top-0 z-10 flex h-14 items-center justify-between border-b bg-background/95 px-6 backdrop-blur-xs">
          <div className="flex items-center gap-3 min-w-0">
            <h1 className="truncate text-base font-semibold tracking-tight">
              {activeNav ? t(activeNav.labelKey) : t("appTitle")}
            </h1>
            {healthQuery.data?.db_path && (
              <span className="hidden lg:inline-block max-w-md truncate rounded bg-muted px-2 py-0.5 font-mono text-[11px] text-muted-foreground">
                {healthQuery.data.db_path}
              </span>
            )}
          </div>

          <div className="flex items-center gap-2">
            {(activeBlocking > 0 || pausedVats > 0) && (
              <Button asChild size="sm" className="gap-1.5 font-mono text-xs">
                <Link to="/monitor">
                  <PauseCircle className="h-3.5 w-3.5 animate-pulse" />
                  <span>
                    {t("monitorHeaderAlert")} ({activeBlocking}/{pausedVats})
                  </span>
                </Link>
              </Button>
            )}
            <Button
              variant="outline"
              size="sm"
              onClick={() => queryClient.invalidateQueries()}
            >
              <RefreshCw className="h-3.5 w-3.5" />
              <span>{t("refresh")}</span>
            </Button>

            <DropdownMenu>
              <DropdownMenuTrigger asChild>
                <Button
                  variant="outline"
                  size="icon"
                  aria-label={t("langLabel")}
                  title={t("langLabel")}
                >
                  <Languages className="h-4 w-4" />
                </Button>
              </DropdownMenuTrigger>
              <DropdownMenuContent align="end">
                <DropdownMenuItem
                  onClick={() => setLocale("zh")}
                  className={cn(locale === "zh" && "font-semibold bg-accent")}
                >
                  {t("langZh")}
                </DropdownMenuItem>
                <DropdownMenuItem
                  onClick={() => setLocale("en")}
                  className={cn(locale === "en" && "font-semibold bg-accent")}
                >
                  {t("langEn")}
                </DropdownMenuItem>
              </DropdownMenuContent>
            </DropdownMenu>
          </div>
        </header>

        <main className="flex-1 p-6">
          <div className="mx-auto max-w-6xl space-y-6">
            {healthQuery.data?.isolation_warning && (
              <Alert variant="error" className="flex items-start gap-2.5">
                <ShieldAlert className="mt-0.5 h-4 w-4 shrink-0" />
                <div className="text-xs leading-relaxed">
                  <span className="font-semibold">
                    {t("isolationWeakBannerTitle")}{" "}
                  </span>
                  <span>{healthQuery.data.isolation_warning}</span>
                </div>
              </Alert>
            )}
            {children}
          </div>
        </main>
      </div>
    </div>
  );
}
