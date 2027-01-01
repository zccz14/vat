import { useEffect, useState, type ReactNode } from "react";
import { Link, NavLink, useLocation } from "react-router-dom";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import {
  Activity,
  Box,
  Cpu,
  GitBranch,
  KeyRound,
  Globe,
  Languages,
  Lock,
  Menu,
  PanelLeftClose,
  PanelLeftOpen,
  PauseCircle,
  Radar,
  RefreshCw,
  ShieldAlert,
  Terminal,
  X,
} from "lucide-react";
import { vatApi } from "@/lib/api";
import { useI18n, type I18nKey } from "@/lib/i18n";
import { cn } from "@/lib/utils";
import { useAuthGate } from "@/components/admin-auth-gate";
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
      { to: "/proxies", labelKey: "navProxies", icon: Globe },
      { to: "/profiles", labelKey: "navProfiles", icon: Cpu },
      { to: "/monitor", labelKey: "navMonitor", icon: Radar },
      { to: "/syntropy", labelKey: "navSyntropy", icon: GitBranch },
      { to: "/runtime", labelKey: "navRuntime", icon: Box },
      { to: "/playground", labelKey: "navPlayground", icon: Terminal },
    ],
  },
  {
    labelKey: "navGroupConfig",
    items: [{ to: "/settings", labelKey: "navSettings", icon: KeyRound }],
  },
];

export function AppShell({ children }: { children: ReactNode }) {
  const { locale, setLocale, t } = useI18n();
  const location = useLocation();
  const queryClient = useQueryClient();
  const { state: authState, authRequired, lockNow } = useAuthGate();

  const [mobileOpen, setMobileOpen] = useState(false);
  const [desktopCollapsed, setDesktopCollapsed] = useState(false);

  useEffect(() => {
    setMobileOpen(false);
  }, [location.pathname]);

  useEffect(() => {
    if (!mobileOpen) return;
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === "Escape") setMobileOpen(false);
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [mobileOpen]);

  const isAuthenticated = authState === "authenticated";

  const healthQuery = useQuery({
    queryKey: ["health"],
    queryFn: vatApi.health,
    refetchInterval: 10_000,
    enabled: isAuthenticated,
  });

  const liveMonitorQuery = useQuery({
    queryKey: ["monitor"],
    queryFn: vatApi.monitor,
    refetchInterval: 3_000,
    enabled: isAuthenticated,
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

  const renderSidebarBody = (collapsed: boolean, onNavigate?: () => void) => (
    <>
      <div
        className={cn(
          "flex h-14 items-center border-b px-3",
          collapsed ? "justify-center" : "justify-between gap-2.5 px-4",
        )}
      >
        <div className="flex items-center gap-2.5 min-w-0">
          <div className="flex h-7 w-7 shrink-0 items-center justify-center rounded-md bg-primary text-primary-foreground font-mono text-xs font-bold">
            vat
          </div>
          {!collapsed && (
            <div className="min-w-0">
              <div className="truncate text-sm font-semibold leading-tight">
                {t("appTitle")}
              </div>
              <div className="truncate text-[11px] text-muted-foreground leading-tight">
                {t("appSubtitle")}
              </div>
            </div>
          )}
        </div>
        {onNavigate && (
          <Button
            variant="ghost"
            size="icon"
            onClick={onNavigate}
            aria-label={t("mobileMenuClose")}
          >
            <X className="h-4 w-4" />
          </Button>
        )}
      </div>

      <nav className="flex-1 space-y-5 overflow-y-auto px-2.5 py-4">
        {navGroups.map((group) => (
          <div key={group.labelKey} className="space-y-1">
            {!collapsed && (
              <div className="px-2 pb-1 text-[11px] font-medium uppercase tracking-wider text-muted-foreground">
                {t(group.labelKey)}
              </div>
            )}
            {group.items.map((item) => {
              const Icon = item.icon;
              return (
                <NavLink
                  key={item.to}
                  to={item.to}
                  end={item.to === "/"}
                  onClick={onNavigate}
                  title={collapsed ? t(item.labelKey) : undefined}
                  className={({ isActive }) =>
                    cn(
                      "flex items-center rounded-md py-2 text-sm font-medium transition-colors",
                      collapsed ? "justify-center px-2" : "gap-2.5 px-2.5",
                      isActive
                        ? "bg-primary text-primary-foreground"
                        : "text-muted-foreground hover:bg-muted hover:text-foreground",
                    )
                  }
                >
                  <Icon className="h-4 w-4 shrink-0" />
                  {!collapsed && (
                    <span className="truncate">{t(item.labelKey)}</span>
                  )}
                </NavLink>
              );
            })}
          </div>
        ))}
      </nav>

      <div className="border-t p-3 text-xs text-muted-foreground">
        {collapsed ? (
          <div className="flex justify-center">
            <Badge
              variant={healthQuery.isError ? "outline" : "secondary"}
              className="font-mono text-[10px] px-1.5"
            >
              {healthQuery.isError ? "ERR" : "OK"}
            </Badge>
          </div>
        ) : (
          <>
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
          </>
        )}
      </div>
    </>
  );

  return (
    <div className="flex min-h-screen w-full overflow-x-hidden bg-background text-foreground">
      {/* Desktop collapsible sidebar */}
      <aside
        className={cn(
          "hidden lg:flex shrink-0 flex-col border-r bg-background transition-[width] duration-150",
          desktopCollapsed ? "w-16" : "w-60",
        )}
      >
        {renderSidebarBody(desktopCollapsed)}
      </aside>

      {/* Mobile slide-over drawer */}
      {mobileOpen && (
        <div
          className="fixed inset-0 z-40 flex lg:hidden"
          role="dialog"
          aria-modal="true"
        >
          <button
            type="button"
            aria-label={t("mobileMenuClose")}
            onClick={() => setMobileOpen(false)}
            className="fixed inset-0 bg-black/50 backdrop-blur-[1px]"
          />
          <aside className="relative z-10 flex h-full w-72 max-w-[85vw] flex-col border-r bg-background shadow-xl">
            {renderSidebarBody(false, () => setMobileOpen(false))}
          </aside>
        </div>
      )}

      <div className="flex min-w-0 flex-1 flex-col">
        <header className="sticky top-0 z-10 flex h-14 items-center justify-between gap-2 border-b bg-background/95 px-3 sm:px-6 backdrop-blur-xs">
          <div className="flex items-center gap-2 sm:gap-3 min-w-0">
            <Button
              variant="outline"
              size="icon"
              className="lg:hidden shrink-0"
              onClick={() => setMobileOpen(true)}
              aria-label={t("mobileMenuOpen")}
            >
              <Menu className="h-4 w-4" />
            </Button>

            <Button
              variant="ghost"
              size="icon"
              className="hidden lg:inline-flex shrink-0"
              onClick={() => setDesktopCollapsed((c) => !c)}
              aria-label={t("sidebarToggle")}
              title={t("sidebarToggle")}
            >
              {desktopCollapsed ? (
                <PanelLeftOpen className="h-4 w-4" />
              ) : (
                <PanelLeftClose className="h-4 w-4" />
              )}
            </Button>

            <h1 className="truncate text-sm sm:text-base font-semibold tracking-tight">
              {activeNav ? t(activeNav.labelKey) : t("appTitle")}
            </h1>
            {healthQuery.data?.db_path && (
              <span className="hidden xl:inline-block max-w-md truncate rounded bg-muted px-2 py-0.5 font-mono text-[11px] text-muted-foreground">
                {healthQuery.data.db_path}
              </span>
            )}
          </div>

          <div className="flex items-center gap-1.5 sm:gap-2 shrink-0">
            {(activeBlocking > 0 || pausedVats > 0) && (
              <Button asChild size="sm" className="gap-1.5 font-mono text-xs">
                <Link to="/monitor">
                  <PauseCircle className="h-3.5 w-3.5 animate-pulse" />
                  <span className="hidden sm:inline">
                    {t("monitorHeaderAlert")}
                  </span>
                  <span>
                    ({activeBlocking}/{pausedVats})
                  </span>
                </Link>
              </Button>
            )}

            <Button
              variant="outline"
              size="sm"
              className="px-2 sm:px-3"
              onClick={() => queryClient.invalidateQueries()}
              aria-label={t("refresh")}
              title={t("refresh")}
            >
              <RefreshCw className="h-3.5 w-3.5" />
              <span className="hidden sm:inline">{t("refresh")}</span>
            </Button>

            {(authRequired ||
              healthQuery.data?.admin_auth_enabled ||
              healthQuery.data?.gateway_auth_enabled) && (
              <Button
                variant="outline"
                size="icon"
                onClick={() => lockNow()}
                aria-label={t("authGateLock")}
                title={t("authGateLock")}
              >
                <Lock className="h-4 w-4" />
              </Button>
            )}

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

        <main className="flex-1 p-3 sm:p-6">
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
