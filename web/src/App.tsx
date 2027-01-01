import { useCallback, useMemo, useState } from "react";
import { HashRouter, Navigate, Route, Routes } from "react-router-dom";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import {
  dictionaries,
  I18nContext,
  type I18nKey,
  type Locale,
} from "@/lib/i18n";
import { AdminAuthGateProvider } from "@/components/admin-auth-gate";
import { AppShell } from "@/components/app-shell";
import { OverviewPage } from "@/pages/overview-page";
import { ProxiesPage } from "@/pages/proxies-page";
import { MonitorPage } from "@/pages/monitor-page";
import { SyntropyPage } from "@/pages/syntropy-page";
import { ProfilesPage } from "@/pages/profiles-page";
import { RuntimePage } from "@/pages/runtime-page";
import { PlaygroundPage } from "@/pages/playground-page";
import { SettingsPage } from "@/pages/settings-page";

const queryClient = new QueryClient({
  defaultOptions: {
    queries: {
      retry: 1,
      staleTime: 2_000,
    },
  },
});

function detectInitialLocale(): Locale {
  try {
    const saved = localStorage.getItem("vat_locale");
    if (saved === "zh" || saved === "en") return saved;
  } catch {
    // ignore
  }
  return navigator.language.toLowerCase().startsWith("zh") ? "zh" : "en";
}

export function App() {
  const [locale, setLocaleState] = useState<Locale>(detectInitialLocale);

  const setLocale = useCallback((next: Locale) => {
    setLocaleState(next);
    try {
      localStorage.setItem("vat_locale", next);
    } catch {
      // ignore
    }
  }, []);

  const t = useCallback(
    (key: I18nKey) => dictionaries[locale][key],
    [locale],
  );

  const i18nValue = useMemo(
    () => ({ locale, setLocale, t }),
    [locale, setLocale, t],
  );

  return (
    <I18nContext.Provider value={i18nValue}>
      <QueryClientProvider client={queryClient}>
        <AdminAuthGateProvider>
          <HashRouter>
            <AppShell>
              <Routes>
                <Route path="/" element={<OverviewPage />} />
                <Route path="/proxies" element={<ProxiesPage />} />
                <Route path="/monitor" element={<MonitorPage />} />
                <Route path="/syntropy" element={<SyntropyPage />} />
                <Route path="/profiles" element={<ProfilesPage />} />
                <Route path="/runtime" element={<RuntimePage />} />
                <Route path="/playground" element={<PlaygroundPage />} />
                <Route path="/settings" element={<SettingsPage />} />
                <Route path="*" element={<Navigate to="/" replace />} />
              </Routes>
            </AppShell>
          </HashRouter>
        </AdminAuthGateProvider>
      </QueryClientProvider>
    </I18nContext.Provider>
  );
}
