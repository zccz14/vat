import {
  createContext,
  useCallback,
  useContext,
  useEffect,
  useMemo,
  useState,
  type FormEvent,
  type ReactNode,
} from "react";
import { useQueryClient } from "@tanstack/react-query";
import { KeyRound, Languages, Loader2, ShieldCheck } from "lucide-react";
import {
  getStoredAdminKey,
  onAuthRequired,
  setStoredAdminKey,
  vatApi,
} from "@/lib/api";
import { useI18n } from "@/lib/i18n";
import { cn } from "@/lib/utils";
import { Alert } from "@/components/ui/alert";
import { Button } from "@/components/ui/button";
import {
  Card,
  CardContent,
  CardDescription,
  CardHeader,
  CardTitle,
} from "@/components/ui/card";
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuTrigger,
} from "@/components/ui/dropdown-menu";
import { Input } from "@/components/ui/input";

export type AuthGateState = "checking" | "authenticated" | "locked";

interface AuthGateContextValue {
  state: AuthGateState;
  authRequired: boolean;
  lockNow: (reason?: string) => void;
}

const AuthGateContext = createContext<AuthGateContextValue>({
  state: "authenticated",
  authRequired: false,
  lockNow: () => {},
});

export function useAuthGate() {
  return useContext(AuthGateContext);
}

export function AdminAuthGateProvider({ children }: { children: ReactNode }) {
  const { locale, setLocale, t } = useI18n();
  const queryClient = useQueryClient();

  const [state, setState] = useState<AuthGateState>("checking");
  const [authRequired, setAuthRequired] = useState(false);
  const [keyInput, setKeyInput] = useState(getStoredAdminKey);
  const [submitting, setSubmitting] = useState(false);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);

  const probeAuth = useCallback(async () => {
    setState("checking");
    try {
      const hz = await vatApi.health();
      if (hz.auth_required) {
        setAuthRequired(true);
        setState("locked");
        return;
      }
      if (hz.admin_auth_enabled || hz.gateway_auth_enabled) {
        setAuthRequired(true);
      }
      setState("authenticated");
    } catch {
      // Fallback: if /healthz failed transiently, try /v1/profiles to determine auth state
      try {
        await vatApi.listProfiles();
        setState("authenticated");
      } catch (err) {
        setErrorMsg((err as Error).message);
        setAuthRequired(true);
        setState("locked");
      }
    }
  }, []);

  useEffect(() => {
    void probeAuth();
  }, [probeAuth]);

  useEffect(() => {
    return onAuthRequired((reason) => {
      setAuthRequired(true);
      setErrorMsg(reason || null);
      setState("locked");
    });
  }, []);

  const lockNow = useCallback(
    (reason?: string) => {
      setStoredAdminKey("");
      setKeyInput("");
      setAuthRequired(true);
      setErrorMsg(reason ?? null);
      setState("locked");
      queryClient.clear();
    },
    [queryClient],
  );

  const handleSubmit = async (e: FormEvent) => {
    e.preventDefault();
    const candidate = keyInput.trim();
    if (!candidate) {
      setErrorMsg(t("authGateEmptyError"));
      return;
    }
    setSubmitting(true);
    setErrorMsg(null);
    try {
      await vatApi.verifyAdminKey(candidate);
      setStoredAdminKey(candidate);
      setState("authenticated");
      setErrorMsg(null);
      await queryClient.invalidateQueries();
    } catch (err) {
      setErrorMsg((err as Error).message);
    } finally {
      setSubmitting(false);
    }
  };

  const ctx = useMemo(
    () => ({ state, authRequired, lockNow }),
    [state, authRequired, lockNow],
  );

  return (
    <AuthGateContext.Provider value={ctx}>
      <div
        aria-hidden={state !== "authenticated"}
        className={cn(
          state !== "authenticated" && "pointer-events-none select-none",
        )}
      >
        {children}
      </div>

      {state === "checking" && (
        <div
          role="dialog"
          aria-modal="true"
          className="fixed inset-0 z-50 flex items-center justify-center bg-background/90 backdrop-blur-xs p-4"
        >
          <div className="flex items-center gap-2.5 rounded-lg border bg-card px-4 py-3 text-sm text-muted-foreground shadow-sm">
            <Loader2 className="h-4 w-4 animate-spin" />
            <span>{t("authGateChecking")}</span>
          </div>
        </div>
      )}

      {state === "locked" && (
        <div
          role="dialog"
          aria-modal="true"
          aria-labelledby="vat-auth-gate-title"
          className="fixed inset-0 z-50 flex items-center justify-center bg-background/90 backdrop-blur-sm p-4"
        >
          <div className="fixed right-4 top-4">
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

          <Card className="w-full max-w-md shadow-xl">
            <CardHeader className="space-y-2">
              <div className="flex items-center gap-2.5">
                <div className="flex h-9 w-9 items-center justify-center rounded-md bg-primary text-primary-foreground">
                  <KeyRound className="h-4 w-4" />
                </div>
                <div className="min-w-0">
                  <CardTitle id="vat-auth-gate-title" className="text-base">
                    {t("authGateTitle")}
                  </CardTitle>
                  <div className="font-mono text-[11px] text-muted-foreground">
                    vat · Observatory
                  </div>
                </div>
              </div>
              <CardDescription className="text-xs leading-relaxed">
                {t("authGateDesc")}
              </CardDescription>
            </CardHeader>

            <CardContent>
              <form onSubmit={handleSubmit} className="space-y-4">
                {errorMsg && <Alert variant="error">{errorMsg}</Alert>}

                <div className="space-y-1.5">
                  <label
                    htmlFor="vat-admin-key-input"
                    className="text-xs font-medium"
                  >
                    {t("authGateInputLabel")}
                  </label>
                  <Input
                    id="vat-admin-key-input"
                    type="password"
                    autoFocus
                    autoComplete="current-password"
                    className="font-mono text-xs"
                    value={keyInput}
                    onChange={(e) => setKeyInput(e.target.value)}
                    placeholder={t("authGatePlaceholder")}
                    disabled={submitting}
                  />
                </div>

                <Button
                  type="submit"
                  className="w-full"
                  disabled={submitting}
                >
                  {submitting ? (
                    <>
                      <Loader2 className="h-4 w-4 animate-spin" />
                      <span>{t("authGateVerifying")}</span>
                    </>
                  ) : (
                    <>
                      <ShieldCheck className="h-4 w-4" />
                      <span>{t("authGateSubmit")}</span>
                    </>
                  )}
                </Button>
              </form>
            </CardContent>
          </Card>
        </div>
      )}
    </AuthGateContext.Provider>
  );
}
