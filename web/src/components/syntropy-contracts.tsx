import { AlertTriangle, Shield, ShieldAlert, Sparkles } from "lucide-react";
import type {
  SyntropyProbeKind,
  SyntropyProbeStatus,
  SyntropyReport,
} from "@/lib/api";
import { useI18n } from "@/lib/i18n";
import { Badge } from "@/components/ui/badge";
import {
  Card,
  CardContent,
  CardDescription,
  CardHeader,
  CardTitle,
} from "@/components/ui/card";

export function SyntropyStatusBadge({ status }: { status: SyntropyProbeStatus }) {
  const { t } = useI18n();
  switch (status) {
    case "live":
      return <Badge variant="default">{t("syntropyStatusLive")}</Badge>;
    case "dead":
      return <Badge variant="muted">{t("syntropyStatusDead")}</Badge>;
    case "guardrail_triggered":
      return (
        <Badge variant="default" className="gap-1">
          <ShieldAlert className="h-3 w-3" />
          {t("syntropyStatusGuardTriggered")}
        </Badge>
      );
    case "guardrail_silent":
      return (
        <Badge variant="outline" className="gap-1">
          <Shield className="h-3 w-3" />
          {t("syntropyStatusGuardSilent")}
        </Badge>
      );
    case "hypothesis_expired":
      return (
        <Badge variant="default" className="gap-1">
          <AlertTriangle className="h-3 w-3" />
          {t("syntropyStatusHypExpired")}
        </Badge>
      );
    case "hypothesis_active":
      return (
        <Badge variant="secondary" className="gap-1">
          <Sparkles className="h-3 w-3" />
          {t("syntropyStatusHypActive")}
        </Badge>
      );
  }
}

export function SyntropyKindBadge({ kind }: { kind: SyntropyProbeKind }) {
  const { t } = useI18n();
  const label =
    kind === "fn_entry"
      ? t("syntropyKindFnEntry")
      : kind === "branch"
        ? t("syntropyKindBranch")
        : kind === "guardrail"
          ? t("syntropyKindGuardrail")
          : t("syntropyKindHypothesis");
  return (
    <Badge variant="outline" className="font-mono text-[11px] font-normal">
      {label}
    </Badge>
  );
}

export function SyntropyContractsGrid({
  report,
  onSelectFile,
}: {
  report: SyntropyReport;
  onSelectFile: (file: string) => void;
}) {
  const { t } = useI18n();
  const { summary } = report;
  const totalGuardrails = summary.triggered_guardrails + summary.silent_guardrails;
  const totalHypotheses = summary.expired_hypotheses + summary.active_hypotheses;

  return (
    <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
      <Card>
        <CardHeader className="pb-3">
          <div className="flex items-center justify-between gap-2">
            <div className="flex items-center gap-2">
              <Shield className="h-4 w-4" />
              <CardTitle className="text-base">{t("syntropyGuardrailsTitle")}</CardTitle>
            </div>
            <Badge variant="outline" className="font-mono text-xs tabular-nums">
              {summary.triggered_guardrails} / {totalGuardrails}
            </Badge>
          </div>
          <CardDescription>{t("syntropyGuardrailsDesc")}</CardDescription>
        </CardHeader>
        <CardContent className="space-y-2 max-h-96 overflow-y-auto">
          {totalGuardrails === 0 ? (
            <div className="py-6 text-center text-xs text-muted-foreground">
              {t("syntropyGuardrailsEmpty")}
            </div>
          ) : (
            <>
              {report.triggered_guardrails.map((g) => (
                <button
                  key={g.probe_hex}
                  type="button"
                  onClick={() => onSelectFile(g.file)}
                  className="w-full rounded-md border bg-muted/40 p-2.5 text-left transition-colors hover:bg-muted/70 cursor-pointer"
                >
                  <div className="flex items-center justify-between gap-2">
                    <span className="truncate font-mono text-xs font-semibold">
                      {g.fn_name}
                    </span>
                    <Badge variant="default" className="shrink-0 text-[10px]">
                      {t("syntropyStatusGuardTriggered")}
                    </Badge>
                  </div>
                  <div className="mt-1 truncate font-mono text-[11px] text-muted-foreground">
                    {g.file}
                    {g.line != null ? `:${g.line}` : ""}
                  </div>
                  {g.reason && (
                    <div className="mt-1 text-xs text-foreground/80">{g.reason}</div>
                  )}
                </button>
              ))}
              {report.silent_guardrails.map((g) => (
                <button
                  key={g.probe_hex}
                  type="button"
                  onClick={() => onSelectFile(g.file)}
                  className="w-full rounded-md border p-2.5 text-left transition-colors hover:bg-muted/40 cursor-pointer"
                >
                  <div className="flex items-center justify-between gap-2">
                    <span className="truncate font-mono text-xs font-medium">
                      {g.fn_name}
                    </span>
                    <Badge variant="outline" className="shrink-0 text-[10px]">
                      {t("syntropyStatusGuardSilent")}
                    </Badge>
                  </div>
                  <div className="mt-1 truncate font-mono text-[11px] text-muted-foreground">
                    {g.file}
                    {g.line != null ? `:${g.line}` : ""}
                  </div>
                  {g.reason && (
                    <div className="mt-1 text-xs text-muted-foreground">{g.reason}</div>
                  )}
                </button>
              ))}
            </>
          )}
        </CardContent>
      </Card>

      <Card>
        <CardHeader className="pb-3">
          <div className="flex items-center justify-between gap-2">
            <div className="flex items-center gap-2">
              <Sparkles className="h-4 w-4" />
              <CardTitle className="text-base">{t("syntropyHypothesesTitle")}</CardTitle>
            </div>
            <Badge variant="outline" className="font-mono text-xs tabular-nums">
              {summary.expired_hypotheses} / {totalHypotheses}
            </Badge>
          </div>
          <CardDescription>{t("syntropyHypothesesDesc")}</CardDescription>
        </CardHeader>
        <CardContent className="space-y-2 max-h-96 overflow-y-auto">
          {totalHypotheses === 0 ? (
            <div className="py-6 text-center text-xs text-muted-foreground">
              {t("syntropyHypothesesEmpty")}
            </div>
          ) : (
            <>
              {report.expired_hypotheses.map((h) => (
                <button
                  key={h.probe_hex}
                  type="button"
                  onClick={() => onSelectFile(h.file)}
                  className="w-full rounded-md border border-foreground/40 bg-muted/50 p-2.5 text-left transition-colors hover:bg-muted/80 cursor-pointer"
                >
                  <div className="flex items-center justify-between gap-2">
                    <span className="truncate font-mono text-xs font-semibold">
                      {h.fn_name}
                    </span>
                    <div className="flex items-center gap-1 shrink-0">
                      <Badge variant="default" className="text-[10px]">
                        {t("syntropyHypExpiredTag")}
                      </Badge>
                      <Badge variant="outline" className="text-[10px] font-mono">
                        {h.since} · {h.ttl}
                      </Badge>
                    </div>
                  </div>
                  <div className="mt-1 flex items-center justify-between gap-2 font-mono text-[11px] text-muted-foreground">
                    <span className="truncate">
                      {h.file}
                      {h.line != null ? `:${h.line}` : ""}
                    </span>
                    <span className="shrink-0">
                      {h.hit_in_window ? t("syntropyHypHit") : t("syntropyHypNeverHit")}
                    </span>
                  </div>
                  {h.reason && (
                    <div className="mt-1 text-xs text-foreground/85">{h.reason}</div>
                  )}
                </button>
              ))}
              {report.active_hypotheses.map((h) => (
                <button
                  key={h.probe_hex}
                  type="button"
                  onClick={() => onSelectFile(h.file)}
                  className="w-full rounded-md border p-2.5 text-left transition-colors hover:bg-muted/40 cursor-pointer"
                >
                  <div className="flex items-center justify-between gap-2">
                    <span className="truncate font-mono text-xs font-medium">
                      {h.fn_name}
                    </span>
                    <div className="flex items-center gap-1 shrink-0">
                      <Badge variant="secondary" className="text-[10px]">
                        {t("syntropyHypActiveTag")}
                      </Badge>
                      <Badge variant="outline" className="text-[10px] font-mono">
                        {h.since} · {h.ttl}
                      </Badge>
                    </div>
                  </div>
                  <div className="mt-1 flex items-center justify-between gap-2 font-mono text-[11px] text-muted-foreground">
                    <span className="truncate">
                      {h.file}
                      {h.line != null ? `:${h.line}` : ""}
                    </span>
                    <span className="shrink-0">
                      {h.hit_in_window ? t("syntropyHypHit") : t("syntropyHypNeverHit")}
                    </span>
                  </div>
                  {h.reason && (
                    <div className="mt-1 text-xs text-muted-foreground">{h.reason}</div>
                  )}
                </button>
              ))}
            </>
          )}
        </CardContent>
      </Card>
    </div>
  );
}
