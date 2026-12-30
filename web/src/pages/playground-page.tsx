import { useEffect, useState } from "react";
import { useMutation, useQuery } from "@tanstack/react-query";
import { Play } from "lucide-react";
import {
  nativeProtocolForGuest,
  vatApi,
  type PlaygroundProtocol,
} from "@/lib/api";
import { useI18n } from "@/lib/i18n";
import { Alert } from "@/components/ui/alert";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "@/components/ui/select";
import { Textarea } from "@/components/ui/textarea";

export function PlaygroundPage() {
  const { t } = useI18n();
  const [protocol, setProtocol] = useState<PlaygroundProtocol>("messages");
  const [model, setModel] = useState("");
  const [system, setSystem] = useState("");
  const [prompt, setPrompt] = useState("Reply with OK only.");

  const modelsQuery = useQuery({
    queryKey: ["models"],
    queryFn: vatApi.models,
  });

  useEffect(() => {
    if (!model && modelsQuery.data?.data.length) {
      const first = modelsQuery.data.data[0];
      setModel(first.explicit_id);
      setProtocol(nativeProtocolForGuest(first.guest_kind));
    }
  }, [model, modelsQuery.data]);

  const handleSelectModel = (explicitId: string) => {
    setModel(explicitId);
    const matched = modelsQuery.data?.data.find((m) => m.explicit_id === explicitId);
    if (matched) {
      setProtocol(nativeProtocolForGuest(matched.guest_kind));
    }
  };

  const runMutation = useMutation({
    mutationFn: () =>
      vatApi.runPlayground({
        protocol,
        model: model.trim(),
        system,
        prompt,
      }),
  });

  return (
    <div className="space-y-4">
      <div>
        <h2 className="text-lg font-semibold tracking-tight">
          {t("playgroundTitle")}
        </h2>
        <p className="text-sm text-muted-foreground">{t("playgroundDesc")}</p>
      </div>

      {runMutation.isError && (
        <Alert variant="error">{(runMutation.error as Error).message}</Alert>
      )}

      <Card>
        <CardContent className="space-y-4 pt-5">
          <div className="grid gap-4 sm:grid-cols-2">
            <div className="space-y-1.5">
              <label className="text-xs font-medium">
                {t("playgroundModelSelect")}
              </label>
              <Select value={model} onValueChange={handleSelectModel}>
                <SelectTrigger>
                  <SelectValue placeholder="Select a routed model..." />
                </SelectTrigger>
                <SelectContent>
                  {(modelsQuery.data?.data ?? []).map((m) => (
                    <SelectItem key={m.explicit_id} value={m.explicit_id}>
                      {m.explicit_id} ({m.guest_kind})
                    </SelectItem>
                  ))}
                </SelectContent>
              </Select>
            </div>

            <div className="space-y-1.5">
              <label className="text-xs font-medium">
                {t("playgroundProtocol")}
              </label>
              <Select
                value={protocol}
                onValueChange={(v: PlaygroundProtocol) => setProtocol(v)}
              >
                <SelectTrigger>
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  <SelectItem value="messages">
                    POST /v1/messages (Anthropic · Claude)
                  </SelectItem>
                  <SelectItem value="responses">
                    POST /v1/responses (OpenAI Responses · Codex)
                  </SelectItem>
                  <SelectItem value="gemini">
                    POST /v1beta/models/&#123;model&#125;:generateContent (Gemini · Antigravity)
                  </SelectItem>
                </SelectContent>
              </Select>
            </div>
          </div>

          <div className="space-y-1.5">
            <label className="text-xs font-medium">
              {t("playgroundModelInput")}
            </label>
            <Input
              className="font-mono text-xs"
              value={model}
              onChange={(e) => setModel(e.target.value)}
              placeholder="claude/claude-sonnet-4-6-vat"
            />
          </div>

          <div className="space-y-1.5">
            <label className="text-xs font-medium">
              {t("playgroundSystem")}
            </label>
            <Input
              value={system}
              onChange={(e) => setSystem(e.target.value)}
              placeholder="Be concise."
            />
          </div>

          <div className="space-y-1.5">
            <label className="text-xs font-medium">
              {t("playgroundPrompt")}
            </label>
            <Textarea
              className="min-h-[100px]"
              value={prompt}
              onChange={(e) => setPrompt(e.target.value)}
            />
          </div>

          <Button
            disabled={runMutation.isPending || !prompt.trim() || !model.trim()}
            onClick={() => runMutation.mutate()}
          >
            <Play className="h-4 w-4" />
            <span>
              {runMutation.isPending
                ? t("playgroundSending")
                : t("playgroundSend")}
            </span>
          </Button>
        </CardContent>
      </Card>

      {runMutation.data && (
        <Card>
          <CardHeader className="pb-3">
            <div className="flex items-center justify-between gap-2">
              <CardTitle>{t("playgroundResponseBody")}</CardTitle>
              <Badge variant="outline" className="font-mono">
                HTTP {runMutation.data.status}
              </Badge>
            </div>
          </CardHeader>
          <CardContent className="space-y-4">
            {Object.keys(runMutation.data.headers).length > 0 && (
              <div className="space-y-1.5">
                <div className="text-xs font-medium text-muted-foreground">
                  {t("playgroundResponseHeaders")}
                </div>
                <div className="flex flex-wrap gap-1.5">
                  {Object.entries(runMutation.data.headers).map(([k, v]) => (
                    <Badge key={k} variant="secondary" className="font-mono text-[11px]">
                      {k}: {v}
                    </Badge>
                  ))}
                </div>
              </div>
            )}

            <pre className="max-h-96 overflow-auto rounded-md border bg-muted/40 p-3 font-mono text-xs">
              {typeof runMutation.data.body === "string"
                ? runMutation.data.body
                : JSON.stringify(runMutation.data.body, null, 2)}
            </pre>
          </CardContent>
        </Card>
      )}
    </div>
  );
}
