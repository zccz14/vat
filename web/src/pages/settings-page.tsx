import { useState } from "react";
import { useQueryClient } from "@tanstack/react-query";
import {
  getStoredAdminKey,
  getStoredApiKey,
  setStoredAdminKey,
  setStoredApiKey,
} from "@/lib/api";
import { useI18n } from "@/lib/i18n";
import { Button } from "@/components/ui/button";
import {
  Card,
  CardContent,
  CardDescription,
  CardHeader,
  CardTitle,
} from "@/components/ui/card";
import { Input } from "@/components/ui/input";

export function SettingsPage() {
  const { t } = useI18n();
  const queryClient = useQueryClient();

  const [adminKeyInput, setAdminKeyInput] = useState(getStoredAdminKey);
  const [apiKeyInput, setApiKeyInput] = useState(getStoredApiKey);

  return (
    <div className="space-y-6 max-w-2xl">
      <div>
        <h2 className="text-lg font-semibold tracking-tight">
          {t("settingsTitle")}
        </h2>
        <p className="text-sm text-muted-foreground">{t("settingsDesc")}</p>
      </div>

      <Card>
        <CardHeader>
          <CardTitle>{t("settingsAdminKeyTitle")}</CardTitle>
          <CardDescription>{t("settingsAdminKeyHint")}</CardDescription>
        </CardHeader>
        <CardContent>
          <div className="flex flex-col gap-2 sm:flex-row">
            <Input
              type="password"
              className="flex-1 font-mono text-xs"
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
              className="flex-1 font-mono text-xs"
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
    </div>
  );
}
