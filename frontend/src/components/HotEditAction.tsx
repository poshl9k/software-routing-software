import { useState } from "react";
import { Button } from "@mui/material";
import { api } from "../api";
import { useRouterState } from "../state";
import {
  confirmedBase,
  hotEditSuccessVerdict,
  hotEditVerdict,
  type HotEditKind,
  type HotEditObject,
  type HotEditRequest,
  type HotEditResponse,
  type HotEditVerdict,
} from "../hotEdit";
import { InlineStatus } from "./InlineStatus";

/**
 * Explicit, single-object hot edit from the confirmed baseline. The endpoint
 * updates an existing object only — it never creates, deletes or changes its
 * identity. When `before` is absent (a new object), a draft is pending, or no
 * confirmed baseline exists, no scoped action is offered and the ordinary
 * save + review path remains. No general apply fallback, no automatic retry.
 */
export function HotEditAction({
  kind,
  before,
  after,
  subnetId,
  enabled = true,
  label = "Применить сразу",
  onApplied,
}: {
  kind: HotEditKind;
  before: HotEditObject | null;
  after: HotEditObject;
  subnetId?: number;
  enabled?: boolean;
  label?: string;
  onApplied?: () => void;
}) {
  const { versions, refresh } = useRouterState();
  const base = confirmedBase(versions);
  const draftExists = versions.some((v) => v.status === "draft");
  const [busy, setBusy] = useState(false);
  const [applied, setApplied] = useState(false);
  const [verdict, setVerdict] = useState<HotEditVerdict | null>(null);

  // A create/delete has no confirmed object to edit; a pending draft owns the
  // configuration, so a scoped edit could erase unrelated work. Both cases
  // belong to the normal save + review flow, so the button is not rendered.
  if (!before || draftExists || (kind === "dhcp_reservation" && subnetId === undefined))
    return null;

  const canRun = enabled && !!base && !busy && !applied;

  const run = async () => {
    // One click = one request; no loop and no retry after a refusal.
    if (!base || busy || applied) return;
    setBusy(true);
    setVerdict(null);
    const body: HotEditRequest = {
      kind,
      base_version_id: base.id,
      before,
      after,
      ...(kind === "dhcp_reservation" ? { subnet_id: subnetId! } : {}),
    };
    try {
      const result: HotEditResponse = await api.configHotEdit(body);
      setVerdict(hotEditSuccessVerdict(result));
      setApplied(true);
      onApplied?.();
      // Refresh is cosmetic: the edit already succeeded. A failed read must
      // not turn a confirmed success into an error or trigger a retry.
      void refresh().catch(() => undefined);
    } catch (error) {
      setVerdict(hotEditVerdict(error));
    } finally {
      setBusy(false);
    }
  };

  return (
    <>
      <Button
        disabled={!canRun}
        onClick={() => void run()}
        title={!base ? "Нет подтверждённой конфигурации: сначала примените настройки целиком" : undefined}
      >
        {busy ? "Применяю…" : applied ? "Применено" : label}
      </Button>
      {verdict && <InlineStatus tone={verdict.tone} text={verdict.text} />}
    </>
  );
}
