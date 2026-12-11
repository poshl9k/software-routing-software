import type { CaddySite, ConfigurationVersion, Reservation } from "./types";

/**
 * Frontend half of the persisted, object-only hot-edit contract. Backend source
 * of truth: `backend/src/vs_router/api/hot_edit.py` and
 * `docs/router-hot-edit-contract.md`.
 *
 *   POST /api/config/hot-edit
 *   {
 *     kind: "dhcp_reservation" | "site",
 *     base_version_id: number,          // newest CONFIRMED version
 *     before: Reservation | CaddySite,  // exact object read from that version
 *     after:  Reservation | CaddySite,  // same object, one narrow field changed
 *     subnet_id?: number,               // DHCPSubnet.id; required for a reservation
 *   }
 *
 * The endpoint never creates or deletes an object: `before` must name an
 * existing object in the confirmed base, and the MAC / site name cannot change.
 * A null `before`, a new object, or a redacted secret belongs to the ordinary
 * save + review flow. No automatic retry, no draft mutation, no full-apply
 * fallback, and no "zero downtime" claim.
 */
export type HotEditKind = "dhcp_reservation" | "site";
export type HotEditObject = Reservation | CaddySite;

export interface HotEditRequest {
  kind: HotEditKind;
  base_version_id: number;
  before: HotEditObject;
  after: HotEditObject;
  subnet_id?: number;
}

/** Exact HTTP 200 body: agent `hot_edit` result plus `kind` from the API. */
export interface HotEditResponse {
  kind: HotEditKind;
  version_id: number;
  status: "confirmed";
  target: "kea" | "caddy";
  phases: Record<string, string>;
}

/** Real refusal codes emitted by the API and the agent's typed RPC errors. */
export const HOT_EDIT_CODES = {
  conflict: [
    "hot_edit.base_not_confirmed",
    "hot_edit.drift",
    "hot_edit.draft_exists",
    "hot_edit.before_mismatch",
    "hot_edit.version_conflict",
    "hot_edit.version_order",
    "agent.apply_pending",
    "agent.no_confirmed_version",
  ],
  unsupported: [
    "kea.reload_unsupported",
    "hot_edit.target_unsupported",
  ],
  unsafe: [
    "hot_edit.scope",
    "hot_edit.secret_unsupported",
    "hot_edit.subnet_required",
    "hot_edit.reservation_invalid",
    "hot_edit.site_invalid",
    "hot_edit.identity_change",
    "hot_edit.no_change",
    "hot_edit.after_invalid",
    "hot_edit.subnet_not_found",
    "hot_edit.site_not_found",
    "request.invalid",
    "configuration.profile_mismatch",
    "agent.validation_failed",
  ],
  ambiguous: [
    "hot_edit.rollback_failed",
    "agent.unavailable",
    "internal.error",
  ],
} as const;

export type HotEditFailure =
  | "conflict" | "unsupported" | "unsafe" | "ambiguous" | "network" | "unknown";

export type HotEditTone = "green" | "amber" | "red" | "unknown";

export interface HotEditVerdict {
  tone: HotEditTone;
  text: string;
  failure?: HotEditFailure;
}

/** Highest confirmed revision, or null when nothing is confirmed. A host with
 * no confirmed baseline cannot take a scoped edit — that is a first apply. */
export function confirmedBase(
  versions: readonly ConfigurationVersion[] | null | undefined,
): ConfigurationVersion | null {
  if (!versions?.length) return null;
  return (
    versions
      .filter((v) => v.status === "confirmed")
      .sort((a, b) => b.id - a.id)[0] ?? null
  );
}

/** `/api/versions` redacts encrypted secrets to `{redacted:true}`. The scoped
 * endpoint does not restore them, and `CaddySite` validation rejects both that
 * marker and a write-only `{plaintext:…}` input. Only a confirmed site with no
 * secrets on either side can be sent back exactly as read. Other sites use the
 * normal save path, which does restore secrets. */
export function hotEditableSite(
  before: CaddySite | null | undefined,
  after: CaddySite,
): CaddySite | null {
  if (!before) return null;
  if (before.name !== after.name || before.hostname !== after.hostname ||
      before.wan_address !== after.wan_address || before.certificate_mode !== after.certificate_mode) return null;
  const hasSecret = (s: CaddySite) =>
    !!(s.certificate || s.private_key || s.dns_api_token);
  return hasSecret(before) || hasSecret(after) ? null : before;
}

/** A reservation needs its MAC identity and address to be a real confirmed
 * object; a missing one is a create, which the scoped endpoint refuses. */
export function hotEditableReservation(
  before: Reservation | null | undefined,
): Reservation | null {
  return before && before.hw_address && before.ip_address ? before : null;
}

/** Exact codes win. An unrecognised code from the same API is treated as an
 * ambiguous outcome — the agent may have written the artifact before failing,
 * so the caller must check state and must never resubmit. */
export function classifyHotEditError(error: unknown): HotEditFailure {
  const status =
    error && typeof error === "object" && "status" in error
      ? Number((error as { status: unknown }).status)
      : 0;
  const code =
    error && typeof error === "object" && "code" in error
      ? String((error as { code: unknown }).code ?? "")
      : "";

  for (const key of ["conflict", "unsupported", "unsafe", "ambiguous"] as const) {
    if ((HOT_EDIT_CODES[key] as readonly string[]).includes(code)) return key;
  }
  if (/^(hot_edit|agent|management|configuration)\./.test(code)) return "ambiguous";
  if (status === 0) return "network";
  if (status >= 500) return "ambiguous";
  if (status === 409 || status === 404) return "conflict";
  return "unknown";
}

const DEFER =
  "Сохраните изменение обычным путём и откройте «Проверить изменения»: там нужно подтвердить полное применение."

const FAILURE_TEXT: Record<HotEditFailure, string> = {
  conflict:
    `База изменилась, идёт применение или есть неприменённые изменения — правка не сохранена и не применена. Обновите версии и откройте форму заново. ${DEFER}`,
  unsupported:
    `Для этого объекта нет безопасного локального способа изменения; ничего не записано. ${DEFER}`,
  unsafe:
    `Изменение отклонено: оно несовместимо с состоянием хоста или выходит за пределы одной правки. Правка не сохранена и не применена. ${DEFER}`,
  ambiguous:
    `Успех не подтверждён — изменение могло примениться. Сверьте список версий и состояние сервиса; повторно из этой формы не отправляйте. ${DEFER}`,
  network:
    `Нет связи с панелью; запрос не дошёл до сервера, изменение не сохранено и не применено. ${DEFER}`,
  unknown:
    `Успех не подтверждён — результат неизвестен. ${DEFER}`,
};

/** One verdict per outcome. The failure text always names the deferred path,
 * so a refusal is never mistaken for a saved or applied change. */
export function hotEditVerdict(error: unknown): HotEditVerdict {
  const failure = classifyHotEditError(error);
  const code =
    error && typeof error === "object" && "code" in error
      ? String((error as { code: unknown }).code ?? "")
      : "";
  const detail = code && code !== "network.unavailable" ? ` (код: ${code})` : "";
  return {
    tone: failure === "conflict" ? "amber" : failure === "network" ? "unknown" : "red",
    text: FAILURE_TEXT[failure] + detail,
    failure,
  };
}

/** Honest success copy: a narrow change was persisted as a new confirmed
 * version, without claiming a full apply, zero downtime, or reboot survival. */
export function hotEditSuccessVerdict(result?: HotEditResponse): HotEditVerdict {
  const version = result?.version_id ? `, версия ${result.version_id}` : "";
  const target = result?.target ? `; сервис ${result.target}` : "";
  return {
    tone: "green",
    text:
      `Локальная правка применена${version}${target}: роутер получил только это изменение, без полного apply. ` +
      "Состояние после перезагрузки подтверждается только полной применённой конфигурацией.",
  };
}
