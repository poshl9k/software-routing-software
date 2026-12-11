import type { Configuration, ConfigurationVersion, PeerSyncOutcome } from "./types";
import { InlineStatus, type StatusTone } from "./components/InlineStatus";

/** A draft save may carry one out-of-band hint: which tunnel's peers were edited. */
export interface ScopedDraft extends Configuration {
  peer_sync_tunnel?: string;
}

export function scopeDraft(configuration: Configuration, tunnel: string): ScopedDraft {
  return { ...configuration, peer_sync_tunnel: tunnel };
}

/** Human text for the agent's stable skip codes; the code is always shown too. */
const skipReasons: Record<string, string> = {
  "tunnel.not_applied": "Туннель ещё не применён",
  "tunnel.peer_not_programmable": "часть пиров нельзя запрограммировать (неверный ключ или адрес)",
  "tunnel.peers_not_synced": "нет связи с агентом или его ответ не распознан",
  "tunnel.peer_allowed_ips_required": "у пира не задан AllowedIPs",
  "tunnel.peer_allowed_ips_invalid": "неверный AllowedIPs у пира",
  "tunnel.peer_failed": "агенту не удалось изменить интерфейс",
};

export interface PeerSyncFeedback {
  tone: StatusTone;
  text: string;
}

/**
 * Read the save response, not the stored setting. Feedback is valid only for
 * the tunnel it names; anything else stays unknown instead of borrowing a
 * success from a different save.
 */
export function peerSyncFeedback(
  version: ConfigurationVersion | null | undefined,
  tunnel: string,
): PeerSyncFeedback | null {
  if (!version) return null;
  const outcome: PeerSyncOutcome | undefined = version.peer_sync;
  if (!outcome || outcome.tunnel !== tunnel)
    return { tone: "unknown", text: "Результат применения пиров неизвестен — проверьте состояние туннеля." };
  switch (outcome.status) {
    case "applied":
      return {
        tone: "green",
        text: `Применено на работающем туннеле: добавлено ${outcome.added ?? 0}, удалено ${outcome.removed ?? 0}, без изменений ${outcome.unchanged ?? 0}.`,
      };
    case "skipped": {
      const code = outcome.code ?? "tunnel.peers_not_synced";
      const reason = skipReasons[code] ?? "причина не распознана";
      return {
        tone: "amber",
        text: `Не удалось применить пиры на работающем туннеле: ${reason} (${code}). Настройки сохранены; состояние работающего интерфейса не подтверждено.`,
      };
    }
    case "unchanged":
      return { tone: "neutral", text: "Изменений пиров нет — работающий интерфейс не трогался." };
    default:
      return { tone: "unknown", text: "Результат применения пиров неизвестен — проверьте состояние туннеля." };
  }
}

/** One state, one message: rendered only inside the tunnel that was saved. */
export function PeerSyncNotice({ version, tunnel }: {
  version: ConfigurationVersion | null | undefined;
  tunnel: string;
}) {
  const feedback = peerSyncFeedback(version, tunnel);
  return feedback ? <InlineStatus tone={feedback.tone} text={feedback.text} /> : null;
}
