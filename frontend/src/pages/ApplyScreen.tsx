import { useState } from "react";
import {
  Alert,
  Button,
  FormControlLabel,
  Switch,
} from "@mui/material";
import { Link } from "react-router-dom";
import { api, ApiError } from "../api";
import { useQuery } from "@tanstack/react-query";
import { queryKeys } from "../query";
import { useApplyCommands, statusLabels, useRouterState } from "../state";
import { useApplyStatus } from "../hooks/useApplyStatus";
import { Badge } from "../components/Badge";
import { Card } from "../components/Card";
import { ConfirmDialog } from "../components/ConfirmDialog";
import { DataTable } from "../components/DataTable";
import { DiffReview } from "../components/DiffReview";
import { ErrorNotice } from "../components/ErrorNotice";
import { Field } from "../components/Field";
import { PageHeader } from "../components/PageHeader";
import { Select } from "../components/Select";
import { fmtDateTime } from "../components/format";

const reasonTexts: Record<string, string> = {
  "agent.reload_failed": "не удалось применить конфигурацию сервиса",
  "agent.validation_failed": "конфигурация сервиса не прошла проверку",
  "agent.apply_failed":
    "применение прервано внутренней ошибкой агента — ниже её текст, его нужно показать при разборе",
  "kea.api_password_missing":
    "нет файла пароля API Kea (/etc/kea/kea-api-password) — установка панели не завершена, переустановите или создайте файл",
  "agent.command_timeout":
    "агент не завершил команду вовремя — проверьте состояние агента и сервисов перед повторным применением",
  "wireguard.endpoint_unresolved":
    "не удалось определить адрес сервера туннеля — проверьте имя сервера, DNS и доступ к сети, затем повторите применение",
  "panel.unavailable": "панель управления недоступна",
  timeout: "истекло окно подтверждения",
  requested: "откат запрошен вручную",
  // Management guards (`vs_router/management.py`). They are the first-apply
  // wall: the draft must keep the panel reachable, and each code means one
  // concrete thing the operator can fix in the draft. Say what to change
  // instead of echoing the code (docs/ui-rules.md §7).
  "management.endpoint_required":
    "адрес панели из записи управления должен остаться статическим на интерфейсе LAN (физический порт, не участник моста, порт панели 443) — иначе панель станет недоступна",
  "management.dhcp_forbidden":
    "интерфейс с адресом панели не может получать адрес по DHCP — задайте статический адрес",
  "management.address_conflict":
    "адрес панели уже занят другим интерфейсом — уберите его у второго интерфейса",
  "management.identity_mismatch":
    "интерфейс панели не совпадает с записью управления (имя или MAC) — восстановите его из консольного меню",
  "management.invalid_address": "некорректный адрес панели в записи управления",
  "management.port_reserved": "порт 443 зарезервирован за панелью — освободите его в пробросе портов",
  "management.site_binding_conflict":
    "сайт с публикацией на порту 443 конфликтует с адресом панели — укажите конкретный адрес WAN или отключите сайт",
  // Panel domain (ADR-0025): the panel rejects a name it cannot serve safely.
  "management.state_missing":
    "запись управления не найдена — панель не провизионирована, восстановите запись из консоли",
  "management.domain_unresolved":
    "домен не разрешается этим хостом — добавьте A-запись домена на публичный адрес хоста и повторите",
  "management.domain_unverified":
    "домен не подтвердился: Let's Encrypt не выдал сертификат (проверьте, что DNS указывает на этот хост и порт 80 доступен). Прежний домен панели сохранён",
  "management.ssh_unprotected":
    "публикация пересобрала бы firewall без SSH на интерфейсе управления — сначала разрешите SSH на этом интерфейсе в разделе «SSH», иначе доступ к хосту будет потерян",
  // Product identity (ADR-0026): the document's product must match the host's
  // marker, which the installer fixes and the panel cannot change. The
  // operator's action is on the host, not in the draft.
  "configuration.profile_mismatch":
    "конфигурация сохранена для другого продукта (router/panel), а хост помечен иначе. Профиль задаётся установщиком и в панели не меняется; примените конфигурацию на подходящем хосте",
  "profile.capability_mismatch":
    "профиль продукта на хосте противоречит его возможностям (наличие DHCP-сервера) — переустановите продукт, соответствующий машине",
  "profile.subscribers_not_supported":
    "абоненты есть только у панели (vs-panel) — на хосте-роутере их применить нельзя",
};

const reasonText = (code: string) => reasonTexts[code] ?? code;

/**
 * Readable label plus the raw code, and the code only once. The backend sends
 * `message` equal to the code for these guard failures, which used to render as
 * «management.endpoint_required · management.endpoint_required»: a wall the
 * operator cannot act on. An unexpected agent failure now carries the underlying
 * reason in `details`, so it is shown instead of a bare `agent.apply_failed`.
 */
export const applyErrorText = (error: {
  code: string;
  message: string;
  details?: unknown[];
}) => {
  const detail = error.details?.find((entry) => typeof entry === "string") as
    | string
    | undefined;
  const extra = error.message === error.code ? detail : error.message;
  const known = reasonTexts[error.code];
  if (known) {
    // Keep the explanation and the concrete reason from the host, so the code
    // is never the only thing shown.
    return extra && !known.includes(extra)
      ? `${known} · ${extra} · ${error.code}`
      : `${known} · ${error.code}`;
  }
  return extra ? `${extra} · ${error.code}` : error.code;
};

export default function ApplyScreen() {
  const { uncertain, busy, applyState, discardDraft, setNotice, user,
    setApplyError } = useRouterState();
  const {
    drafts,
    draft,
    confirmed,
    preferences,
    setPreferences,
    seconds,
    state,
    pending,
    active,
    timeoutValid,
    error,
    command,
  } = useApplyCommands();
  const [selected, setSelected] = useState<number | "">("");
  const [statusRefresh, setStatusRefresh] = useState(0);
  const [applyOpen, setApplyOpen] = useState(false);
  const [discardOpen, setDiscardOpen] = useState(false);
  const { loading: statusLoading } = useApplyStatus({
    refreshToken: statusRefresh,
    clearErrorOnRefresh: true,
  });
  const shownDraft =
    drafts.find((v) => v.id === selected) ?? draft;
  const diffQuery = useQuery({
    queryKey: queryKeys.diff(confirmed?.id ?? null, shownDraft?.id ?? null),
    queryFn: () => api.diff(confirmed!.id, shownDraft!.id),
    enabled: !!confirmed && !!shownDraft,
  });
  // A guard code arrives as an ApiError whose message IS the code, so the
  // panel used to show `configuration.profile_mismatch` with no next step.
  // Route it through the same labels the marker path uses.
  const apiError =
    error instanceof ApiError && reasonTexts[error.code]
      ? new Error(applyErrorText(error))
      : error;
  return (
    <div className="apply-wrap">
      <PageHeader>Применение изменений</PageHeader>
      <ErrorNotice error={apiError || (state?.error ?
        new Error(applyErrorText(state.error)) : null)} />
      {!confirmed && (
        <Alert severity="warning">
          Первое применение выполняется без автоотката: подтверждённой версии ещё нет.
          Нужен доступ к локальной консоли. На подготовленном хосте агент проверяет
          сохранение выбранного физического LAN, его адреса и HTTPS на порту 443.
          Выбранный таймер начнёт действовать после первого успешного применения.
        </Alert>
      )}
      <Alert severity="info">
        Первичный адрес и порт управления зарезервированы. Перенос этого адреса
        на другой порт и смена адреса панели пока не поддерживаются.
      </Alert>
      {uncertain && (
        <Alert severity="warning">
          Не удалось проверить состояние. Результат команды неизвестен.
          Проверьте состояние агента; повторное применение заблокировано в этой вкладке.
        </Alert>
      )}
      {state && (
        <Alert
          severity={
            ["failed", "rollback_failed"].includes(state.status)
              ? "error"
              : state.status === "rolled_back" || pending
                ? "warning"
                : "info"
          }
        >
          {statusLabels[state.status]}
          {state.status === "rolled_back" && state.reason
            ? ` · ${reasonText(state.reason)}${state.reason_service ? ` (${state.reason_service})` : ""}`
            : ""}
          {" · состояние агента"}
        </Alert>
      )}
      {pending && (
        <>
          <Alert severity="warning">
            Конфигурация не подтверждена. Агент выполняет автоматический откат
            при истечении окна или потере доступа.
          </Alert>
          <div className="countdown">
            <span>Подтвердите изменения в течение</span>
            <span className="timer" role="timer">
              {seconds === null
                ? "—"
                : `${String(Math.floor(seconds / 60)).padStart(2, "0")}:${String(seconds % 60).padStart(2, "0")}`}
            </span>
            <span className="sub">
              {applyState?.approximate
                ? "Приблизительно: от начала запроса. Дедлайн агента недоступен."
                : "По дедлайну агента"}
            </span>
          </div>
          {seconds === 0 && (
            <Alert severity="warning">
              Окно истекло по локальному таймеру. Подтверждение отключено; факт
              отката без маркера неизвестен.
            </Alert>
          )}
        </>
      )}
      <Card title="Параметры применения">
        <div className="fields">
          <Select
            label="Сохранённые изменения"
            value={shownDraft ? String(shownDraft.id) : ""}
            options={drafts.map((v) => ({
              value: String(v.id),
              label: v.created_at ? fmtDateTime(v.created_at) : `v${v.id}`,
            }))}
            disabled={busy || !!active || user?.role !== "admin"}
            onChange={(value) => setSelected(Number(value))}
          />
          <FormControlLabel
            label="Безопасная настройка"
            htmlFor="safe-apply-switch"
            control={
              <Switch
                id="safe-apply-switch"
                inputProps={{ "aria-label": "Безопасная настройка" }}
                checked={preferences.safe}
                disabled={busy || !!active || user?.role !== "admin"}
                onChange={(_, safe) => setPreferences((p) => ({ ...p, safe }))}
              />
            }
          />
          <Field
            type="number"
            label="Окно подтверждения (секунды)"
            value={preferences.timeout}
            disabled={busy || !!active || user?.role !== "admin"}
            valid={timeoutValid}
            hint="60–600 секунд; по умолчанию 180"
            inputProps={{ min: 60, max: 600 }}
            onChange={(v) =>
              setPreferences((p) => ({ ...p, timeout: Number(v) }))
            }
          />
        </div>
        {!draft && <Alert severity="info">Нет изменений для применения.</Alert>}
        {preferences.safe && !confirmed && (
          <Alert severity="warning">
            Безопасный режим требует ранее подтверждённой версии на агенте.
            Первая конфигурация применяется без него.
          </Alert>
        )}
      </Card>
      <Card title="Фазы применения">
        <DataTable
          heads={["Сервис", "Фаза"]}
          rows={Object.entries(state?.phases ?? {}).map(([service, phase]) => [
            service,
            <Badge
              tone={
                phase === "failed"
                  ? "red"
                  : phase === "applied"
                    ? "green"
                    : "blue"
              }
            >
              {phase}
            </Badge>,
          ])}
        />
        <p className="sub">
          Фазы nftables, Unbound и Kea поступают в ответе команды. Поток
          промежуточных фаз и Caddy пока не транслируется.
        </p>
      </Card>
      <Card
        title="Изменения"
      >
        <ErrorNotice error={diffQuery.error} />
        {diffQuery.data ? (
          <DiffReview data={diffQuery.data} />
        ) : (
          <p className="sub">
            Для сравнения нужны применённая конфигурация и сохранённые изменения.
          </p>
        )}
      </Card>
      <div className="footer-actions">
        <Button
          disabled={busy || statusLoading || user?.role !== "admin"}
          onClick={() => setStatusRefresh((value) => value + 1)}
        >
          Обновить состояние
        </Button>
        <Button
          variant="contained"
          disabled={
            busy ||
            statusLoading ||
            user?.role !== "admin" ||
            !!active ||
            uncertain ||
            !shownDraft ||
            (confirmed && (diffQuery.isPending || diffQuery.isError || diffQuery.isFetching)) ||
            !timeoutValid
          }
          onClick={() => {
            if (shownDraft && (!confirmed || (diffQuery.isSuccess && !diffQuery.isFetching)))
              setApplyOpen(true);
          }}
        >
          {busy ? "Выполняется…" : "Применить"}
        </Button>
        <Button
          variant="contained"
          disabled={busy || user?.role !== "admin" || statusLoading || uncertain || !pending || seconds === 0 || seconds === null}
          onClick={() => void command("confirm")}
        >
          Подтвердить изменения
        </Button>
        <Button
          color="error"
          variant="contained"
          disabled={busy || user?.role !== "admin" || !(active || uncertain)}
          onClick={() => void command("rollback")}
        >
          Откатить сейчас
        </Button>
        <Button
          color="error"
          disabled={busy || user?.role !== "admin" || !draft || !!active}
          onClick={() => setDiscardOpen(true)}
        >
          Отменить неприменённые изменения
        </Button>
        <Button component={Link} to="/">
          Вернуться к обзору
        </Button>
      </div>
      <ConfirmDialog
        open={applyOpen}
        title="Применить изменения?"
        body={!confirmed
          ? "Стабильной версии нет: это первое применение, откатывать будет некуда"
          : preferences.safe
            ? `Через ${preferences.timeout} с потребуется подтверждение, иначе автоматический откат к стабильной версии`
            : "Безопасный режим отключён: автоматического отката не будет"}
        confirmLabel="Применить"
        cancelLabel="Отмена"
        onCancel={() => setApplyOpen(false)}
        onConfirm={() => {
          setApplyOpen(false);
          if (shownDraft && !busy && !uncertain && !active &&
            (!confirmed || (diffQuery.isSuccess && !diffQuery.isFetching)))
            void command("apply", shownDraft.id);
        }}
      />
      <ConfirmDialog
        open={discardOpen}
        title="Отменить неприменённые изменения?"
        body="Сохранённые изменения будут удалены из панели. На роутере ничего не изменится."
        confirmLabel="Отменить изменения"
        cancelLabel="Отмена"
        danger
        onCancel={() => setDiscardOpen(false)}
        onConfirm={() => {
          setDiscardOpen(false);
          void discardDraft()
            .then(() => setNotice("Неприменённые изменения отменены"))
            .catch((err: unknown) => setApplyError(err));
        }}
      />
    </div>
  );
}