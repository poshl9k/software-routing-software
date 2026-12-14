import { Button, Dialog, DialogActions, DialogContent, DialogTitle, Typography } from "@mui/material";
import { useQuery } from "@tanstack/react-query";
import { api } from "../api";
import { queryKeys } from "../query";
import { Badge } from "../components/Badge";
import { DataTable } from "../components/DataTable";
import { ErrorNotice } from "../components/ErrorNotice";
import { InfoNote } from "../components/InfoNote";
import { PageSection } from "../components/PageSection";
import type { OrderWarning } from "./RoutingMaster";

const engineLabels = { active: "работает", inactive: "остановлен", failed: "ошибка", unknown: "нет данных" };
const captureLabels = { active: "работает", inactive: "выключен", partial: "работает частично", unknown: "нет данных" };
const diagnostics: Record<string, string> = {
  "routing.snapshot_unavailable": "Не удалось прочитать применённую конфигурацию.",
  "routing.applied_unavailable": "Нет данных о применённых правилах sing-box.",
  "routing.rule_map_mismatch": "Правила движка отличаются от конфигурации. Счётчики скрыты.",
  "routing.journal_unavailable": "Журнал sing-box недоступен.",
  "routing.pid_unavailable": "Не найден текущий процесс sing-box. Записи прошлых запусков не учитываются.",
  "routing.no_matches": "В журнале нет записей о совпадениях. Статистика недоступна.",
};

export function RoutingChecks({ warnings, hasDevices, hasRules, onClose }: {
  warnings: OrderWarning[]; hasDevices: boolean; hasRules: boolean; onClose: () => void;
}) {
  const runtime = useQuery({
    queryKey: queryKeys.routingRuntime(), queryFn: ({ signal }) => api.routingRuntime(signal),
    staleTime: 0, gcTime: 0, retry: false, refetchOnReconnect: false,
  });
  const data = runtime.isError ? undefined : runtime.data;
  const rules = (data?.rules ?? []).filter(row => hasDevices || row.hits ||
    !["system:subscriber-peers-reject", "system:inbound-users-reject"].includes(row.name));
  return <Dialog open onClose={onClose} fullWidth maxWidth="md" aria-labelledby="routing-checks-title">
    <DialogTitle id="routing-checks-title">Проверки маршрутизации</DialogTitle>
    <DialogContent>
      <PageSection title="Проверки конфигурации" subtitle="Правила на странице, включая несохранённые изменения">
        {warnings.length ? <ul className="routing-warnings">{warnings.map((warning, index) =>
          <li key={`${index}:${warning.text}`}>
            <Badge tone={warning.tone}>{warning.tone === "red" ? "ошибка" : "внимание"}</Badge>
            <span>{warning.text}</span>
          </li>)}</ul> : <InfoNote>Противоречий не найдено.</InfoNote>}
        {hasDevices && <InfoNote>Защита устройств абонентов: {hasRules
          ? "если ни одно правило не подошло, трафик устройства блокируется до конечного выхода."
          : "без правил маршрутизации системная блокировка не создаётся."}</InfoNote>}
      </PageSection>
      <PageSection title="Состояние маршрутизации" action={<Button disabled={runtime.isFetching}
        onClick={() => void runtime.refetch()}>Обновить</Button>}>
        {runtime.isFetching && <Typography role="status">Запрашиваем данные роутера…</Typography>}
        <ErrorNotice error={runtime.error} />
        {data && <>
          <Typography variant="body2" gutterBottom>
            {data.version_id == null ? "Версия не определена" : `Применённая версия №${data.version_id}`}
            {" · "}sing-box: {engineLabels[data.engine] ?? "нет данных"}
            {" · "}Перехват: {captureLabels[data.capture] ?? "нет данных"}
          </Typography>
          {data.error && <InfoNote severity="warning">{diagnostics[data.error] ?? "Статистика недоступна."}</InfoNote>}
          {!data.error && data.sample_lines > 0 && <Typography variant="body2" color="text.secondary" gutterBottom>
            Записей журнала: {data.sample_lines}. Ноль означает, что в этой выборке совпадений не было.
          </Typography>}
          {rules.length > 0 && <DataTable heads={["Правило", "Совпадения", "Последнее совпадение"]}
            rows={rules.map(row => [row.name, row.hits ?? "Нет данных",
              row.last_match ? new Date(row.last_match).toLocaleString("ru-RU") : "—"])} />}
          {!rules.length && !data.error && <InfoNote>Нет правил для отображения.</InfoNote>}
        </>}
      </PageSection>
    </DialogContent>
    <DialogActions><Button onClick={onClose}>Закрыть</Button></DialogActions>
  </Dialog>;
}
