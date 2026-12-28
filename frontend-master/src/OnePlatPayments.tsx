import { Alert, Box, Button, Checkbox, Chip, CircularProgress, Dialog, DialogActions,
  DialogContent, DialogTitle, FormControlLabel, Stack, Table, TableBody, TableCell,
  TableContainer, TableHead, TableRow, TextField, Typography } from "@mui/material";
import { useEffect, useRef, useState } from "react";
import { MasterApiError, masterRequest } from "./api";

export type OnePlatRow = {
  ref: string;
  account_id: number | null;
  name: string | null;
  days: number | null;
  due: number | null;
  received: number | null;
  state: "creating" | "pending" | "review" | "paid" | "expired";
  reason: string | null;
  at: string;
  // Optional: older backends omit both fields. Absence means no action.
  can_release?: boolean;
  resolution?: { ticket_id: number; at: string } | null;
};
type OnePlatPage = { items: OnePlatRow[]; has_more: boolean };

const ENDPOINT = `/api/master-admin/payments/1plat`;
const LIMIT = 50;

const rubles = new Intl.NumberFormat("ru-RU", {
  style: "currency", currency: "RUB", minimumFractionDigits: 0, maximumFractionDigits: 2,
});
const money = (kopecks: number) => rubles.format(kopecks / 100);
const timestamp = new Intl.DateTimeFormat("ru-RU", {
  dateStyle: "medium", timeStyle: "short", timeZone: "UTC",
});
function when(value: string) {
  const parsed = new Date(value);
  return Number.isNaN(parsed.getTime()) ? "—" : timestamp.format(parsed);
}

const STATE_LABELS: Record<OnePlatRow["state"], string> = {
  creating: "Счёт создаётся",
  pending: "Ожидает оплаты",
  review: "На проверке",
  paid: "Оплачен",
  expired: "Истёк",
};
const STATE_TONES: Record<OnePlatRow["state"], "default" | "info" | "warning" | "success" | "error"> = {
  creating: "default", pending: "info", review: "warning", paid: "success", expired: "error",
};
const UNKNOWN_STATE = "Неизвестно";
function stateLabel(state: string) {
  return state in STATE_LABELS ? STATE_LABELS[state as OnePlatRow["state"]] : UNKNOWN_STATE;
}
function stateTone(state: string) {
  return state in STATE_TONES ? STATE_TONES[state as OnePlatRow["state"]] : "default";
}

const REASON_LABELS: Record<string, string> = {
  unbound: "Нет привязки платежа к заказу. Сверьте номер заказа в 1Plat.",
  invoice_mismatch: "Идентификатор платежа не совпадает с привязкой заказа.",
  order_mismatch: "Проверьте заказ, аккаунт, сумму и валюту платежа.",
  closed_without_grant: "Заказ закрыт без выдачи доступа.",
  unexpected_status: "Неожиданный статус уведомления.",
  "billing.expired": "Срок действия счёта истёк до подтверждения оплаты.",
  "billing.account": "Аккаунт плательщика не подходит для выдачи доступа.",
  "billing.stale": "Условия заказа изменились после выставления счёта.",
  "billing.charge": "Не удалось подтвердить сумму списания.",
  "billing.tariff": "Тариф из заказа недоступен для выдачи.",
  "billing.device_limit": "Лимит устройств не позволяет выдать доступ.",
  "billing.invalid_history": "Не удалось сверить оплаченные периоды.",
  invoice_uncertain: "Неизвестно, создан ли счёт. Проверьте заказ в 1Plat.",
  invoice_invalid: "Ответ 1Plat не прошёл проверку. Сверьте данные счёта.",
  invoice_timeout: "Время ожидания истекло. Проверьте, создался ли счёт в 1Plat.",
};
const UNKNOWN_REASON = "Причина не распознана. Проверьте запись вручную.";
function reasonText(reason: string | null) {
  return reason === null ? "Без расхождения" : REASON_LABELS[reason] ?? UNKNOWN_REASON;
}
function accountLabel(row: OnePlatRow) {
  if (row.name && row.account_id !== null) return `${row.name} · #${row.account_id}`;
  if (row.name) return row.name;
  if (row.account_id !== null) return `Аккаунт #${row.account_id}`;
  return "Без аккаунта";
}
// A release is only offered for a lost attempt still under review. Paid rows,
// closed attempts and rows from backends without the flag never get the action.
function releasable(row: OnePlatRow) {
  return row.can_release === true && row.state === "review";
}

type ReleaseResult = { ref: string; ticket_id: number; at: string };
function releaseError(reason: unknown) {
  if (reason instanceof MasterApiError) {
    if (reason.status === 409 && reason.code === "billing.review_changed")
      return "Состояние спора изменилось. Закройте окно и обновите список, затем проверьте заказ.";
    if (reason.status === 409 && reason.code === "billing.review_ticket")
      return "По этому заказу уже оформлено обращение. Проверьте номер в таблице.";
    if (reason.status === 403) return "Недостаточно прав для этой операции.";
    if (reason.status === 422)
      return "Проверьте номер обращения: нужно целое положительное число и подтверждение.";
  }
  return "Не удалось разрешить заказ. Попробуйте позже.";
}

function ReleaseDialog({ row, onClose, onDone }: {
  row: OnePlatRow;
  onClose: () => void;
  onDone: (ref: string, ticketId: number) => void;
}) {
  const [ticket, setTicket] = useState("");
  const [confirmed, setConfirmed] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const inFlight = useRef(false);
  const ticketId = Number(ticket);
  const validTicket = /^\d+$/.test(ticket.trim()) && Number.isSafeInteger(ticketId) && ticketId > 0;

  async function submit() {
    if (!validTicket || !confirmed || busy || inFlight.current) return;
    inFlight.current = true;
    setBusy(true);
    setError(null);
    try {
      const result = await masterRequest<ReleaseResult>(
        `${ENDPOINT}/${encodeURIComponent(row.ref)}/release`,
        { method: "POST", body: JSON.stringify({ ticket_id: ticketId, confirmed_unpaid: true }) });
      onDone(result.ref, result.ticket_id);
      onClose();
    } catch (reason: unknown) {
      setError(releaseError(reason));
    } finally {
      inFlight.current = false;
      setBusy(false);
    }
  }

  return <Dialog open onClose={() => { if (!busy) onClose(); }} aria-labelledby="release-title"
    fullWidth maxWidth="sm">
    <DialogTitle id="release-title">Разрешить новый заказ</DialogTitle>
    <DialogContent dividers>
      <Stack spacing={2}>
        <Typography variant="subtitle1">{row.ref}</Typography>
        <Typography variant="body2">{accountLabel(row)}{row.days === null ? "" : ` · ${row.days} дн.`}</Typography>
        <Typography variant="body1">Сумма счёта: {row.due === null ? "—" : money(row.due)}</Typography>
        <Alert severity="warning" role="note">
          Операция разрешает только новый заказ. Она не списывает и не возвращает деньги, не меняет доступ.
        </Alert>
        <TextField label="Номер обращения поддержки" type="number" value={ticket}
          onChange={event => setTicket(event.target.value)}
          inputProps={{ min: 1, step: 1 }} error={ticket !== "" && !validTicket}
          helperText={ticket !== "" && !validTicket ? "Введите целое положительное число" : " "}
          disabled={busy} fullWidth />
        <FormControlLabel control={<Checkbox checked={confirmed}
          onChange={event => setConfirmed(event.target.checked)} disabled={busy} />}
          label="Подтверждаю: в 1Plat по этому заказу нет оплаты и нет действующего счёта" />
        {error && <Alert severity="error">{error}</Alert>}
      </Stack>
    </DialogContent>
    <DialogActions>
      <Button onClick={onClose} disabled={busy}>Отмена</Button>
      <Button variant="contained" onClick={() => void submit()}
        disabled={!validTicket || !confirmed || busy}>Разрешить заказ</Button>
    </DialogActions>
  </Dialog>;
}

export function OnePlatPayments() {
  const [reviewOnly, setReviewOnly] = useState(false);
  const [offset, setOffset] = useState(0);
  const [rows, setRows] = useState<OnePlatRow[]>([]);
  const [hasMore, setHasMore] = useState(false);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState(false);
  const [attempt, setAttempt] = useState(0);
  const [selected, setSelected] = useState<OnePlatRow | null>(null);
  const [releaseDone, setReleaseDone] = useState<{ ref: string; ticket_id: number } | null>(null);

  useEffect(() => {
    const controller = new AbortController();
    setLoading(true);
    setError(false);
    masterRequest<OnePlatPage>(`${ENDPOINT}?review_only=${reviewOnly}&limit=${LIMIT}&offset=${offset}`,
      { signal: controller.signal }).then(page => {
      if (controller.signal.aborted) return;
      setRows(previous => offset === 0 ? page.items : [...previous, ...page.items]);
      setHasMore(page.has_more);
      setLoading(false);
    }).catch((reason: unknown) => {
      if (controller.signal.aborted) return;
      if (reason instanceof DOMException && reason.name === "AbortError") return;
      setError(true);
      setLoading(false);
    });
    return () => controller.abort();
  }, [reviewOnly, offset, attempt]);

  function reload() {
    setOffset(0);
    setRows([]);
    setHasMore(false);
    setAttempt(value => value + 1);
  }
  function changeFilter(checked: boolean) {
    setReviewOnly(checked);
    reload();
  }
  function loadMore() {
    setOffset(rows.length);
  }

  return <Box aria-label="Сверка платежей 1Plat">
    <Stack direction="row" justifyContent="space-between" alignItems="center" gap={2} sx={{ mb: 1, flexWrap: "wrap" }}>
      <Typography variant="h2">Сверка 1Plat</Typography>
      <Stack direction="row" alignItems="center" gap={1} sx={{ flexWrap: "wrap" }}>
        <FormControlLabel control={
          <Checkbox checked={reviewOnly} onChange={event => changeFilter(event.target.checked)} />
        } label="Только спорные" />
        <Button variant="outlined" onClick={reload}>Обновить</Button>
      </Stack>
    </Stack>
    <Typography variant="body2" color="text.secondary" sx={{ mb: 2 }}>
      Сумма из уведомления сама по себе не подтверждает оплату. Смотрите состояние заказа.
    </Typography>
    {releaseDone && <Alert severity="success" role="status" sx={{ mb: 2 }}>
      Заказ {releaseDone.ref} разрешён. Можно оформить новый заказ. Обращение №{releaseDone.ticket_id}.
    </Alert>}
    {error ? <Alert severity="error" action={<Button color="inherit" size="small" onClick={reload}>Обновить</Button>}>
      Не удалось загрузить платежи.
    </Alert> : loading ? <Box className="loading"><CircularProgress aria-label="Загрузка платежей" /></Box>
      : rows.length === 0 ? <Typography>{reviewOnly
        ? "Спорных уведомлений и счетов пока нет."
        : "Уведомлений и счетов пока нет."}</Typography>
      : <>
          <TableContainer sx={{ border: 1, borderColor: "divider", borderRadius: 1 }}>
            <Table size="small" aria-label="Платежи 1Plat" sx={{ minWidth: 820 }}>
              <TableHead>
                <TableRow>
                  <TableCell>Заказ</TableCell>
                  <TableCell>Тариф и аккаунт</TableCell>
                  <TableCell>Срок</TableCell>
                  <TableCell align="right">Счёт</TableCell>
                  <TableCell align="right">В уведомлении</TableCell>
                  <TableCell>Дата (UTC)</TableCell>
                  <TableCell>Состояние</TableCell>
                  <TableCell>Причина расхождения</TableCell>
                </TableRow>
              </TableHead>
              <TableBody>
                {rows.map((row, index) => <TableRow key={`${row.ref}-${index}`} hover>
                  <TableCell sx={{ whiteSpace: "nowrap" }}>{row.ref}</TableCell>
                  <TableCell>{accountLabel(row)}</TableCell>
                  <TableCell>{row.days === null ? "—" : `${row.days} дн.`}</TableCell>
                  <TableCell align="right" sx={{ whiteSpace: "nowrap" }}>{row.due === null ? "—" : money(row.due)}</TableCell>
                  <TableCell align="right" sx={{ whiteSpace: "nowrap" }}>{row.received === null ? "—" : money(row.received)}</TableCell>
                  <TableCell sx={{ whiteSpace: "nowrap" }}><time dateTime={row.at}>{when(row.at)}</time></TableCell>
                  <TableCell><Stack direction="column" alignItems="flex-start" spacing={0.5}>
                    <Chip size="small" label={stateLabel(row.state)} color={stateTone(row.state)} variant="outlined" />
                    {row.resolution && <Typography variant="caption">
                      Обращение №{row.resolution.ticket_id}
                    </Typography>}
                    {releasable(row) && <Button size="small" aria-label={`Разрешить ${row.ref}`}
                      onClick={() => setSelected(row)}>Разрешить</Button>}
                  </Stack></TableCell>
                  <TableCell>{reasonText(row.reason)}</TableCell>
                </TableRow>)}
              </TableBody>
            </Table>
          </TableContainer>
          {hasMore && <Box sx={{ mt: 2 }}><Button variant="outlined" onClick={loadMore}>Показать ещё</Button></Box>}
        </>}
    {selected && <ReleaseDialog row={selected} onClose={() => setSelected(null)}
      onDone={(ref, ticketId) => { setReleaseDone({ ref, ticket_id: ticketId }); reload(); }} />}
  </Box>;
}
