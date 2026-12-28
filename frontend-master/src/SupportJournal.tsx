import { useEffect, useRef, useState } from "react";
import { useNavigate } from "react-router-dom";
import { Alert, Box, Button, Card, Chip, Dialog, DialogActions, DialogContent,
  DialogTitle, Divider, Stack, TextField, Typography } from "@mui/material";
import { MasterApiError, masterRequest } from "./api";
import { ticketNumber } from "./supportLink";

const channels = { portal: "Личный кабинет", guest: "Email", telegram: "Telegram" };
const delivery = { none: "", pending: "В очереди", failed: "Ошибка доставки", delivered: "Доставлено" };
const pageSize = 20;
const date = new Intl.DateTimeFormat("ru-RU", { dateStyle: "short", timeStyle: "short" });
type Ticket = {
  id: number; source: keyof typeof channels; account_id: number | null;
  summary: string | null; status: "open" | "closed"; updated_at: string;
  delivery_status?: keyof typeof delivery;
};
type History = {
  messages: { id: number; author: "operator" | "user"; body: string; created_at: string }[];
  has_older?: boolean;
};
type Thread = History & { ticket: Ticket };
type Selection = number | "new";
const endpoint = (admin: boolean) => admin ? "/api/master-admin/support/tickets" : "/api/portal/support/tickets";
const row = { display: "flex", alignItems: "center", flexWrap: "wrap", gap: 1 } as const;

function TicketInfo({ ticket, admin }: { ticket: Ticket; admin: boolean }) {
  const state = ticket.delivery_status;
  return <Box sx={row}>
    <Chip size="small" variant="outlined" color={ticket.status === "open" ? "primary" : "default"}
      label={ticket.status === "open" ? "Открыто" : "Закрыто"} />
    {admin && <Typography variant="body2">{channels[ticket.source]}
      {ticket.account_id !== null && ` · Абонент №${ticket.account_id}`}</Typography>}
    {admin && state && state !== "none" && <Typography variant="body2"
      color={state === "failed" ? "error" : "text.secondary"}>{delivery[state]}</Typography>}
  </Box>;
}

function useSupportError(admin: boolean) {
  const navigate = useNavigate();
  const [error, setError] = useState("");
  function fail(reason: unknown, fallback: string) {
    if (reason instanceof MasterApiError) {
      if (reason.status === 401 && !admin) return navigate("/portal/login", { replace: true });
      if (reason.status === 404) return setError("Обращение не найдено. Проверьте номер.");
      if (reason.code === "support.closed") return setError("Обращение закрыто. Обновите переписку.");
      if (reason.status === 422) return setError("Проверьте длину текста и удалите недопустимые символы.");
    }
    setError(fallback);
  }
  return { error, clear: () => setError(""), fail };
}

export function SupportJournal({ admin = false, linkedId = null }: { admin?: boolean; linkedId?: number | null }) {
  const navigate = useNavigate();
  const [expanded, setExpanded] = useState(admin);
  const [selection, select] = useState<Selection | null>(admin ? linkedId : null);
  const [number, setNumber] = useState("");
  const [status, setStatus] = useState("");
  const [tickets, setTickets] = useState<Ticket[]>([]);
  const [more, setMore] = useState(false);
  const [busy, setBusy] = useState(false);
  const [version, refresh] = useState(0);
  const { error, clear, fail } = useSupportError(admin);
  const active = useRef<AbortController | null>(null);

  async function load(before?: number) {
    active.current?.abort();
    const controller = new AbortController();
    active.current = controller;
    const params = new URLSearchParams({ limit: String(pageSize + 1) });
    if (before) params.set("before_id", String(before));
    if (status) params.set("status", status);
    setBusy(true); clear();
    if (!before) { setTickets([]); setMore(false); }
    try {
      const page = await masterRequest<Ticket[]>(`${endpoint(admin)}?${params}`, {
        signal: controller.signal, cache: "no-store",
      });
      if (controller.signal.aborted) return;
      const next = page.slice(0, pageSize);
      setTickets(previous => before ? [...previous, ...next] : next);
      setMore(page.length > pageSize);
    } catch (reason) {
      if (!controller.signal.aborted) fail(reason, "Не удалось загрузить обращения. Обновите список.");
    } finally {
      if (!controller.signal.aborted) setBusy(false);
    }
  }
  useEffect(() => {
    if (expanded) void load();
    return () => active.current?.abort();
  }, [admin, expanded, status, version]);

  return <Card className="surface" elevation={0} sx={{ mt: admin ? 0 : 3 }}>
    <Box sx={{ ...row, justifyContent: "space-between" }}>
      {admin ? <Typography variant="h2">Обращения</Typography> :
        <Button aria-expanded={expanded} onClick={() => setExpanded(!expanded)}>Поддержка</Button>}
      {!expanded && <Typography variant="body2" color="text.secondary">Задать вопрос или прочитать ответ</Typography>}
      {expanded && <Box sx={row}>
        <Button disabled={busy} onClick={() => void load()}>Обновить обращения</Button>
        {!admin && <Button variant="contained" onClick={() => select("new")}>Новое обращение</Button>}
      </Box>}
    </Box>
    {expanded && <Stack spacing={2} sx={{ mt: 2 }}>
      {admin && <Box sx={row}>
        <TextField select size="small" label="Статус" value={status} SelectProps={{ native: true }}
          InputLabelProps={{ shrink: true }} onChange={event => setStatus(event.target.value)}>
          <option value="">Все</option><option value="open">Открытые</option><option value="closed">Закрытые</option>
        </TextField>
        <Box component="form" sx={row} onSubmit={event => {
          event.preventDefault();
          const id = ticketNumber(number);
          if (id !== null) select(id);
        }}>
          <TextField size="small" name="ticket" label="Номер обращения" autoComplete="off" value={number}
            inputProps={{ inputMode: "numeric", pattern: "[1-9][0-9]*", maxLength: 15 }}
            onChange={event => setNumber(event.target.value)} />
          <Button type="submit" variant="outlined" disabled={!number}>Найти</Button>
        </Box>
      </Box>}
      {error && <Alert severity="error">{error}</Alert>}
      {!busy && !error && !tickets.length && <Typography color="text.secondary">
        {status ? "Нет обращений с таким статусом" : "Обращений пока нет"}</Typography>}
      {tickets.map(ticket => <Box key={ticket.id} sx={{ ...row, borderTop: 1, borderColor: "divider", pt: 1 }}>
        <Button sx={{ minWidth: 0, textAlign: "left", overflowWrap: "anywhere", mr: "auto" }}
          onClick={() => select(ticket.id)}>№{ticket.id}{ticket.summary && ` — ${ticket.summary}`}</Button>
        <TicketInfo ticket={ticket} admin={admin} />
        <Typography color="text.secondary" variant="body2">{date.format(new Date(ticket.updated_at))}</Typography>
      </Box>)}
      {busy && <Typography role="status">Загрузка обращений…</Typography>}
      {more && <Button disabled={busy} onClick={() => void load(tickets.at(-1)?.id)}>Показать ещё</Button>}
    </Stack>}
    {selection !== null && <Conversation key={selection} admin={admin} id={selection}
      onCreated={select} onChange={() => refresh(v => v + 1)} onClose={() => {
        select(null);
        if (admin && linkedId !== null) navigate("/", { replace: true });
      }} />}
  </Card>;
}

function Conversation({ admin, id, onCreated, onChange, onClose }: {
  admin: boolean; id: Selection; onCreated: (id: number) => void; onChange: () => void; onClose: () => void;
}) {
  const [thread, setThread] = useState<Thread | null>(null);
  const [draft, setDraft] = useState("");
  const [summary, setSummary] = useState<string | null>(null);
  const [operation, setOperation] = useState<"read" | "write" | null>(null);
  const busy = operation !== null;
  const reading = useRef<AbortController | null>(null);
  const [notice, setNotice] = useState("");
  const { error, clear, fail } = useSupportError(admin);
  const attempt = useRef<{ message: string; idempotency_key: string } | null>(null);
  const ticket = thread?.ticket;
  const path = `${endpoint(admin)}/${id}` as const;
  const creating = id === "new";

  async function read(before?: number) {
    reading.current?.abort();
    reading.current = new AbortController();
    const { signal } = reading.current;
    setOperation("read"); clear();
    try {
      const url = before ? `${path}?before_message_id=${before}` as const : path;
      const options = { signal, cache: "no-store" } as const;
      // The admin detail is flat. Never render its recipient snapshots.
      const data = admin ? await masterRequest<Ticket & History>(url, options) : await masterRequest<Thread>(url, options);
      if (signal.aborted) return;
      const current = "ticket" in data ? data.ticket : data;
      if (current.id !== id) throw new Error("support.ticket_mismatch");
      setThread(previous => ({ ticket: current, has_older: data.has_older,
        messages: before && previous ? [...data.messages, ...previous.messages] : data.messages }));
    } catch (reason) {
      if (!signal.aborted) {
        if (!before) setThread(null);
        fail(reason, "Не удалось прочитать сообщения. Обновите переписку.");
      }
    } finally {
      if (!signal.aborted) setOperation(null);
    }
  }
  useEffect(() => {
    if (creating) return;
    void read();
    return () => reading.current?.abort();
  }, [id, admin]);

  async function save(change?: { summary: string } | { status: Ticket["status"] }) {
    if (busy) return;
    const message = draft.trim();
    setOperation("write"); clear(); setNotice("");
    try {
      if (creating) {
        const created = await masterRequest<{ id: number }>(endpoint(admin), {
          method: "POST", body: JSON.stringify({ message }),
        });
        onChange(); onCreated(created.id);
        return;
      }
      if (change) {
        await masterRequest<Ticket>(path, { method: "PATCH", body: JSON.stringify(change) });
        if ("summary" in change) setSummary(null);
      } else {
        if (admin && attempt.current?.message !== message) {
          attempt.current = { message, idempotency_key: crypto.randomUUID() };
        }
        await masterRequest(admin ? `${path}/replies` : `${path}/messages`, {
          method: "POST", body: JSON.stringify(admin ? attempt.current : { message }),
        });
        attempt.current = null;
        setDraft(""); setNotice("Сообщение сохранено в переписке.");
      }
      onChange();
      await read();
    } catch (reason) {
      fail(reason, change ? "Не удалось сохранить изменения. Обновите переписку." : admin
        ? "Нет подтверждения. Можно повторить отправку того же ответа."
        : "Нет подтверждения. Перед повторной отправкой проверьте историю обращений.");
      setOperation(null);
    }
  }

  const textInvalid = !creating && /[<>]/.test(draft);
  const topic = summary ?? ticket?.summary ?? "";
  const canWrite = creating || ticket?.status === "open";
  return <Dialog open fullWidth maxWidth="sm" aria-labelledby="support-title" onClose={operation === "write" ? undefined : onClose}>
    <DialogTitle id="support-title">{creating ? "Новое обращение" : `Обращение №${id}`}</DialogTitle>
    <DialogContent dividers>
      <Stack spacing={2}>
        {ticket && <TicketInfo ticket={ticket} admin={admin} />}
        {ticket && admin && <Box sx={row}>
          <TextField sx={{ flex: "1 1 200px" }} size="small" label="Тема обращения" name="summary"
            autoComplete="off" disabled={busy} value={topic} inputProps={{ maxLength: 200 }}
            helperText="Видна абоненту. Не указывайте личные данные." error={/[<>]/.test(topic)}
            onChange={event => setSummary(event.target.value)} />
          <Button onClick={() => void save({ summary: topic.trim() })}
            disabled={busy || !topic.trim() || topic.trim() === ticket.summary || /[<>]/.test(topic)}>Сохранить тему</Button>
        </Box>}
        {thread?.has_older && <Button disabled={busy} onClick={() => void read(thread.messages[0].id)}>Ранние сообщения</Button>}
        {thread?.messages.map(item => <Box key={item.id}>
          <Typography variant="body2" color="text.secondary">
            {item.author === "operator" ? "Поддержка" : admin ? "Пользователь" : "Вы"} · {date.format(new Date(item.created_at))}
          </Typography>
          <Typography sx={{ whiteSpace: "pre-wrap", overflowWrap: "anywhere" }}>{item.body}</Typography>
        </Box>)}
        {busy && <Typography role="status">{operation === "write" ? "Сохранение…" : "Загрузка…"}</Typography>}
        {notice && <Typography role="status" color="text.secondary">{notice}</Typography>}
        {error && <Alert severity="error">{error}</Alert>}
        {canWrite && <>
          {!creating && <Divider />}
          <TextField label={admin ? "Ответ" : "Сообщение"} name="message" multiline minRows={3} maxRows={8}
            autoComplete="off" value={draft} disabled={busy} inputProps={{ maxLength: creating ? 8000 : 4000 }}
            onChange={event => setDraft(event.target.value)} error={textInvalid}
            helperText={textInvalid ? "Уберите знаки < и >." : "Не отправляйте пароли, коды входа и данные карты."} />
        </>}
        {ticket && admin && <Button sx={{ alignSelf: "flex-start" }} disabled={busy || !!draft.trim()}
          onClick={() => void save({ status: ticket.status === "open" ? "closed" : "open" })}>
          {ticket.status === "open" ? "Закрыть обращение" : "Открыть заново"}
        </Button>}
      </Stack>
    </DialogContent>
    <DialogActions sx={{ flexWrap: "wrap", gap: 1 }} disableSpacing>
      <Button disabled={operation === "write"} onClick={onClose}>К списку</Button>
      {!creating && <Button disabled={busy} onClick={() => void read()}>Обновить переписку</Button>}
      {canWrite && <Button variant="contained" disabled={busy || !draft.trim() || textInvalid} onClick={() => void save()}>
        {creating ? "Создать обращение" : admin ? "Отправить ответ" : "Отправить"}
      </Button>}
    </DialogActions>
  </Dialog>;
}
