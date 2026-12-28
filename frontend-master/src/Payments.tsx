import { Alert, Button, CircularProgress, Stack, Table, TableBody, TableCell,
  TableContainer, TableHead, TableRow, Typography } from "@mui/material";
import { useEffect, useState } from "react";
import { masterRequest } from "./api";
import { OnePlatPayments } from "./OnePlatPayments";

type Payment = { ref: string; state: string; amount: number; test: boolean };
const labels = new Map(Object.entries({
  creating: "Создаётся", pending: "Ожидает оплаты", open: "Ожидает оплаты", paid: "Подтверждён",
  expired: "Истёк", review: "Нужна проверка", failed: "Ошибка", refunded: "Возвращён",
}));
const money = new Intl.NumberFormat("ru-RU", { style: "currency", currency: "RUB" });

function ExpressJournal() {
  const [rows, setRows] = useState<Payment[] | null>(null);
  const [failed, setFailed] = useState(false);
  const [attempt, setAttempt] = useState(0);
  useEffect(() => {
    const controller = new AbortController();
    const { signal } = controller;
    masterRequest<{ items: Payment[] }>("/api/master-admin/payments/expressoplata", { signal })
      .then(({ items }) => {
        if (!Array.isArray(items) || !items.every(row => typeof row?.ref === "string"
          && typeof row.test === "boolean" && Number.isSafeInteger(row.amount))) throw new Error();
        if (!signal.aborted) setRows(items);
      }).catch(() => { if (!signal.aborted) setFailed(true); });
    return () => controller.abort();
  }, [attempt]);
  return <Stack spacing={2}>
    <Stack direction="row" alignItems="center" justifyContent="space-between" flexWrap="wrap">
      <Typography variant="h6" component="h2">Счета ExpressOplata</Typography>
      <Button disabled={!failed && !rows} onClick={() => {
        setFailed(false); setRows(null); setAttempt(value => value + 1);
      }}>Обновить</Button>
    </Stack>
    {failed ? <Alert severity="error">Не удалось загрузить счета. Повторите запрос.</Alert>
      : !rows ? <CircularProgress aria-label="Загрузка счетов" />
        : !rows.length ? <Typography role="status">Счетов пока нет.</Typography>
          : <TableContainer><Table size="small" aria-label="Счета ExpressOplata">
            <TableHead><TableRow><TableCell>Заказ</TableCell><TableCell>Режим</TableCell>
              <TableCell>Статус</TableCell><TableCell align="right">Сумма</TableCell></TableRow></TableHead>
            <TableBody>{rows.map(row => <TableRow key={`${row.test}:${row.ref}`}>
              <TableCell component="th" scope="row" sx={{ overflowWrap: "anywhere" }}>{row.ref}</TableCell>
              <TableCell>{row.test ? "Тестовый" : "Рабочий"}</TableCell>
              <TableCell>{labels.get(row.state) ?? "Нужна проверка"}</TableCell>
              <TableCell align="right" sx={{ whiteSpace: "nowrap" }}>{money.format(row.amount / 100)}</TableCell>
            </TableRow>)}</TableBody>
          </Table></TableContainer>}
  </Stack>;
}

export function Payments() {
  const [archive, setArchive] = useState(false);
  return <Stack spacing={2}>
    <Button sx={{ alignSelf: "flex-start" }} onClick={() => setArchive(value => !value)}>
      {archive ? "К счетам ExpressOplata" : "Архив 1Plat"}
    </Button>
    {archive ? <OnePlatPayments /> : <ExpressJournal />}
  </Stack>;
}
