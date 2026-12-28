import { Alert, Box, Button, CircularProgress, Dialog, DialogActions, DialogContent,
  DialogTitle, Link as MuiLink, Stack, Typography } from "@mui/material";
import { useCallback, useEffect, useRef, useState } from "react";
import { useNavigate, useSearchParams } from "react-router-dom";
import { MasterApiError, portalApi, type BillingOffer, type BillingOrder, type BillingPreview } from "./api";

const rubles = new Intl.NumberFormat("ru-RU", {
  style: "currency", currency: "RUB", minimumFractionDigits: 0, maximumFractionDigits: 2,
});
const money = (kopecks: number) => rubles.format(kopecks / 100);
const date = new Intl.DateTimeFormat("ru-RU", { dateStyle: "long" });
const dateTime = new Intl.DateTimeFormat("ru-RU", { dateStyle: "long", timeStyle: "short" });
const reasons: Record<string, string> = {
  "billing.downgrade": "На этот тариф можно перейти после окончания текущей подписки.",
  "billing.minimum": "Остаток покрывает всю цену или доплата слишком мала. Выберите более длинный срок или обратитесь в поддержку.",
  "billing.device_limit": "У вас больше устройств, чем разрешает тариф. Выберите тариф с большим лимитом.",
  "billing.invalid_history": "Не удалось сверить оплаченные периоды. Обратитесь в поддержку.",
  "billing.tariff": "Для вашей подписки этот вариант пока недоступен. Уточните условия в поддержке.",
  "billing.price_changed": "Цена изменилась. Проверьте расчёт заново.",
  "billing.pending": "У вас уже есть ожидающий счёт. Он показан ниже.",
  "billing.review": "Счёт передан на ручную проверку. Он показан ниже.",
  "billing.fractional": "Не удалось выставить счёт: сумма получилась дробной. Обратитесь в поддержку.",
  "billing.unavailable": "Оплата временно недоступна. Попробуйте позже.",
};
const control = {
  minHeight: 44, color: "text.primary", borderColor: "divider",
  "&[aria-pressed=true]": { borderColor: "primary.main", bgcolor: "action.selected", fontWeight: 700 },
  "&:focus-visible": { outline: "2px solid", outlineColor: "text.primary", outlineOffset: 2 },
};
// The only checkout host the cabinet is allowed to link to. Never navigate to
// a URL supplied by a provider response that does not match this exact shape.
const PAY_URL = /^https:\/\/oplata\.express\/pay\/\?(?:order=[A-Za-z0-9_-]+&method=sbp|method=sbp&order=[A-Za-z0-9_-]+)$/;
function checkoutAvailable(data: BillingPreview): data is BillingPreview & { provider: "expressoplata"; test: boolean } {
  return data.checkout_enabled === true && data.provider === "expressoplata" && typeof data.test === "boolean";
}
function paymentLink(order: BillingOrder | null): string | null {
  if (!order || order.provider !== "expressoplata" || typeof order.test !== "boolean"
      || order.state !== "pending" || !order.payment_url) return null;
  return PAY_URL.test(order.payment_url) ? order.payment_url : null;
}
const orderText: Record<BillingOrder["state"], string> = {
  creating: "Счёт создаётся…",
  pending: "Счёт выставлен. Оплата ещё не подтверждена.",
  review: "Счёт на ручной проверке. Поддержка сверит оплату вручную.",
  paid: "Оплачено. Подписка обновлена.",
  expired: "Срок счёта истёк. Выберите тариф и срок заново.",
};
type ActionError = { message: string; retry: boolean };

function Estimate({ offer }: { offer: BillingOffer }) {
  const { quote, reason } = offer;
  if (!quote) return <Alert severity="info">{reasons[reason ?? ""] ?? "Расчёт пока недоступен."}</Alert>;
  const renew = quote.action === "renew";
  return <Stack spacing={1}>
    {quote.action === "upgrade" && <Stack direction="row" justifyContent="space-between" gap={1}>
      <Typography color="text.secondary">Зачёт остатка</Typography>
      <Typography color="success.main">−{money(quote.credit)}</Typography>
    </Stack>}
    <Stack direction="row" justifyContent="space-between" alignItems="baseline" gap={1} flexWrap="wrap">
      <Typography fontWeight={600}>{quote.action === "upgrade" ? "Доплата" : "К оплате"}</Typography>
      <Typography variant="h5" component="strong" fontWeight={700}>{money(quote.due)}</Typography>
    </Stack>
    <Typography variant="body2" color="text.secondary">
      {renew ? "Продление до" : "При оплате сейчас доступ до"} <time dateTime={quote.end}>{date.format(new Date(quote.end))}</time>
    </Typography>
  </Stack>;
}

function OrderPanel({ order, checkoutEnabled, checking, onCheck }: {
  order: BillingOrder; checkoutEnabled: boolean; checking: boolean; onCheck: () => void;
}) {
  const link = checkoutEnabled ? paymentLink(order) : null;
  const severity = order.state === "paid" ? "success"
    : order.state === "review" || order.state === "expired" ? "warning" : "info";
  return <Alert severity={severity} aria-live="polite">
    <Stack spacing={1}>
      <Typography fontWeight={600}>{order.test && order.state === "paid"
        ? "Тестовый платёж подтверждён. Подписка не изменилась." : orderText[order.state]}</Typography>
      <Typography variant="body2">{order.name} · {order.days} дней · {money(order.due)}</Typography>
      <Typography variant="body2" color="text.secondary">Номер счёта: {order.ref}</Typography>
      {order.state === "pending" && <Typography variant="body2" color="text.secondary">
        Действителен до <time dateTime={order.valid_until}>{dateTime.format(new Date(order.valid_until))}</time>.
      </Typography>}
      {link && <MuiLink href={link} target="_blank" rel="noopener noreferrer" underline="hover">
        {order.test ? "Открыть тестовый счёт" : "Открыть счёт"}
      </MuiLink>}
      {order.state !== "paid" && <Button size="small" color="inherit" disabled={checking}
        onClick={onCheck}>{checking ? "Проверяем…" : "Проверить статус"}</Button>}
    </Stack>
  </Alert>;
}

function quoteIsCurrent(data: BillingPreview, order: BillingOrder | null) {
  // The invoice keeps its ref when it is paid, but the subscription changes.
  return order?.state !== "paid" || (data.order?.state === "paid" && data.order.ref === order.ref);
}

function Offers({ data, order, checkoutEnabled, busy, actionError, onPay, onCheck, onRetry }: {
  data: BillingPreview;
  order: BillingOrder | null;
  checkoutEnabled: boolean;
  busy: "create" | "check" | null;
  actionError: ActionError | null;
  onPay: (offer: BillingOffer) => void;
  onCheck: () => void;
  onRetry: () => void;
}) {
  const { offers } = data;
  const [selected, select] = useState<BillingOffer | undefined>(() =>
    offers.find(row => row.quote?.action === "renew") ?? offers.find(row => row.quote) ?? offers[0]);
  // A refreshed preview (for example after a price change) must replace the
  // selected quote, otherwise the stale amount stays on screen.
  useEffect(() => {
    select(current => offers.find(row => row.code === current?.code && row.days === current?.days)
      ?? offers.find(row => row.quote?.action === "renew") ?? offers.find(row => row.quote) ?? offers[0]);
  }, [offers]);
  if (!selected) {
    // The order status must survive an empty catalogue: the backend may keep
    // returning the latest paid order while no offer is currently available.
    return <Stack spacing={2}>
      <Alert severity="info">Нет доступных тарифов. Попробуйте позже.</Alert>
      {data.email_required && <Typography variant="body2">Для оплаты подтвердите почту в кабинете.</Typography>}
      {order && <OrderPanel order={order} checkoutEnabled={checkoutEnabled} checking={busy === "check"}
        onCheck={onCheck} />}
      {actionError && <Alert severity="error" action={actionError.retry
        ? <Button color="inherit" size="small" onClick={onRetry}>Повторить</Button> : undefined}>
        {actionError.message}
      </Alert>}
    </Stack>;
  }
  const terms = [...new Set(offers.map(row => row.days))].sort((a, b) => a - b);
  const quote = selected.quote;
  const canPay = checkoutEnabled && !data.email_required
    && Number.isInteger(quote?.due) && (quote?.due ?? 0) > 0 && quoteIsCurrent(data, order)
    && (order === null || order.state === "expired" || order.state === "paid");
  function changeTerm(days: number) {
    const options = offers.filter(row => row.days === days);
    select(options.find(row => row.code === selected?.code) ?? options[0]);
  }
  return <Stack spacing={2} sx={{ fontVariantNumeric: "tabular-nums" }}>
    <Stack direction="row" role="group" aria-label="Срок подписки" spacing={1}>
      {terms.map(days => <Button key={days} variant="outlined" fullWidth sx={control}
        aria-pressed={days === selected.days} onClick={() => changeTerm(days)}>{days} дней</Button>)}
    </Stack>
    <Stack role="group" aria-label="Тариф" spacing={1}>
      {offers.filter(row => row.days === selected.days).map(row =>
        <Button key={row.code} variant="outlined" aria-pressed={selected.code === row.code}
          onClick={() => select(row)} sx={{ ...control, textAlign: "left", justifyContent: "space-between", gap: 1 }}>
          <Box component="span">{row.name}
            <Typography component="span" display="block" variant="body2" color="text.secondary">
              До {row.device_limit} устройств
            </Typography>
          </Box>
          <Box component="span" sx={{ whiteSpace: "nowrap" }}>{money(row.price)}</Box>
        </Button>)}
    </Stack>
    <Box aria-live="polite" aria-atomic="true" sx={{ borderTop: 1, borderColor: "divider", pt: 2 }}>
      <Estimate offer={selected} />
    </Box>
    {data.email_required && <Typography variant="body2">Для оплаты подтвердите почту в кабинете.</Typography>}
    {canPay && <Button variant="contained" disabled={busy === "create"} onClick={() => onPay(selected)}
      sx={{ ...control, alignSelf: "flex-start", px: 3 }}>{data.test ? "Создать тестовый счёт" : "Оплатить"}</Button>}
    {!checkoutEnabled && !order && <Typography color="text.secondary" variant="body2">
      Предварительный расчёт. Оплата пока недоступна.
    </Typography>}
    {order && <OrderPanel order={order} checkoutEnabled={checkoutEnabled} checking={busy === "check"}
      onCheck={onCheck} />}
    {actionError && <Alert severity="error" action={actionError.retry
      ? <Button color="inherit" size="small" onClick={onRetry}>Повторить</Button> : undefined}>
      {actionError.message}
    </Alert>}
  </Stack>;
}

export function PortalBilling({ onPaid }: { onPaid?: () => void } = {}) {
  const navigate = useNavigate();
  const [params] = useSearchParams();
  const paymentReturn = params.get("payment");
  const [open, setOpen] = useState(false);
  const [attempt, setAttempt] = useState(0);
  const [data, setData] = useState<BillingPreview | null>(null);
  const [error, setError] = useState(false);
  const [order, setOrder] = useState<BillingOrder | null>(null);
  const [busy, setBusy] = useState<"create" | "check" | null>(null);
  const [actionError, setActionError] = useState<ActionError | null>(null);
  const requestKey = useRef<string | null>(null);
  const payOffer = useRef<BillingOffer | null>(null);
  const inFlight = useRef(false);
  const notified = useRef<string | null>(null);
  const refreshedPaid = useRef<string | null>(null);

  const reportError = useCallback((reason: unknown, fallback: string, allowRetry = false) => {
    if (reason instanceof MasterApiError && reason.status === 401) {
      navigate("/portal/login", { replace: true });
      return;
    }
    const code = reason instanceof MasterApiError ? reason.code : "";
    setActionError({ message: reasons[code] ?? fallback,
      retry: allowRetry && reason instanceof MasterApiError && reason.status === 0 });
  }, [navigate]);

  const refreshLatest = useCallback(async () => {
    setBusy("check");
    setActionError(null);
    try {
      const result = await portalApi.latestBillingOrder();
      setOrder(result.order);
    } catch (reason) {
      reportError(reason, "Не удалось проверить статус счёта. Попробуйте позже.");
    } finally {
      setBusy(null);
    }
  }, [reportError]);

  useEffect(() => {
    if (!open) return;
    const controller = new AbortController();
    const { signal } = controller;
    portalApi.billingPreview(signal).then(result => {
      if (signal.aborted) return;
      setData(result);
      setOrder(current => current ?? result.order ?? null);
    }).catch(reason => {
      if (signal.aborted) return;
      if (reason instanceof MasterApiError && reason.status === 401) navigate("/portal/login", { replace: true });
      else setError(true);
    });
    return () => controller.abort();
  }, [open, attempt, navigate]);

  // A browser return is only a hint: the server order decides what is shown.
  useEffect(() => {
    if (paymentReturn !== "return" && paymentReturn !== "success" && paymentReturn !== "fail") return;
    setOpen(true);
    void refreshLatest();
  }, [paymentReturn, refreshLatest]);

  // Refresh the cabinet once per paid order; no polling and no repeated writes.
  useEffect(() => {
    if (order?.state !== "paid" || order.test !== false || order.provider !== "expressoplata" || notified.current === order.ref) return;
    notified.current = order.ref;
    onPaid?.();
  }, [order, onPaid]);

  // A paid order learned after the preview was fetched invalidates its quotes.
  // Refresh once for that order and block payment from the stale preview; the
  // refreshed preview carries the paid order, so no further refresh happens.
  useEffect(() => {
    if (!data || order?.state !== "paid") return;
    if (quoteIsCurrent(data, order) || refreshedPaid.current === order.ref) return;
    refreshedPaid.current = order.ref;
    // The backend repeats an order for the same key; a renewal must be new.
    requestKey.current = null;
    setAttempt(value => value + 1);
  }, [order, data]);

  async function pay(offer: BillingOffer) {
    if (inFlight.current || !data || !checkoutAvailable(data) || data.email_required || !offer.quote || !quoteIsCurrent(data, order)) return;
    if (order !== null && order.state !== "expired" && order.state !== "paid") return;
    const due = offer.quote.due;
    if (!Number.isInteger(due) || due <= 0) return;
    inFlight.current = true;
    payOffer.current = offer;
    if (!requestKey.current) requestKey.current = crypto.randomUUID();
    const key = requestKey.current;
    setBusy("create");
    setActionError(null);
    try {
      const created = await portalApi.createBillingOrder({
        code: offer.code, days: offer.days, request_key: key, expected_due: due,
        provider: data.provider, test: data.test,
      });
      setOrder(created);
      requestKey.current = null;
    } catch (reason) {
      const code = reason instanceof MasterApiError ? reason.code : "";
      if (reason instanceof MasterApiError && reason.status === 401) {
        navigate("/portal/login", { replace: true });
        return;
      }
      if (code === "billing.price_changed") {
        reportError(reason, "Цена изменилась. Проверьте расчёт заново.");
        setAttempt(value => value + 1);
        requestKey.current = null;
      } else if (code === "billing.pending" || code === "billing.review") {
        requestKey.current = null;
        await refreshLatest();
      } else {
        reportError(reason, "Не удалось выставить счёт. Попробуйте позже.", true);
        // Only a lost network response is retried with the same key.
        if (!(reason instanceof MasterApiError && reason.status === 0)) requestKey.current = null;
      }
    } finally {
      inFlight.current = false;
      setBusy(null);
    }
  }

  return <>
    <Button variant="outlined" aria-haspopup="dialog" sx={{ ...control, mt: 2 }}
      onClick={() => {
        setData(null); setError(false); setOrder(null); setActionError(null);
        requestKey.current = null; refreshedPaid.current = null; setOpen(true);
      }}>Тарифы и расчёт</Button>
    <Dialog open={open} onClose={() => setOpen(false)} aria-labelledby="billing-title" fullWidth maxWidth="xs"
      slotProps={{ paper: { sx: { mx: 1.5, width: "calc(100% - 24px)" } } }}>
      <DialogTitle id="billing-title">Тарифы и расчёт</DialogTitle>
      <DialogContent sx={{ overscrollBehavior: "contain" }}>
        {error ? <Alert severity="error" action={<Button color="inherit" onClick={() => {
          setError(false); setAttempt(value => value + 1);
        }}>Обновить</Button>}>Не удалось загрузить тарифы.</Alert>
          : data ? <>
            {(data.test || order?.test) && <Alert severity="info" sx={{ mb: 2 }}>
              Тестовый режим. Деньги не списываются, доступ не меняется.
            </Alert>}
            <Offers data={data} order={order} checkoutEnabled={checkoutAvailable(data) && (!order || data.test === order.test)}
            busy={busy} actionError={actionError} onPay={pay} onCheck={() => void refreshLatest()}
            onRetry={() => { const offer = payOffer.current; if (offer) void pay(offer); }} /></>
            : <Box className="loading"><CircularProgress aria-label="Загрузка тарифов" /></Box>}
      </DialogContent>
      <DialogActions><Button color="inherit" sx={control} onClick={() => setOpen(false)}>Закрыть</Button></DialogActions>
    </Dialog>
  </>;
}
