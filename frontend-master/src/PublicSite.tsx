import { Alert, Box, Button, Card, Chip, CircularProgress, Link as MuiLink, Stack, TextField, Typography } from "@mui/material";
import { useEffect, useState, type FormEvent, type ReactNode } from "react";
import { Link, Navigate, Route, Routes, useParams } from "react-router-dom";
import { publicApi, type PublicContentItem, type PublicContentKind, type PublicDownloads, type PublicRelease } from "./api";
import { Markdown } from "./markdown";
import { formatPrice, PUBLIC_CATALOG, PUBLIC_PLAN_CODES } from "./PublicPricing";

// Public shell: the only place that shows the service description, the draft
// catalog and draft legal documents. No payment flow is mounted here.
const NAV = [
  { to: "/", label: "Главная" },
  { to: "/tariffs", label: "Тарифы" },
  { to: "/news", label: "Новости" },
  { to: "/wiki", label: "Инструкции" },
  { to: "/downloads", label: "Загрузки" },
  { to: "/support", label: "Поддержка" },
] as const;

const SECTIONS = [
  { to: "/news", title: "Новости", text: "Что меняется в сервисе и когда." },
  { to: "/wiki", title: "Инструкции", text: "Как подключить устройство шаг за шагом." },
  { to: "/downloads", title: "Загрузки", text: "Клиенты для телефона и компьютера." },
  { to: "/support", title: "Поддержка", text: "Написать нам, если что-то не работает." },
] as const;

function Loading() {
  return <Box className="loading"><CircularProgress /></Box>;
}

function formatDate(value: string | null | undefined): string {
  if (!value) return "";
  const date = new Date(value);
  return Number.isNaN(date.getTime()) ? ""
    : date.toLocaleDateString("ru-RU", { day: "numeric", month: "long", year: "numeric" });
}

function excerpt(body: string): string {
  const plain = (body ?? "").split(/\r?\n/)
    .map((line) => line.replace(/^#{1,3}\s+/, "").replace(/^[-*]\s+/, "").trim())
    .filter(Boolean).join(" ");
  return plain.length > 180 ? `${plain.slice(0, 180).trimEnd()}…` : plain;
}

function PageHead({ title, lead }: { title: string; lead?: string }) {
  return <Stack spacing={1} sx={{ mb: 4 }}>
    <Typography component="h1" variant="h1" sx={{ fontSize: { xs: "2rem", sm: "2.6rem" }, letterSpacing: "-0.02em" }}>
      {title}
    </Typography>
    {lead && <Typography color="text.secondary" sx={{ maxWidth: 640 }}>{lead}</Typography>}
  </Stack>;
}

function DraftNotice({ children }: { children?: ReactNode }) {
  return <Alert severity="info" role="note" sx={{ mb: 3 }}>
    <Typography component="span" sx={{ fontWeight: 650 }}>Черновик. </Typography>
    {children ?? "Условия и цены не одобрены владельцем."}
    {" "}Оплата не принимается: этот текст не является действующими условиями продажи.
  </Alert>;
}

function useContent(kind: PublicContentKind) {
  const [items, setItems] = useState<PublicContentItem[] | null>(null);
  const [failed, setFailed] = useState(false);
  useEffect(() => {
    let active = true;
    setItems(null);
    setFailed(false);
    publicApi.content(kind).then(
      (data) => { if (active) setItems(data); },
      () => { if (active) { setItems([]); setFailed(true); } },
    );
    return () => { active = false; };
  }, [kind]);
  return { items, failed };
}

function ContentCards({ kind, items }: { kind: PublicContentKind; items: PublicContentItem[] }) {
  return <Box sx={{ display: "grid", gap: 2, gridTemplateColumns: { xs: "1fr", md: "1fr 1fr" } }}>
    {items.map((item) => <Card key={item.slug} elevation={0} sx={{ p: 3, border: 1, borderColor: "divider",
      background: "rgba(255,255,255,.012)", transition: "border-color .15s ease, transform .15s ease",
      "&:hover": { borderColor: "primary.main", transform: "translateY(-1px)" } }}>
      <MuiLink component={Link} to={`/${kind}/${item.slug}`} underline="none" color="inherit">
        <Stack spacing={1.5}>
          <Typography component="h2" sx={{ fontSize: 19, fontWeight: 650, letterSpacing: "-0.01em" }}>
            {item.title || item.slug}
          </Typography>
          <Typography variant="body2" color="text.secondary" sx={{ lineHeight: 1.6 }}>
            {excerpt(item.body)}
          </Typography>
          <Typography variant="caption" color="text.secondary">
            {formatDate(item.published_at) || `версия ${item.revision}`}
          </Typography>
        </Stack>
      </MuiLink>
    </Card>)}
  </Box>;
}

function EmptyState({ title, text, action }: { title: string; text: string;
  action?: { to: string; label: string } }) {
  return <Card elevation={0} sx={{ p: { xs: 3, sm: 4 }, border: 1, borderColor: "divider",
    borderStyle: "dashed", background: "rgba(255,255,255,.012)", maxWidth: 560 }}>
    <Stack spacing={1.5} alignItems="flex-start">
      <Typography sx={{ fontWeight: 650 }}>{title}</Typography>
      <Typography variant="body2" color="text.secondary">{text}</Typography>
      {action && <Button component={Link} to={action.to} variant="outlined" size="small">{action.label}</Button>}
    </Stack>
  </Card>;
}

function Home() {
  const news = useContent("news");
  const latest = (news.items ?? []).slice(0, 2);
  return <Stack spacing={6}>
    <Box component="section" sx={{ position: "relative", overflow: "hidden", borderRadius: 3,
      border: 1, borderColor: "divider", px: { xs: 3, sm: 5, md: 7 }, py: { xs: 4, sm: 6, md: 8 },
      background: "radial-gradient(1200px 420px at 12% -10%, rgba(113,112,255,.22), transparent 60%),"
        + " radial-gradient(900px 400px at 95% 0%, rgba(94,106,210,.16), transparent 55%), #0b0c0e" }}>
      <Chip label="Сервис доступа" size="small" sx={{ mb: 2, background: "rgba(113,112,255,.12)", color: "primary.main" }} />
      <Typography component="h1" variant="h1"
        sx={{ fontSize: { xs: "2.2rem", sm: "3.2rem" }, lineHeight: 1.1, letterSpacing: "-0.025em", maxWidth: 760 }}>
        Сервис доступа
      </Typography>
      <Typography color="text.secondary" sx={{ mt: 2, maxWidth: 620, fontSize: { xs: 16, sm: 17 }, lineHeight: 1.65 }}>
        VPN-сервис vell-serv: подключение устройств через личный кабинет по выбранному тарифу.
        Здесь — описание услуги, проектные тарифы, документы и поддержка. Условия и цены
        приведены в черновике до одобрения владельцем.
      </Typography>
      <Stack direction="row" spacing={2} sx={{ mt: 4, flexWrap: "wrap" }}>
        <Button component={Link} to="/tariffs" variant="contained" size="large" sx={{ px: 3 }}>Смотреть тарифы</Button>
        <Button component={Link} to="/wiki" variant="outlined" size="large" sx={{ px: 3 }}>Как подключиться</Button>
        <Button component={Link} to="/downloads" variant="outlined" size="large" sx={{ px: 3 }}>Скачать клиент</Button>
      </Stack>
    </Box>

    <DraftNotice>Описание услуги, цены и тексты документов подготовлены для ознакомления и ещё не согласованы.</DraftNotice>

    <Box component="section">
      <Typography component="h2" variant="h6" sx={{ mb: 2, fontWeight: 650 }}>Разделы</Typography>
      <Box sx={{ display: "grid", gap: 2, gridTemplateColumns: { xs: "1fr", sm: "1fr 1fr", lg: "repeat(4, 1fr)" } }}>
        {SECTIONS.map((item) => <Card key={item.to} elevation={0} sx={{ p: 2.5, border: 1, borderColor: "divider",
          background: "rgba(255,255,255,.012)", "&:hover": { borderColor: "primary.main" } }}>
          <MuiLink component={Link} to={item.to} underline="none" color="inherit">
            <Typography sx={{ fontWeight: 650, mb: 0.5 }}>{item.title}</Typography>
            <Typography variant="body2" color="text.secondary">{item.text}</Typography>
          </MuiLink>
        </Card>)}
      </Box>
    </Box>

    {latest.length > 0 && <Box component="section">
      <Stack direction="row" alignItems="baseline" spacing={2} sx={{ mb: 2 }}>
        <Typography component="h2" variant="h6" sx={{ fontWeight: 650 }}>Последние новости</Typography>
        <Box sx={{ flex: 1 }} />
        <MuiLink component={Link} to="/news" underline="hover" variant="body2">Все новости</MuiLink>
      </Stack>
      <ContentCards kind="news" items={latest} />
    </Box>}
  </Stack>;
}

function ContentList({ kind, title, lead }: { kind: PublicContentKind; title: string; lead: string }) {
  const { items, failed } = useContent(kind);
  return <Box>
    <PageHead title={title} lead={lead} />
    {items === null ? <Loading /> : failed ? <Alert severity="error">Не удалось загрузить материалы.</Alert>
      : items.length === 0 ? <EmptyState title="Здесь пока пусто"
        text="Материалы появятся, как только их опубликуют. Пока можно посмотреть другой раздел."
        action={{ to: kind === "news" ? "/wiki" : "/news",
          label: kind === "news" ? "К инструкциям" : "К новостям" }} />
      : <ContentCards kind={kind} items={items} />}
  </Box>;
}

function ContentPage({ kind }: { kind: PublicContentKind }) {
  const { slug } = useParams();
  const [doc, setDoc] = useState<PublicContentItem | null>(null);
  const [state, setState] = useState<"loading" | "ready" | "missing">("loading");
  useEffect(() => {
    let active = true;
    setState("loading");
    setDoc(null);
    if (!slug) { setState("missing"); return; }
    publicApi.document(kind, slug).then(
      (data) => { if (active) { setDoc(data); setState("ready"); } },
      () => { if (active) setState("missing"); },
    );
    return () => { active = false; };
  }, [kind, slug]);
  if (state === "loading") return <Loading />;
  if (state === "missing") return <Box>
    <PageHead title="Материал не найден" />
    <Alert severity="info">Возможно, он снят с публикации.</Alert>
    <Button component={Link} to={`/${kind}`} sx={{ mt: 3 }}>← Ко всем материалам</Button>
  </Box>;
  // The body is rendered by the safe Markdown component: React escapes text and
  // only http(s)/mailto links become anchors, so published content cannot inject
  // markup, scripts or event handlers into the page.
  return <Box component="article" sx={{ maxWidth: 720 }}>
    <MuiLink component={Link} to={`/${kind}`} underline="hover" variant="body2" color="text.secondary">
      ← {kind === "news" ? "Новости" : "Инструкции"}
    </MuiLink>
    <Typography component="h1" variant="h1"
      sx={{ fontSize: { xs: "1.9rem", sm: "2.5rem" }, mt: 2, mb: 1, letterSpacing: "-0.02em" }}>
      {doc?.title || ""}
    </Typography>
    <Typography variant="caption" color="text.secondary">
      {formatDate(doc?.published_at)}{doc?.revision ? ` · версия ${doc.revision}` : ""}
    </Typography>
    <Box sx={{ mt: 3, fontSize: 16.5, lineHeight: 1.75,
      "& h3": { fontSize: 22, mt: 4, mb: 1, letterSpacing: "-0.01em" },
      "& h4": { fontSize: 18, mt: 3, mb: 0.5 },
      "& h5": { fontSize: 16, mt: 3, mb: 0.5 },
      "& p": { mt: 0, mb: 2 },
      "& ul": { mt: 0, mb: 2, pl: 3 },
      "& li": { mb: 0.75 },
      "& code": { fontFamily: "ui-monospace, SFMono-Regular, Menlo, monospace", fontSize: 14,
        background: "rgba(255,255,255,.06)", px: "6px", py: "2px", borderRadius: "5px" },
      "& a": { color: "primary.main" },
    }}>
      <Markdown source={doc?.body ?? ""} />
    </Box>
    <Button component={Link} to={`/${kind}`} sx={{ mt: 6 }}>← Ко всем материалам</Button>
  </Box>;
}

function formatSize(bytes: number): string {
  if (!Number.isFinite(bytes) || bytes < 0) return "—";
  const units = ["Б", "КБ", "МБ", "ГБ"];
  let value = bytes;
  let index = 0;
  while (value >= 1024 && index < units.length - 1) { value /= 1024; index += 1; }
  const text = index === 0 ? String(Math.round(value)) : value.toFixed(1).replace(".", ",");
  return `${text} ${units[index]}`;
}

const PLATFORM_LABELS: Record<string, string> = {
  android: "Android", linux: "Linux", windows: "Windows", darwin: "macOS",
};

function ReleaseRow({ release }: { release: PublicRelease }) {
  return <Stack direction="row" alignItems="center" spacing={2} sx={{ py: 1.5 }}>
    <Stack sx={{ minWidth: 0, flex: 1 }}>
      <Typography sx={{ fontWeight: 650, fontSize: 15 }}>{release.filename}</Typography>
      <Typography variant="caption" color="text.secondary">
        версия {release.version} · {formatSize(release.size_bytes)}
      </Typography>
    </Stack>
    <Button component="a" href={`/api/downloads/releases/${release.id}`} variant="outlined" size="small"
      sx={{ flexShrink: 0 }}>Скачать</Button>
  </Stack>;
}

function Downloads() {
  const [data, setData] = useState<PublicDownloads | null>(null);
  const [failed, setFailed] = useState(false);
  useEffect(() => {
    let active = true;
    setData(null);
    setFailed(false);
    publicApi.downloads().then(
      (result) => { if (active) setData(result); },
      () => { if (active) { setData({}); setFailed(true); } },
    );
    return () => { active = false; };
  }, []);
  const platforms = data === null ? [] : Object.entries(data).filter(([, releases]) => releases.length > 0);
  return <Box>
    <PageHead title="Загрузки"
      lead="Актуальная и предыдущая сборка каждой платформы. SHA-256 каждой сборки вычисляет сервер." />
    {data === null ? <Loading /> : failed ? <Alert severity="error">Не удалось загрузить релизы.</Alert>
      : platforms.length === 0 ? <EmptyState title="Сборок пока нет"
        text="Клиенты появятся здесь после публикации. Если клиент нужен срочно — напишите в поддержку."
        action={{ to: "/support", label: "В поддержку" }} />
      : <Box sx={{ display: "grid", gap: 2, gridTemplateColumns: { xs: "1fr", md: "1fr 1fr" } }}>
        {platforms.map(([platform, releases]) => <Card key={platform} elevation={0}
          sx={{ p: 3, border: 1, borderColor: "divider", background: "rgba(255,255,255,.012)" }}>
          <Typography sx={{ fontWeight: 650, mb: 1 }}>{PLATFORM_LABELS[platform] ?? platform}</Typography>
          <Stack divider={<Box sx={{ borderBottom: 1, borderColor: "divider" }} />}>
            {releases.map((release) => <ReleaseRow key={release.id} release={release} />)}
          </Stack>
        </Card>)}
      </Box>}
  </Box>;
}

function Support() {
  const [email, setEmail] = useState("");
  const [message, setMessage] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState(false);
  const [sent, setSent] = useState(false);
  async function submit(event: FormEvent) {
    event.preventDefault();
    setBusy(true);
    setError(false);
    try {
      await publicApi.guestMessage(email, message);
      setSent(true);
    } catch {
      // The guest receipt is generic: never surface backend detail here.
      setError(true);
    } finally {
      setBusy(false);
    }
  }
  return <Box sx={{ maxWidth: 640 }}>
    <PageHead title="Поддержка" lead="Ответим на адрес, который вы укажете. Историю обращений видно в личном кабинете." />
    {sent ? <Alert severity="success" role="status">Сообщение отправлено</Alert>
      : <Card elevation={0} sx={{ p: 3, border: 1, borderColor: "divider", background: "rgba(255,255,255,.012)" }}>
        <Box component="form" onSubmit={(event) => void submit(event)} className="form" aria-busy={busy}>
          <TextField label="Электронная почта" type="email" value={email}
            onChange={(event) => setEmail(event.target.value)} autoComplete="email" required fullWidth />
          <TextField label="Сообщение" value={message} onChange={(event) => setMessage(event.target.value)}
            multiline minRows={5} required fullWidth />
          {error && <Alert severity="error" role="alert">Не удалось отправить сообщение. Попробуйте ещё раз.</Alert>}
          <Button type="submit" variant="contained" disabled={busy} sx={{ justifySelf: "start", px: 3 }}>
            {busy ? <CircularProgress size={18} /> : "Отправить"}
          </Button>
        </Box>
      </Card>}
  </Box>;
}

function Tariffs() {
  return <Box>
    <PageHead title="Тарифы"
      lead="Проектные условия подписки: число устройств и срок. Цена указана за весь срок, без указания скорости." />
    <DraftNotice>Тарифы и цены не утверждены владельцем; каталог приведён для ознакомления.</DraftNotice>
    <Box sx={{ display: "grid", gap: 2, gridTemplateColumns: { xs: "1fr", md: "1fr 1fr", lg: "repeat(3, 1fr)" } }}>
      {PUBLIC_PLAN_CODES.map((code) => {
        const offers = PUBLIC_CATALOG.filter((offer) => offer.code === code);
        const name = offers[0]?.name ?? code;
        const devices = offers[0]?.devices ?? 0;
        return <Card key={code} elevation={0} sx={{ p: 3, border: 1, borderColor: "divider",
          background: "rgba(255,255,255,.012)" }}>
          <Typography component="h2" sx={{ fontSize: 21, fontWeight: 650, letterSpacing: "-0.01em" }}>{name}</Typography>
          <Typography variant="body2" color="text.secondary" sx={{ mt: 0.5 }}>До {devices} устройств</Typography>
          <Stack divider={<Box sx={{ borderBottom: 1, borderColor: "divider" }} />} sx={{ mt: 2 }}>
            {offers.map((offer) => <Stack key={offer.days} direction="row" justifyContent="space-between"
              alignItems="baseline" spacing={2} sx={{ py: 1.5 }}>
              <Typography>{offer.days} дней</Typography>
              <Typography sx={{ fontWeight: 650 }}>{formatPrice(offer.priceKopecks)}</Typography>
            </Stack>)}
          </Stack>
        </Card>;
      })}
    </Box>
    <Typography variant="body2" color="text.secondary" sx={{ mt: 4 }}>
      Документы: <MuiLink component={Link} to="/offer" underline="hover">оферта и возвраты (черновик)</MuiLink>
      {" · "}<MuiLink component={Link} to="/privacy" underline="hover">политика обработки данных (черновик)</MuiLink>.
    </Typography>
  </Box>;
}

type LegalKind = "offer" | "privacy";

// Draft texts only. No requisites, retention periods, payment terms or
// performance promises are asserted until the owner approves the wording.
const LEGAL_PAGES: Record<LegalKind, {
  title: string; lead: string; sections: { title: string; body: string }[];
}> = {
  offer: {
    title: "Оферта (черновик)",
    lead: "Проект условий подписки на VPN-сервис vell-serv.",
    sections: [
      { title: "Услуга", body: "Сервис предоставляет доступ к личному кабинету, где подключаются устройства по выбранному тарифу. Состав и условия услуги подлежат согласованию с владельцем." },
      { title: "Срок и устройства", body: "Проектные сроки подписки — 30 или 90 дней; число устройств зависит от тарифа. Актуальные значения указаны на странице тарифов." },
      { title: "Возврат", body: "Возврат рассматривается вручную через поддержку по обращению. Автоматического возврата нет; перечень оснований, сроки и способ подтверждения операции не определены до одобрения владельцем." },
    ],
  },
  privacy: {
    title: "Политика обработки данных (черновик)",
    lead: "Проект текста. Действующий порядок обработки данных не установлен.",
    sections: [
      { title: "Обращения", body: "Форма поддержки запрашивает адрес электронной почты и текст сообщения, чтобы ответить на обращение." },
      { title: "Не определено", body: "Состав данных, сроки хранения, получатели и передача третьим лицам не согласованы; этот текст не описывает действующий порядок обработки." },
    ],
  },
};

function LegalPage({ kind }: { kind: LegalKind }) {
  const doc = LEGAL_PAGES[kind];
  return <Box sx={{ maxWidth: 720 }}>
    <PageHead title={doc.title} lead={doc.lead} />
    <DraftNotice>Текст документа не одобрен владельцем и не создаёт обязательств.</DraftNotice>
    <Stack spacing={3} component="section">
      {doc.sections.map((section) => <Box key={section.title}>
        <Typography component="h2" sx={{ fontWeight: 650, mb: 1 }}>{section.title}</Typography>
        <Typography color="text.secondary" sx={{ lineHeight: 1.7 }}>{section.body}</Typography>
      </Box>)}
    </Stack>
    <Button component={Link} to="/support" sx={{ mt: 4 }}>Задать вопрос в поддержку</Button>
  </Box>;
}

function SiteHeader({ cabinetUrl }: { cabinetUrl: string }) {
  return <Box component="header" sx={{ position: "sticky", top: 0, zIndex: 10, backdropFilter: "blur(12px)",
    background: "rgba(8,9,10,.72)", borderBottom: 1, borderColor: "divider" }}>
    <Stack direction="row" alignItems="center" justifyContent="space-between" gap={2} flexWrap="wrap"
      sx={{ width: "min(1280px, calc(100% - 40px))", mx: "auto", py: 2 }}>
      <MuiLink component={Link} to="/" underline="none" color="inherit" aria-label="На главную">
        <Typography sx={{ fontWeight: 750, letterSpacing: "-0.01em" }}>vell-serv</Typography>
      </MuiLink>
      <Stack component="nav" aria-label="Разделы" direction="row" gap={0.5} flexWrap="wrap"
        sx={{ "& .MuiButton-root": { color: "text.secondary", px: 1.5, minWidth: 0 },
          "& .MuiButton-root:hover": { color: "text.primary" } }}>
        {NAV.map((item) => <Button key={item.to} component={Link} to={item.to} size="small">{item.label}</Button>)}
      </Stack>
      <Button href={cabinetUrl} variant="outlined" size="small" sx={{ px: 2 }}>Личный кабинет</Button>
    </Stack>
  </Box>;
}

export function PublicSite({ host }: { host?: string }) {
  // The cabinet lives on its own subdomain; this is the only session link on the
  // public site and it never points at a local admin form. A leading `www.` is
  // dropped so `www.<domain>` still sends visitors to `my.<domain>`.
  const apex = (host ?? window.location.hostname).replace(/^www\./i, "");
  const cabinetUrl = `${window.location.protocol}//my.${apex}/`;
  useEffect(() => { document.title = "vell-serv — сервис доступа"; }, []);
  return <Box className="page">
    <SiteHeader cabinetUrl={cabinetUrl} />
    <Box component="main"
      sx={{ width: "min(1280px, calc(100% - 40px))", mx: "auto", py: { xs: 5, md: 8 }, flex: 1 }}>
      <Routes>
        <Route path="/" element={<Home />} />
        <Route path="/tariffs" element={<Tariffs />} />
        <Route path="/offer" element={<LegalPage kind="offer" />} />
        <Route path="/privacy" element={<LegalPage kind="privacy" />} />
        <Route path="/news" element={<ContentList kind="news" title="Новости" lead="Изменения в сервисе и объявления." />} />
        <Route path="/news/:slug" element={<ContentPage kind="news" />} />
        <Route path="/wiki" element={<ContentList kind="wiki" title="Инструкции" lead="Подключение устройств, шаг за шагом." />} />
        <Route path="/wiki/:slug" element={<ContentPage kind="wiki" />} />
        <Route path="/downloads" element={<Downloads />} />
        <Route path="/support" element={<Support />} />
        <Route path="*" element={<Navigate to="/" replace />} />
      </Routes>
    </Box>
    <Box component="footer" sx={{ borderTop: 1, borderColor: "divider", py: 3 }}>
      <Stack direction="row" justifyContent="space-between" alignItems="center" flexWrap="wrap" gap={2}
        sx={{ width: "min(1280px, calc(100% - 40px))", mx: "auto" }}>
        <Typography variant="caption" color="text.secondary">vell-serv · сервис доступа</Typography>
        <Stack direction="row" spacing={2} flexWrap="wrap" useFlexGap>
          <MuiLink component={Link} to="/offer" underline="hover" variant="body2">Оферта (черновик)</MuiLink>
          <MuiLink component={Link} to="/privacy" underline="hover" variant="body2">Политика (черновик)</MuiLink>
          <MuiLink href={cabinetUrl} underline="hover" variant="body2">Войти в кабинет</MuiLink>
        </Stack>
      </Stack>
    </Box>
  </Box>;
}
