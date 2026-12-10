import { Alert, Box, Button, CircularProgress, Link as MuiLink, Stack, TextField, Typography } from "@mui/material";
import { useEffect, useState, type FormEvent, type ReactNode } from "react";
import { Link, Navigate, Route, Routes, useParams } from "react-router-dom";
import { publicApi, type PublicContentItem, type PublicContentKind, type PublicDownloads } from "./api";

// Public shell: neutral copy only. No tariffs, prices, promises or marketing
// claims live here — published documents come from the content API.
const NAV = [
  { to: "/", label: "Главная" },
  { to: "/news", label: "Новости" },
  { to: "/wiki", label: "Инструкции" },
  { to: "/downloads", label: "Загрузки" },
  { to: "/support", label: "Поддержка" },
] as const;

const SECTIONS = NAV.filter((item) => item.to !== "/");

function Loading() {
  return <Box className="loading"><CircularProgress /></Box>;
}

function Page({ title, children }: { title: string; children: ReactNode }) {
  return <Stack spacing={2}>
    <Typography component="h1" variant="h1" sx={{ fontSize: { xs: "2rem", sm: "3rem" } }}>{title}</Typography>
    {children}
  </Stack>;
}

function Home() {
  return <Page title="Сервис доступа">
    <Typography>Разделы сайта</Typography>
    <Stack component="ul" spacing={1}>
      {SECTIONS.map((item) => <Box component="li" key={item.to}>
        <Button component={Link} to={item.to}>{item.label}</Button>
      </Box>)}
    </Stack>
  </Page>;
}

function ContentList({ kind, title }: { kind: PublicContentKind; title: string }) {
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
  return <Page title={title}>
    {items === null ? <Loading /> : failed ? (
      <Alert severity="error">Не удалось загрузить документы.</Alert>
    ) : items.length === 0 ? (
      <Alert severity="info">Пока ничего не опубликовано</Alert>
    ) : (
      <Stack component="ul" spacing={1}>
        {items.map((item) => <Box component="li" key={item.slug}>
          <Button component={Link} to={`/${kind}/${item.slug}`}>{item.title || item.slug}</Button>
        </Box>)}
      </Stack>
    )}
  </Page>;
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
  if (state === "missing") return <Page title="Документ"><Alert severity="info">Документ не найден</Alert></Page>;
  // Body is rendered as a plain text node, never as HTML, so published content
  // cannot inject markup, scripts or event handlers into the public page.
  return <Page title={doc?.title || ""}>
    <Typography component="div" sx={{ whiteSpace: "pre-wrap" }}>{doc?.body ?? ""}</Typography>
  </Page>;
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
  const platforms = data === null ? [] : Object.entries(data);
  return <Page title="Загрузки">
    {data === null ? <Loading /> : failed ? (
      <Alert severity="error">Не удалось загрузить релизы.</Alert>
    ) : platforms.length === 0 ? (
      <Alert severity="info">Публичных релизов пока нет</Alert>
    ) : platforms.map(([platform, releases]) => <Box key={platform}>
      <Typography component="h2" variant="h6">{platform}</Typography>
      <Stack component="ul" spacing={1}>
        {releases.map((release) => <Box component="li" key={release.id}>
          <MuiLink href={`/api/downloads/releases/${release.id}`}>{release.filename}</MuiLink>
          {" — версия "}{release.version}{", размер "}{formatSize(release.size_bytes)}
        </Box>)}
      </Stack>
    </Box>)}
  </Page>;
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
  return <Page title="Поддержка">
    {sent ? (
      <Alert severity="success" role="status">Сообщение отправлено</Alert>
    ) : <Box component="form" onSubmit={(event) => void submit(event)} className="form"
        sx={{ maxWidth: 520 }} aria-busy={busy}>
      <TextField label="Электронная почта" type="email" value={email}
        onChange={(event) => setEmail(event.target.value)} autoComplete="email" required fullWidth />
      <TextField label="Сообщение" value={message} onChange={(event) => setMessage(event.target.value)}
        multiline minRows={4} required fullWidth />
      {error && <Alert severity="error" role="alert">Не удалось отправить сообщение. Попробуйте ещё раз.</Alert>}
      <Button type="submit" variant="contained" disabled={busy}>
        {busy ? <CircularProgress size={18} /> : "Отправить"}
      </Button>
    </Box>}
  </Page>;
}

export function PublicSite({ host }: { host?: string }) {
  // The cabinet lives on its own subdomain; this is the only session link on the
  // public site and it never points at a local admin form. A leading `www.` is
  // dropped so `www.<domain>` still sends visitors to `my.<domain>`.
  const apex = (host ?? window.location.hostname).replace(/^www\./i, "");
  const cabinetUrl = `${window.location.protocol}//my.${apex}/`;
  return <Box className="page">
    <Box component="header" sx={{ p: 2, borderBottom: 1, borderColor: "divider" }}>
      <Stack direction="row" alignItems="center" justifyContent="space-between" flexWrap="wrap" gap={1}>
        <Typography component="div" variant="h6">Сервис доступа</Typography>
        <Stack component="nav" aria-label="Разделы" direction="row" flexWrap="wrap" gap={1}>
          {NAV.map((item) => <Button key={item.to} component={Link} to={item.to}>{item.label}</Button>)}
        </Stack>
      </Stack>
    </Box>
    <Box component="main" className="content">
      <Routes>
        <Route path="/" element={<Home />} />
        <Route path="/news" element={<ContentList kind="news" title="Новости" />} />
        <Route path="/news/:slug" element={<ContentPage kind="news" />} />
        <Route path="/wiki" element={<ContentList kind="wiki" title="Инструкции" />} />
        <Route path="/wiki/:slug" element={<ContentPage kind="wiki" />} />
        <Route path="/downloads" element={<Downloads />} />
        <Route path="/support" element={<Support />} />
        <Route path="*" element={<Navigate to="/" replace />} />
      </Routes>
    </Box>
    <Box component="footer" sx={{ p: 2, borderTop: 1, borderColor: "divider" }}>
      <MuiLink href={cabinetUrl}>Войти в кабинет</MuiLink>
    </Box>
  </Box>;
}
