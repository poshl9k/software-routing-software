import { Alert, Box, Button, CircularProgress, GlobalStyles, Stack, TextField, Typography } from "@mui/material";
import { useEffect, useState, type FormEvent } from "react";
import { BrowserRouter, Navigate, Route, Routes, useLocation, useNavigate } from "react-router-dom";
import { linkedTicket, ticketPath } from "./supportLink";
import { MasterApiError, masterApi } from "./api";
import { NodesPage, RuleSetsPage, SubscribersPage, TariffsPage } from "./pages";
import { EditorialPage } from "./Editorial";
import { TelegramPage } from "./TelegramPage";
import { Payments } from "./Payments";
import { SupportJournal } from "./SupportJournal";
import { MagicSignIn, PortalEmailConfirm, PortalHome, PortalLogin, PortalPasswordForgot, PortalPasswordReset, PortalRegister, PortalRegisterConfirm } from "./SubscriberPortal";
import { takeMagicProof, takePortalLink } from "./magic";
import { hostMode } from "./host";
import { PublicSite } from "./PublicSite";
import { globalStyles, theme } from "../theme";
import { ThemeProvider } from "@mui/material/styles";

function ErrorNotice({ error }: { error: unknown }) {
  return error ? <Alert severity="error">{error instanceof Error ? error.message : "Ошибка"}</Alert> : null;
}

function AuthForm({ setup = false }: { setup?: boolean }) {
  const navigate = useNavigate();
  const { search } = useLocation();
  const [password, setPassword] = useState("");
  const [confirm, setConfirm] = useState("");
  const [error, setError] = useState<unknown>(null);
  const [busy, setBusy] = useState(false);
  async function submit(event: FormEvent) {
    event.preventDefault();
    if (setup && password !== confirm) { setError(new Error("Пароли не совпадают")); return; }
    setBusy(true); setError(null);
    try {
      if (setup) await masterApi.setup(password); else await masterApi.login(password);
      navigate(ticketPath("/", setup ? null : linkedTicket(search)), { replace: true });
    } catch (reason) {
      if (reason instanceof MasterApiError && reason.code === "admin.already_initialized") navigate("/login", { replace: true });
      else setError(reason);
    } finally { setBusy(false); }
  }
  return <Box className="page"><Box component="main" className="content">
    <Typography component="h1" variant="h1" sx={{ mb: 3, fontSize: { xs: "2rem", sm: "3rem" } }}>{setup ? "Первый запуск мастер-портала" : "Вход администратора"}</Typography>
    <Box component="form" onSubmit={submit} className="form" sx={{ maxWidth: 420 }}>
      <TextField label={setup ? "Задайте пароль администратора" : "Пароль"} type="password" value={password}
        onChange={e => setPassword(e.target.value)} autoComplete={setup ? "new-password" : "current-password"} required fullWidth />
      {setup && <TextField label="Повторите пароль" type="password" value={confirm} onChange={e => setConfirm(e.target.value)} autoComplete="new-password" required fullWidth />}
      <ErrorNotice error={error} />
      <Button type="submit" variant="contained" disabled={busy}>{busy ? <CircularProgress size={18} /> : setup ? "Создать администратора" : "Войти"}</Button>
    </Box>
  </Box></Box>;
}

function Dashboard() {
  const navigate = useNavigate();
  const ticket = linkedTicket(useLocation().search);
  const [ready, setReady] = useState(false);
  const [tab, setTab] = useState<"nodes" | "subscribers" | "tariffs" | "payments" | "support" | "content" | "telegram" | "rules">(ticket ? "support" : "nodes");
  useEffect(() => {
    if (ready) return;
    let active = true;
    masterApi.nodes({ redirectOn401: false }).then(() => {
      if (active) setReady(true);
    }).catch(() => {
      if (active) navigate(ticketPath("/login", ticket), { replace: true });
    });
    return () => { active = false; };
  }, [navigate, ready, ticket]);
  async function logout() {
    try { await masterApi.logout(); navigate("/login", { replace: true }); } catch { navigate("/login", { replace: true }); }
  }
  if (!ready) return <Box className="loading"><CircularProgress aria-label="Проверка сессии" /></Box>;
  return <Box className="page"><Box component="main" className="content"
    sx={tab === "payments" ? { width: "calc(100% - 40px)" } : undefined}>
    <Stack direction="row" justifyContent="space-between" alignItems="center" sx={{ mb: 2 }}>
      <Typography component="h1" variant="h1" sx={{ fontSize: { xs: "2rem", sm: "3rem", md: "3.6rem" } }}>Мастер-портал</Typography>
      <Button onClick={() => void logout()} aria-label="Выйти из аккаунта">Выйти</Button>
    </Stack>
    <Box role="tablist" aria-label="Разделы" sx={{ mb: 3 }}>
      <Button role="tab" aria-selected={tab === "nodes"} variant={tab === "nodes" ? "contained" : "text"} onClick={() => setTab("nodes")}>Ноды</Button>
      <Button role="tab" aria-selected={tab === "subscribers"} variant={tab === "subscribers" ? "contained" : "text"} onClick={() => setTab("subscribers")}>Абоненты</Button>
      <Button role="tab" aria-selected={tab === "tariffs"} variant={tab === "tariffs" ? "contained" : "text"} onClick={() => setTab("tariffs")}>Тарифы</Button>
      <Button role="tab" aria-selected={tab === "payments"} variant={tab === "payments" ? "contained" : "text"} onClick={() => setTab("payments")}>Платежи</Button>
      <Button role="tab" aria-selected={tab === "support"} variant={tab === "support" ? "contained" : "text"} onClick={() => setTab("support")}>Поддержка</Button>
      <Button role="tab" aria-selected={tab === "content"} variant={tab === "content" ? "contained" : "text"} onClick={() => setTab("content")}>Редакция</Button>
      <Button role="tab" aria-selected={tab === "telegram"} variant={tab === "telegram" ? "contained" : "text"} onClick={() => setTab("telegram")}>Telegram</Button>
      <Button role="tab" aria-selected={tab === "rules"} variant={tab === "rules" ? "contained" : "text"} onClick={() => setTab("rules")}>Правила</Button>
    </Box>
    {tab === "nodes" ? <NodesPage /> : tab === "subscribers" ? <SubscribersPage /> : tab === "tariffs" ? <TariffsPage /> : tab === "payments" ? <Payments /> : tab === "support" ? <SupportJournal admin linkedId={ticket} /> : tab === "content" ? <EditorialPage /> : tab === "rules" ? <RuleSetsPage /> : <TelegramPage />}
  </Box></Box>;
}

function takeFragmentProof(pathname: string): string | null {
  if (window.location.pathname !== pathname) return null;
  const url = new URL(window.location.href);
  const tokens = new URLSearchParams(url.hash.slice(1)).getAll("token");
  // Only fragment proofs are accepted; scrub accidental query proofs as well.
  url.searchParams.delete("token");
  window.history.replaceState(window.history.state, "", url.pathname + url.search);
  return tokens.length === 1 && tokens[0] ? tokens[0] : null;
}

function AppRoutes({ magicProof, portalLink, emailProof, resetProof, registerProof }: ProofProps) {
  return <Routes>
    <Route path="/login" element={magicProof !== null ? <MagicSignIn proof={magicProof} kind="magic" />
      : portalLink !== null ? <MagicSignIn proof={portalLink} kind="link" /> : <AuthForm />} />
    <Route path="/portal/login" element={magicProof !== null ? <MagicSignIn proof={magicProof} kind="magic" />
      : portalLink !== null ? <MagicSignIn proof={portalLink} kind="link" /> : <PortalLogin />} />
    <Route path="/portal/password/forgot" element={<PortalPasswordForgot />} />
    <Route path="/portal/password/reset" element={<PortalPasswordReset token={resetProof} />} />
    <Route path="/portal/email/confirm" element={<PortalEmailConfirm token={emailProof} />} />
    <Route path="/portal/register" element={<PortalRegister />} />
    <Route path="/portal/register/confirm" element={<PortalRegisterConfirm token={registerProof} />} />
    <Route path="/portal" element={<PortalHome />} />
    <Route path="/setup" element={<AuthForm setup />} />
    <Route path="/" element={<Dashboard />} />
    <Route path="*" element={<Navigate to="/" replace />} />
  </Routes>;
}

type ProofProps = {
  magicProof: string | null; portalLink: string | null; emailProof: string | null;
  resetProof: string | null; registerProof: string | null;
};

// Cabinet host: the bot's /login proofs and the password flow are the entry,
// but none of the master screens (or the admin password form) are reachable.
function PortalRoutes({ magicProof, portalLink, emailProof, resetProof, registerProof }: ProofProps) {
  const signIn = magicProof !== null ? <MagicSignIn proof={magicProof} kind="magic" />
    : portalLink !== null ? <MagicSignIn proof={portalLink} kind="link" />
    : <PortalLogin />;
  return <Routes>
    <Route path="/login" element={signIn} />
    <Route path="/portal/login" element={signIn} />
    <Route path="/portal/password/forgot" element={<PortalPasswordForgot />} />
    <Route path="/portal/password/reset" element={<PortalPasswordReset token={resetProof} />} />
    <Route path="/portal/email/confirm" element={<PortalEmailConfirm token={emailProof} />} />
    <Route path="/portal/register" element={<PortalRegister />} />
    <Route path="/portal/register/confirm" element={<PortalRegisterConfirm token={registerProof} />} />
    <Route path="/portal" element={<PortalHome />} />
    <Route path="/" element={<Navigate to="/login" replace />} />
    <Route path="*" element={<Navigate to="/login" replace />} />
  </Routes>;
}

export function App({ magicProof, portalLink, host }: { magicProof?: string | null; portalLink?: string | null; host?: string }) {
  const [emailProof] = useState(() => takeFragmentProof("/portal/email/confirm"));
  const [resetProof] = useState(() => takeFragmentProof("/portal/password/reset"));
  const [registerProof] = useState(() => takeFragmentProof("/portal/register/confirm"));
  const proof = magicProof === undefined ? takeMagicProof() : magicProof;
  const link = portalLink === undefined ? takePortalLink() : portalLink;
  const proofs = { magicProof: proof, portalLink: link, emailProof, resetProof, registerProof };
  const hostname = host ?? window.location.hostname;
  const mode = hostMode(hostname);
  return <ThemeProvider theme={theme}><GlobalStyles styles={globalStyles} /><BrowserRouter>
    {mode === "public" ? <PublicSite host={hostname} />
      : mode === "portal" ? <PortalRoutes {...proofs} />
      : <AppRoutes {...proofs} />}
  </BrowserRouter></ThemeProvider>;
}
