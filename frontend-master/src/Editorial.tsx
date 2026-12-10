import { Alert, Box, Button, Chip, CircularProgress, Dialog, DialogActions, DialogContent, DialogTitle, MenuItem, Stack, TextField, Typography } from "@mui/material";
import { useEffect, useState, type FormEvent } from "react";
import { masterApi, MasterApiError, type AdminContentDocument, type AdminContentKind, type AdminRelease } from "./api";
import { ErrorNotice } from "./pages";
import { Markdown } from "./markdown";

const KIND_LABEL: Record<AdminContentKind, string> = { news: "новости", wiki: "инструкции" };
const SLUG_HINT = "латиница, цифры и дефис: kak-podklyuchit-telefon";
const PLATFORMS = [
  { value: "android", label: "Android (apk)" },
  { value: "linux", label: "Linux (deb, appimage, tar.gz)" },
  { value: "windows", label: "Windows (msi, exe)" },
  { value: "darwin", label: "macOS (dmg)" },
] as const;

function formatSize(bytes: number): string {
  if (!Number.isFinite(bytes) || bytes < 0) return "—";
  const units = ["Б", "КБ", "МБ", "ГБ"];
  let value = bytes;
  let index = 0;
  while (value >= 1024 && index < units.length - 1) { value /= 1024; index += 1; }
  return `${index === 0 ? String(Math.round(value)) : value.toFixed(1).replace(".", ",")} ${units[index]}`;
}

function formatDate(value: string | null | undefined): string {
  if (!value) return "—";
  const date = new Date(value);
  return Number.isNaN(date.getTime()) ? value
    : date.toLocaleDateString("ru-RU", { day: "2-digit", month: "2-digit", year: "numeric" });
}

type EditorState = {
  kind: AdminContentKind;
  slug: string | null;
  title: string;
  body: string;
  slugInput: string;
  latestBody: string;
  published: boolean;
  revisionCount: number;
};

function ContentSection({ kind }: { kind: AdminContentKind }) {
  const [documents, setDocuments] = useState<AdminContentDocument[] | null>(null);
  const [error, setError] = useState<unknown>(null);
  const [working, setWorking] = useState<string | null>(null);
  const [editor, setEditor] = useState<EditorState | null>(null);
  const [saving, setSaving] = useState<"draft" | "publish" | null>(null);
  const [editorError, setEditorError] = useState<unknown>(null);

  async function load() {
    setError(null);
    try { setDocuments(await masterApi.contentDocuments(kind)); }
    catch (reason) { setError(reason); setDocuments([]); }
  }
  useEffect(() => { setDocuments(null); void load(); }, [kind]);

  function openNew() {
    setEditor({ kind, slug: null, title: "", body: "", slugInput: "", latestBody: "", published: false, revisionCount: 0 });
    setEditorError(null);
  }

  async function openExisting(document: AdminContentDocument) {
    setEditorError(null);
    setWorking(document.slug);
    try {
      const latest = document.revision_count > 0
        ? await masterApi.contentRevision(kind, document.slug, document.revision_count)
        : null;
      setEditor({
        kind, slug: document.slug, title: latest?.title ?? document.published_title ?? "",
        body: latest?.body ?? "", slugInput: document.slug,
        latestBody: latest?.body ?? "",
        published: document.published_revision !== null,
        revisionCount: document.revision_count,
      });
    } catch (reason) { setError(reason); } finally { setWorking(null); }
  }

  async function save(andPublish: boolean) {
    if (!editor) return;
    const title = editor.title.trim();
    const body = editor.body;
    if (!title) { setEditorError(new Error("Заголовок обязателен")); return; }
    const slug = editor.slug ?? editor.slugInput.trim();
    if (!slug) { setEditorError(new Error("Адрес (slug) обязателен")); return; }
    if (!/^[a-z0-9]+(?:-[a-z0-9]+)*$/.test(slug)) {
      setEditorError(new Error("Адрес: только латиница в нижнем регистре, цифры и дефис"));
      return;
    }
    if (body === editor.latestBody && editor.slug !== null) {
      setEditorError(new Error("Текст не изменился — новая версия не нужна"));
      return;
    }
    setSaving(andPublish ? "publish" : "draft");
    setEditorError(null);
    try {
      const revision = editor.slug === null
        ? (await masterApi.createContent({ kind, slug, title, body })).revision
        : (await masterApi.addContentRevision(kind, slug, { title, body })).revision;
      if (andPublish) await masterApi.publishContent(kind, slug, revision);
      setEditor(null);
      await load();
    } catch (reason) {
      if (reason instanceof MasterApiError && reason.code === "content.slug_exists") {
        setEditorError(new MasterApiError(409, reason.code, "Такой адрес уже занят — выберите другой"));
      } else setEditorError(reason);
    } finally { setSaving(null); }
  }

  async function publish(document: AdminContentDocument) {
    setWorking(document.slug);
    setError(null);
    try {
      await masterApi.publishContent(kind, document.slug, document.revision_count);
      await load();
    } catch (reason) { setError(reason); } finally { setWorking(null); }
  }

  async function unpublish(document: AdminContentDocument) {
    setWorking(document.slug);
    setError(null);
    try { await masterApi.unpublishContent(kind, document.slug); await load(); }
    catch (reason) { setError(reason); } finally { setWorking(null); }
  }

  return <Stack spacing={2}>
    <Stack direction="row" alignItems="center" spacing={2}>
      <Typography variant="body2" color="text.secondary">
        {documents === null ? "Загрузка…" : documents.length === 0
          ? "Пока пусто" : `${documents.length} материал(ов)`}
      </Typography>
      <Box sx={{ flex: 1 }} />
      <Button variant="contained" onClick={openNew}>Новый материал</Button>
    </Stack>
    <ErrorNotice error={error} />
    {documents === null ? <Box className="loading"><CircularProgress /></Box>
      : documents.length === 0 ? <Alert severity="info">Ничего не создано. Начните с кнопки «Новый материал».</Alert>
      : documents.map((document) => <Box key={document.slug} className="device" component="article">
        <Box sx={{ minWidth: 0 }}>
          <Stack direction="row" spacing={1} alignItems="center" sx={{ flexWrap: "wrap" }}>
            <Typography sx={{ fontWeight: 600 }}>{document.published_title ?? document.slug}</Typography>
            <Chip size="small" variant="outlined"
              color={document.published_revision === null ? "warning" : "success"}
              label={document.published_revision === null ? "черновик" : `опубликовано · в${document.published_revision}`} />
          </Stack>
          <Typography variant="caption" color="text.secondary">
            /{document.slug} · версий: {document.revision_count} · изменён {formatDate(document.updated_at)}
          </Typography>
        </Box>
        <Box className="device-actions">
          <Button size="small" disabled={working === document.slug} onClick={() => void openExisting(document)}>Изменить</Button>
          {document.published_revision === null
            ? <Button size="small" variant="contained" disabled={working === document.slug}
              onClick={() => void publish(document)}>Опубликовать</Button>
            : <Button size="small" color="warning" disabled={working === document.slug}
              onClick={() => void unpublish(document)}>Снять</Button>}
        </Box>
      </Box>)}
    {editor && <Dialog open onClose={() => setEditor(null)} fullWidth maxWidth="md">
      <DialogTitle>{editor.slug === null ? "Новый материал" : `Правка · /${editor.slug}`}</DialogTitle>
      <DialogContent>
        <Stack spacing={2} sx={{ pt: 1 }}>
          <ErrorNotice error={editorError} />
          <Stack direction={{ xs: "column", sm: "row" }} spacing={2}>
            <TextField label="Заголовок" value={editor.title} fullWidth required
              onChange={(event) => setEditor({ ...editor, title: event.target.value })} />
            <TextField label="Адрес (slug)" value={editor.slugInput} fullWidth required
              disabled={editor.slug !== null} helperText={SLUG_HINT}
              onChange={(event) => setEditor({ ...editor, slugInput: event.target.value })} />
          </Stack>
          <Stack direction={{ xs: "column", md: "row" }} spacing={2}>
            <TextField label="Текст (Markdown)" value={editor.body} fullWidth multiline minRows={12}
              onChange={(event) => setEditor({ ...editor, body: event.target.value })}
              slotProps={{ input: { sx: { fontFamily: "ui-monospace, SFMono-Regular, Menlo, monospace", fontSize: 13.5 } } }} />
            <Box sx={{ flex: 1, border: 1, borderColor: "divider", borderRadius: 1, p: 2, minHeight: 220,
              maxHeight: 380, overflow: "auto" }} aria-label="Предпросмотр">
              <Markdown source={editor.body} />
            </Box>
          </Stack>
          <Typography variant="caption" color="text.secondary">
            {editor.slug === null ? "Будет создана версия 1"
              : `Будет создана версия ${editor.revisionCount + 1}${editor.published ? "; текущая остаётся опубликованной до публикации новой" : ""}`}
          </Typography>
        </Stack>
      </DialogContent>
      <DialogActions>
        <Button onClick={() => setEditor(null)} disabled={saving !== null}>Отмена</Button>
        <Button onClick={() => void save(false)} disabled={saving !== null}>
          {saving === "draft" ? <CircularProgress size={18} /> : "Сохранить черновик"}
        </Button>
        <Button variant="contained" onClick={() => void save(true)} disabled={saving !== null}>
          {saving === "publish" ? <CircularProgress size={18} /> : "Сохранить и опубликовать"}
        </Button>
      </DialogActions>
    </Dialog>}
  </Stack>;
}

function UploadRelease({ onDone }: { onDone: () => void }) {
  const [platform, setPlatform] = useState<string>("android");
  const [version, setVersion] = useState("");
  const [githubUrl, setGithubUrl] = useState("");
  const [file, setFile] = useState<File | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<unknown>(null);
  const [uploaded, setUploaded] = useState<AdminRelease | null>(null);

  async function submit(event: FormEvent) {
    event.preventDefault();
    if (!file || !version.trim()) { setError(new Error("Нужны версия и файл")); return; }
    setBusy(true); setError(null);
    try {
      const release = await masterApi.uploadRelease({
        platform, version: version.trim(), filename: file.name,
        github_url: githubUrl.trim() || null, file,
      });
      setUploaded(release);
      onDone();
    } catch (reason) { setError(reason); } finally { setBusy(false); }
  }

  if (uploaded) return <Alert severity="success" role="status">
    Сборка {uploaded.version} загружена: {formatSize(uploaded.size_bytes)}, SHA-256 {uploaded.sha256.slice(0, 16)}…
    Опубликуйте её в списке после проверок.
  </Alert>;

  return <Box component="form" onSubmit={(event) => void submit(event)} className="form" aria-busy={busy}>
    <ErrorNotice error={error} />
    <Stack direction={{ xs: "column", sm: "row" }} spacing={2}>
      <TextField select label="Платформа" value={platform} onChange={(event) => setPlatform(event.target.value)}
        SelectProps={{ native: true }} fullWidth>
        {PLATFORMS.map((item) => <option key={item.value} value={item.value}>{item.label}</option>)}
      </TextField>
      <TextField label="Версия" value={version} onChange={(event) => setVersion(event.target.value)}
        placeholder="1.0.0" required fullWidth />
    </Stack>
    <TextField label="Ссылка на источник сборки (необязательно)" value={githubUrl}
      onChange={(event) => setGithubUrl(event.target.value)} fullWidth />
    <Button component="label" variant="outlined">
      {file ? file.name : "Выбрать файл"}
      <input hidden type="file" onChange={(event) => setFile(event.target.files?.[0] ?? null)} />
    </Button>
    <Button type="submit" variant="contained" disabled={busy}>
      {busy ? <CircularProgress size={18} /> : "Загрузить"}
    </Button>
  </Box>;
}

function DownloadsSection() {
  const [releases, setReleases] = useState<AdminRelease[] | null>(null);
  const [error, setError] = useState<unknown>(null);
  const [uploading, setUploading] = useState(false);
  const [working, setWorking] = useState<number | null>(null);

  async function load() {
    setError(null);
    try { setReleases(await masterApi.releases()); }
    catch (reason) { setError(reason); setReleases([]); }
  }
  useEffect(() => { void load(); }, []);

  async function confirm(release: AdminRelease, kind: "testing" | "signature") {
    setWorking(release.id);
    setError(null);
    try {
      if (kind === "signature" && !release.provenance_url) {
        throw new Error("Подпись требует ссылку на источник сборки (provenance). Укажите её при загрузке.");
      }
      await masterApi.confirmRelease(release.id, { kind });
      await load();
    } catch (reason) { setError(reason); } finally { setWorking(null); }
  }

  async function publish(release: AdminRelease) {
    setWorking(release.id);
    setError(null);
    try { await masterApi.publishRelease(release.id); await load(); }
    catch (reason) { setError(reason); } finally { setWorking(null); }
  }

  return <Stack spacing={2}>
    <Stack direction="row" alignItems="center" spacing={2}>
      <Typography variant="body2" color="text.secondary">
        Публично видны текущая и предыдущая сборка каждой платформы.
      </Typography>
      <Box sx={{ flex: 1 }} />
      <Button variant="contained" onClick={() => setUploading((value) => !value)}>
        {uploading ? "Скрыть загрузку" : "Загрузить сборку"}
      </Button>
    </Stack>
    {uploading && <Box className="surface"><UploadRelease onDone={() => void load()} /></Box>}
    <ErrorNotice error={error} />
    {releases === null ? <Box className="loading"><CircularProgress /></Box>
      : releases.length === 0 ? <Alert severity="info">Сборок пока нет</Alert>
      : releases.map((release) => <Box key={release.id} className="device" component="article">
        <Box sx={{ minWidth: 0 }}>
          <Stack direction="row" spacing={1} alignItems="center" sx={{ flexWrap: "wrap" }}>
            <Typography sx={{ fontWeight: 600 }}>{release.platform} · {release.version}</Typography>
            <Chip size="small" variant="outlined" color={release.status === "published" ? "success" : "warning"}
              label={release.status === "published" ? "опубликована" : "черновик"} />
            <Chip size="small" variant="outlined" color={release.test_confirmed ? "success" : "default"}
              label={release.test_confirmed ? "проверена" : "не проверена"} />
            <Chip size="small" variant="outlined" color={release.signature_confirmed ? "success" : "default"}
              label={release.signature_confirmed ? "подпись" : "без подписи"} />
          </Stack>
          <Typography variant="caption" color="text.secondary">
            {release.filename} · {formatSize(release.size_bytes)} · SHA-256 {release.sha256.slice(0, 16)}…
          </Typography>
        </Box>
        <Box className="device-actions">
          {!release.test_confirmed && <Button size="small" disabled={working === release.id}
            onClick={() => void confirm(release, "testing")}>Отметить проверенной</Button>}
          {!release.signature_confirmed && <Button size="small" disabled={working === release.id}
            onClick={() => void confirm(release, "signature")}>Подтвердить подпись</Button>}
          {release.status === "draft" && <Button size="small" variant="contained"
            disabled={working === release.id || !release.test_confirmed || !release.signature_confirmed}
            onClick={() => void publish(release)}>Опубликовать</Button>}
        </Box>
      </Box>)}
  </Stack>;
}

export function EditorialPage() {
  const [tab, setTab] = useState<"news" | "wiki" | "downloads">("news");
  return <Stack spacing={3}>
    <Stack direction="row" spacing={1} role="tablist" aria-label="Редакция">
      <Button role="tab" aria-selected={tab === "news"} variant={tab === "news" ? "contained" : "text"}
        onClick={() => setTab("news")}>Новости</Button>
      <Button role="tab" aria-selected={tab === "wiki"} variant={tab === "wiki" ? "contained" : "text"}
        onClick={() => setTab("wiki")}>Инструкции</Button>
      <Button role="tab" aria-selected={tab === "downloads"} variant={tab === "downloads" ? "contained" : "text"}
        onClick={() => setTab("downloads")}>Загрузки</Button>
    </Stack>
    {tab === "downloads" ? <DownloadsSection /> : <ContentSection kind={tab} />}
  </Stack>;
}
