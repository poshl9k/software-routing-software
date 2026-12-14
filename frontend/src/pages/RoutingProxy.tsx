import { Box, Button, Checkbox, Dialog, DialogActions, DialogContent, DialogTitle, FormControlLabel, Typography } from "@mui/material";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { useState } from "react";
import { useConfiguration } from "../state";
import { api } from "../api";
import { queryKeys } from "../query";
import { displayTitle, sourceDisplayPair } from "../labels";
import type {
  Configuration,
  ProxyGroup,
  RoutingExit,
  ProxyOutbound,
  ProxySettings,
  ProxySubscription,
  SubscriptionMember, SubscriptionPreview, SubscriptionRefresh,
  RuleSetStatus,
  RuleSetSource,
  RuleGroup,
  RuleSetUpdate,
} from "../types";
import { Badge } from "../components/Badge";
import { Card } from "../components/Card";
import { ConfirmDialog } from "../components/ConfirmDialog";
import { DataTable } from "../components/DataTable";
import { DeleteButton } from "../components/DeleteButton";
import { EditorFooter } from "../components/EditorShell";
import { ExpertDisclosure } from "../components/ExpertDisclosure";
import { EmptyState } from "../components/EmptyState";
import { ErrorNotice } from "../components/ErrorNotice";
import { Field } from "../components/Field";
import { ChipToggle } from "../components/ChipToggle";
import { FormActions, FormGrid, FormWide } from "../components/Form";
import { InfoNote } from "../components/InfoNote";
import { InlineStatus } from "../components/InlineStatus";
import { PageSection } from "../components/PageSection";
import { Select, SelectField } from "../components/Select";
import { Toggle } from "../components/Toggle";
import { hostValid, nameValid, portValid, engineTagValid } from "../components/validators";
import { useDraftEditor } from "../hooks/useDraftEditor";
import { parseShareLinks } from "../shareLinks";
import {
  ENTRY_TYPES, ENTRY_TYPE_LABELS, entriesValid, normalizeEntries,
  suggestEntryType, validateEntryValue,
} from "../rulesetEntry";
import type { DraftEntry, EntryType } from "../rulesetEntry";
import { SecretField } from "./ConnectionEditors";
import { exitLabel, exitLabelFor } from "./RoutingMaster";

const OUTBOUND_TYPES: ProxyOutbound["type"][] = [
  "direct",
  "block",
  "shadowsocks",
  "vmess",
  "vless",
  "trojan",
  "hysteria2",
  "tuic",
  "naive",
  "mieru",
];
/** Local outbounds carry no server/port/secret (backend forbids the fields). */
const LOCAL_TYPES: ProxyOutbound["type"][] = ["direct", "block"];
const SUBSCRIPTION_FORMATS: ProxySubscription["format"][] = [
  "auto",
  "sing-box",
  "clash",
  "v2ray",
  "base64",
];
/** The generator always owns this tag for its implicit local direct outbound. */
const RESERVED_TAG = "direct";

const httpsValid = (v: string) => /^https:\/\/\S+$/.test(v.trim());
const loopbackValid = (v: string) =>
  /^(?:127(?:\.\d{1,3}){3}|\[::1\])(?::\d{1,5})?$/.test(v.trim());

const outboundValid = (o: ProxyOutbound) =>
  nameValid(o.tag) &&
  o.tag !== RESERVED_TAG &&
  (LOCAL_TYPES.includes(o.type) ||
    (!!o.server?.trim() && hostValid(o.server) && portValid(o.port ?? 0))) &&
  (!o.tls_server_name || hostValid(o.tls_server_name)) &&
  (!o.admin_listen || loopbackValid(o.admin_listen));

const optionalRange = (v: number | null | undefined, min: number, max: number) =>
  v == null || (Number.isInteger(v) && v >= min && v <= max);
const regexValid = (pattern: string | null | undefined) => {
  if (pattern == null) return true;
  try {
    new RegExp(pattern);
    return true;
  } catch {
    return false;
  }
};
const headerValid = (header: string) =>
  /^[!#$%&'*+.^_`|~0-9A-Za-z-]+: [^\r\n]*[^\s\r\n]$/.test(header);
const lines = (text: string) => text.split(/\r?\n/);
const filledLines = (items: string[]) => items.map((line) => line.trim()).filter(Boolean);

const subscriptionValid = (s: ProxySubscription) =>
  nameValid(s.name) &&
  (s.inline ? !!s.inline_content?.trim() : httpsValid(s.url)) &&
  Number.isInteger(s.interval_hours) &&
  s.interval_hours >= 1 &&
  s.interval_hours <= 168 &&
  (!s.url_test || httpsValid(s.url_test)) &&
  optionalRange(s.test_interval_minutes, 1, 1440) &&
  optionalRange(s.test_tolerance_ms, 0, 5000) &&
  (s.headers ?? []).every((header) => !header.trim() || headerValid(header.trim())) &&
  regexValid(s.filter_include) && regexValid(s.filter_exclude);

const compositeMode = (g: ProxyGroup) => g.exits !== undefined && (g.exits.length > 0 || g.outbounds.length === 0);
const groupDescription = (g: ProxyGroup, configuration: Configuration) =>
  g.exits?.length ? g.exits.map((exit) => exitLabelFor(exit, configuration)).join(", ") : g.outbounds.join(", ");

const groupValid = (g: ProxyGroup, allTags: string[], memberChoices: RoutingExit[]) => {
  const exits = g.exits ?? [];
  const membersValid = exits.length > 0
    ? g.type === "urltest" && g.outbounds.length === 0 &&
      new Set(exits.map(exitLabel)).size === exits.length &&
      exits.every((exit) => memberChoices.some((choice) => exitLabel(choice) === exitLabel(exit)))
    : g.outbounds.length > 0 && g.outbounds.every((t) => t !== g.tag && allTags.includes(t));
  return nameValid(g.tag) && g.tag !== RESERVED_TAG && membersValid &&
    optionalRange(g.interval_minutes, 1, 1440) && optionalRange(g.tolerance_ms, 0, 5000);
};

function CompositeMembers({ exits, choices, update }: {
  exits: RoutingExit[];
  choices: RoutingExit[];
  update: (exits: RoutingExit[]) => void;
}) {
  const { configuration } = useConfiguration();
  const caption = (exit: RoutingExit) => exitLabelFor(exit, configuration);
  const move = (index: number, delta: number) => {
    const reordered = [...exits];
    [reordered[index], reordered[index + delta]] = [reordered[index + delta], reordered[index]];
    update(reordered);
  };
  return <>
    <Select label="Добавить участника" value="" placeholder={{ label: "Выберите выход", disabled: true }}
      options={choices.map((exit, index) => ({ value: String(index), label: caption(exit),
        disabled: exits.some((item) => exitLabel(item) === exitLabel(exit)) }))}
      onChange={(value) => update([...exits, choices[Number(value)]])} />
    <DataTable heads={["Порядок", "Участник", "Действия"]}
      empty={<EmptyState title="Нет участников">Выберите хотя бы один выход. WAN автоматически не добавляется.</EmptyState>}
      rows={exits.map((exit, index) => [index + 1,
        <>{caption(exit)}{!choices.some((choice) => exitLabel(choice) === exitLabel(exit)) &&
          <InlineStatus tone="red" text="Выход недоступен для выбора; удалите или замените участника" />}</>,
        <FormActions>
          <Button aria-label={`Вверх: ${caption(exit)}`} disabled={index === 0} onClick={() => move(index, -1)}>Вверх</Button>
          <Button aria-label={`Вниз: ${caption(exit)}`} disabled={index === exits.length - 1} onClick={() => move(index, 1)}>Вниз</Button>
          <DeleteButton label={`Удалить участника: ${caption(exit)}`} onClick={() => update(exits.filter((_, i) => i !== index))} />
        </FormActions>,
      ])} />
  </>;
}

function localCleared(type: ProxyOutbound["type"]): Partial<ProxyOutbound> {
  const cleared: Partial<ProxyOutbound> = {
    type, secret: null, transport: null, flow: null,
    security: undefined, alter_id: undefined, tls_utls_fingerprint: null,
    reality_public_key: null, reality_short_id: null, username: null,
    method: null, plugin: undefined, plugin_opts: undefined,
    obfs_type: null, obfs_password: null,
  };
  return LOCAL_TYPES.includes(type)
    ? {
        ...cleared,
        server: null,
        port: null,
        tls: false,
        tls_server_name: null,
        tls_insecure: false,
        admin_listen: null,
      }
    : cleared;
}

const transportTypes = ["none", "http", "ws", "grpc", "httpupgrade"] as const;

const OUTBOUND_TYPE_LABELS: Record<ProxyOutbound["type"], string> = {
  direct: "Direct",
  block: "Block",
  shadowsocks: "Shadowsocks",
  vmess: "VMess",
  vless: "VLESS",
  trojan: "Trojan",
  hysteria2: "Hysteria2",
  tuic: "TUIC",
  naive: "Naive",
  mieru: "Mieru",
};
const GROUP_TYPE_LABELS: Record<ProxyGroup["type"], string> = {
  selector: "Селектор",
  urltest: "URL-test",
};
const SUBSCRIPTION_FORMAT_LABELS: Record<ProxySubscription["format"], string> = {
  auto: "Авто",
  "sing-box": "sing-box",
  clash: "Clash",
  v2ray: "V2Ray",
  base64: "Base64",
};

const outboundDescription = (o: ProxyOutbound) => [
  o.server ? `${o.server}:${o.port ?? "—"}` : "—",
  o.transport?.type,
  o.tls ? (o.tls_server_name ? `TLS ${o.tls_server_name}` : "TLS") : undefined,
].filter(Boolean).join(" · ");

function OutboundProtocolFields({ outbound: o, update, redactIncoming = false }: { outbound: ProxyOutbound; update: (v: Partial<ProxyOutbound>) => void; redactIncoming?: boolean }) {
  const transport = o.transport;
  const type = o.type;
  const tlsType = ["vless", "vmess", "trojan", "hysteria2", "tuic", "naive"].includes(type);
  return <>
    <SecretField label={type === "vless" || type === "vmess" ? "UUID" : type === "shadowsocks" ? "Секрет (пароль / UUID)" : type === "tuic" ? "UUID:пароль" : "Пароль"}
      value={redactIncoming && o.secret && "plaintext" in o.secret ? { redacted: true } : o.secret} change={(secret) => update({ secret })} />
    {(type === "naive" || type === "mieru") && <Field label="Пользователь" value={o.username ?? ""}
      onChange={(username) => update({ username: username || null })} />}
    {type === "shadowsocks" && <>
      <Field label="Метод шифрования" value={o.method ?? ""} onChange={(method) => update({ method: method || null })} />
      <Field label="Плагин" value={o.plugin ?? ""} onChange={(plugin) => update({ plugin: plugin || null })} />
      <Field label="Опции плагина" value={o.plugin_opts ?? ""} onChange={(plugin_opts) => update({ plugin_opts: plugin_opts || null })} />
    </>}
    {type === "vless" && <Field label="Flow" value={o.flow ?? ""} onChange={(flow) => update({ flow: flow || null })} />}
    {type === "vmess" && <>
      <Field label="Security VMess" value={o.security ?? "auto"} onChange={(security) => update({ security: security || null })} />
      <Field label="Alter ID" type="number" value={o.alter_id ?? 0} valid={optionalRange(o.alter_id, 0, 65535)}
        onChange={(value) => update({ alter_id: value === "" ? null : Number(value) })} />
    </>}
    {type === "hysteria2" && <>
      <Field label="Обфускация (тип)" value={o.obfs_type ?? ""}
        onChange={(obfs_type) => update({ obfs_type: obfs_type || null })} />
      {o.obfs_type && <SecretField label="Пароль обфускации" value={redactIncoming && o.obfs_password && "plaintext" in o.obfs_password ? { redacted: true } : o.obfs_password ?? null}
        change={(obfs_password) => update({ obfs_password })} />}
    </>}
    {(type === "vless" || type === "vmess") && <>
      <Select label="Транспорт" value={transport?.type ?? "none"} options={transportTypes.map((value) => ({ value, label: value === "none" ? "Нет" : value }))}
        onChange={(value) => update({ transport: value === "none" ? null : { type: value as NonNullable<ProxyOutbound["transport"]>["type"] } })} />
      {transport && <>
        {transport.type !== "grpc" && <Field label="Путь транспорта" value={transport.path ?? ""}
          onChange={(path) => update({ transport: { ...transport, path } })} />}
        {transport.type !== "grpc" && <Field label="Host транспорта" value={Array.isArray(transport.host) ? transport.host.join(", ") : transport.host ?? ""}
          onChange={(host) => update({ transport: { ...transport, host } })} />}
        {transport.type === "grpc" && <Field label="Service name gRPC" value={transport.service_name ?? ""}
          onChange={(service_name) => update({ transport: { ...transport, service_name } })} />}
      </>}
    </>}
    {tlsType && <>
      <Toggle label="TLS" value={o.tls} onChange={(tls) => update({ tls })} />
      {o.tls && <Field label="TLS имя сервера (SNI)" value={o.tls_server_name ?? ""} valid={!o.tls_server_name || hostValid(o.tls_server_name)}
        onChange={(v) => update({ tls_server_name: v || null })} />}
      {o.tls && <Toggle label="Не проверять сертификат" value={o.tls_insecure} onChange={(tls_insecure) => update({ tls_insecure })} />}
    </>}
  </>;
}

/** Protocol fields that most operators never touch; hidden behind "Дополнительно". */
function OutboundExtraFields({ outbound: o, update }: { outbound: ProxyOutbound; update: (v: Partial<ProxyOutbound>) => void }) {
  const type = o.type;
  return <>
    {o.tls && (type === "vless" || type === "vmess") && <Field label="Fingerprint uTLS" value={o.tls_utls_fingerprint ?? ""}
      onChange={(tls_utls_fingerprint) => update({ tls_utls_fingerprint: tls_utls_fingerprint || null })} />}
    {o.tls && type === "vless" && <>
      <Field label="Reality public key" value={o.reality_public_key ?? ""}
        onChange={(reality_public_key) => update({ reality_public_key: reality_public_key || null })} />
      <Field label="Reality short ID" value={o.reality_short_id ?? ""}
        onChange={(reality_short_id) => update({ reality_short_id: reality_short_id || null })} />
    </>}
    <Field label="Локальный адрес администрирования" value={o.admin_listen ?? ""} hint="Только loopback: 127.0.0.1[:port]"
      valid={!o.admin_listen || loopbackValid(o.admin_listen)} onChange={(v) => update({ admin_listen: v || null })} />
  </>;
}

function SubscriptionCard({ subscription, editable, canFetch = true, onChange, onProposal }: {
  subscription: ProxySubscription;
  editable: boolean;
  canFetch?: boolean;
  onChange?: (change: Partial<ProxySubscription>) => void;
  onProposal?: (outbounds: ProxyOutbound[], groups: ProxyGroup[]) => void;
}) {
  const [result, setResult] = useState<SubscriptionPreview | SubscriptionRefresh | null>(null);
  const [appliedSkipped, setAppliedSkipped] = useState<{ line: number; reason: string }[]>([]);
  const [resultSource, setResultSource] = useState("");
  const proposal = resultSource === JSON.stringify(subscription) ? result : null;
  const [error, setError] = useState<unknown>(null);
  const [busy, setBusy] = useState(false);
  const [status, setStatus] = useState("Не проверялась");
  const [lastError, setLastError] = useState<string | null>(null);
  const [delays, setDelays] = useState<Record<string, number | string>>({});
  const [stored, setStored] = useState<SubscriptionMember[]>([]);
  const members = proposal ? ("members" in proposal ? proposal.members : [
    ...proposal.added, ...proposal.updated, ...proposal.unchanged, ...proposal.orphans,
  ]) : stored;
  const excluded = subscription.excluded_members ?? [];
  const run = async (action: "preview" | "refresh") => {
    setBusy(true); setError(null);
    const source = JSON.stringify(subscription);
    try {
      const data = action === "preview"
        ? await api.subscriptionPreview(subscription)
        : await api.refreshSubscription(subscription.name);
      setResult(data);
      setAppliedSkipped([]);
      setLastError(null);
      setResultSource(source);
      setStatus(action === "preview" ? "Просмотр выполнен; настройки не изменены" : "Получено предложение обновления; движок не обновлён");
      if (action === "refresh" && !onProposal) setStatus("Получено предложение; сохраните изменения, чтобы применить");
    } catch (err) {
      setError(err);
      setLastError(err instanceof Error ? err.message : "Недоступно");
      setStatus("Ошибка обновления / просмотра");
    } finally { setBusy(false); }
  };
  const checkOne = async (member: SubscriptionMember) => {
    setError(null);
    try {
      const value = await api.runtimeProxyDelay(member.tag, subscription.url_test || "https://www.gstatic.com/generate_204");
      setDelays((previous) => ({ ...previous, [member.tag]: value.delay }));
    } catch (err) {
      setError(err);
      setDelays((previous) => ({ ...previous, [member.tag]: err instanceof Error ? err.message : "Недоступно" }));
    }
  };
  const checkAll = async () => {
    setBusy(true); setError(null);
    try {
      let firstError: unknown = null;
      const rows = await Promise.all(members.filter((m) => !excluded.includes(m.tag)).map(async (m) => {
        try {
          const value = await api.runtimeProxyDelay(m.tag, subscription.url_test || "https://www.gstatic.com/generate_204");
          return [m.tag, value.delay] as const;
        } catch (err) {
          firstError ??= err;
          return [m.tag, err instanceof Error ? err.message : "Недоступно"] as const;
        }
      }));
      setDelays(Object.fromEntries(rows));
      if (firstError) setError(firstError);
    } finally { setBusy(false); }
  };
  const loadMembers = async () => {
    setError(null);
    try { setStored(await api.subscriptionMembers(subscription.name)); }
    catch (err) { setError(err); }
  };
  return <>
    <InlineStatus tone={lastError ? "red" : proposal ? "green" : "unknown"}
      text={`${subscription.enabled ? "Включена" : "Выключена"} · ${result && !proposal ? "Настройки изменены — выполните просмотр снова" : status} · Серверов: ${members.length} · Активный: ${subscription.active_member || "не выбран"}${lastError ? ` · Ошибка: ${lastError}` : ""}`} />
    <ErrorNotice error={error} />
    <FormActions>
      <Button disabled={busy || !canFetch || !subscriptionValid(subscription)} onClick={() => void run("preview")}>Просмотр</Button>
      <Button disabled={busy || !canFetch || !subscription.name} onClick={() => void run("refresh")}>Проверить обновления</Button>
      <Button disabled={busy || !subscription.name} onClick={() => void loadMembers()}>Участники</Button>
      <Button disabled={busy || !members.length} onClick={() => void checkAll()}>Проверить всё</Button>
      {editable && proposal && <Button onClick={() => { onProposal?.(proposal.outbounds, proposal.groups); setAppliedSkipped(proposal.skipped); setStatus("Предложение добавлено в форму; сохраните изменения и проверьте их перед применением"); }}>Добавить выбранное</Button>}
    </FormActions>
    {proposal && "added" in proposal && <InlineStatus tone="blue"
      text={`Изменения: добавлено ${proposal.added.length}, обновлено ${proposal.updated.length}, без изменений ${proposal.unchanged.length}, сирот ${proposal.orphans.length}.`} />}
    {proposal && proposal.skipped.length > 0 && <Typography variant="body2" color="warning.main">Пропущено: {proposal.skipped.length}. {proposal.skipped.map((row) => `Строка ${row.line}: ${row.reason}`).join("; ")}</Typography>}
    {!proposal && appliedSkipped.length > 0 && <Typography variant="body2" color="warning.main">Пропущено при последнем предложении: {appliedSkipped.map((row) => `Строка ${row.line}: ${row.reason}`).join("; ")}</Typography>}
    {proposal && "orphans" in proposal && proposal.orphans.length > 0 &&
      <Typography variant="body2" color="warning.main">Сироты: {proposal.orphans.length}. Они сохранены в предложении; не удаляются автоматически.</Typography>}
    {members.length > 0 && <>
      <PageSection title={`Серверы (${members.length})`}>
      <DataTable heads={["Сервер", "Протокол", "Транспорт", "SNI / защита", "Задержка", "Действия"]}
        rows={members.filter((m) => !excluded.includes(m.tag)).map((m) => [
          m.label, m.protocol, m.transport || "—", `${m.sni || "—"} / ${m.security || "—"}`,
          delays[m.tag] == null ? "Не проверен" : typeof delays[m.tag] === "number" ? `${delays[m.tag]} мс` : `Недоступно: ${delays[m.tag]}`,
          <><Button disabled={busy} onClick={() => void checkOne(m)}>Проверить</Button>
            {editable && <Button onClick={() => onChange?.({ excluded_members: [...excluded, m.tag] })}>Исключить</Button>}</>,
        ])} />
      </PageSection>
      {editable && (subscription.mode ?? "selector") === "selector" && <Select label="Активный участник" value={subscription.active_member ?? ""}
        options={[{ value: "", label: "Не выбран" }, ...members.filter((m) => !excluded.includes(m.tag)).map((m) => ({ value: m.tag, label: m.label }))]}
        onChange={(value) => onChange?.({ active_member: value || null })} />}
    </>}
    {editable && excluded.length > 0 && <PageSection title={`Исключённые (${excluded.length})`}>
      {excluded.map((tag) => <div key={tag}>{members.find((m) => m.tag === tag)?.label ?? tag}
        <Button onClick={() => onChange?.({ excluded_members: excluded.filter((x) => x !== tag) })}>Вернуть</Button></div>)}
    </PageSection>}
  </>;
}

const NEW_OUTBOUND = (): ProxyOutbound => ({
  tag: "", type: "shadowsocks", server: "", port: null, secret: null, method: null,
  tls: false, tls_server_name: null, tls_insecure: false, admin_listen: null,
});
const NEW_GROUP = (): ProxyGroup => ({
  tag: "", type: "selector", outbounds: [], url: null, interval_minutes: null, tolerance_ms: null,
});
const NEW_SUBSCRIPTION = (): ProxySubscription => ({
  name: "", url: "", format: "auto", interval_hours: 24, enabled: false, mode: "selector",
  url_test: null, test_interval_minutes: null, test_tolerance_ms: null, headers: [],
  filter_include: null, filter_exclude: null, active_member: null, excluded_members: [],
  inline: false, inline_content: null,
});

type EditorTarget = { kind: "outbound" | "group" | "subscription"; index: number };

/**
 * Draft-only editor for the `proxies` contract section (outbounds, subscriptions,
 * groups). Everything is on one surface: tables and in-row actions, one dialog per
 * item, and one page footer that saves the working copy as a draft. Nothing is
 * applied. Operators get no edit controls.
 */
export function ProxiesEditor() {
  const { configuration, user } = useConfiguration();
  const editor = useDraftEditor<ProxySettings>();
  const readonly = user?.role === "operator";
  const [importOpen, setImportOpen] = useState(false);
  const [importText, setImportText] = useState("");
  const [importError, setImportError] = useState<Error | null>(null);
  const [importCount, setImportCount] = useState(0);
  const [activeEditor, setActiveEditor] = useState<EditorTarget | null>(null);
  const [outboundDraft, setOutboundDraft] = useState<ProxyOutbound | null>(null);
  const [groupDraft, setGroupDraft] = useState<ProxyGroup | null>(null);
  const [subscriptionDraft, setSubscriptionDraft] = useState<ProxySubscription | null>(null);
  const [incomingSecrets, setIncomingSecrets] = useState<string[]>([]);
  const [editedHeaders, setEditedHeaders] = useState<number[]>([]);
  const [editedInline, setEditedInline] = useState<number[]>([]);
  const [editedUrls, setEditedUrls] = useState<number[]>([]);
  const [pendingDelete, setPendingDelete] = useState<{ tags: string[]; refs: string[]; kind: "outbound" | "group"; indices: number[] } | null>(null);
  const current: ProxySettings = editor.value ?? configuration.proxies;
  const patch = (value: Partial<ProxySettings>) =>
    editor.setValue({ ...current, ...value });

  const runtime = useQuery({
    queryKey: queryKeys.compositeRuntime(),
    queryFn: api.runtimeProxies,
    enabled: current.groups.some((group) => group.exits?.length),
    refetchInterval: 30_000,
    retry: false,
  });

  const closeEditor = () => setActiveEditor(null);
  const duplicateOutbound = () => {
    if (!outboundDraft || activeEditor?.kind !== "outbound") return;
    const occupied = new Set([
      RESERVED_TAG, ...current.outbounds.map((o) => o.tag), ...current.groups.map((g) => g.tag),
    ]);
    let n = 1;
    let suffix = "_copy";
    let tag = `${outboundDraft.tag.slice(0, 31 - suffix.length)}${suffix}`;
    while (occupied.has(tag)) {
      suffix = `_copy${++n}`;
      tag = `${outboundDraft.tag.slice(0, 31 - suffix.length)}${suffix}`;
    }
    setOutboundDraft({ ...outboundDraft, tag });
    setActiveEditor({ kind: "outbound", index: current.outbounds.length });
  };
  const openOutbound = (index: number) => {
    setOutboundDraft({ ...(current.outbounds[index] ?? NEW_OUTBOUND()) });
    setActiveEditor({ kind: "outbound", index });
  };
  const openGroup = (index: number) => {
    setGroupDraft({ ...(current.groups[index] ?? NEW_GROUP()) });
    setActiveEditor({ kind: "group", index });
  };
  const openSubscription = (index: number) => {
    setEditedUrls([]);
    setEditedHeaders([]);
    setEditedInline([]);
    setSubscriptionDraft({ ...(current.subscriptions[index] ?? NEW_SUBSCRIPTION()) });
    setActiveEditor({ kind: "subscription", index });
  };

  const commitOutbound = () => {
    if (!outboundDraft || activeEditor?.kind !== "outbound") return;
    const index = activeEditor.index;
    const exists = index < current.outbounds.length;
    patch({
      outbounds: exists
        ? current.outbounds.map((row, i) => i === index ? outboundDraft : row)
        : [...current.outbounds, outboundDraft],
    });
    if (outboundDraft.secret && "plaintext" in outboundDraft.secret) {
      setIncomingSecrets((tags) => tags.includes(outboundDraft.tag) ? tags : [...tags, outboundDraft.tag]);
    }
    closeEditor();
  };
  const commitGroup = () => {
    if (!groupDraft || activeEditor?.kind !== "group") return;
    const index = activeEditor.index;
    patch({
      groups: index < current.groups.length
        ? current.groups.map((row, i) => i === index ? groupDraft : row)
        : [...current.groups, groupDraft],
    });
    closeEditor();
  };
  const commitSubscription = () => {
    if (!subscriptionDraft || activeEditor?.kind !== "subscription") return;
    const index = activeEditor.index;
    const s = subscriptionDraft;
    const previous = current.subscriptions[index];
    const group = current.groups.find((g) => g.tag === s.name);
    const groups = current.groups.map((g) => {
      if (g.tag !== s.name) return g;
      const excluded = s.excluded_members ?? [];
      const selected = s.active_member;
      return {
        ...g,
        outbounds: [...new Set([...g.outbounds,
          ...(previous?.excluded_members ?? []).filter((tag) => current.outbounds.some((o) => o.tag === tag)),
        ])].filter((tag) => !excluded.includes(tag))
          .sort((a, b) => a === selected ? -1 : b === selected ? 1 : 0),
      };
    });
    patch({
      subscriptions: index < current.subscriptions.length
        ? current.subscriptions.map((row, i) => i === index ? s : row)
        : [...current.subscriptions, s],
      ...(group ? { groups } : {}),
    });
    closeEditor();
  };
  const importLinks = () => {
    const parsed = parseShareLinks(importText);
    const occupied = new Set([
      RESERVED_TAG,
      ...current.outbounds.map((o) => o.tag),
      ...current.groups.map((g) => g.tag),
    ]);
    const outbounds: ProxyOutbound[] = [];
    const errors: string[] = [];
    for (const item of parsed) {
      if (item.error || !item.outbound) {
        errors.push(item.error ?? "Некорректная ссылка");
        continue;
      }
      const outbound = item.outbound;
      // The parser already returns a contract-valid Name; only a collision with an
      // existing outbound/group tag needs a suffix here.
      const base = outbound.tag;
      let tag = base;
      for (let n = 1; occupied.has(tag);) {
        const suffix = `_${++n}`;
        tag = `${base.slice(0, 31 - suffix.length)}${suffix}`;
      }
      if (!nameValid(tag) || !outboundValid({ ...outbound, tag })) {
        errors.push("Некорректный тег или адрес выхода");
        continue;
      }
      occupied.add(tag);
      outbounds.push({ ...outbound, tag });
    }
    if (outbounds.length) {
      setIncomingSecrets((tags) => [...tags, ...outbounds.map((o) => o.tag)]);
      patch({ outbounds: [...current.outbounds, ...outbounds] });
      setImportText("");
    }
    setImportCount(outbounds.length);
    setImportError(errors.length ? new Error(`Не импортировано: ${errors.length}. ${errors[0]}`) : null);
  };

  const references = (tags: string[]) => [
    ...configuration.tproxy.rules.filter((r) => r.action === "route" && tags.includes(r.outbound ?? ""))
      .map((r) => `правило ${r.name}`),
    ...(configuration.tproxy.final === "route" && tags.includes(configuration.tproxy.final_outbound ?? "")
      ? ["конечное действие"] : []),
    ...current.groups.filter((g) => !tags.includes(g.tag) && (g.outbounds.some((t) => tags.includes(t)) ||
      g.exits?.some((exit) => exit.kind === "outbound" && tags.includes(exit.tag))))
      .map((g) => `группа ${g.tag}`),
  ];
  const requestDelete = (indices: number[], kind: "outbound" | "group") => {
    const tags = indices.map((i) => kind === "outbound" ? current.outbounds[i].tag : current.groups[i].tag);
    setPendingDelete({ tags, indices, kind, refs: references(tags) });
  };
  const deleteSubscription = (index: number) => {
    patch({ subscriptions: current.subscriptions.filter((_, i) => i !== index) });
  };

  const allTags = [
    ...current.outbounds.map((o) => o.tag),
    ...current.groups.map((g) => g.tag),
  ];
  const tagsUnique =
    new Set(allTags).size === allTags.length && !allTags.includes(RESERVED_TAG);
  const namesUnique =
    new Set(current.subscriptions.map((s) => s.name)).size ===
    current.subscriptions.length;
  const memberChoices: RoutingExit[] = [
    ...configuration.tunnels.filter((t) => t.role === "client").map((t): RoutingExit => ({ kind: "tunnel", name: t.name })),
    ...configuration.interfaces.filter((iface) => !configuration.tunnels.some((t) => t.interface === iface.name))
      .map((iface): RoutingExit => ({ kind: "interface", interface: iface.name })),
    ...current.outbounds.map((o): RoutingExit => ({ kind: "outbound", tag: o.tag })),
  ];
  const valid =
    tagsUnique &&
    namesUnique &&
    current.outbounds.every(outboundValid) &&
    current.subscriptions.every(subscriptionValid) &&
    current.groups.every((g) => groupValid(g, allTags, memberChoices));

  const save = async () => {
    if (readonly || !valid) return;
    await editor.save((value) => ({
      ...configuration,
      proxies: {
        ...value,
        subscriptions: value.subscriptions.map((s) => ({
          ...s,
          headers: filledLines(s.headers ?? []),
          excluded_members: filledLines(s.excluded_members ?? []),
        })),
      },
    }));
  };

  const runtimeBlock = current.groups.some((g) => g.exits?.length) && <>
    <ErrorNotice error={runtime.error} />
    {current.groups.filter((g) => g.exits?.length).map((g) => {
      const active = runtime.isSuccess ? runtime.data?.proxies?.[g.tag] : undefined;
      return <PageSection key={g.tag} title={`Группа ${g.tag}`} subtitle="Работающий движок">
        <InlineStatus tone={active?.now ? "blue" : "unknown"}
          text={active?.now ? `Сейчас выбран выход: ${active.now}` : "Активный выход неизвестен"} />
        {(active?.all ?? []).map((tag) => {
          const sample = runtime.data?.proxies?.[tag]?.history?.at(-1);
          const sampledAt = sample?.time ? Date.parse(sample.time) : NaN;
          const fresh = Number.isFinite(sampledAt) && sampledAt <= Date.now() &&
            Date.now() - sampledAt <= (g.interval_minutes ?? 10) * 120_000 + 60_000;
          const measured = fresh && typeof sample?.delay === "number" && Number.isFinite(sample.delay) && sample.delay >= 0;
          const healthy = measured && (sample?.delay ?? 0) > 0;
          return <InlineStatus key={tag} tone={!measured ? "unknown" : healthy ? "green" : "red"}
            text={`${tag}: ${!measured ? "нет свежей проверки" : healthy ? `URL доступен (${sample.delay} мс)` : "URL недоступен"}`} />;
        })}
      </PageSection>;
    })}
  </>;

  return (
    <>
      <ErrorNotice error={editor.error} />
      <ConfirmDialog open={!!pendingDelete}
        title={pendingDelete?.kind === "group"
          ? `Удалить группу ${pendingDelete.tags.join(", ")}?`
          : pendingDelete && pendingDelete.tags.length > 1 ? "Удалить выбранные выходы?" : `Удалить выход ${pendingDelete?.tags.join(", ") ?? ""}?`}
        body={`Ссылки на ${pendingDelete?.tags.join(", ")}: ${pendingDelete?.refs.join(", ") || "нет"}. Зависимые правила после удаления потребуют исправления.`}
        confirmLabel="Удалить" cancelLabel="Отмена" danger
        onCancel={() => setPendingDelete(null)} onConfirm={() => {
          if (pendingDelete?.kind === "outbound") {
            patch({ outbounds: current.outbounds.filter((_, i) => !pendingDelete.indices.includes(i)) });
          } else if (pendingDelete) {
            patch({ groups: current.groups.filter((_, i) => !pendingDelete.indices.includes(i)) });
          }
          closeEditor();
          setPendingDelete(null);
        }} />

      <Card title="Выходы">
        <div className="proxy-table"><DataTable heads={["Тег", "Тип", "Сервер", ""]}
          rows={current.outbounds.map((o, index) => [
            o.tag, <Badge>{OUTBOUND_TYPE_LABELS[o.type]}</Badge>, outboundDescription(o),
            <div className="proxy-actions">
              <Button aria-label={`Изменить выход ${o.tag || index + 1}`} disabled={readonly}
                onClick={() => openOutbound(index)}>Изменить</Button>
              {!readonly && <DeleteButton label={`Удалить выход ${o.tag || index + 1}`}
                onClick={() => requestDelete([index], "outbound")} />}
            </div>,
          ])}
          empty={<EmptyState title="Нет прокси-выходов">Добавьте выход или импортируйте ссылки.</EmptyState>} /></div>
        {!readonly && <FormActions>
          <Button onClick={() => { setImportError(null); setImportCount(0); setImportOpen(true); }}>Импортировать ссылки</Button>
          <Button onClick={() => openOutbound(current.outbounds.length)}>Добавить выход</Button>
        </FormActions>}
      </Card>

      <Card title="Группы">
        <div className="proxy-table"><DataTable heads={["Тег", "Тип", "Состав", ""]}
          rows={current.groups.map((g, index) => [
            g.tag, <Badge>{GROUP_TYPE_LABELS[g.type]}</Badge>,
            <>{groupDescription(g, configuration) || "Нет выходов"}
              {g.type === "urltest" && <Typography component="span" variant="caption" color="text.secondary"> · проверка {g.interval_minutes ?? 10} мин</Typography>}</>,
            <div className="proxy-actions">
              <Button aria-label={`Изменить группу ${g.tag || index + 1}`} disabled={readonly}
                onClick={() => openGroup(index)}>Изменить</Button>
              {!readonly && <DeleteButton label={`Удалить группу ${g.tag || index + 1}`}
                onClick={() => requestDelete([index], "group")} />}
            </div>,
          ])}
          empty={<EmptyState title="Нет групп">Селектор выбирает выход вручную, URL-test — по скорости.</EmptyState>} /></div>
        {runtimeBlock}
        {!readonly && <FormActions>
          <Button onClick={() => openGroup(current.groups.length)}>Добавить группу</Button>
        </FormActions>}
      </Card>

      <Card title="Подписки">
        <div className="proxy-table"><DataTable heads={["Имя", "Адрес", "Состояние", ""]}
          rows={current.subscriptions.map((s, index) => [
            s.name || "Новая подписка",
            s.inline ? "Список вручную" : "https://•••",
            <InlineStatus tone={s.enabled ? "green" : "neutral"} text={s.enabled ? "Включена" : "Выключена"} />,
            <div className="proxy-actions">
              <Button aria-label={`Изменить подписку ${s.name || index + 1}`} disabled={readonly}
                onClick={() => openSubscription(index)}>Изменить</Button>
              {!readonly && <DeleteButton label={`Удалить подписку ${s.name || index + 1}`}
                onClick={() => { deleteSubscription(index); if (activeEditor?.kind === "subscription" && activeEditor.index === index) closeEditor(); }} />}
            </div>,
          ])}
          empty={<EmptyState title="Нет подписок">Добавьте подписку по URL или список вручную.</EmptyState>} /></div>
        {!readonly && <FormActions>
          <Button onClick={() => openSubscription(current.subscriptions.length)}>Добавить подписку</Button>
        </FormActions>}
      </Card>

      {activeEditor?.kind === "outbound" && outboundDraft && (() => {
        const index = activeEditor.index;
        const o = outboundDraft;
        const otherTags = [
          ...current.outbounds.filter((_, i) => i !== index).map((row) => row.tag),
          ...current.groups.map((g) => g.tag),
        ];
        const draftValid = outboundValid(o) && nameValid(o.tag) && !otherTags.includes(o.tag);
        const update = (v: Partial<ProxyOutbound>) => setOutboundDraft((d) => d ? { ...d, ...v } : d);
        return (
          <Dialog open onClose={closeEditor} fullWidth maxWidth="md" id={`outbound-editor-${index}`} aria-labelledby="outbound-editor-title">
            <DialogTitle id="outbound-editor-title" sx={{ display: "flex", justifyContent: "space-between", alignItems: "center", gap: 1 }}>
              <span>Прокси-выход: {o.tag || "Новый выход"}</span>
              {index < current.outbounds.length && <Button onClick={duplicateOutbound}>Дублировать</Button>}
            </DialogTitle>
            <DialogContent>
              <FormGrid>
                <Field label="Тег выхода" value={o.tag} valid={nameValid(o.tag) && o.tag !== RESERVED_TAG}
                  hint={o.tag === RESERVED_TAG ? "Тег «direct» занят генератором" : undefined}
                  onChange={(tag) => update({ tag })} />
                <SelectField label="Тип" value={o.type} options={OUTBOUND_TYPES} optionLabels={OUTBOUND_TYPE_LABELS}
                  onChange={(type) => update(localCleared(type))} />
                {!LOCAL_TYPES.includes(o.type) && <>
                  <Field label="Сервер" value={o.server ?? ""} valid={!!o.server?.trim() && hostValid(o.server)}
                    placeholder="example.com" onChange={(server) => update({ server })} />
                  <Field label="Порт" type="number" value={o.port ?? ""} valid={portValid(o.port ?? 0)}
                    onChange={(v) => update({ port: v === "" ? null : Number(v) })} />
                  <OutboundProtocolFields outbound={o} update={update} redactIncoming={incomingSecrets.includes(o.tag)} />
                </>}
              </FormGrid>
              {!LOCAL_TYPES.includes(o.type) && <ExpertDisclosure title="Дополнительно">
                <FormGrid>
                  <OutboundExtraFields outbound={o} update={update} />
                </FormGrid>
              </ExpertDisclosure>}
              <EditorFooter saving={editor.saving} valid={draftValid} cancel={closeEditor} save={commitOutbound} saveLabel="Готово" />
            </DialogContent>
          </Dialog>
        );
      })()}

      {activeEditor?.kind === "group" && groupDraft && (() => {
        const index = activeEditor.index;
        const g = groupDraft;
        const otherTags = [
          ...current.outbounds.map((o) => o.tag),
          ...current.groups.filter((_, i) => i !== index).map((row) => row.tag),
        ];
        const draftValid = nameValid(g.tag) && g.tag !== RESERVED_TAG && !otherTags.includes(g.tag) &&
          groupValid(g, [...otherTags, g.tag], memberChoices);
        const update = (v: Partial<ProxyGroup>) => setGroupDraft((d) => d ? { ...d, ...v } : d);
        const composite = compositeMode(g);
        const exits = g.exits ?? [];
        const refs = otherTags;
        const hasWan = exits.flatMap((exit) => exit.kind === "interface" &&
          configuration.interfaces.some((iface) => iface.name === exit.interface && iface.zone === "wan")
          ? [exit.interface ?? ""] : []);
        const hasDirect = exits.some((exit) => exit.kind === "outbound" &&
          current.outbounds.some((o) => o.tag === exit.tag && o.type === "direct"));
        return (
          <Dialog open onClose={closeEditor} fullWidth maxWidth="md" aria-labelledby="group-editor-title">
            <DialogTitle id="group-editor-title">Группа выходов: {g.tag || "Новая группа"}</DialogTitle>
            <DialogContent>
              <FormGrid>
                <Field label="Тег группы" value={g.tag} valid={nameValid(g.tag) && g.tag !== RESERVED_TAG}
                  onChange={(tag) => update({ tag })} />
                <Select label="Тип группы" value={g.type} options={[
                  { value: "selector", label: "Селектор — ручной выбор", disabled: composite },
                  { value: "urltest", label: "URL-test — по скорости" },
                ]} onChange={(type) => update({ type: type as ProxyGroup["type"] })} />
                {g.type === "urltest" && <Select label="Состав группы" value={composite ? "exits" : "outbounds"}
                  options={[
                    { value: "outbounds", label: "Прокси-выходы по тегам", disabled: exits.some((exit) => exit.kind !== "outbound") },
                    { value: "exits", label: "Туннели, интерфейсы и прокси", disabled: g.outbounds.some((tag) => !current.outbounds.some((o) => o.tag === tag)) },
                  ]}
                  onChange={(mode) => update(mode === "exits"
                    ? { exits: g.outbounds.map((tag) => ({ kind: "outbound", tag })), outbounds: [] }
                    : { exits: undefined, outbounds: exits.flatMap((exit) => exit.kind === "outbound" ? [exit.tag] : []) })} />}
              </FormGrid>
              <Typography variant="h2">Участники</Typography>
              {composite ? <FormWide>
                <CompositeMembers exits={exits} choices={memberChoices} update={(members) => update({ exits: members, outbounds: [] })} />
              </FormWide> : <FormWide>
                {refs.length ? (
                  refs.map((t) => (
                    <FormControlLabel key={t} label={t} control={
                      <Checkbox checked={g.outbounds.includes(t)}
                        onChange={(_, checked) => update({
                          outbounds: checked ? [...g.outbounds, t] : g.outbounds.filter((x) => x !== t),
                        })} />
                    } />
                  ))
                ) : (
                  <EmptyState title="Нет выходов для выбора">Сначала добавьте прокси-выход.</EmptyState>
                )}
                {g.outbounds.filter((tag) => !allTags.includes(tag)).map((tag) => (
                  <Typography key={tag} variant="body2" color="error.main">Ссылка сломана: {tag}</Typography>
                ))}
              </FormWide>}
              {hasWan.length > 0 && <InfoNote severity="warning">{`Есть выход через WAN (${hasWan.join(", ")}): часть трафика может идти напрямую, мимо VPN.`}</InfoNote>}
              {hasDirect && <InfoNote severity="warning">Есть прямой прокси-выход: часть трафика может идти напрямую, мимо VPN.</InfoNote>}
              {g.type === "urltest" && <ExpertDisclosure title="Проверка URL-test">
                <FormGrid>
                  <Field label="URL проверки" value={g.url ?? ""} valid={!g.url || httpsValid(g.url)}
                    placeholder="https://www.gstatic.com/generate_204" onChange={(v) => update({ url: v || null })} />
                  <Field label="Интервал проверки, минут" type="number" value={g.interval_minutes ?? ""}
                    valid={optionalRange(g.interval_minutes, 1, 1440)}
                    onChange={(v) => update({ interval_minutes: v === "" ? null : Number(v) })} />
                  <Field label="Допуск, мс" type="number" value={g.tolerance_ms ?? ""}
                    valid={optionalRange(g.tolerance_ms, 0, 5000)} hint="Пусто — по умолчанию"
                    onChange={(v) => update({ tolerance_ms: v === "" ? null : Number(v) })} />
                </FormGrid>
              </ExpertDisclosure>}
              <EditorFooter saving={editor.saving} valid={draftValid} cancel={closeEditor} save={commitGroup} saveLabel="Готово" />
            </DialogContent>
          </Dialog>
        );
      })()}

      {activeEditor?.kind === "subscription" && subscriptionDraft && (() => {
        const index = activeEditor.index;
        const s = subscriptionDraft;
        const otherNames = current.subscriptions.filter((_, i) => i !== index).map((row) => row.name);
        const draftValid = subscriptionValid(s) && !otherNames.includes(s.name);
        const update = (v: Partial<ProxySubscription>) => setSubscriptionDraft((d) => d ? { ...d, ...v } : d);
        return (
          <Dialog open onClose={closeEditor} fullWidth maxWidth="md" aria-labelledby="subscription-editor-title">
            <DialogTitle id="subscription-editor-title">Подписка: {s.name || "Новая подписка"}</DialogTitle>
            <DialogContent>
              <FormGrid>
                <Field label="Имя подписки" value={s.name} valid={nameValid(s.name)} onChange={(name) => update({ name })} />
                <SelectField label="Формат" value={s.format} options={SUBSCRIPTION_FORMATS} optionLabels={SUBSCRIPTION_FORMAT_LABELS}
                  onChange={(format) => update({ format })} />
                <Field label="Интервал обновления, часов" type="number" value={s.interval_hours}
                  valid={Number.isInteger(s.interval_hours) && s.interval_hours >= 1 && s.interval_hours <= 168}
                  onChange={(v) => update({ interval_hours: Number(v) })} />
                <Toggle label="Включена" value={s.enabled} onChange={(enabled) => update({ enabled })} />
                <Toggle label="Ввести список вручную" value={s.inline ?? false}
                  onChange={(inline) => update({ inline, inline_content: inline ? (s.inline_content ?? "") : null })} />
                {s.inline ? (
                  <FormWide>
                    <Field label="Содержимое списка" multiline
                      value={editedInline.includes(index) ? (s.inline_content ?? "") : ""}
                      hint={!editedInline.includes(index) && s.inline_content ? "Сохранённый список скрыт; ввод заменит его" : undefined}
                      valid={!!s.inline_content?.trim()}
                      onChange={(inline_content) => {
                        setEditedInline((indices) => indices.includes(index) ? indices : [...indices, index]);
                        update({ inline_content });
                      }} />
                  </FormWide>
                ) : s.url && !editedUrls.includes(index) ? (
                  <FormWide>
                    <Typography variant="body2" color="text.secondary">
                      URL подписки: https://••• — сохранён и скрыт. Новый URL заменит его.
                    </Typography>
                    <Button onClick={() => { setEditedUrls((indices) => [...indices, index]); update({ url: "" }); }}>Заменить URL</Button>
                  </FormWide>
                ) : (
                  <FormWide>
                    <Field label="URL подписки" value={s.url && editedUrls.includes(index) ? s.url : ""}
                      valid={httpsValid(s.url)} hint="Только https://"
                      onChange={(url) => { setEditedUrls((indices) => indices.includes(index) ? indices : [...indices, index]); update({ url }); }} />
                  </FormWide>
                )}
              </FormGrid>
              <ExpertDisclosure title="Проверка и фильтры">
                <FormGrid>
                  <Select label="Режим выбора" value={s.mode ?? "selector"}
                    options={[
                      { value: "selector", label: "Ручной выбор" },
                      { value: "urltest", label: "Автовыбор по скорости" },
                    ]}
                    onChange={(mode) => update({ mode: mode as ProxySubscription["mode"] })} />
                  {s.mode === "urltest" && <>
                    <Field label="URL проверки скорости" value={s.url_test ?? ""}
                      placeholder="https://www.gstatic.com/generate_204" valid={!s.url_test || httpsValid(s.url_test)}
                      onChange={(v) => update({ url_test: v || null })} />
                    <Field label="Интервал проверки, минут" type="number" value={s.test_interval_minutes ?? ""}
                      valid={optionalRange(s.test_interval_minutes, 1, 1440)}
                      onChange={(v) => update({ test_interval_minutes: v === "" ? null : Number(v) })} />
                    <Field label="Допуск проверки, мс" type="number" value={s.test_tolerance_ms ?? ""}
                      valid={optionalRange(s.test_tolerance_ms, 0, 5000)}
                      onChange={(v) => update({ test_tolerance_ms: v === "" ? null : Number(v) })} />
                  </>}
                  <FormWide>
                    <Field label="Заголовки (Name: value, по одному на строку)" multiline
                      value={editedHeaders.includes(index) ? (s.headers ?? []).join("\n") : ""}
                      hint={!editedHeaders.includes(index) && s.headers?.length ? "Сохранённые заголовки скрыты; ввод заменит их" : "Name: value, по одному на строку"}
                      valid={(s.headers ?? []).every((header) => !header.trim() || headerValid(header.trim()))}
                      onChange={(v) => {
                        setEditedHeaders((indices) => indices.includes(index) ? indices : [...indices, index]);
                        update({ headers: lines(v) });
                      }} />
                  </FormWide>
                  <Field label="Включить по regex" value={s.filter_include ?? ""} valid={regexValid(s.filter_include)}
                    onChange={(v) => update({ filter_include: v || null })} />
                  <Field label="Исключить по regex" value={s.filter_exclude ?? ""} valid={regexValid(s.filter_exclude)}
                    onChange={(v) => update({ filter_exclude: v || null })} />
                  <Field label="Активный участник" value={s.active_member ?? ""}
                    onChange={(v) => update({ active_member: v || null })} />
                  <FormWide>
                    <Field label="Исключённые участники (по одному на строку)" multiline
                      value={(s.excluded_members ?? []).join("\n")}
                      onChange={(v) => update({ excluded_members: lines(v) })} />
                  </FormWide>
                </FormGrid>
              </ExpertDisclosure>
              <ExpertDisclosure title="Серверы из подписки">
                <SubscriptionCard subscription={s} editable onChange={update}
                  onProposal={(outbounds, groups) => {
                    if (!outbounds.length || !groups.some((g) => g.tag === s.name && g.outbounds.length)) {
                      editor.setError(new Error("Нет доступных серверов: предложение не содержит группу выхода."));
                      return;
                    }
                    const replacing = new Set(outbounds.map((o) => o.tag));
                    setIncomingSecrets((tags) => [...tags, ...replacing]);
                    setSubscriptionDraft((d) => d ? { ...d, enabled: true } : d);
                    patch({
                      enabled: true,
                      subscriptions: current.subscriptions.map((row, i) => i === index ? { ...row, enabled: true } : row),
                      outbounds: [...current.outbounds.filter((o) => !replacing.has(o.tag)), ...outbounds],
                      groups: [...current.groups.filter((g) => !groups.some((incoming) => incoming.tag === g.tag)), ...groups],
                    });
                  }} />
              </ExpertDisclosure>
              <EditorFooter saving={editor.saving} valid={draftValid} cancel={closeEditor} save={commitSubscription} saveLabel="Готово" />
            </DialogContent>
          </Dialog>
        );
      })()}

      <Dialog open={importOpen} onClose={() => setImportOpen(false)} fullWidth maxWidth="sm" aria-labelledby="proxy-import-title">
        <DialogTitle id="proxy-import-title">Импорт ссылок</DialogTitle>
        <DialogContent>
          <FormGrid>
            <FormWide>
              <Field label="Ссылки для импорта (по одной в строке)" multiline value={importText} onChange={setImportText} />
            </FormWide>
            <FormWide>
              <ErrorNotice error={importError} />
              {importCount > 0 && <InlineStatus tone="green" text={`Импортировано выходов: ${importCount}`} />}
            </FormWide>
          </FormGrid>
          <EditorFooter saving={false} valid={!!importText.trim()} cancel={() => setImportOpen(false)}
            save={importLinks} saveLabel="Импортировать" />
        </DialogContent>
      </Dialog>

      {editor.isEdit && !readonly && (
        <EditorFooter saving={editor.saving} valid={valid} cancel={editor.cancel} save={() => void save()} />
      )}
    </>
  );
}

const RULESET_STATUS: Record<
  RuleSetStatus["status"],
  { label: string; tone: "blue" | "green" | "amber" | "red" }
> = {
  never: { label: "не обновлялся", tone: "amber" },
  ok: { label: "ок", tone: "green" },
  failed: { label: "ошибка", tone: "red" },
  not_modified: { label: "не изменён", tone: "blue" },
  local: { label: "локальный", tone: "blue" },
};

const NETWORK_FORMATS: readonly RuleSetSource["format"][] = [
  "srs", "json", "text-domain", "text-cidr", "geosite", "geoip",
];
/** Shown under a `regex` row: a working example and the engine's limits. */
const REGEX_HINT = "Шаблон по имени домена в синтаксисе RE2, например ^ads?\\..*\\.example$";

const RULESET_FORMATS: readonly RuleSetSource["format"][] = [...NETWORK_FORMATS, "local"];

// Blank entry type means "follow the suggestion"; it is resolved before saving.
type DraftRuleSetSource = Omit<RuleSetSource, "entries"> & { entries?: DraftEntry[] };
type RuleSetRow = Omit<RuleSetStatus, "entries"> & { entries?: DraftEntry[] };

const sourceFormats = [
  { value: "", label: "Все форматы" },
  ...RULESET_FORMATS.map(value => ({ value, label: value === "local" ? "Локальный" : value.toUpperCase() })),
];
const sourceStatuses = [
  { value: "", label: "Все статусы" },
  ...Object.entries(RULESET_STATUS).map(([value, { label }]) => ({
    value, label: label[0].toUpperCase() + label.slice(1),
  })),
  { value: "stale", label: "Устарел" },
];
const sourcePageSizes = ["10", "25", "50"].map(value => ({ value, label: value }));
const isLocalSource = (row: RuleSetRow) => row.format === "local" || row.status === "local";

const rulesetTime = (ts: number | null | undefined) =>
  ts == null ? "—" : new Date(ts * 1000).toLocaleString("ru-RU");

/**
 * One row per source. The declaration from the draft and the agent's own
 * history are joined by name, so a declared source with no run still shows an
 * honest "never" state. Local sources keep their entries in the snapshot and
 * never offer a network refresh.
 */
export function RuleSets() {
  const { user, configuration } = useConfiguration();
  const canEdit = user?.role === "admin";
  const queryClient = useQueryClient();
  const [busy, setBusy] = useState<string | null>(null);
  const [refreshError, setRefreshError] = useState<unknown>(null);
  const [selected, setSelected] = useState<number | null>(null);
  const sources = useQuery({ queryKey: queryKeys.rulesets(), queryFn: api.rulesets });
  const [filters, setFilters] = useState({ query: "", format: "", status: "" });
  const [pageSize, setPageSize] = useState(10);
  const [page, setPage] = useState(0);
  const filterBy = (patch: Partial<typeof filters>) => {
    setFilters(previous => ({ ...previous, ...patch }));
    setPage(0);
  };
  const presets = useQuery({ queryKey: queryKeys.presetSources(), queryFn: api.presetSources });
  const catalog = useQuery({ queryKey: queryKeys.presetCatalog(), queryFn: api.presetCatalog });
  const editor = useDraftEditor<DraftRuleSetSource[]>();

  const catalogServices = catalog.data?.services ?? [];
  const declared: DraftRuleSetSource[] =
    editor.value ?? (configuration.rule_sets ?? []) as DraftRuleSetSource[];
  const current = selected === null ? null : declared[selected] ?? null;
  const entries = current?.entries ?? [];
  const statusByName = new Map((sources.data ?? []).map((row) => [row.name, row]));

  const rows: RuleSetRow[] = [
    ...declared.map((source): RuleSetRow => {
      const status = statusByName.get(source.name);
      const local = source.format === "local";
      return {
        name: source.name,
        label: source.label ?? status?.label ?? null,
        entries: source.entries,
        format: source.format,
        url: source.url,
        kind: status?.kind ?? "rule_set",
        status: local ? "local" : status?.status ?? "never",
        updatable: local ? false : status?.updatable,
        stale: local ? false : status?.stale ?? true,
        last_attempt: status?.last_attempt ?? null,
        last_success: status?.last_success ?? null,
        sha256: status?.sha256 ?? null,
        max_bytes: source.max_bytes ?? status?.max_bytes,
        max_records: source.max_records ?? status?.max_records,
        tunnel_fallback: source.tunnel_fallback ?? status?.tunnel_fallback ?? false,
        declared: true,
      };
    }),
    ...(sources.data ?? []).filter((row) => !declared.some((source) => source.name === row.name)),
  ];

  const query = filters.query.trim().toLowerCase();
  const matches = rows.filter(row => {
    const local = isLocalSource(row);
    if (filters.format && filters.format !== (local ? "local" : row.format)) return false;
    if (filters.status === "stale") {
      if (local || !row.stale) return false;
    } else if (filters.status && filters.status !== row.status) return false;
    return !query || row.name.toLowerCase().includes(query) ||
      sourceDisplayPair(row, catalogServices).toLowerCase().includes(query);
  });
  const pageCount = Math.ceil(matches.length / pageSize);
  const currentPage = Math.max(0, Math.min(page, pageCount - 1));
  const start = currentPage * pageSize;
  const visible = matches.slice(start, start + pageSize);

  const commitSources = (list: DraftRuleSetSource[]): RuleSetSource[] =>
    list.map((source) => source.format === "local"
      ? {
          name: source.name, label: source.label, format: source.format,
          url: "", entries: normalizeEntries(source.entries ?? []),
          max_records: source.max_records, max_bytes: source.max_bytes,
          tunnel_fallback: false,
        }
      : {
          name: source.name, label: source.label, format: source.format,
          url: source.url, max_records: source.max_records,
          max_bytes: source.max_bytes, tunnel_fallback: source.tunnel_fallback,
        });

  const nameTaken = (name: string, index: number) =>
    declared.some((row, i) => i !== index && row.name === name);
  const rowValid = (row: DraftRuleSetSource, index: number) =>
    engineTagValid(row.name) && !nameTaken(row.name, index) &&
    (row.format === "local"
      ? entriesValid(row.entries ?? [])
      : NETWORK_FORMATS.includes(row.format) &&
        row.url.toLowerCase().startsWith("https://") && row.url.length > 8);
  const formValid = declared.every(rowValid);

  const update = (patch: Partial<DraftRuleSetSource>) =>
    editor.setValue(declared.map((row, index) => index === selected ? { ...row, ...patch } : row));

  const changeFormat = (format: RuleSetSource["format"]) =>
    update(format === "local"
      ? { format, url: "", entries: current?.entries ?? [] }
      : { format, entries: undefined });

  const setEntries = (next: DraftEntry[]) => update({ entries: next });
  const applySuggestion = (index: number, type: EntryType) =>
    setEntries(entries.map((entry, i) => i === index ? { ...entry, type } : entry));
  // Suggestions follow typing only while the type is blank (a new row). Once
  // the operator picks a type, typing never overwrites that explicit choice;
  // the hint button is the only explicit way to accept a different one.
  const changeValue = (index: number, value: string) =>
    setEntries(entries.map((entry, i) => i === index
      ? { ...entry, value, type: entry.type === "" ? suggestEntryType(value) ?? "" : entry.type }
      : entry));

  const openEditor = (row: RuleSetRow) => {
    if (!canEdit) return;
    let list = declared;
    let index = list.findIndex((source) => source.name === row.name);
    if (index === -1) {
      index = list.length;
      const format: RuleSetSource["format"] = row.format === "local" ? "local" : "srs";
      list = [...list, {
        name: row.name, label: row.label ?? null, format,
        url: row.format === "local" ? "" : row.url ?? "",
        entries: row.entries ?? [],
        max_records: row.max_records ?? 200_000,
        max_bytes: row.max_bytes ?? 5_000_000,
        tunnel_fallback: row.tunnel_fallback ?? false,
      }];
    }
    editor.begin(list);
    setSelected(index);
  };

  const addSource = () => {
    editor.begin([...declared, {
      name: "", label: null, format: "srs", url: "",
      max_records: 200_000, max_bytes: 5_000_000,
    }]);
    setSelected(declared.length);
  };

  const save = () => void editor.save(
    (list) => ({ ...configuration, rule_sets: commitSources(list) }),
  );

  const remove = (row: RuleSetRow) => {
    const index = declared.findIndex((source) => source.name === row.name);
    if (index < 0) return;
    void editor.save(
      (list) => ({ ...configuration, rule_sets: commitSources(list) }),
      declared.filter((_, i) => i !== index),
    );
  };

  const refresh = async (row: RuleSetRow) => {
    if (!canEdit || row.updatable === false || row.format === "local" || !row.url) return;
    setRefreshError(null);
    setBusy(row.name);
    try {
      await api.updateRuleset({
        name: row.name, url: row.url,
        format: (row.format ?? "auto") as RuleSetUpdate["format"],
        authorized: true,
        max_bytes: row.max_bytes, max_records: row.max_records,
        via_tunnels: row.tunnel_fallback ?? false,
      });
      await queryClient.invalidateQueries({ queryKey: queryKeys.rulesets() });
    } catch (err) {
      setRefreshError(err);
    } finally {
      setBusy(null);
    }
  };

  return (
    <>
      <Card title="Источники списков">
        <ErrorNotice error={refreshError ?? sources.error ?? editor.error} />
        <InfoNote>
          Статус и время обновления сообщает агент; «—» означает, что сведений нет.
          Обновление доступно только для сетевых источников и не меняет настройки.
          Локальные списки хранятся в конфигурации и собираются агентом без сети.
        </InfoNote>
        {rows.length > 0 && <Box sx={{ display: "flex", flexWrap: "wrap", gap: 1.5, mt: 2 }}>
          <Field label="Поиск источников" type="search" placeholder="Название или тег"
            value={filters.query} onChange={query => filterBy({ query })} sx={{ flex: "2 1 220px" }} />
          <Select label="Формат списка" options={sourceFormats} value={filters.format}
            onChange={format => filterBy({ format })} sx={{ flex: "1 1 150px" }} />
          <Select label="Статус" options={sourceStatuses} value={filters.status}
            onChange={status => filterBy({ status })} sx={{ flex: "1 1 162px" }} />
          <Button sx={{ alignSelf: "flex-start" }} disabled={!filters.query && !filters.format && !filters.status}
            onClick={() => filterBy({ query: "", format: "", status: "" })}>Сбросить</Button>
        </Box>}
        <div className="table-wide">
          <DataTable
            heads={["Название", "Формат/тип", "Статус", "Последняя попытка", "Последний успех", "Действия"]}
            rows={visible.map((row) => {
              const local = isLocalSource(row);
              const status = RULESET_STATUS[row.status] ?? { label: "нет данных", tone: "blue" as const };
              return [
                sourceDisplayPair(row, catalogServices) || row.name,
                local ? "локальный" : row.format ?? "—",
                <div key={`status-${row.name}`}>
                  <Badge tone={status.tone}>{status.label}</Badge>
                  {row.stale && !local && <Badge tone="amber">устарел</Badge>}
                </div>,
                rulesetTime(row.last_attempt),
                rulesetTime(row.last_success),
                <div className="row-actions" key={`actions-${row.name}`}>
                  {!local && row.updatable !== false && canEdit && row.url && (
                    <Button size="small" disabled={busy === row.name}
                      aria-label={`Обновить ${row.name}`}
                      onClick={() => void refresh(row)}>
                      {busy === row.name ? "Обновление…" : "Обновить"}
                    </Button>
                  )}
                  <Button disabled={!canEdit} onClick={() => openEditor(row)}>Изменить</Button>
                  <DeleteButton label={`Удалить источник ${row.name}`}
                    disabled={!canEdit || !declared.some((source) => source.name === row.name)}
                    onClick={() => remove(row)} />
                </div>,
              ];
            })}
            empty={rows.length ? <EmptyState title="Источники не найдены">
              Измените запрос или сбросьте фильтры.
            </EmptyState> : <EmptyState title="Источники списков не настроены">
              Добавьте сетевой или локальный источник, чтобы правила могли ссылаться на списки.
            </EmptyState>}
          />
        </div>
        {matches.length > 0 && <Box sx={{ display: "flex", flexWrap: "wrap", alignItems: "center", gap: 2, mt: 2 }}>
          <Typography role="status" variant="body2" sx={{ mr: "auto" }}>
            {start + 1}–{start + visible.length} из {matches.length}
          </Typography>
          <Select label="Строк на странице" options={sourcePageSizes} value={String(pageSize)}
            sx={{ width: 166 }} helperText="" onChange={value => { setPageSize(Number(value)); setPage(0); }} />
          <Box component="nav" aria-label="Страницы источников" sx={{ display: "flex", alignItems: "center", gap: 1 }}>
            <Button disabled={currentPage === 0} onClick={() => setPage(currentPage - 1)}>Назад</Button>
            <Typography variant="body2">{currentPage + 1} / {pageCount}</Typography>
            <Button disabled={currentPage + 1 >= pageCount} onClick={() => setPage(currentPage + 1)}>Далее</Button>
          </Box>
        </Box>}
        <FormActions>
          <Button disabled={!canEdit} onClick={addSource}>Добавить источник</Button>
        </FormActions>
      </Card>

      <Dialog open={current !== null}
        onClose={editor.saving ? undefined : () => { editor.cancel(); setSelected(null); }}
        fullWidth maxWidth="md">
        <DialogTitle>Источник списка: {current?.name || "новый"}</DialogTitle>
        <DialogContent>
          <ErrorNotice error={editor.error} />
          {current && selected !== null && (
            <>
              <PageSection title="Описание">
                <FormGrid>
                  <Field label="Понятное название" value={current.label ?? ""}
                    hint="Необязательно: так список подписан в мастере, чипах и карточках групп"
                    onChange={(label) => update({ label: label || null })} />
                  <Field label="Имя источника" value={current.name}
                    valid={engineTagValid(current.name) && !nameTaken(current.name, selected)}
                    hint="Латиница, цифры, подчёркивание и дефис: так на него ссылаются правила"
                    onChange={(name) => update({ name })} />
                  <SelectField label="Формат" value={current.format}
                    options={RULESET_FORMATS} onChange={changeFormat} />
                  {current.format === "local" ? (
                    <FormWide>
                      <InfoNote>
                        Локальный список не скачивается: агент собирает rule-set из записей при
                        применении. Тип подставляется только для новой записи; ваш явный выбор
                        при дальнейшем вводе не меняется.
                      </InfoNote>
                    </FormWide>
                  ) : (
                    <>
                      <FormWide>
                        <Field label="Адрес (https)" value={current.url}
                          valid={current.url.toLowerCase().startsWith("https://") && current.url.length > 8}
                          hint="Прямая ссылка на список: .srs, .json или текстовый формат"
                          onChange={(url) => update({ url })} />
                      </FormWide>
                      <FormWide>
                        <Toggle label="Через туннель при сбое прямого доступа"
                          value={current.tunnel_fallback ?? false}
                          onChange={(tunnel_fallback) => update({ tunnel_fallback })} />
                      </FormWide>
                    </>
                  )}
                </FormGrid>
              </PageSection>

              {current.format === "local" ? (
                <PageSection title="Записи списка">
                  <FormWide>
                    <ExpertDisclosure title="Как писать регулярные выражения"
                      ariaLabel="Справка по регулярным выражениям">
                      <Typography variant="body2" component="div">
                        Шаблон проверяется по имени домена — без схемы, порта и пути.
                        Синтаксис RE2: работают якоря <code>^</code> и <code>$</code>,{" "}
                        классы <code>[a-z0-9]</code>, группы и повторы <code>.*</code>,{" "}
                        <code>+</code>, <code>?</code>.{" "}
                        Не поддерживаются lookahead и lookbehind <code>(?=</code>,{" "}
                        <code>(?!</code>, <code>(?&lt;=</code>, обратные ссылки <code>\1</code>{" "}
                        и атомарные группы <code>(?&gt;</code>.
                      </Typography>
                      <Typography variant="body2" component="ul">
                        <li><code>^ads?\..*\.example$</code> — ad.example и ads.что-угодно.example</li>
                        <li><code>(^|\.)tracker[0-9]*\.</code> — tracker, tracker7, tracker12</li>
                        <li><code>^cdn-[a-z0-9]+\.example\.net$</code> — поддомены cdn-*</li>
                      </Typography>
                      <InfoNote severity="warning">
                        Для обычных домена и поддоменов выбирайте «домен» или «суффикс домена»:
                        шаблон нужен только когда без него не обойтись.
                      </InfoNote>
                    </ExpertDisclosure>
                  </FormWide>
                  {entries.map((entry, index) => {
                    const suggestion = suggestEntryType(entry.value);
                    const problem = entry.type ? validateEntryValue(entry.type, entry.value) : null;
                    // One short hint per row; the precedence rule is stated once
                    // above the list instead of repeating it on every entry.
                    // A regex row needs a syntax reminder more than a type
                    // guess: the operator already picked the type.
                    const hint = problem ??
                      (entry.type === "regex"
                        ? REGEX_HINT
                        : suggestion
                          ? `Похоже на: ${ENTRY_TYPE_LABELS[suggestion]}`
                          : "Тип не определён — выберите вручную");
                    return (
                      <div key={`entry-${index}`}>
                        <FormGrid>
                          <SelectField ariaLabel={`Тип записи ${index + 1}`}
                            value={entry.type as EntryType} options={ENTRY_TYPES}
                            optionLabels={ENTRY_TYPE_LABELS}
                            onChange={(type) => applySuggestion(index, type)} />
                          <Field ariaLabel={`Значение записи ${index + 1}`} value={entry.value}
                            valid={!problem} hint={hint}
                            onChange={(value) => changeValue(index, value)} />
                          <FormWide>
                            <FormActions>
                              {suggestion && entry.type !== suggestion && (
                                <Button size="small" onClick={() => applySuggestion(index, suggestion)}>
                                  Использовать подсказку: {ENTRY_TYPE_LABELS[suggestion]}
                                </Button>
                              )}
                              <DeleteButton
                                label={`Удалить запись ${index + 1} источника ${current.name || "новый"}`}
                                onClick={() => setEntries(entries.filter((_, i) => i !== index))} />
                            </FormActions>
                          </FormWide>
                        </FormGrid>
                      </div>
                    );
                  })}
                  {entries.length === 0 && (
                    <InfoNote>Добавьте хотя бы одну запись — пустой локальный список не сохраняется.</InfoNote>
                  )}
                  {entries.length > 0 && !entriesValid(entries) && (
                    <InfoNote severity="warning">
                      Исправьте некорректные записи: изменения не будут сохранены.
                    </InfoNote>
                  )}
                  <FormActions>
                    <Button onClick={() => setEntries([...entries, { type: "", value: "" }])}>
                      Добавить запись
                    </Button>
                  </FormActions>
                </PageSection>
              ) : (
                <PageSection title="Из каталога">
                  {(presets.data?.sources ?? []).length === 0
                    ? <InfoNote>Каталог недоступен.</InfoNote>
                    : (presets.data?.sources ?? []).map((source) => (
                      <div key={source.key} className="preset-source">
                        <Button onClick={() => update({ url: source.url,
                          format: source.format === "json" ? "json" : "srs" })}>
                          {source.name}
                        </Button>
                        <Typography variant="body2" color="text.secondary">
                          {source.provenance}
                          {source.warning ? " — лицензия не подтверждена, решение за оператором." : ""}
                        </Typography>
                      </div>
                    ))}
                  <InfoNote>
                    Подставляется только адрес: имя источника выбирает оператор. Проверьте, что
                    распространение списка допустимо в вашей юрисдикции.
                  </InfoNote>
                </PageSection>
              )}

              {!formValid && (
                <InfoNote severity="warning">
                  Пока источник не заполнен корректно, изменения не сохранятся.
                </InfoNote>
              )}
              <DialogActions>
                <EditorFooter saving={editor.saving} valid={formValid}
                  cancel={() => { editor.cancel(); setSelected(null); }}
                  save={save} />
              </DialogActions>
            </>
          )}
        </DialogContent>
      </Dialog>
    </>
  );
}

/**
 * Reusable destination bundles. A group does not carry an exit: a routing rule
 * references it by name and the generator expands its sources into that rule's
 * rule_set matcher. This keeps one shared list assignment instead of repeating
 * the same tags in every segment.
 */
export function RuleGroups() {
  const { user, configuration } = useConfiguration();
  const canEdit = user?.role === "admin";
  const editor = useDraftEditor<RuleGroup[]>();
  const catalog = useQuery({ queryKey: queryKeys.presetCatalog(), queryFn: api.presetCatalog });
  const catalogServices = catalog.data?.services ?? [];
  const [selected, setSelected] = useState<number | null>(null);
  const groups = editor.value ?? configuration.rule_groups ?? [];
  const sources = configuration.rule_sets ?? [];
  const current = selected === null ? null : groups[selected] ?? null;
  const update = (patch: Partial<RuleGroup>) =>
    editor.setValue(groups.map((row, index) => index === selected ? { ...row, ...patch } : row));
  const nameTaken = (name: string, index: number) =>
    groups.some((row, i) => i !== index && row.name === name);
  const sourceDeclared = (tag: string) => sources.some((source) => source.name === tag);
  const rowValid = (row: RuleGroup, index: number) =>
    engineTagValid(row.name) && !nameTaken(row.name, index) &&
    row.sources.length > 0 && row.sources.every(sourceDeclared);

  return <>
    <Card title="Группы списков">
      <ErrorNotice error={editor.error} />
      <InfoNote>
        Группа объединяет объявленные списки в один переиспользуемый набор. Правило ссылается
        на имя группы в поле «Что»; все её источники считаются альтернативами.
      </InfoNote>
      <DataTable
        heads={["Понятное название", "Техническое имя", "Источники", "Действия"]}
        rows={groups.map((row, index) => [
          displayTitle(row),
          row.name || "—",
          row.sources.map((tag) => {
            const source = sources.find((item) => item.name === tag);
            return source ? sourceDisplayPair(source, catalogServices) : tag;
          }).join(", ") || "—",
          <div className="row-actions" key={`${row.name}-${index}`}>
            <Button disabled={!canEdit} onClick={() => { editor.begin(groups); setSelected(index); }}>
              Изменить
            </Button>
            <DeleteButton label={`Удалить группу ${row.name || index + 1}`}
              onClick={() => void editor.save(
                (list) => ({ ...configuration, rule_groups: list as RuleGroup[] }),
                groups.filter((_, i) => i !== index),
              )} />
          </div>,
        ])}
        empty={<EmptyState title="Групп пока нет">
          Добавьте группу, чтобы не назначать одни и те же списки в каждом правиле.
        </EmptyState>}
      />
      <FormActions>
        <Button disabled={!canEdit} onClick={() => {
          editor.begin([...groups, { name: "", label: null, sources: [] }]);
          setSelected(groups.length);
        }}>Добавить группу</Button>
      </FormActions>
    </Card>
    <Dialog open={isPresent(current)} onClose={editor.saving ? undefined : () => { editor.cancel(); setSelected(null); }}
      fullWidth maxWidth="md">
      <DialogTitle>Группа списков: {current ? displayTitle(current) || "новая" : "новая"}</DialogTitle>
      <DialogContent>
        <ErrorNotice error={editor.error} />
        {current && selected !== null && <>
          <PageSection title="Описание">
            <FormGrid>
              <Field label="Понятное название" value={current.label ?? ""}
                hint="Необязательно: так группа подписана в мастере и таблицах"
                onChange={(label) => update({ label: label || null })} />
              <Field label="Имя группы" value={current.name}
                valid={engineTagValid(current.name) && !nameTaken(current.name, selected)}
                hint="Латиница, цифры, подчёркивание и дефис: так на неё ссылаются правила"
                onChange={(name) => update({ name })} />
            </FormGrid>
          </PageSection>
          <PageSection title="Источники">
            <InfoNote>
              Выберите подготовленные списки чипами — теги вводить не нужно. Повторный клик снимает выбор.
            </InfoNote>
            <div className="chip-row" role="group" aria-label="Источники группы">
              {sources.length
                ? sources.map((source) => <ChipToggle
                    key={source.name}
                    label={sourceDisplayPair(source, catalogServices)}
                    title={`${sourceDisplayPair(source, catalogServices)} · ${source.format} · ${source.url}`}
                    selected={current.sources.includes(source.name)}
                    onClick={() => update({ sources:
                      current.sources.includes(source.name)
                        ? current.sources.filter((tag) => tag !== source.name)
                        : [...current.sources, source.name],
                    })}
                  />)
                : <InfoNote severity="warning">
                    Нет объявленных источников — сначала добавьте их на вкладке «Источники списков».
                  </InfoNote>}
            </div>
            <InfoNote>Выбрано: {current.sources.length}.</InfoNote>
          </PageSection>
          {!rowValid(current, selected) && <InfoNote severity="warning">
            Пока группа не заполнена корректно, изменения не сохранятся.
          </InfoNote>}
          <EditorFooter saving={editor.saving} valid={groups.every((row, index) => rowValid(row, index))}
            cancel={() => { editor.cancel(); setSelected(null); }}
            save={() => void editor.save((list) => ({ ...configuration, rule_groups: list as RuleGroup[] }))} />
        </>}
      </DialogContent>
    </Dialog>
  </>;
}

const isPresent = (value: unknown): boolean => value !== null && value !== undefined;
