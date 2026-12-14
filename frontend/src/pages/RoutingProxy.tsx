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
import { ValueTabs } from "../components/Tabs";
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
const GROUP_TYPES: ProxyGroup["type"][] = ["selector", "urltest"];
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
      {o.tls && <>
        <Field label="TLS имя сервера (SNI)" value={o.tls_server_name ?? ""} valid={!o.tls_server_name || hostValid(o.tls_server_name)}
          onChange={(v) => update({ tls_server_name: v || null })} />
        <Toggle label="Не проверять сертификат" value={o.tls_insecure} onChange={(tls_insecure) => update({ tls_insecure })} />
        {o.tls_insecure && <InfoNote>Отключение проверки сертификата снижает защиту от подмены сервера.</InfoNote>}
        {(type === "vless" || type === "vmess") && <Field label="Fingerprint uTLS" value={o.tls_utls_fingerprint ?? ""}
          onChange={(tls_utls_fingerprint) => update({ tls_utls_fingerprint: tls_utls_fingerprint || null })} />}
        {type === "vless" && <>
          <Field label="Reality public key" value={o.reality_public_key ?? ""}
            onChange={(reality_public_key) => update({ reality_public_key: reality_public_key || null })} />
          <Field label="Reality short ID" value={o.reality_short_id ?? ""}
            onChange={(reality_short_id) => update({ reality_short_id: reality_short_id || null })} />
        </>}
      </>}
    </>}
    <Field label="Локальный admin_listen" value={o.admin_listen ?? ""} hint="Только loopback: 127.0.0.1[:port]"
      valid={!o.admin_listen || loopbackValid(o.admin_listen)} onChange={(v) => update({ admin_listen: v || null })} />
  </>;
}

const outboundDescription = (o: ProxyOutbound) => [
  o.server ? `${o.server}:${o.port ?? "—"}` : "—",
  o.transport?.type,
  o.tls_server_name ? `SNI ${o.tls_server_name}` : undefined,
].filter(Boolean).join(" · ");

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
  return <Card title={editable ? "Участники подписки" : subscription.name || "Новая подписка"}>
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
    {proposal && "added" in proposal && <InfoNote>Изменения: добавлено {proposal.added.length}, обновлено {proposal.updated.length}, без изменений {proposal.unchanged.length}, сирот {proposal.orphans.length}.</InfoNote>}
    {proposal && proposal.skipped.length > 0 && <InfoNote>Пропущено: {proposal.skipped.length}. {proposal.skipped.map((row) => `Строка ${row.line}: ${row.reason}`).join("; ")}</InfoNote>}
    {!proposal && appliedSkipped.length > 0 && <InfoNote>Пропущено при последнем предложении: {appliedSkipped.map((row) => `Строка ${row.line}: ${row.reason}`).join("; ")}</InfoNote>}
    {proposal && "orphans" in proposal && proposal.orphans.length > 0 &&
      <InfoNote>Сироты: {proposal.orphans.length}. Они сохранены в предложении; не удаляются автоматически.</InfoNote>}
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
    {editable && <PageSection title={`Исключённые (${excluded.length})`}>
      {excluded.length ? excluded.map((tag) => <div key={tag}>{members.find((m) => m.tag === tag)?.label ?? tag}
        <Button onClick={() => onChange?.({ excluded_members: excluded.filter((x) => x !== tag) })}>Вернуть</Button></div>) : <InfoNote>Нет исключённых участников</InfoNote>}
    </PageSection>}
  </Card>;
}

function ProxiesView({ settings, readonly }: { settings: ProxySettings; readonly: boolean }) {
  const { configuration } = useConfiguration();
  const [tab, setTab] = useState<"outbounds" | "subscriptions">("outbounds");
  const runtime = useQuery({
    queryKey: queryKeys.compositeRuntime(),
    queryFn: api.runtimeProxies,
    enabled: tab === "outbounds" && settings.groups.some((group) => group.exits?.length),
    refetchInterval: 30_000,
    retry: false,
  });
  return (
    <>
      <ValueTabs value={tab} change={setTab} tabs={[
        { value: "outbounds", label: "Прокси-выходы" }, { value: "subscriptions", label: "Подписки" },
      ]} />
      <InfoNote>
        Секреты выходов и подписок не отображаются: они хранятся на сервере в
        зашифрованном виде и возвращаются замаскированными. Ввод нового секрета
        заменяет сохранённый; пустое поле оставляет прежний.
      </InfoNote>
      {tab === "outbounds" && <Card title="Прокси-выходы">
        <DataTable
          heads={["Тег", "Тип", "Сервер", "Действия"]}
          rows={settings.outbounds.map((o) => [
            o.tag,
            <Badge>{o.type}</Badge>,
            outboundDescription(o),
            "—",
          ])}
          empty={
            <EmptyState title="Нет прокси-выходов">
              Добавьте выход (например, shadowsocks или vless), чтобы направить
              трафик через него.
            </EmptyState>
          }
        />
      </Card>}
      {tab === "subscriptions" && <Card title="Подписки">
        <InfoNote>Предпросмотр и ручной запрос не применяют изменения к движку. Заголовки пока не поддерживаются безопасным загрузчиком.</InfoNote>
        {settings.subscriptions.length ? settings.subscriptions.map((s) =>
          <SubscriptionCard key={s.name} subscription={s} editable={false} canFetch={!readonly} />) :
          <EmptyState title="Нет подписок">Добавьте подписку в настройки.</EmptyState>}
      </Card>}
      {tab === "outbounds" && <Card title="Группы выходов">
        <DataTable
          heads={["Тег", "Тип", "Выходы", "URL"]}
          rows={settings.groups.map((g) => [
            g.tag,
            <Badge>{g.type}</Badge>,
            groupDescription(g, configuration),
            g.url ? "https://•••" : "—",
          ])}
          empty={
            <EmptyState title="Нет групп">
              Группа selector или urltest собирает выходы по тегам и выбирает
              конечный выход для unmatched-трафика.
            </EmptyState>
          }
        />
        {settings.groups.some((g) => g.exits?.length) && <>
          <InfoNote>Состояние ниже — от работающего sing-box, не от сохранённых настроек. Проверка URL-test показывает доступность выхода до проверочного URL; handshake туннеля и выбранный канал сами по себе её не доказывают.</InfoNote>
          <ErrorNotice error={runtime.error} />
          {settings.groups.filter((g) => g.exits?.length).map((g) => {
            const active = runtime.isSuccess ? runtime.data?.proxies?.[g.tag] : undefined;
            return <PageSection key={g.tag} title={`Группа ${g.tag}`}>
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
        </>}
      </Card>}
    </>
  );
}

/**
 * Draft-only editor for the `proxies` contract section (outbounds,
 * subscriptions, groups). Saves the whole configuration as a draft — nothing is
 * applied. Read-only for an operator.
 */
export function ProxiesEditor() {
  const { configuration, version, user } = useConfiguration();
  const editor = useDraftEditor<ProxySettings>();
  const readonly = user?.role === "operator";
  const [importText, setImportText] = useState("");
  const [importError, setImportError] = useState<Error | null>(null);
  const [importCount, setImportCount] = useState(0);
  const [selected, setSelected] = useState<number[]>([]);
  const [activeEditor, setActiveEditor] = useState<{ kind: "outbound" | "subscription" | "group"; index: number } | null>(null);
  const closeEditor = () => setActiveEditor(null);
  const [incomingSecrets, setIncomingSecrets] = useState<string[]>([]);
  const [editedHeaders, setEditedHeaders] = useState<number[]>([]);
  const [editedInline, setEditedInline] = useState<number[]>([]);
  const [editedUrls, setEditedUrls] = useState<number[]>([]);
  const [pendingDelete, setPendingDelete] = useState<{ tags: string[]; refs: string[]; kind: "outbound" | "group"; indices: number[] } | null>(null);
  const current: ProxySettings = editor.value ?? configuration.proxies;
  const patch = (value: Partial<ProxySettings>) =>
    editor.setValue({ ...current, ...value });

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
  const removeSelected = () => {
    if (!selected.length) return;
    requestDelete(selected, "outbound");
  };
  const duplicateSelected = () => {
    if (!selected.length) return;
    const occupied = new Set([
      RESERVED_TAG,
      ...current.outbounds.map((o) => o.tag),
      ...current.groups.map((g) => g.tag),
    ]);
    const copies = current.outbounds.filter((_, index) => selected.includes(index)).map((o) => {
      let n = 1;
      let suffix = "_copy";
      let tag = `${o.tag.slice(0, 31 - suffix.length)}${suffix}`;
      while (occupied.has(tag)) {
        suffix = `_copy${++n}`;
        tag = `${o.tag.slice(0, 31 - suffix.length)}${suffix}`;
      }
      occupied.add(tag);
      return { ...o, tag };
    });
    patch({ outbounds: [...current.outbounds, ...copies] });
    setSelected([]);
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

  const begin = () => {
    setEditedHeaders([]);
    setEditedInline([]);
    setEditedUrls([]);
    setSelected([]);
    closeEditor();
    setImportText("");
    setImportError(null);
    setImportCount(0);
    editor.begin({
      enabled: configuration.proxies.enabled,
      outbounds: [...configuration.proxies.outbounds],
      subscriptions: [...configuration.proxies.subscriptions],
      groups: [...configuration.proxies.groups],
    });
  };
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

  const groupRefs = (tag: string) => allTags.filter((t) => t !== tag);

  return (
    <>
      <ErrorNotice error={editor.error} />
      <InfoNote>Прокси-выходы — сохранённые настройки, не проверка доступности. Секция выходов {current.enabled ? "задана включённой" : "выключена"}; TProxy настраивается отдельно и меняет трафик только после применения.</InfoNote>
      <ConfirmDialog open={!!pendingDelete} title="Удалить выходы из настроек?"
        body={`Ссылки на ${pendingDelete?.tags.join(", ")}: ${pendingDelete?.refs.join(", ") || "нет"}. Зависимые правила после удаления потребуют исправления.`}
        confirmLabel="Удалить" cancelLabel="Отмена" danger
        onCancel={() => setPendingDelete(null)} onConfirm={() => {
          if (pendingDelete?.kind === "outbound") {
            patch({ outbounds: current.outbounds.filter((_, i) => !pendingDelete.indices.includes(i)) });
            setSelected([]);
          } else if (pendingDelete) {
            patch({ groups: current.groups.filter((_, i) => !pendingDelete.indices.includes(i)) });
          }
          closeEditor();
          setPendingDelete(null);
        }} />
      {!editor.isEdit ? (
        <>
          <div className="toolbar-actions">
            <Button disabled={!version || readonly} onClick={begin}>
              Редактировать
            </Button>
          </div>
          {readonly && (
            <InfoNote>Режим оператора: прокси-выходы только для просмотра.</InfoNote>
          )}
          <ProxiesView settings={current} readonly={readonly} />
        </>
      ) : (
        <>
          <Card title="Прокси-выходы">
            <DataTable heads={["Тег", "Тип", "Сервер", "Действия"]}
              rows={current.outbounds.map((o, index) => [o.tag || "Новый выход", <Badge>{o.type}</Badge>,
                outboundDescription(o), <><Checkbox inputProps={{ "aria-label": `Выбрать выход ${o.tag}` }}
                  checked={selected.includes(index)} onChange={(_, checked) => setSelected(checked ? [...selected, index] : selected.filter((i) => i !== index))} />
                  <Button aria-label={`Изменить выход ${o.tag || index + 1}`}
                    onClick={() => setActiveEditor({ kind: "outbound", index })}>Изменить</Button></>])}
              empty={<EmptyState title="Нет прокси-выходов">Добавьте выход или примените предложение подписки.</EmptyState>} />
            <FormGrid>
              <FormWide>
                <FormControlLabel
                  label="Выбрать все выходы"
                  control={
                    <Checkbox
                      aria-label="Выбрать все выходы"
                      checked={current.outbounds.length > 0 && selected.length === current.outbounds.length}
                      indeterminate={selected.length > 0 && selected.length < current.outbounds.length}
                      onChange={(_, checked) => setSelected(checked ? current.outbounds.map((_, i) => i) : [])}
                    />
                  }
                />
              </FormWide>
              <FormActions>
                <Button disabled={!selected.length} onClick={removeSelected}>Удалить выбранные</Button>
                <Button disabled={!selected.length} onClick={duplicateSelected}>Дублировать выбранные</Button>
              </FormActions>
            </FormGrid>
            {current.outbounds.map((o, index) => {
              if (activeEditor?.kind !== "outbound" || activeEditor.index !== index) return null;
              const update = (v: Partial<ProxyOutbound>) =>
                patch({
                  outbounds: current.outbounds.map((row, i) =>
                    i === index ? { ...row, ...v } : row,
                  ),
                });
              return (
                <Dialog key={index} open onClose={editor.saving ? undefined : closeEditor} fullWidth maxWidth="md" id={`outbound-editor-${index}`} aria-labelledby="outbound-editor-title">
                  <DialogTitle sx={{ display: "flex", justifyContent: "space-between", alignItems: "center" }}>
                    <span id="outbound-editor-title">Прокси-выход: {o.tag || "Новый выход"}</span>
                    <DeleteButton label={`Удалить выход ${o.tag || index + 1}`}
                      onClick={() => requestDelete([index], "outbound")} />
                  </DialogTitle>
                  <DialogContent>
                  <PageSection title="Идентификация"><FormGrid>
                    <Field
                      label="Тег выхода"
                      value={o.tag}
                      valid={nameValid(o.tag) && o.tag !== RESERVED_TAG}
                      hint={
                        o.tag === RESERVED_TAG
                          ? "Тег «direct» занят генератором"
                          : "Латиница, цифры, «_»"
                      }
                      onChange={(tag) => update({ tag })}
                    />
                  </FormGrid></PageSection>
                  <PageSection title="Подключение"><FormGrid>
                    <SelectField
                      label="Тип"
                      value={o.type}
                      options={OUTBOUND_TYPES}
                      onChange={(type) => update(localCleared(type))}
                    />
                    {!LOCAL_TYPES.includes(o.type) && (
                      <>
                        <Field
                          label="Сервер"
                          value={o.server ?? ""}
                          valid={!!o.server?.trim() && hostValid(o.server)}
                          placeholder="example.com"
                          onChange={(server) => update({ server })}
                        />
                        <Field
                          label="Порт"
                          type="number"
                          value={o.port ?? ""}
                          valid={portValid(o.port ?? 0)}
                          onChange={(v) =>
                            update({ port: v === "" ? null : Number(v) })
                          }
                        />
                      </>
                    )}
                  </FormGrid></PageSection>
                  <PageSection title="Правила"><FormGrid>
                    {!LOCAL_TYPES.includes(o.type) && <OutboundProtocolFields outbound={o} update={update} redactIncoming={incomingSecrets.includes(o.tag)} />}
                  </FormGrid></PageSection>
                  <EditorFooter saving={editor.saving} valid={valid} cancel={closeEditor} save={() => void save()} />
                  </DialogContent>
                </Dialog>
              );
            })}
            <FormActions>
              <Button
                onClick={() => {
                  setActiveEditor({ kind: "outbound", index: current.outbounds.length });
                  patch({
                    outbounds: [
                      ...current.outbounds,
                      {
                        tag: "",
                        type: "shadowsocks",
                        server: "",
                        port: null,
                        secret: null,
                        method: null,
                        tls: false,
                        tls_server_name: null,
                        tls_insecure: false,
                        admin_listen: null,
                      },
                    ],
                  });
                }}
              >
                + Добавить выход
              </Button>
            </FormActions>
          </Card>

          <Card title="Импорт ссылок">
            <FormGrid>
              <FormWide>
                <Field
                  label="Ссылки для импорта (по одной в строке)"
                  multiline
                  value={importText}
                  onChange={setImportText}
                />
              </FormWide>
              <FormActions>
                <Button disabled={!importText.trim()} onClick={importLinks}>Импортировать</Button>
              </FormActions>
              <FormWide>
                <ErrorNotice error={importError} />
                {importCount > 0 && <InfoNote>Импортировано выходов: {importCount}</InfoNote>}
              </FormWide>
            </FormGrid>
          </Card>

          <Card title="Подписки">
            <InfoNote>Предпросмотр и обновление возвращают предложение. Сохранение и применение — отдельные действия. Заголовки пока не принимаются безопасным загрузчиком.</InfoNote>
            {current.subscriptions.map((s, index) =>
              <Card key={index} title={s.name || "Новая подписка"}
                action={<Button onClick={() => setActiveEditor({ kind: "subscription", index })}>Изменить</Button>}>
                <InlineStatus tone={s.enabled ? "green" : "unknown"} text={s.enabled ? "Включена" : "Выключена"} />
              </Card>)}
            {current.subscriptions.map((s, index) => {
              if (activeEditor?.kind !== "subscription" || activeEditor.index !== index) return null;
              const update = (v: Partial<ProxySubscription>) => {
                const group = current.groups.find((g) => g.tag === s.name);
                const selected = v.active_member;
                const excluded = v.excluded_members;
                patch({
                  subscriptions: current.subscriptions.map((row, i) =>
                    i === index ? { ...row, ...v } : row,
                  ),
                  ...(group && (selected !== undefined || excluded !== undefined) ? {
                    groups: current.groups.map((g) => g.tag !== s.name ? g : {
                      ...g,
                      outbounds: [...new Set([...g.outbounds,
                        ...(s.excluded_members ?? []).filter((tag) => current.outbounds.some((o) => o.tag === tag)),
                      ])].filter((tag) => !(excluded ?? s.excluded_members ?? []).includes(tag))
                        .sort((a, b) => a === selected ? -1 : b === selected ? 1 : 0),
                    }),
                  } : {}),
                });
              };
              return (
                <Dialog key={index} open onClose={editor.saving ? undefined : closeEditor} fullWidth maxWidth="md" aria-labelledby="subscription-editor-title">
                  <DialogTitle sx={{ display: "flex", justifyContent: "space-between", alignItems: "center" }}>
                    <span id="subscription-editor-title">Подписка: {s.name || "Новая подписка"}</span>
                    <DeleteButton label={`Удалить подписку ${s.name || index + 1}`} onClick={() => {
                      setEditedHeaders((indices) => indices.filter((i) => i !== index).map((i) => i > index ? i - 1 : i));
                      setEditedInline((indices) => indices.filter((i) => i !== index).map((i) => i > index ? i - 1 : i));
                      patch({ subscriptions: current.subscriptions.filter((_, i) => i !== index) });
                      closeEditor();
                    }} />
                  </DialogTitle>
                  <DialogContent>
                  <PageSection title="Идентификация"><FormGrid>
                    <Field
                      label="Имя подписки"
                      value={s.name}
                      valid={nameValid(s.name)}
                      onChange={(name) => update({ name })}
                    />
                  </FormGrid></PageSection>
                  <PageSection title="Обновление"><FormGrid>
                    <Toggle
                      label="Список вручную (inline)"
                      value={s.inline ?? false}
                      onChange={(inline) => update({ inline, inline_content: inline ? (s.inline_content ?? "") : null })}
                    />
                    {s.inline ? (
                      <FormWide>
                        <Field
                          label="Список вручную"
                          multiline
                          value={editedInline.includes(index) ? (s.inline_content ?? "") : ""}
                          hint={!editedInline.includes(index) && s.inline_content ? "Сохранённый список скрыт; ввод заменит его" : undefined}
                          valid={!!s.inline_content?.trim()}
                          onChange={(inline_content) => {
                            setEditedInline((indices) => indices.includes(index) ? indices : [...indices, index]);
                            update({ inline_content });
                          }}
                        />
                      </FormWide>
                    ) : s.url && !editedUrls.includes(index) ? (
                      <FormWide>
                        <InfoNote>URL подписки: https://••• (сохранён; адрес и токен скрыты)</InfoNote>
                        <Button onClick={() => { setEditedUrls((indices) => [...indices, index]); update({ url: "" }); }}>Заменить URL</Button>
                      </FormWide>
                    ) : (
                      <Field
                        label="URL подписки"
                        value={s.url && editedUrls.includes(index) ? s.url : ""}
                        valid={httpsValid(s.url)}
                        hint="Только https://; адрес с токеном не показывается после сохранения"
                        onChange={(url) => { setEditedUrls((indices) => indices.includes(index) ? indices : [...indices, index]); update({ url }); }}
                      />
                    )}
                    <SelectField
                      label="Формат"
                      value={s.format}
                      options={SUBSCRIPTION_FORMATS}
                      onChange={(format) => update({ format })}
                    />
                    <Field
                      label="Интервал, часов"
                      type="number"
                      value={s.interval_hours}
                      valid={
                        Number.isInteger(s.interval_hours) &&
                        s.interval_hours >= 1 &&
                        s.interval_hours <= 168
                      }
                      onChange={(v) =>
                        update({ interval_hours: Number(v) })
                      }
                    />
                  </FormGrid></PageSection>
                  <PageSection title="Параметры"><FormGrid>
                    <Select
                      label="Режим выбора"
                      value={s.mode ?? "selector"}
                      options={[
                        { value: "selector", label: "Ручной выбор" },
                        { value: "urltest", label: "Автовыбор по скорости" },
                      ]}
                      onChange={(mode) => update({ mode: mode as ProxySubscription["mode"] })}
                    />
                    {s.mode === "urltest" && (
                      <>
                        <Field
                          label="URL проверки скорости"
                          value={s.url_test ?? ""}
                          placeholder="https://www.gstatic.com/generate_204"
                          valid={!s.url_test || httpsValid(s.url_test)}
                          onChange={(v) => update({ url_test: v || null })}
                        />
                        <Field
                          label="Интервал проверки, минут"
                          type="number"
                          value={s.test_interval_minutes ?? ""}
                          valid={optionalRange(s.test_interval_minutes, 1, 1440)}
                          onChange={(v) => update({ test_interval_minutes: v === "" ? null : Number(v) })}
                        />
                        <Field
                          label="Допуск проверки, мс"
                          type="number"
                          value={s.test_tolerance_ms ?? ""}
                          valid={optionalRange(s.test_tolerance_ms, 0, 5000)}
                          onChange={(v) => update({ test_tolerance_ms: v === "" ? null : Number(v) })}
                        />
                      </>
                    )}
                    <FormWide><ExpertDisclosure><FormGrid>
                    <FormWide>
                      <Field
                        label="Заголовки (Name: value, по одному на строку)"
                        multiline
                        value={editedHeaders.includes(index) ? (s.headers ?? []).join("\n") : ""}
                        hint={!editedHeaders.includes(index) && s.headers?.length ? "Сохранённые заголовки скрыты; ввод заменит их" : "Name: value, по одному на строку"}
                        valid={(s.headers ?? []).every((header) => !header.trim() || headerValid(header.trim()))}
                        onChange={(v) => {
                          setEditedHeaders((indices) => indices.includes(index) ? indices : [...indices, index]);
                          update({ headers: lines(v) });
                        }}
                      />
                    </FormWide>
                    <Field
                      label="Включить по regex"
                      value={s.filter_include ?? ""}
                      valid={regexValid(s.filter_include)}
                      onChange={(v) => update({ filter_include: v || null })}
                    />
                    <Field
                      label="Исключить по regex"
                      value={s.filter_exclude ?? ""}
                      valid={regexValid(s.filter_exclude)}
                      onChange={(v) => update({ filter_exclude: v || null })}
                    />
                    <Field
                      label="Активный участник"
                      value={s.active_member ?? ""}
                      onChange={(v) => update({ active_member: v || null })}
                    />
                    <FormWide>
                      <Field
                        label="Исключённые участники (по одному на строку)"
                        multiline
                        value={(s.excluded_members ?? []).join("\n")}
                        onChange={(v) => update({ excluded_members: lines(v) })}
                      />
                    </FormWide>
                    </FormGrid></ExpertDisclosure></FormWide>
                    <Toggle
                      label="Включена"
                      value={s.enabled}
                      onChange={(enabled) => update({ enabled })}
                    />
                  </FormGrid></PageSection>
                  <SubscriptionCard subscription={s} editable onChange={update}
                    onProposal={(outbounds, groups) => {
                      if (!outbounds.length || !groups.some((g) => g.tag === s.name && g.outbounds.length)) {
                        editor.setError(new Error("Нет доступных серверов: предложение не содержит группу выхода."));
                        return;
                      }
                      const replacing = new Set(outbounds.map((o) => o.tag));
                      setIncomingSecrets((tags) => [...tags, ...replacing]);
                      patch({
                        enabled: true,
                        subscriptions: current.subscriptions.map((row, i) => i === index ? { ...row, enabled: true } : row),
                        outbounds: [...current.outbounds.filter((o) => !replacing.has(o.tag)), ...outbounds],
                        groups: [...current.groups.filter((g) => !groups.some((incoming) => incoming.tag === g.tag)), ...groups],
                      });
                    }} />
                  </DialogContent>
                  <DialogActions><EditorFooter saving={editor.saving} valid={valid} cancel={closeEditor} save={() => void save()} /></DialogActions>
                </Dialog>
              );
            })}
            <FormActions>
              <Button
                onClick={() => {
                  setActiveEditor({ kind: "subscription", index: current.subscriptions.length });
                  patch({
                    subscriptions: [
                      ...current.subscriptions,
                      {
                        name: "",
                        url: "",
                        format: "auto",
                        interval_hours: 24,
                        enabled: false,
                        mode: "selector",
                        url_test: null,
                        test_interval_minutes: null,
                        test_tolerance_ms: null,
                        headers: [],
                        filter_include: null,
                        filter_exclude: null,
                        active_member: null,
                        excluded_members: [],
                        inline: false,
                        inline_content: null,
                      },
                    ],
                  });
                }}
              >
                + Подписка по URL
              </Button>
            </FormActions>
          </Card>

          <Card title="Группы выходов">
            {current.groups.map((g, index) =>
              <Card key={index} title={g.tag || "Новая группа"}
                action={<Button onClick={() => setActiveEditor({ kind: "group", index })}>Изменить</Button>}>
                <Typography>{g.type} · {groupDescription(g, configuration) || "Нет выходов"}</Typography>
              </Card>)}
            {current.groups.map((g, index) => {
              if (activeEditor?.kind !== "group" || activeEditor.index !== index) return null;
              const update = (v: Partial<ProxyGroup>) =>
                patch({
                  groups: current.groups.map((row, i) =>
                    i === index ? { ...row, ...v } : row,
                  ),
                });
              const refs = groupRefs(g.tag);
              const composite = compositeMode(g);
              const exits = g.exits ?? [];
              const hasWan = exits.some((exit) => exit.kind === "interface" &&
                configuration.interfaces.some((iface) => iface.name === exit.interface && iface.zone === "wan"));
              return (
                <Dialog key={index} open onClose={editor.saving ? undefined : closeEditor} fullWidth maxWidth="md" aria-labelledby="group-editor-title">
                  <DialogTitle sx={{ display: "flex", justifyContent: "space-between", alignItems: "center" }}>
                    <span id="group-editor-title">Группа выходов: {g.tag || "Новая группа"}</span>
                    <DeleteButton label={`Удалить группу ${g.tag || index + 1}`}
                      onClick={() => requestDelete([index], "group")} />
                  </DialogTitle>
                  <DialogContent>
                  <PageSection title="Идентификация"><FormGrid>
                    <Field
                      label="Тег группы"
                      value={g.tag}
                      valid={nameValid(g.tag) && g.tag !== RESERVED_TAG}
                      onChange={(tag) => update({ tag })}
                    />
                  </FormGrid></PageSection>
                  <PageSection title="Состав"><FormGrid>
                    <Select
                      label="Тип группы"
                      value={g.type}
                      options={GROUP_TYPES.map((type) => ({ value: type, label: type, disabled: type === "selector" && composite }))}
                      onChange={(type) => update({ type: type as ProxyGroup["type"] })}
                    />
                    {g.type === "urltest" && <Select label="Состав группы" value={composite ? "exits" : "outbounds"}
                      helperText="Смена формата сохраняет ссылки. Вложенные группы доступны только в прежнем формате."
                      options={[
                        { value: "outbounds", label: "По тегам (прежний формат)", disabled: exits.some((exit) => exit.kind !== "outbound") },
                        { value: "exits", label: "Туннели, интерфейсы и прокси", disabled: g.outbounds.some((tag) => !current.outbounds.some((o) => o.tag === tag)) },
                      ]}
                      onChange={(mode) => update(mode === "exits"
                        ? { exits: g.outbounds.map((tag) => ({ kind: "outbound", tag })), outbounds: [] }
                        : { exits: undefined, outbounds: exits.flatMap((exit) => exit.kind === "outbound" ? [exit.tag] : []) })} />}
                    {composite ? <FormWide>
                      <CompositeMembers exits={exits} choices={memberChoices} update={(members) => update({ exits: members, outbounds: [] })} />
                      <InfoNote>WAN не добавляется автоматически. Прямой выход через WAN возможен только при явном включении интерфейса WAN в состав.</InfoNote>
                      {hasWan && <InfoNote severity="warning">Включён WAN: группа сможет направлять трафик напрямую через этот интерфейс, мимо VPN.</InfoNote>}
                      {exits.some((exit) => exit.kind === "outbound" && current.outbounds.some((o) => o.tag === exit.tag && o.type === "direct")) &&
                        <InfoNote severity="warning">Включён прямой прокси-выход: трафик сможет идти обычным маршрутом хоста, мимо VPN.</InfoNote>}
                    </FormWide> : <FormWide>
                      <Typography variant="h2">Выходы группы</Typography>
                      {refs.length ? (
                        refs.map((t) => (
                          <FormControlLabel
                            key={t}
                            label={t}
                            control={
                              <Checkbox
                                checked={g.outbounds.includes(t)}
                                onChange={(_, checked) =>
                                  update({
                                    outbounds: checked
                                      ? [...g.outbounds, t]
                                      : g.outbounds.filter((x) => x !== t),
                                  })
                                }
                              />
                            }
                          />
                        ))
                      ) : (
                        <InfoNote>
                          Сначала добавьте выход или другую группу, чтобы выбрать
                          ссылки.
                        </InfoNote>
                      )}
                      {g.outbounds.filter((tag) => !allTags.includes(tag)).map((tag) =>
                        <InfoNote key={tag}>ссылка сломана: {tag}</InfoNote>)}
                    </FormWide>}
                    {g.type === "urltest" && (
                      <>
                        <FormWide><InfoNote>URL-test проверяет каждый выход и выбирает по задержке с учётом допуска, а не по фиксированному приоритету списка. Порядок участников сохраняется; существующие соединения могут не переключиться.</InfoNote></FormWide>
                        <Field
                          label="URL проверки"
                          value={g.url ?? ""}
                          valid={!g.url || httpsValid(g.url)}
                          onChange={(v) => update({ url: v || null })}
                        />
                        <Field
                          label="Интервал проверки, минут"
                          type="number"
                          value={g.interval_minutes ?? ""}
                          valid={optionalRange(g.interval_minutes, 1, 1440)}
                          onChange={(v) => update({ interval_minutes: v === "" ? null : Number(v) })}
                        />
                        <Field
                          label="Допуск, мс"
                          type="number"
                          value={g.tolerance_ms ?? ""}
                          valid={optionalRange(g.tolerance_ms, 0, 5000)}
                          hint="Пусто — по умолчанию"
                          onChange={(v) => update({ tolerance_ms: v === "" ? null : Number(v) })}
                        />
                      </>
                    )}
                  </FormGrid></PageSection>
                  <EditorFooter saving={editor.saving} valid={valid} cancel={closeEditor} save={() => void save()} />
                  </DialogContent>
                </Dialog>
              );
            })}
            <FormActions>
              <Button
                onClick={() => {
                  setActiveEditor({ kind: "group", index: current.groups.length });
                  patch({
                    groups: [
                      ...current.groups,
                      {
                        tag: "",
                        type: "selector",
                        outbounds: [],
                        url: null,
                        interval_minutes: null,
                        tolerance_ms: null,
                      },
                    ],
                  });
                }}
              >
                + Добавить группу
              </Button>
            </FormActions>
          </Card>

          {!valid && (
            <p role="status">
              Проверьте обязательные поля, https-URL, loopback-адрес
              admin_listen и уникальность тегов и имён.
            </p>
          )}
          <EditorFooter
            saving={editor.saving}
            valid={valid}
            cancel={editor.cancel}
            save={() => void save()}
          />
        </>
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
