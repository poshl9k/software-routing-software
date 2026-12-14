/**
 * The product routing model (`Configuration.routing_rules`) as one flat,
 * ordered rule list grouped for display by its source (ADR-0029/0031).
 *
 * The panel is the only L3 router in the contour (ADR-0019). There is a single
 * surface — «Правила» — with one collapsible group per input. Creation happens
 * in a modal wizard; editing, reordering and deletion stay on the owning row.
 * Display names carry both the system name and the operator label; the stored
 * document always keeps the raw system names.
 */
import { useEffect, useRef, useState } from "react";
import type { ReactNode } from "react";
import { useNavigate } from "react-router-dom";
import { useQuery } from "@tanstack/react-query";
import { queryKeys } from "../query";
import { displayTitle } from "../labels";
import { interfaceCaption, tunnelCaption } from "../routingLabels";
import { insertRoutingRule, canMoveRoutingRule, isCatchAll } from "../routingOrder";
import { ChoiceCards } from "../components/ChoiceCards";
import { FlowChain } from "../components/FlowChain";
import { LoadingSkeleton } from "../components/LoadingSkeleton";
import { Badge } from "../components/Badge";
import type { IconName } from "../components/Icon";
import { Button, Dialog, DialogTitle, DialogContent, Typography } from "@mui/material";
import { WizardProgress } from "../components/WizardProgress";
import { PageSection } from "../components/PageSection";
import { FormGrid, FormWide, FormActions } from "../components/Form";
import { Field, LinesField } from "../components/Field";
import { Select } from "../components/Select";
import { DeleteButton } from "../components/DeleteButton";
import { EditorFooter, EditorFieldset } from "../components/EditorShell";
import { RoutingSurface, SummaryPanel } from "../components/RoutingSurface";
import { ConfirmDialog } from "../components/ConfirmDialog";
import { InfoNote } from "../components/InfoNote";
import { ErrorNotice } from "../components/ErrorNotice";
import { DataTable } from "../components/DataTable";
import type { DataTableRow } from "../components/DataTable";
import { EmptyState } from "../components/EmptyState";
import { Toggle } from "../components/Toggle";
import { Card } from "../components/Card";
import { ExpertDisclosure } from "../components/ExpertDisclosure";
import { useConfiguration } from "../state";
import { SegmentEditor } from "./SegmentEditor";
import { DnsPolicyDialog } from "./TProxyDnsPolicy";
import { useDraftEditor } from "../hooks/useDraftEditor";
import { nameValid, addressValid, domainValid } from "../components/validators";
import { api, ApiError } from "../api";
import type {
  CatalogService, Configuration, RoutingExit, RoutingSubject, RoutingRule,
  Interface, Subscriber, Tunnel,
} from "../types";

type WizardStep = 0 | 1 | 2 | 3;

/** Backend guard codes of the routing model, in the operator's language. */
const routingErrorTexts: Record<string, string> = {
  "routing.destination_required":
    "у правила нет назначения — укажите домен или IPv4-сеть",
  "routing.duplicate_name":
    "два правила имеют одинаковое имя — переименуйте одно из них",
  "routing.domain_invalid":
    "имя домена указано неверно",
  "routing.ip_cidr_invalid":
    "IPv4-сеть указана неверно",
  "routing.outbound_reference":
    "прокси-выход, выбранный в правиле, больше не объявлен",
  "routing.exit_group_reference":
    "группа выходов, выбранная в правиле, больше не объявлена",
  "routing.exit_group_member_missing":
    "в группе выходов есть участник, которого больше нет в конфигурации",
  "routing.exit_interface_reference":
    "интерфейс выхода больше не объявлен в конфигурации",
  "routing.exit_field_required":
    "для выбранного вида выхода не указан адресат",
  "routing.exit_fields_unexpected":
    "у выбранного вида выхода указан лишний адресат",
  "routing.subject_fields_unexpected":
    "у источника трафика указан лишний адресат",
  "routing.subject_interface_reference":
    "интерфейс-источник больше не объявлен в конфигурации",
  "routing.subject_interface_no_address":
    "у интерфейса-источника нет IPv4-адреса — выбрать его как источник нельзя",
  "routing.tunnel_reference":
    "туннель, выбранный в правиле, больше не объявлен",
  "routing.tunnel_client_required":
    "выходом может быть только клиентский туннель — серверный туннель наружу не выводит",
  "routing.subscriber_reference":
    "абонент, выбранный в правиле, больше не объявлен",
  "routing.device_reference":
    "устройство абонента, выбранное в правиле, больше не объявлено",
  "routing.device_ambiguous":
    "устройство абонента выбрано неоднозначно — переименуйте пир",
  "routing.domain_rule_own_resolvers":
    "у устройства свой DNS — доменные правила к нему не применяются",
  "routing.device_address_required":
    "у устройства абонента нет адреса в туннеле",
};

/** A guard code arrives as an ApiError whose message IS the code. */
export function routingErrorText(error: unknown): unknown {
  if (!(error instanceof ApiError)) return error;
  const known = routingErrorTexts[error.code];
  if (known) return new Error(`${known} · ${error.code}`);
  // A rejected document carries the failing guard inside `details`; the
  // operator needs that guard in words, not a JSON dump.
  const codes = (error.details ?? [])
    .map((entry) => (entry && typeof entry === "object" && "message" in entry
      ? String((entry as { message: unknown }).message)
      : typeof entry === "string" ? entry : ""))
    .filter((code) => code in routingErrorTexts);
  if (codes.length === 0) return error;
  const text = codes.map((code) => `${routingErrorTexts[code]} · ${code}`).join("; ");
  return new Error(text);
}

interface DevicePeer {
  subscriber: string;
  peer: string;
  addresses: string[];
  ownDns: boolean;
}

interface SubjectInterface {
  name: string;
  label: string;
  zone: string | null;
  addresses: string[];
}

interface ExitChoices {
  interfaces: { value: string; label: string }[];
  sourceAddresses: { value: string; label: string }[];
  outbounds: { value: string; label: string }[];
  groups: { value: string; label: string }[];
  clientTunnels: { value: string; label: string }[];
}

function devicePeers(cfg: Configuration): DevicePeer[] {
  const subscribers: Subscriber[] = cfg.subscribers ?? [];
  return subscribers.flatMap((subscriber) =>
    (cfg.tunnels ?? []).flatMap((tunnel: Tunnel) =>
      (tunnel.peers ?? [])
        .filter((peer) => peer.subscriber === subscriber.name)
        .map((peer) => ({
          subscriber: subscriber.name,
          peer: peer.name,
          addresses: peer.allowed_ips ?? [],
          ownDns: peer.dns_mode === "own",
        }))));
}

/** Only an interface with an IPv4 address can be a subject (ADR-0029). */
function subjectInterfaces(cfg: Configuration): SubjectInterface[] {
  return (cfg.interfaces ?? [])
    .filter((item: Interface) =>
      (item.addresses ?? []).some((address) => !address.includes(":")))
    .map((item: Interface) => ({
      name: item.name,
      label: interfaceCaption(cfg, item.name),
      zone: item.zone,
      addresses: item.addresses,
    }));
}

function exitChoices(cfg: Configuration): ExitChoices {
  return {
    interfaces: (cfg.interfaces ?? []).map((item: Interface) => ({
      value: item.name,
      label: interfaceCaption(cfg, item.name),
    })),
    sourceAddresses: [...new Map((cfg.interfaces ?? []).flatMap((item: Interface) =>
      (item.addresses ?? []).map((address) => {
        const ip = address.split("/")[0];
        return [ip, {
          value: ip,
          label: `${address} — ${interfaceCaption(cfg, item.name)}`,
        }] as const;
      }))).values()],
    outbounds: (cfg.proxies?.outbounds ?? []).map((outbound) => ({
      value: outbound.tag,
      label: outbound.tag,
    })),
    groups: (cfg.proxies?.groups ?? []).map((group) => ({
      value: group.tag,
      label: group.tag,
    })),
    clientTunnels: (cfg.tunnels ?? [])
      .filter((tunnel: Tunnel) => tunnel.role === "client")
      .map((tunnel: Tunnel) => ({ value: tunnel.name, label: tunnelCaption(cfg, tunnel.name) })),
  };
}

/** Short labels: a native select clips a long value, so the explanation of the
 * chosen kind is shown separately under the field. */
const exitExplanation: Record<RoutingExit["kind"], string> = {
  direct: "Мимо туннеля, обычный маршрут.",
  interface: "Трафик уходит с выбранного интерфейса хоста.",
  outbound: "Трафик проходит через выбранный прокси-выход.",
  group: "Трафик распределяется по участникам выбранной группы выходов.",
  tunnel: "Трафик уходит в выбранный клиентский VPN-туннель.",
  block: "Запрос отклоняется: трафик не уходит никуда.",
};

const exitKindOptions = [
  { value: "direct", label: "Напрямую" },
  { value: "interface", label: "Через интерфейс" },
  { value: "outbound", label: "Через прокси-выход" },
  { value: "group", label: "Через группу выходов" },
  { value: "tunnel", label: "Через туннель" },
  { value: "block", label: "Заблокировать" },
];

const subjectKindOptions = [
  { value: "server", label: "Весь трафик сервера" },
  { value: "device", label: "Устройство абонента" },
  { value: "interface", label: "Весь трафик интерфейса" },
];

/** Interface subjects/exits are shown as `system name (operator label)`. */
export function subjectLabel(subject: RoutingSubject, configuration?: Configuration): string {
  if (subject.kind === "device")
    return `устройство ${subject.subscriber} / ${subject.peer}`;
  if (subject.kind === "interface")
    return `интерфейс ${configuration ? interfaceCaption(configuration, subject.interface ?? "") : subject.interface}`;
  return "трафик сервера";
}

export function exitLabel(exit: RoutingExit): string {
  switch (exit.kind) {
    case "direct": return "напрямую";
    case "interface": return `через интерфейс ${exit.interface}`;
    case "outbound": return `через прокси-выход ${exit.tag}`;
    case "group": return `через группу ${exit.tag}`;
    case "tunnel": return `через туннель ${exit.name}`;
    case "block": return "заблокировать";
  }
}

/** Friendly-name variant for the routing surface; the raw helper stays a pure
 *  single-argument function so callers using `list.map(exitLabel)` keep working. */
export function exitLabelFor(exit: RoutingExit, configuration?: Configuration): string {
  if (exit.kind === "interface" && configuration)
    return `через интерфейс ${interfaceCaption(configuration, exit.interface ?? "")}`;
  if (exit.kind === "tunnel" && configuration && exit.name)
    return `через туннель ${tunnelCaption(configuration, exit.name)}`;
  return exitLabel(exit);
}

export function destinationLabel(rule: RoutingRule): string {
  const parts: string[] = [];
  // A long list must not fill the cell: the table would grow unreadable and
  // push the other columns off the screen.
  const brief = (items: string[], limit = 3) => items.length <= limit
    ? items.join(", ")
    : `${items.slice(0, limit).join(", ")} и ещё ${items.length - limit}`;
  if (rule.domain_suffix.length) parts.push(`домены ${brief(rule.domain_suffix)}`);
  if (rule.domain_exact.length) parts.push(`точный домен ${brief(rule.domain_exact)}`);
  if (rule.ip_cidr.length) parts.push(`сеть ${brief(rule.ip_cidr)}`);
  if (rule.rule_sets.length) parts.push(`наборы ${brief(rule.rule_sets)}`);
  if ((rule.rule_groups ?? []).length) parts.push(`группы ${brief(rule.rule_groups ?? [])}`);
  return parts.join("; ") || "назначение не задано";
}

export function ruleLabel(rule: RoutingRule, configuration?: Configuration): string {
  return `${subjectLabel(rule.subject, configuration)} → ${destinationLabel(rule)} → ${exitLabelFor(rule.exit, configuration)}`;
}

const domainListValid = (list: readonly string[]) =>
  list.every((item) => item.trim() !== "" && domainValid(item));
const cidrListValid = (list: readonly string[]) =>
  list.every((item) => !item.includes(":") && addressValid(item));

/** Russian plural for a counted noun: 1 домен, 2 домена, 5 доменов. */
function plural(count: number, one: string, few: string, many: string): string {
  const mod100 = Math.abs(count) % 100;
  const mod10 = mod100 % 10;
  if (mod100 >= 11 && mod100 <= 14) return many;
  if (mod10 === 1) return one;
  if (mod10 >= 2 && mod10 <= 4) return few;
  return many;
}

/** The exit names a target; an exit without one is not a rule. */
export function exitComplete(exit: RoutingExit): boolean {
  switch (exit.kind) {
    case "interface": return !!exit.interface;
    case "outbound":
    case "group": return !!exit.tag;
    case "tunnel": return !!exit.name;
    default: return true;
  }
}

export function ruleComplete(rule: RoutingRule): boolean {
  return nameValid(rule.name) &&
    (rule.domain_suffix.length + rule.domain_exact.length + rule.ip_cidr.length +
      rule.rule_sets.length + (rule.rule_groups ?? []).length > 0) &&
    domainListValid(rule.domain_suffix) && domainListValid(rule.domain_exact) &&
    cidrListValid(rule.ip_cidr) && exitComplete(rule.exit);
}

function emptyRule(): RoutingRule {
  return {
    name: "",
    subject: { kind: "server" },
    domain_suffix: [],
    domain_exact: [],
    ip_cidr: [],
    rule_sets: [],
    rule_groups: [],
    exit: { kind: "direct" },
  };
}

/**
 * A name for a rule that says what it does and is free among the rules.
 *
 * The operator does not choose a name; a name that repeats is a data problem,
 * not a style question. The base comes from the destination (the first domain
 * or the first network), and a numeric suffix makes it unique.
 */
export function suggestRuleName(rule: RoutingRule, taken: readonly string[]): string {
  const domain = rule.domain_suffix[0] ?? rule.domain_exact[0];
  const network = rule.ip_cidr[0];
  // A rule-set-only destination names itself by its first tag (ADR-0031).
  let base = domain
    ? domain.replace(/^www\./, "").replace(/[^a-zA-Z0-9]+/g, "_").replace(/^_+|_+$/g, "")
    : network
      ? `net_${network.replace(/[^a-zA-Z0-9]+/g, "_").replace(/^_+|_+$/g, "")}`
      : rule.rule_sets[0]
        ? rule.rule_sets[0].replace(/[^a-zA-Z0-9]+/g, "_").replace(/^_+|_+$/g, "")
        : (rule.rule_groups ?? [])[0]
          ? (rule.rule_groups ?? [])[0].replace(/[^a-zA-Z0-9]+/g, "_").replace(/^_+|_+$/g, "")
          : "rule";
  base = base.slice(0, 24) || "rule";
  // The backend accepts a name that starts with a letter only.
  if (!/^[a-zA-Z]/.test(base)) base = `rule_${base}`;
  const free = (candidate: string) => !taken.includes(candidate);
  if (free(base)) return base;
  for (let index = 2; index < 100; index++) {
    const candidate = `${base.slice(0, 28)}_${index}`;
    if (free(candidate)) return candidate;
  }
  return `${base.slice(0, 26)}_${Date.now().toString(36).slice(-4)}`;
}

/* ------------------------------------------------------------------ */
/* The three groups of one rule — one form, used by the wizard and the  */
/* per-rule editor window, so the two never drift.                       */
/* ------------------------------------------------------------------ */

function SubjectFields({ rule, change, peers, interfaces }: {
  rule: RoutingRule;
  change: (update: Partial<RoutingRule>) => void;
  peers: DevicePeer[];
  interfaces: SubjectInterface[];
}) {
  const subject = rule.subject;
  const peerIndex = peers.findIndex((peer) => subject.kind === "device" &&
    peer.subscriber === subject.subscriber && peer.peer === subject.peer);
  const summary = subject.kind === "device"
    ? `Трафик устройства «${subject.peer}» абонента «${subject.subscriber}»`
    : subject.kind === "interface" ? `Трафик интерфейса ${subjectLabel(subject)}` : "Трафик всего сервера";
  const zones: Record<string, string> = { lan: "локальная сеть", wan: "интернет", dmz: "демилитаризованная зона" };
  return <FormGrid>
    <FormWide>
      <ChoiceCards label="Источник трафика" value={[subject.kind]}
        options={subjectKindOptions.map((item) => ({ ...item,
          description: item.value === "server" ? "Исходящий трафик самого сервера"
            : item.value === "device" ? peers.length ? "Одно устройство конкретного абонента" : "Абонентских устройств нет — добавьте абонента и его устройство на странице «Абоненты»."
              : interfaces.length ? "Трафик с IPv4-адресов выбранного интерфейса" : "Нет интерфейсов с IPv4-адресом — настройте их на странице «Подключения и адреса».",
          disabled: item.value === "device" && !peers.length || item.value === "interface" && !interfaces.length,
        }))}
        onChange={(value) => {
          if (value === "device") change({ subject: { kind: "device", subscriber: peers[0].subscriber, peer: peers[0].peer } });
          else if (value === "interface") change({ subject: { kind: "interface", interface: interfaces[0].name } });
          else change({ subject: { kind: "server" } });
        }} />
    </FormWide>
    <FormWide>
      <Typography variant="body2" className="routing-subject-summary">{summary}</Typography>
      <ChoiceCards label="Устройства и интерфейсы" layout="rows"
        value={[subject.kind === "device" ? `device:${peerIndex}` : subject.kind === "interface" ? `interface:${subject.interface}` : ""]}
        options={[
          ...peers.map((peer, index) => ({ value: `device:${index}`, label: peer.peer, icon: "device" as const,
            description: `${peer.addresses.join(", ") || "адресов нет"} · абонент «${peer.subscriber}» · пир ${peer.peer}` })),
          ...interfaces.map((item) => ({ value: `interface:${item.name}`, label: item.label, icon: "network" as const,
            description: `${item.addresses.join(", ")} · зона: ${item.zone ? zones[item.zone] ?? item.zone : "не назначена"}` })),
        ]}
        onChange={(value) => {
          if (value.startsWith("device:")) {
            const peer = peers[Number(value.slice(7))];
            change({ subject: { kind: "device", subscriber: peer.subscriber, peer: peer.peer } });
          } else change({ subject: { kind: "interface", interface: value.slice(10) } });
        }} />
    </FormWide>
    {peerIndex >= 0 && peers[peerIndex].ownDns && <FormWide><InfoNote severity="warning">
      У этого устройства собственный DNS — доменные правила к нему не применяются.
    </InfoNote></FormWide>}
  </FormGrid>;
}

const categoryIcons: Record<string, IconName> = {
  media: "media", video: "media", social: "social", messaging: "social", developer: "developer",
  dev: "developer", cloud: "cloud", gaming: "gaming", games: "gaming", ai: "ai", block: "block",
};

function DestinationFields({ rule, change, configuration }: {
  rule: RoutingRule;
  change: (update: Partial<RoutingRule>) => void;
  configuration: Configuration;
}) {
  const catalog = useQuery({ queryKey: queryKeys.presetCatalog(), queryFn: api.presetCatalog });
  // Rule-set services (18+, RKN, реклама — ADR-0031) come with their own
  // matcher tags instead of static domains; composites stay excluded here.
  const services = (catalog.data?.services ?? [])
    .filter((item) => item.covers.length === 0 && (item.dns_domains.length > 0 || item.rule_sets.length > 0))
    .sort((a, b) => {
      const featured = ["youtube", "rutube"];
      const rank = (id: string) => featured.includes(id) ? featured.indexOf(id) : featured.length;
      return rank(a.id) - rank(b.id);
    });
  const chosen = services.filter((item) =>
    (item.dns_domains.length === 0 || item.dns_domains.every((domain) => rule.domain_suffix.includes(domain))) &&
    (item.rule_sets.length === 0 || item.rule_sets.every((set) => rule.rule_sets.includes(set.tag))));
  const chosenIds = chosen.map((item) => item.id);
  const serviceDomains = new Set(chosen.flatMap((item) => item.dns_domains));
  const manualDomains = rule.domain_suffix.filter((domain) => !serviceDomains.has(domain));
  const builtinTags = new Set((catalog.data?.services ?? [])
    .flatMap((item) => item.rule_sets.map((set) => set.tag)));
  const manualSources = (configuration.rule_sets ?? [])
    .filter((source) => !builtinTags.has(source.name));
  const empty = rule.domain_suffix.length + rule.domain_exact.length +
    rule.ip_cidr.length + rule.rule_sets.length + (rule.rule_groups ?? []).length === 0;
  const applyChosen = (ids: string[]) => {
    const nextDomains = new Set(services.filter((item) => ids.includes(item.id)).flatMap((item) => item.dns_domains));
    const nextTags = services.filter((item) => ids.includes(item.id)).flatMap((item) => item.rule_sets.map((set) => set.tag));
    const keepDomains = rule.domain_suffix.filter((domain) => !chosen.some((item) => item.dns_domains.includes(domain)));
    const keepTags = rule.rule_sets.filter((tag) => !chosen.some((item) => item.rule_sets.some((set) => set.tag === tag)));
    change({ domain_suffix: [...new Set([...keepDomains, ...nextDomains])],
             rule_sets: [...new Set([...keepTags, ...nextTags])] });
  };
  return <FormGrid>
    {catalog.isPending ? <FormWide><LoadingSkeleton height={110} /></FormWide>
      : !catalog.error && services.length > 0 && <FormWide>
        <ChoiceCards label="Готовые сервисы" layout="presets" multiple value={chosenIds}
          options={services.map((item) => ({ value: item.id, label: item.name,
            icon: item.icon_slug ? categoryIcons[item.category] ?? "network" : undefined,
            description: item.rule_sets.length > 0
              ? "готовый список правил"
              : `${item.dns_domains.length} ${plural(item.dns_domains.length, "домен", "домена", "доменов")}`,
          }))}
          onChange={(_id, selected) => applyChosen(selected)} />
        {chosen.length > 0 && <Typography variant="body2" color="text.secondary" className="routing-subtitle">
          Выбрано сервисов: {chosen.length}. Их назначения — альтернативы; свой список — ниже.
        </Typography>}
      </FormWide>}
    {manualSources.length > 0 && <FormWide>
      <ChoiceCards label="Ручные списки" layout="rows" multiple
        value={rule.rule_sets.filter((tag) => manualSources.some((source) => source.name === tag))}
        options={manualSources.map((source) => ({
          value: source.name,
          label: displayTitle(source),
          description: displayTitle(source) === source.name
            ? source.format
            : `${source.name} · ${source.format}`,
        }))}
        onChange={(_id, selected) => change({
          rule_sets: [...(rule.rule_sets ?? []).filter((tag) =>
            !manualSources.some((source) => source.name === tag)), ...selected],
        })} />
    </FormWide>}
    {(configuration.rule_groups ?? []).length > 0 && <FormWide>
      <ChoiceCards label="Группы списков" layout="presets" multiple
        value={rule.rule_groups ?? []}
        options={(configuration.rule_groups ?? []).map((group) => ({
          value: group.name,
          label: displayTitle(group),
          description: displayTitle(group) === group.name
            ? `${group.sources.length} источников`
            : `${group.name} · ${group.sources.length} источников`,
        }))}
        onChange={(_id, selected) => change({ rule_groups: selected })} />
      <InfoNote>Группа подставляет все свои списки как альтернативы — один выбор вместо повтора в каждом правиле.</InfoNote>
    </FormWide>}
    <LinesField label="Свои домены (по одному в строке)" values={manualDomains}
      valid={domainListValid(manualDomains)} hint="Совпадение по суффиксу: «rutube.ru» покроет и www.rutube.ru"
      onChange={(typed) => change({ domain_suffix: [...new Set([...typed, ...rule.domain_suffix.filter((domain) => serviceDomains.has(domain))])] })} />
    <LinesField label="Свои адреса и сети (CIDR)" values={rule.ip_cidr}
      valid={cidrListValid(rule.ip_cidr)} hint="Только IPv4. Оставьте пустым, если адреса не нужны"
      onChange={(parsed) => change({ ip_cidr: parsed })} />
    <LinesField label="Точные домены (по строкам)" values={rule.domain_exact}
      valid={domainListValid(rule.domain_exact)} hint="Только этот домен, без поддоменов"
      onChange={(parsed) => change({ domain_exact: parsed })} />
    <FormWide><Typography variant="body2" color="text.secondary">
      Списки — альтернативы: достаточно совпадения с любым доменом или сетью из любого списка.
    </Typography></FormWide>
    {empty && <FormWide><InfoNote severity="warning">
      Правило без назначения не сработает — укажите домен или IPv4-сеть.
    </InfoNote></FormWide>}
  </FormGrid>;
}

function ExitFields({
  rule, change, choices,
}: {
  rule: RoutingRule;
  change: (update: Partial<RoutingRule>) => void;
  choices: ExitChoices;
}) {
  const exit = rule.exit;
  const reasons: Partial<Record<RoutingExit["kind"], string>> = {
    interface: choices.interfaces.length ? undefined : "Добавьте интерфейс на странице «Подключения и адреса».",
    outbound: choices.outbounds.length ? undefined : "Добавьте выход на вкладке «Прокси-выходы».",
    group: choices.groups.length ? undefined : "Добавьте группу на вкладке «Прокси-выходы».",
    tunnel: choices.clientTunnels.length ? undefined : "Добавьте клиентский туннель на странице «Туннели».",
  };
  const setKind = (value: string) => {
    if (value === "interface") change({ exit: { kind: "interface", interface: choices.interfaces[0]?.value ?? "" } });
    else if (value === "outbound") change({ exit: { kind: "outbound", tag: choices.outbounds[0]?.value ?? "" } });
    else if (value === "group") change({ exit: { kind: "group", tag: choices.groups[0]?.value ?? "" } });
    else if (value === "tunnel") change({ exit: { kind: "tunnel", name: choices.clientTunnels[0]?.value ?? "" } });
    else if (value === "block") change({ exit: { kind: "block" } });
    else change({ exit: { kind: "direct" } });
  };
  return (
      <FormGrid>
        <FormWide><ChoiceCards label="Выход" value={[exit.kind]}
          options={exitKindOptions.map((option) => ({ ...option,
            description: reasons[option.value as RoutingExit["kind"]] ?? exitExplanation[option.value as RoutingExit["kind"]],
            disabled: !!reasons[option.value as RoutingExit["kind"]],
          }))} onChange={setKind} /></FormWide>
        {exit.kind === "interface" && (
          <Select
            label="Интерфейс выхода"
            value={exit.interface}
            placeholder={{ label: "Выберите интерфейс" }}
            options={choices.interfaces}
            onChange={(value) => change({ exit: { kind: "interface", interface: value,
              ...(exit.source ? { source: exit.source } : {}),
              ...(exit.gateway ? { gateway: exit.gateway } : {}) } })}
          />
        )}
        {exit.kind === "outbound" && (
          <Select
            label="Прокси-выход"
            value={exit.tag}
            placeholder={{ label: "Выберите прокси-выход" }}
            options={choices.outbounds}
            onChange={(value) => change({ exit: { kind: "outbound", tag: value } })}
          />
        )}
        {exit.kind === "group" && (
          <Select
            label="Группа выходов"
            value={exit.tag}
            placeholder={{ label: "Выберите группу" }}
            options={choices.groups}
            onChange={(value) => change({ exit: { kind: "group", tag: value } })}
          />
        )}
        {exit.kind === "tunnel" && (
          <Select
            label="Клиентский туннель"
            value={exit.name}
            placeholder={{ label: "Выберите туннель" }}
            options={choices.clientTunnels}
            onChange={(value) => change({ exit: { kind: "tunnel", name: value,
              ...(exit.source ? { source: exit.source } : {}) } })}
          />
        )}
        {(exit.kind === "tunnel" || exit.kind === "interface") && (
          <>
            <Field
              label="Адрес-источник"
              value={exit.source ?? ""}
              valid={!exit.source || addressValid(exit.source)}
              hint={exit.kind === "tunnel"
                ? "Адрес туннеля на этом хосте. Без него пакеты уйдут с адресом другого маршрута и пир их отбросит"
                : "Необязательно: выберите адрес панели или введите IP вручную (без маски)"}
              inputProps={{ list: "routing-source-addresses" }}
              autoComplete="off"
              onChange={(value) => {
                const text = value.trim();
                change({ exit: exit.kind === "tunnel"
                  ? { kind: "tunnel", name: exit.name, ...(text ? { source: text } : {}) }
                  : { kind: "interface", interface: exit.interface,
                      ...(text ? { source: text } : {}),
                      ...(exit.gateway ? { gateway: exit.gateway } : {}) } });
              }}
            />
            <datalist id="routing-source-addresses">
              {choices.sourceAddresses.map((address) => (
                <option key={address.value} value={address.value} label={address.label} />
              ))}
            </datalist>
          </>
        )}
        {exit.kind === "interface" && (
          <Field
            label="Шлюз"
            value={exit.gateway ?? ""}
            valid={!exit.gateway || addressValid(exit.gateway)}
            hint="Обязателен, когда на интерфейсе несколько вышестоящих роутеров: без него трафик уйдёт в шлюз по умолчанию"
            onChange={(value) => {
              const text = value.trim();
              change({ exit: { kind: "interface", interface: exit.interface,
                ...(exit.source ? { source: exit.source } : {}),
                ...(text ? { gateway: text } : {}) } });
            }}
          />
        )}
        {exit.kind === "block" && (
          <FormWide>
            <InfoNote severity="warning">
              Трафик под это правило будет отклонён. Если выход недоступен, трафик тоже отклоняется —
              прямого выхода в интернет не будет.
            </InfoNote>
          </FormWide>
        )}
      </FormGrid>
  );
}

/* ------------------------------------------------------------------ */

/** Match the generator's final-outbound selection; never promise direct by default. */
function finalExit(configuration: Configuration): string {
  if (configuration.tproxy.final === "block") return "заблокировать";
  if (configuration.tproxy.final === "route") return configuration.tproxy.final_outbound
    ? `через выход ${configuration.tproxy.final_outbound}` : "напрямую";
  if (configuration.proxies.enabled) {
    const groups = [...configuration.proxies.groups].sort((a, b) => a.tag < b.tag ? -1 : a.tag > b.tag ? 1 : 0);
    const group = groups.find((item) => item.type === "selector") ?? groups.find((item) => item.type === "urltest");
    if (group) return `через группу ${group.tag}`;
  }
  return "напрямую";
}

const stepTitles = ["Шаг 1. Кому маршрутизируем", "Шаг 2. Что маршрутизировать", "Шаг 3. Куда направить", "Шаг 4. Проверка"];
const stepSubtitles = ["Выберите, чей трафик попадёт под правило", "Домены, сервисы или IPv4-сети — достаточно одного совпадения", "Выберите путь для выбранного трафика", "Проверьте цепочку и порядок перед сохранением"];

/**
 * ADR-0031: a rule referencing a rule-set tag needs that tag DECLARED in
 * `configuration.rule_sets`, or the validator refuses the draft. Selection in
 * the wizard adds the catalog's own declaration additively — existing
 * declarations (managed by «Источники списков») are never rewritten or dropped.
 */
function withDeclaredSources(rules: RoutingRule[], configuration: Configuration,
                             catalog: CatalogService[]): Configuration {
  const tags = new Set(rules.flatMap((rule) => rule.rule_sets));
  const declared = new Map(configuration.rule_sets.map((source) => [source.name, source]));
  for (const service of catalog)
    for (const set of service.rule_sets)
      if (tags.has(set.tag) && !declared.has(set.tag))
        declared.set(set.tag, { name: set.tag, format: set.format, url: set.url,
                                max_records: 200_000, max_bytes: 5_000_000 });
  return { ...configuration, routing_rules: rules, rule_sets: [...declared.values()] };
}

/** IPv4 network membership, used to check the resolver's access list. */
function ipv4Number(value: string): number | null {
  const parts = value.split(".");
  if (parts.length !== 4) return null;
  const numbers = parts.map((part) => Number(part));
  if (numbers.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) return null;
  return numbers.reduce((total, n) => total * 256 + n, 0);
}

export function withinCidr(address: string, cidr: string): boolean {
  const [network, bits] = cidr.split("/");
  const ip = ipv4Number(address);
  const base = ipv4Number(network);
  const prefix = Number(bits);
  if (ip === null || base === null || !Number.isInteger(prefix) || prefix < 0 || prefix > 32) return false;
  const block = 2 ** (32 - prefix);
  return Math.floor(ip / block) === Math.floor(base / block);
}

/** Captured segments the resolver's access list does not allow (it would refuse). */
export function dnsDeniedSegments(configuration: Configuration): ReadonlySet<string> {
  const denied = new Set<string>();
  for (const name of configuration.tproxy.ingress_interfaces) {
    const item = (configuration.interfaces ?? []).find((candidate) => candidate.name === name);
    const addresses = (item?.addresses ?? []).filter((address) => !address.includes(":"));
    if (!addresses.length) continue;
    const covered = addresses.some((address) =>
      configuration.dns.access_control.some((cidr) => withinCidr(address.split("/")[0], cidr)));
    if (!covered) denied.add(name);
  }
  return denied;
}

/* ------------------------------------------------------------------ */
/* Segments: the same ordered rules, grouped by their source.          */
/* ------------------------------------------------------------------ */

export interface SegmentGroup {
  key: string;
  title: string;
  meta: string;
  subject: RoutingSubject;
  rules: { rule: RoutingRule; index: number }[];
  /** Interface groups only: the capture contour currently covers this segment. */
  captured?: boolean;
  /** A rule without a source matcher can match any traffic (ADR-0019). */
  unbounded?: boolean;
}

function segmentGroup(
  key: string, subject: RoutingSubject, configuration: Configuration,
  interfaces: Map<string, Interface>, peers: DevicePeer[],
): SegmentGroup {
  if (subject.kind === "interface") {
    const name = subject.interface ?? "";
    const item = interfaces.get(name);
    const addresses = (item?.addresses ?? []).filter((address) => !address.includes(":"));
    return {
      key,
      title: interfaceCaption(configuration, name),
      meta: item
        ? `${addresses.join(", ") || "адресов нет"} · зона ${item.zone ?? "не назначена"}`
        : "интерфейса нет в конфигурации — правило всё равно применяется",
      subject,
      rules: [],
      captured: !!item && configuration.tproxy.enabled &&
        configuration.tproxy.ingress_interfaces.includes(name),
    };
  }
  if (subject.kind === "device") {
    const peer = peers.find((item) =>
      item.subscriber === subject.subscriber && item.peer === subject.peer);
    return {
      key,
      title: `Устройство ${subject.peer} · абонент ${subject.subscriber}`,
      meta: peer
        ? `${peer.addresses.join(", ") || "адресов нет"}${peer.ownDns ? " · собственный DNS" : ""}`
        : "устройства нет в конфигурации — правило всё равно применяется",
      subject,
      rules: [],
    };
  }
  return {
    key, title: "Сам сервер", meta: "правила без привязки к источнику",
    subject, rules: [], unbounded: true,
  };
}

/**
 * Group the ordered rule list by its subject, keeping the order in which each
 * source first appears. The display never claims a priority the generator does
 * not have; system rows live outside this list and are always shown last.
 */
export function segmentGroups(configuration: Configuration, rules: RoutingRule[]): SegmentGroup[] {
  const interfaces = new Map((configuration.interfaces ?? []).map((item) => [item.name, item]));
  const peers = devicePeers(configuration);
  const groups = new Map<string, SegmentGroup>();
  rules.forEach((rule, index) => {
    const key = rule.subject.kind === "interface"
      ? `interface:${rule.subject.interface}`
      : rule.subject.kind === "device"
        ? `device:${rule.subject.subscriber}/${rule.subject.peer}`
        : "server";
    let group = groups.get(key);
    if (!group) {
      group = segmentGroup(key, rule.subject, configuration, interfaces, peers);
      groups.set(key, group);
    }
    group.rules.push({ rule, index });
  });
  return [...groups.values()];
}

/** One stable key per source, used to keep ↑↓ inside a single group. */
function subjectKey(subject: RoutingSubject): string {
  if (subject.kind === "interface") return `interface:${subject.interface}`;
  if (subject.kind === "device") return `device:${subject.subscriber}/${subject.peer}`;
  return "server";
}

/* ------------------------------------------------------------------ */
/* Order: the checks the operator can see without opening every rule.  */
/* ------------------------------------------------------------------ */

export interface OrderWarning { tone: "red" | "amber"; text: string; ruleName?: string }

/** Contradictions the operator can see without opening every rule. */
export function orderWarnings(configuration: Configuration, rules: RoutingRule[]): OrderWarning[] {
  const warnings: OrderWarning[] = [];
  const interfaces = new Map((configuration.interfaces ?? []).map((item) => [item.name, item]));
  const peers = devicePeers(configuration);
  const clients = new Set((configuration.tunnels ?? [])
    .filter((tunnel) => tunnel.role === "client").map((tunnel) => tunnel.name));
  const outbounds = new Set((configuration.proxies?.outbounds ?? []).map((outbound) => outbound.tag));
  const groups = new Set((configuration.proxies?.groups ?? []).map((group) => group.tag));
  const captureOff = new Set<string>();
  rules.forEach((rule, index) => {
    const subject = rule.subject;
    if (subject.kind === "server" && index < rules.length - 1) {
      warnings.push({ tone: "red", ruleName: rule.name, text:
        `Правило «${rule.name}» без источника стоит не последним: оно может перехватить правила ниже.` });
    }
    if (subject.kind === "interface" && subject.interface) {
      const item = interfaces.get(subject.interface);
      if (!item) {
        warnings.push({ tone: "red", ruleName: rule.name, text:
          `Правило «${rule.name}»: интерфейса ${interfaceCaption(configuration, subject.interface)} нет в конфигурации.` });
      } else if (!(configuration.tproxy.enabled &&
        configuration.tproxy.ingress_interfaces.includes(subject.interface))) {
        captureOff.add(subject.interface);
      }
    }
    if (subject.kind === "device" && !peers.some((peer) =>
      peer.subscriber === subject.subscriber && peer.peer === subject.peer)) {
      warnings.push({ tone: "amber", ruleName: rule.name, text:
        `Правило «${rule.name}»: устройства ${subject.peer} нет в конфигурации.` });
    }
    if (!rule.ip_cidr.length && !rule.domain_suffix.length &&
      !rule.domain_exact.length && !rule.rule_sets.length) {
      warnings.push({ tone: "amber", ruleName: rule.name, text: `Правило «${rule.name}» без назначения — оно не сработает.` });
    }
    const exit = rule.exit;
    if (exit.kind === "interface" && !interfaces.has(exit.interface ?? "")) {
      warnings.push({ tone: "red", ruleName: rule.name, text:
        `Правило «${rule.name}»: интерфейса выхода ${interfaceCaption(configuration, exit.interface ?? "")} нет в конфигурации.` });
    }
    if (exit.kind === "tunnel" && !clients.has(exit.name ?? "")) {
      warnings.push({ tone: "red", ruleName: rule.name, text:
        `Правило «${rule.name}»: клиентского туннеля ${exit.name} нет в конфигурации.` });
    }
    if (exit.kind === "outbound" && !outbounds.has(exit.tag ?? "")) {
      warnings.push({ tone: "amber", ruleName: rule.name, text: `Правило «${rule.name}»: прокси-выход ${exit.tag} не объявлен.` });
    }
    if (exit.kind === "group" && !groups.has(exit.tag ?? "")) {
      warnings.push({ tone: "amber", ruleName: rule.name, text: `Правило «${rule.name}»: группа ${exit.tag} не объявлена.` });
    }
    if (exit.kind === "tunnel" && !exit.source) {
      warnings.push({ tone: "amber", ruleName: rule.name, text:
        `Правило «${rule.name}»: у выхода через туннель не задан адрес-источник — пакеты уйдут с адресом другого маршрута, и пир их отбросит.` });
    }
    if (exit.kind === "interface" && exit.source && !exit.gateway) {
      warnings.push({ tone: "amber", ruleName: rule.name, text:
        `Правило «${rule.name}»: у выхода через интерфейс не указан шлюз — если вышестоящих роутеров несколько, трафик уйдёт в шлюз по умолчанию.` });
    }
    if (exit.kind === "interface" && exit.gateway) {
      const link = interfaces.get(exit.interface ?? "");
      const inSubnet = (link?.addresses ?? [])
        .filter((address) => !address.includes(":"))
        .some((address) => withinCidr(exit.gateway as string, address));
      if (link && !inSubnet) {
        warnings.push({ tone: "red", ruleName: rule.name, text:
          `Правило «${rule.name}»: шлюз ${exit.gateway} не принадлежит подсетям интерфейса ${interfaceCaption(configuration, link.name)} — шлюз недостижим.` });
      }
    }
    const declaredSets = new Set((configuration.rule_sets ?? []).map((source) => source.name));
    const missingSets = rule.rule_sets.filter((tag) => !declaredSets.has(tag));
    if (missingSets.length) {
      warnings.push({ tone: "red", ruleName: rule.name, text:
        `Правило «${rule.name}»: набор ${missingSets.join(", ")} не объявлен на вкладке «Источники списков».` });
    }
    const declaredGroups = new Set((configuration.rule_groups ?? []).map((group) => group.name));
    const missingGroups = (rule.rule_groups ?? []).filter((tag) => !declaredGroups.has(tag));
    if (missingGroups.length) {
      warnings.push({ tone: "red", ruleName: rule.name, text:
        `Правило «${rule.name}»: группа ${missingGroups.join(", ")} не объявлена на вкладке «Группы списков».` });
    }
    if (rule.ip_cidr.length && rule.ip_cidr.every((cidr) => cidr.includes(":"))) {
      warnings.push({ tone: "amber", ruleName: rule.name, text:
        `Правило «${rule.name}»: только IPv6-адреса — захват и выходы работают по IPv4, правило не сработает.` });
    }
  });
  if (captureOff.size > 0) {
    warnings.push({ tone: "amber", text:
      `Перехват выключен у сегментов: ${[...captureOff].map((name) => interfaceCaption(configuration, name)).join(", ")} — их правила не действуют.` });
  }
  return warnings;
}

/* ------------------------------------------------------------------ */
/* The single «Правила» surface.                                        */
/* ------------------------------------------------------------------ */

export default function RoutingMasterPage() {
  const { configuration, error: apiError, user, versions, busy, saveDraft, setNotice } = useConfiguration();
  const catalog = useQuery({ queryKey: queryKeys.presetCatalog(), queryFn: api.presetCatalog });
  const navigate = useNavigate();
  const editor = useDraftEditor<RoutingRule[]>();
  const [dnsPolicyOpen, setDnsPolicyOpen] = useState(false);
  const [systemInfoOpen, setSystemInfoOpen] = useState(false);
  const [wizardOpen, setWizardOpen] = useState(false);
  const [step, setStep] = useState<WizardStep>(0);
  const [rule, setRule] = useState<RoutingRule>(() => emptyRule());
  const [editingIndex, setEditingIndex] = useState<number | null>(null);
  const [editingSegment, setEditingSegment] = useState<SegmentGroup | null>(null);
  const [deleting, setDeleting] = useState<{ index: number; name: string } | null>(null);
  const [captureBusy, setCaptureBusy] = useState(false);
  const [captureError, setCaptureError] = useState<unknown>(null);
  const [saveIntent, setSaveIntent] = useState<"draft" | "review" | null>(null);
  const saveLock = useRef(false);
  const wizardOwnsEdit = useRef(false);
  // The operator may type a name of their own; then the automatic one stops
  // following the destination.
  const [nameEdited, setNameEdited] = useState(false);
  const peers = devicePeers(configuration);
  const interfaces = subjectInterfaces(configuration);
  const choices = exitChoices(configuration);
  const rules = editor.value ?? configuration.routing_rules ?? [];
  const readOnly = user?.role === "operator";
  const disabled = readOnly || editor.saving || busy || saveIntent !== null;
  const change = (update: Partial<RoutingRule>) => setRule((current) => {
    const next = { ...current, ...update };
    const destinationChanged = update.domain_suffix !== undefined ||
      update.domain_exact !== undefined || update.ip_cidr !== undefined ||
      update.rule_sets !== undefined;
    if (destinationChanged && !nameEdited) {
      const taken = rules.filter((item) => item.name !== current.name).map((item) => item.name);
      next.name = suggestRuleName(next, taken);
    }
    return next;
  });
  const subject = rule.subject;
  const validSubject = subject.kind === "server" ||
    (subject.kind === "device" && peers.some((peer) => peer.subscriber === subject.subscriber && peer.peer === subject.peer)) ||
    (subject.kind === "interface" && interfaces.some((item) => item.name === subject.interface));
  const validDestination = rule.domain_suffix.length + rule.domain_exact.length +
    rule.ip_cidr.length + rule.rule_sets.length + (rule.rule_groups ?? []).length > 0 &&
    domainListValid(rule.domain_suffix) && domainListValid(rule.domain_exact) && cidrListValid(rule.ip_cidr);
  const stepValid = [validSubject, validDestination, exitComplete(rule.exit), nameValid(rule.name)][step];
  const unique = !rules.some((item) => item.name === rule.name);
  const pageValid = rules.every((item, index) => ruleComplete(item) && rules.findIndex((other) => other.name === item.name) === index);
  const wizardValid = validSubject && ruleComplete(rule) && unique && pageValid;
  const resetWizard = () => {
    setStep(0);
    setRule(emptyRule());
    setNameEdited(false);
  };

  // useDraftEditor owns persistence and errors. Observe the saved version on
  // the next render so a newly CREATED draft reaches the global command.
  useEffect(() => {
    if (!saveIntent || editor.saving) return;
    if (editor.error) { setSaveIntent(null); saveLock.current = false; return; }
    if (editor.isEdit) return;
    const saved = versions.find((item) => item.status === "draft");
    if (!saved) return;
    const intent = saveIntent;
    setSaveIntent(null);
    saveLock.current = false;
    resetWizard();
    setWizardOpen(false);
    if (intent === "review") {
      // Saving only records settings in the panel. The review screen owns the
      // one apply command, so the wizard never sends one on its own.
      navigate("/apply");
    }
  }, [saveIntent, editor.saving, editor.error, editor.isEdit, versions, navigate]);

  /** Open the modal wizard. A preselected subject skips the "who" step. */
  const openWizard = (nextSubject?: RoutingSubject) => {
    setRule({ ...emptyRule(), subject: nextSubject ?? { kind: "server" } });
    setNameEdited(false);
    setStep(nextSubject ? 1 : 0);
    wizardOwnsEdit.current = editor.value === null;
    if (wizardOwnsEdit.current) editor.begin(rules);
    setWizardOpen(true);
  };
  const closeWizard = () => {
    setWizardOpen(false);
    resetWizard();
    // Keep edits that predate the wizard; drop only the working copy the wizard
    // created itself so a plain open/cancel leaves no phantom "unsaved" state.
    if (wizardOwnsEdit.current) editor.cancel();
  };
  const saveWizard = (intent: "draft" | "review") => {
    if (disabled || !wizardValid || saveLock.current) return;
    saveLock.current = true;
    setSaveIntent(intent);
    const catalogServices = catalog.data?.services ?? [];
    // Preview and save share the sibling's insertion, so the number shown in
    // "ЧТО будет дальше" is exactly the position the rule is written to.
    const base = editor.value ?? rules;
    const next = insertRoutingRule(base, rule, configuration);
    void editor.save((items) => withDeclaredSources(items, configuration, catalogServices), next);
  };
  // Capture is per segment and must never carry an unrelated rule reorder into
  // the draft. While a working copy exists the toggle is guarded (see below),
  // so this path always persists the confirmed rule list, not `editor.value`.
  const setCapture = async (name: string, on: boolean) => {
    if (readOnly || captureBusy || editor.isEdit) return;
    const ingress = on
      ? [...new Set([...configuration.tproxy.ingress_interfaces, name])]
      : configuration.tproxy.ingress_interfaces.filter((item) => item !== name);
    setCaptureBusy(true);
    setCaptureError(null);
    try {
      await saveDraft({ ...configuration,
        routing_rules: configuration.routing_rules,
        // The contour also needs a resolver listener on every captured segment;
        // without it the generator refuses with `tproxy.dns_split_missing_listener`.
        dns: on && !configuration.dns.interfaces.includes(name)
          ? { ...configuration.dns, interfaces: [...configuration.dns.interfaces, name] }
          : configuration.dns,
        tproxy: { ...configuration.tproxy, enabled: ingress.length > 0, ingress_interfaces: ingress } });
      setNotice("Изменения сохранены. Примените их после проверки.");
    } catch (error) {
      setCaptureError(error);
    } finally {
      setCaptureBusy(false);
    }
  };
  const move = (index: number, direction: -1 | 1) => {
    if (readOnly || editor.saving) return;
    // The sibling guard stops a rule crossing the catch-all; the extra key
    // check keeps a rule inside its own input group.
    if (!canMoveRoutingRule(rules, index, direction)) return;
    const target = index + direction;
    if (subjectKey(rules[target].subject) !== subjectKey(rules[index].subject)) return;
    const reordered = [...rules];
    [reordered[index], reordered[target]] = [reordered[target], reordered[index]];
    editor.setValue(reordered);
  };
  const save = () => {
    if (readOnly || !pageValid) return;
    const catalogServices = catalog.data?.services ?? [];
    void editor.save((items) => withDeclaredSources(items, configuration, catalogServices));
  };
  const final = finalExit(configuration);
  const groups = segmentGroups(configuration, rules);
  const warnings = orderWarnings(configuration, rules);
  const dnsDenied = dnsDeniedSegments(configuration);
  const systemCells: ReactNode[][] = [
    ["—", "Защита устройств абонентов", "заблокировать"],
    ["—", "Конечный выход", final],
  ];
  const systemRows: DataTableRow[] = systemCells;
  // The wizard preview uses the same insertion as save; system rows always
  // come after user rules (ADR-0019: server subject has no source matcher).
  const previewRules = wizardValid && step === 3
    ? insertRoutingRule(rules, rule, configuration) : rules;

  return <RoutingSurface>
    <DnsPolicyDialog open={dnsPolicyOpen} onClose={() => setDnsPolicyOpen(false)} />
    <SegmentEditor configuration={configuration} group={editingSegment} disabled={disabled}
      onClose={() => setEditingSegment(null)} />
    <ErrorNotice error={routingErrorText(apiError)} />
    <ErrorNotice error={routingErrorText(editor.error)} />
    <ErrorNotice error={routingErrorText(captureError)} />
    <Card title="Правила"
      action={!readOnly && <Button variant="contained" onClick={() => openWizard()}>Добавить правило</Button>}>
      <Typography variant="body2" color="text.secondary" className="routing-subtitle">
        Срабатывает первое совпавшее правило. Номера — позиции в общем списке; каждая группа — один вход.
      </Typography>
    </Card>
    {groups.length ? groups.map((group) => {
      const groupKey = subjectKey(group.subject);
      const captureName = group.subject.kind === "interface" ? group.subject.interface : undefined;
      const first = Math.min(...group.rules.map((item) => item.index)) + 1;
      const last = Math.max(...group.rules.map((item) => item.index)) + 1;
      const range = first === last ? `№ ${first}` : `№ ${first}–${last}`;
      const rest = group.rules.find(({ rule }) => isCatchAll(rule));
      const defaultExit = rest ? `Остальное: ${exitLabelFor(rest.rule.exit, configuration)}` : "Нет общего правила";
      const nameSet = new Set(group.rules.map((item) => item.rule.name));
      const inline = warnings.filter((warning) => warning.ruleName && nameSet.has(warning.ruleName));
      const rows: DataTableRow[] = group.rules.map(({ rule: item, index }) => [
        <span className="routing-rule-num">{String(index + 1)}</span>,
        <>{destinationLabel(item)}</>,
        <>{exitLabelFor(item.exit, configuration)}</>,
        <div className="row-actions" key={`${item.name}-${index}`}>
          <Button aria-label={`Правило ${index + 1} выше`} disabled={disabled || index === 0 ||
            !canMoveRoutingRule(rules, index, -1) || subjectKey(rules[index - 1].subject) !== groupKey}
            onClick={() => move(index, -1)}>↑</Button>
          <Button aria-label={`Правило ${index + 1} ниже`} disabled={disabled || index === rules.length - 1 ||
            !canMoveRoutingRule(rules, index, 1) || subjectKey(rules[index + 1].subject) !== groupKey}
            onClick={() => move(index, 1)}>↓</Button>
          <Button disabled={disabled} onClick={() => { setRule({ ...item }); setEditingIndex(index); }}>Изменить</Button>
          <DeleteButton label={`Удалить правило ${item.name}`} disabled={disabled}
            onClick={() => setDeleting({ index, name: item.name })} />
        </div>]);
      return <ExpertDisclosure key={group.key} ariaLabel={`Группа правил: ${group.title}`}
        title={<>
          <strong>{group.title}</strong> <span className="routing-group-range">{range}</span>{" · "}
          <span className="routing-group-exit">{group.unbounded ? "Общее правило" : defaultExit}</span>
          {captureName && " · "}
          {captureName && <span className="routing-group-capture">
            {group.captured ? "Перехват включён" : "Перехват выключен"}</span>}
        </>}>
        <Typography variant="body2" color="text.secondary" className="routing-subtitle">{group.meta}</Typography>
        <div className="routing-group-body">
        <div className="routing-table-wide">
          <DataTable heads={["№", "Условие", "Выход", "Действия"]} rows={rows}
            empty={<InfoNote>Правил у этого входа нет.</InfoNote>} />
        </div>
        {inline.map((warning) => <InfoNote key={warning.text} severity={warning.tone === "red" ? "warning" : "info"}>
          {warning.text}
        </InfoNote>)}
        {captureName && !group.captured && <InfoNote severity="warning">
          Перехват этого сегмента выключен — правила сохранены, но не действуют.
        </InfoNote>}
        {captureName && group.captured && dnsDenied.has(captureName) && <InfoNote severity="warning">
          Сеть сегмента не разрешена резолверу (dns.access_control): клиенты получат отказ DNS.
          <Button onClick={() => setDnsPolicyOpen(true)} disabled={disabled}>Настроить DNS-политику</Button>
        </InfoNote>}
        {captureName && group.captured && (configuration.tproxy.dns.servers ?? []).length === 0 && <InfoNote severity="warning">
          У контура захвата не задана DNS-политика TProxy: применение завершится ошибкой генератора.
          <Button onClick={() => setDnsPolicyOpen(true)} disabled={disabled}>Настроить DNS-политику</Button>
        </InfoNote>}
        {group.unbounded && <InfoNote severity="warning">
          У правила нет привязки к источнику: оно может совпасть и с трафиком сегментов.
          Порядок в общем списке решает, что сработает раньше.
        </InfoNote>}
        {editor.isEdit && <InfoNote severity="warning">
          Есть несохранённые изменения порядка или правил — переключение перехвата заблокировано,
          пока они не сохранены или отменены.
        </InfoNote>}
        <FormActions>
          {!readOnly && <Button onClick={() => openWizard(group.subject)}>
            Добавить в {group.unbounded ? "общие правила" : group.title}</Button>}
          {captureName && <Toggle label="Перехватывать трафик сегмента" value={!!group.captured}
            disabled={disabled || captureBusy || editor.isEdit}
            onChange={(on: boolean) => void setCapture(captureName, on)} />}
          {!readOnly && <Button onClick={() => setEditingSegment(group)}>Изменить политику</Button>}
        </FormActions>
        </div>
      </ExpertDisclosure>;
    }) : <Card title="Правила">
      <EmptyState>Правил маршрутизации пока нет. Добавьте первое правило — оно появится в группе своего входа.</EmptyState>
    </Card>}
    <Card title="Если ничего не совпало"
      action={<Button onClick={() => setSystemInfoOpen(true)}>Системные правила</Button>}>
      <div className="routing-table-wide"><DataTable heads={["#", "Что", "Куда"]} rows={systemRows} /></div>
      <Typography variant="body2" color="text.secondary" className="routing-subtitle">
        Защита устройств абонентов без совпадения блокируется; остальной трафик идёт к конечному выходу.
        Системные строки выполняются после всех пользовательских правил и не редактируются.
      </Typography>
    </Card>
    <Card title="Проверки">
      {warnings.length
        ? <ul className="routing-warnings">{warnings.map((warning) => <li key={warning.text}>
          <Badge tone={warning.tone}>{warning.tone === "red" ? "ошибка" : "внимание"}</Badge>
          <span>{warning.text}</span>
        </li>)}</ul>
        : <InfoNote>Противоречий не найдено.</InfoNote>}
    </Card>
    {editor.isEdit && <EditorFooter saving={editor.saving} valid={pageValid && !readOnly}
      cancel={editor.cancel} save={save} />}

    {/* Creation wizard: modal over the list, so cancel restores the exact
        expanded group and scroll position. */}
    <Dialog open={wizardOpen} onClose={closeWizard} fullWidth maxWidth="md" aria-labelledby="routing-wizard-title">
      <DialogTitle id="routing-wizard-title">{stepTitles[step]}</DialogTitle>
      <DialogContent>
        <WizardProgress steps={["Кому", "Что", "Куда", "Проверка"]} current={step} />
        <Typography variant="body2" color="text.secondary" className="routing-subtitle">{stepSubtitles[step]}</Typography>
        <EditorFieldset disabled={disabled}>
          {step === 0 && <SubjectFields rule={rule} change={change} peers={peers} interfaces={interfaces} />}
          {step === 1 && <DestinationFields rule={rule} change={change} configuration={configuration} />}
          {step === 2 && <ExitFields rule={rule} change={change} choices={choices} />}
          {step === 3 && <FormGrid>
            <FormWide><SummaryPanel>
              <FlowChain label="Путь выбранного трафика" items={[
                { text: subjectLabel(rule.subject, configuration) }, { text: "перехват sing-box" },
                { text: destinationLabel(rule), tone: "purple" }, { text: exitLabelFor(rule.exit, configuration), tone: rule.exit.kind === "block" ? "red" : "green" },
              ]} />
              <FlowChain label="Трафик без совпадения" items={[
                { text: "Устройства без совпадения" }, { text: "заблокировать", tone: "red" },
              ]} />
              <FlowChain label="Остальной трафик" items={[
                { text: "Остальной трафик" }, { text: "оставшиеся правила" }, { text: final },
              ]} />
              <Typography variant="body2" color="text.secondary">
                Всё, что ниже, — правила в порядке применения после сохранения. Первое совпадение выигрывает.
              </Typography>
            </SummaryPanel></FormWide>
            <Field label="Имя правила" value={rule.name} valid={nameValid(rule.name) && unique}
              hint={unique
                ? nameEdited
                  ? "Латиница, цифры и _, до 31 символа"
                  : "Создано по назначению; можно изменить"
                : "Имя уже занято другим правилом"}
              onChange={(name) => { setNameEdited(true); change({ name }); }} />
            <FormWide><InfoNote severity="warning">
              Сохранение записывает настройки в панель. Роутер не меняется до отдельного применения.
              «Сохранить и проверить» открывает обзор изменений без команды роутеру.
            </InfoNote></FormWide>
          </FormGrid>}
        </EditorFieldset>
        <FormActions>
          {step > 0 && <Button disabled={disabled} onClick={() => setStep((step - 1) as WizardStep)}>Назад</Button>}
          {step < 3 && <Button variant="contained" disabled={!stepValid || disabled} onClick={() => setStep((step + 1) as WizardStep)}>Далее</Button>}
        </FormActions>
        {step === 3 && <EditorFooter saving={editor.saving || saveIntent !== null}
          valid={wizardValid && !readOnly && !busy} saveLabel="Сохранить изменения"
          cancel={closeWizard} save={() => saveWizard("draft")}
          action={<Button variant="outlined" disabled={!wizardValid || disabled}
            onClick={() => saveWizard("review")}>Сохранить и проверить</Button>} />}
        <Card title="Что будет дальше">
          <div className="routing-table-wide"><DataTable heads={["Порядок", "Кто / правило", "Условие", "Куда"]}
            rows={[
              ...previewRules.map((item, index) => [String(index + 1), `${item.name} · ${subjectLabel(item.subject, configuration)}`,
                destinationLabel(item), exitLabelFor(item.exit, configuration)]),
              ...systemCells.map((row) => [<Badge key="sys" tone="purple">системное правило</Badge>, ...row.slice(1)]),
            ]} /></div>
          {!previewRules.length && <EmptyState>Правил маршрутизации пока нет. Создайте первое правило.</EmptyState>}
          <Typography variant="body2" color="text.secondary" className="routing-subtitle">
            Защита устройств абонентов без совпадения действует блокировка; остальной трафик идёт по правилам и конечному выходу.
          </Typography>
        </Card>
      </DialogContent>
    </Dialog>

    <Dialog open={editingIndex !== null} onClose={() => { setEditingIndex(null); resetWizard(); }} fullWidth maxWidth="md" aria-labelledby="routing-rule-title">
      <DialogTitle id="routing-rule-title">Правило: {editingIndex !== null ? rules[editingIndex]?.name ?? "" : ""}</DialogTitle>
      <DialogContent>{editingIndex !== null && rules[editingIndex] && <EditorFieldset disabled={disabled}>
        <PageSection title="Кому"><SubjectFields rule={rule} change={change} peers={peers} interfaces={interfaces} /></PageSection>
        <PageSection title="Что"><DestinationFields rule={rule} change={change} configuration={configuration} /></PageSection>
        <PageSection title="Куда"><ExitFields rule={rule} change={change} choices={choices} /></PageSection>
      </EditorFieldset>}</DialogContent>
      <EditorFooter saving={editor.saving} valid={!readOnly && ruleComplete(rule) && validSubject &&
        !rules.some((item, index) => index !== editingIndex && item.name === rule.name)}
        cancel={() => { setEditingIndex(null); resetWizard(); }} save={() => {
          if (readOnly || editingIndex === null || !ruleComplete(rule)) return;
          const next = [...rules]; next[editingIndex] = rule;
          editor.setValue(next); setEditingIndex(null); resetWizard();
        }} />
    </Dialog>
    <Dialog open={systemInfoOpen} onClose={() => setSystemInfoOpen(false)} fullWidth maxWidth="sm" aria-labelledby="routing-system-title">
      <DialogTitle id="routing-system-title">После всех правил</DialogTitle>
      <DialogContent>
        <Typography variant="body2">
          Для устройств абонентов без совпадения действует блокировка. Остальной трафик использует конечный выход — {final}.
        </Typography>
      </DialogContent>
      <EditorFooter saving={false} valid cancel={() => setSystemInfoOpen(false)} save={() => setSystemInfoOpen(false)} saveLabel="Закрыть" />
    </Dialog>
    <ConfirmDialog open={!!deleting} title={`Удалить правило ${deleting?.name ?? ""}?`}
      body="Правило будет удалено из рабочей копии. Изменения действуют только после сохранения и применения."
      confirmLabel="Удалить" cancelLabel="Отмена" danger
      onConfirm={() => { if (deleting && !readOnly) { editor.setValue(rules.filter((_, index) => index !== deleting.index)); setDeleting(null); } }}
      onCancel={() => setDeleting(null)} />
  </RoutingSurface>;
}
