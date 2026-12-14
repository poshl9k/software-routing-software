import { useId, useState } from "react";
import { Button } from "@mui/material";
import { ConfirmDialog } from "../components/ConfirmDialog";
import { DeleteButton } from "../components/DeleteButton";
import { ExpertDisclosure } from "../components/ExpertDisclosure";
import { Field } from "../components/Field";
import { FormActions, FormGrid } from "../components/Form";
import { Select } from "../components/Select";
import { addressValid } from "../components/validators";
import { isCatchAll } from "../routingOrder";
import type { Configuration, RoutingExit, RoutingRule } from "../types";
import type { ExitChoices, SegmentGroup } from "./RoutingMaster";

function exitKey(exit: RoutingExit) {
  switch (exit.kind) {
    case "interface": return `interface:${exit.interface}`;
    case "tunnel": return `tunnel:${exit.name}`;
    case "group": case "outbound": return `${exit.kind}:${exit.tag}`;
    default: return exit.kind;
  }
}

export function validSegmentExit(rule: RoutingRule) {
  const { exit } = rule;
  if (rule.subject.kind !== "interface" || !isCatchAll(rule) || exit.kind !== "interface") return true;
  return (!exit.source || (addressValid(exit.source) && !!exit.gateway)) &&
    (!exit.gateway || addressValid(exit.gateway));
}

type Preset = { title: string; rest?: RoutingExit; ru?: RoutingExit };

/** Edit the page's working copy, never a second draft or a copy of the ordering. */
export function SegmentEditor({ configuration, choices, group, rules, disabled, onChange, onEdit, onDelete }: {
  configuration: Configuration;
  choices: ExitChoices;
  group: SegmentGroup;
  rules: RoutingRule[];
  disabled: boolean;
  onChange: (rules: RoutingRule[]) => void;
  onEdit: (index: number) => void;
  onDelete: (index: number) => void;
}) {
  const listId = useId();
  const [pending, setPending] = useState<Preset | null>(null);
  if (group.subject.kind !== "interface") return null;
  const name = group.subject.interface;
  const last = group.rules.at(-1)!;
  const rest = isCatchAll(last.rule) ? last.rule : undefined;
  const link = rest?.exit.kind === "interface" ? rest.exit : null;
  const direct: RoutingExit = { kind: "direct" };
  const tunnels = choices.clientTunnels.map(({ value, label }) => {
    const tunnel = configuration.tunnels.find(item => item.name === value);
    const source = configuration.interfaces.find(item => item.name === tunnel?.interface)
      ?.addresses.find(address => !address.includes(":"))?.split("/")[0];
    return { label: `Туннель ${label}`, exit: { kind: "tunnel", name: value, source } as const };
  });
  const interfaces = choices.interfaces.filter(({ value }) =>
    configuration.interfaces.some(item => item.name === value && item.addresses.length));
  const targets: { label: string; exit: RoutingExit }[] = [
    { label: "Напрямую", exit: direct }, { label: "Заблокировать", exit: { kind: "block" } },
    ...tunnels,
    ...interfaces.map(item => ({ label: `Интерфейс ${item.label}`, exit: { kind: "interface", interface: item.value } as const })),
    ...choices.outbounds.map(item => ({ label: `Прокси ${item.label}`, exit: { kind: "outbound", tag: item.value } as const })),
    ...choices.groups.map(item => ({ label: `Группа ${item.label}`, exit: { kind: "group", tag: item.value } as const })),
  ];
  const selected = rest ? exitKey(rest.exit) : "";
  const options = targets.map(({ label, exit }) => ({ label, value: exitKey(exit) }));
  if (selected && !options.some(item => item.value === selected)) {
    options.push({ label: `Недоступен: ${selected}`, value: selected });
  }
  const own = new Set(group.rules.map(entry => entry.index));
  const others = rules.filter((_, index) => !own.has(index));
  function makeRule(exit: RoutingExit, list?: string): RoutingRule {
    const base = `${name}_${list ? "ru" : "rest"}`.replace(/[^a-zA-Z0-9_]/g, "_").replace(/^[^a-zA-Z]/, "r_");
    const taken = new Set((list ? others : rules.filter(item => item !== rest)).map(item => item.name));
    let id = base;
    for (let n = 2; taken.has(id); n++) id = `${base}_${n}`;
    return { name: id, subject: group.subject, exit, domain_suffix: [], domain_exact: [],
      ip_cidr: list ? [] : ["0.0.0.0/0"], rule_sets: list ? [list] : [] };
  }
  function setExit(exit: RoutingExit) {
    const next = rules.slice();
    if (rest) next[last.index] = { ...rest, exit };
    else next.splice(last.index + 1, 0, makeRule(exit));
    onChange(next);
  }
  const ruList = configuration.rule_sets.find(item => /(^|[-_])ru($|[-_])/i.test(item.name));
  const wan = interfaces.find(item => configuration.interfaces.some(i => i.name === item.value && i.zone === "wan"));
  const tunnel = tunnels.find(item => item.exit.source);
  const presets: Preset[] = [
    { title: "Весь трафик напрямую", rest: direct },
    { title: "Весь трафик через туннель", rest: tunnel?.exit },
    { title: "РФ напрямую, остальное через туннель", ru: direct, rest: ruList && tunnel?.exit },
    { title: "РФ через WAN, остальное через туннель", ru: wan && { kind: "interface", interface: wan.value },
      rest: wan && ruList && tunnel?.exit },
  ];
  function replaceRules() {
    if (disabled || !pending?.rest || (pending.ru && !ruList)) return;
    const replacement = [makeRule(pending.rest)];
    if (pending.ru && ruList) replacement.unshift(makeRule(pending.ru, ruList.name));
    const anchor = group.rules[0].index;
    onChange([...others.slice(0, anchor), ...replacement, ...others.slice(anchor)]);
    setPending(null);
  }
  const labelFor = (exit: RoutingExit) => options.find(item => item.value === exitKey(exit))?.label;
  return <div className="segment-policy" role="group" aria-label={`Политика ${group.title}`}>
    <FormGrid>
      <Select label="Остальной трафик" value={selected} disabled={disabled} options={options}
        placeholder={!rest ? { label: "Нет правила", disabled: true } : undefined}
        onChange={value => {
          const target = targets.find(item => exitKey(item.exit) === value);
          if (target) setExit(target.exit);
        }} />
      {rest && <FormActions>
        <Button disabled={disabled} onClick={() => onEdit(last.index)}>Изменить правило № {last.index + 1}</Button>
        <DeleteButton disabled={disabled} label={`Удалить правило ${rest.name}`} onClick={() => onDelete(last.index)} />
      </FormActions>}
      {link && <>
        <Field label="Адрес-источник" disabled={disabled} value={link.source ?? ""} autoComplete="off"
          valid={!link.source || addressValid(link.source)} inputProps={{ list: listId }}
          hint={link.source && !addressValid(link.source) ? "Укажите IP без маски" : undefined}
          onChange={value => setExit({ ...link, source: value.trim() || undefined })} />
        <datalist id={listId}>{choices.sourceAddresses.map(item =>
          <option key={item.value} value={item.value} label={item.label} />)}</datalist>
        <Field label="Шлюз" disabled={disabled} value={link.gateway ?? ""} autoComplete="off"
          valid={link.gateway ? addressValid(link.gateway) : !link.source}
          hint={link.source && !link.gateway ? "Укажите шлюз" : link.gateway && !addressValid(link.gateway) ? "Укажите IP шлюза" : undefined}
          onChange={value => setExit({ ...link, gateway: value.trim() || undefined })} />
      </>}
    </FormGrid>
    <ExpertDisclosure title="Пресеты">
      <FormActions>{presets.map(preset => <Button key={preset.title} disabled={disabled || !preset.rest}
        onClick={() => setPending(preset)}>{preset.title}</Button>)}</FormActions>
    </ExpertDisclosure>
    {pending?.rest && <ConfirmDialog open title={`Заменить правила ${group.title}?`} danger
      body={<>{pending.ru && <div>{ruList?.name}: {labelFor(pending.ru)}</div>}
        <div>{pending.ru ? "Остальной трафик" : "Весь трафик"}: {labelFor(pending.rest)}</div></>}
      confirmLabel="Заменить" cancelLabel="Отмена" onConfirm={replaceRules} onCancel={() => setPending(null)} />}
  </div>;
}
