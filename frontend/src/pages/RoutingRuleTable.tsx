import { useEffect, useRef, useState, type ReactNode } from "react";
import { Button, IconButton } from "@mui/material";
import { DataTable, type DataTableRow } from "../components/DataTable";
import { DeleteButton } from "../components/DeleteButton";
import { Field } from "../components/Field";
import { Toggle } from "../components/Toggle";
import { EmptyState } from "../components/EmptyState";
import { canMoveRoutingRule, isCatchAll } from "../routingOrder";
import { canMoveRuleTo, useRuleDrag } from "../hooks/useRuleDrag";
import type { RoutingRule } from "../types";
import type { SegmentGroup } from "./RoutingMaster";
import "./routingRuleTable.css";

type Props = {
  groups: SegmentGroup[];
  rules: RoutingRule[];
  editing: boolean;
  disabled: boolean;
  exitText: (rule: RoutingRule) => string;
  destinationText: (rule: RoutingRule) => string;
  onChange: (value: RoutingRule[] | null) => void;
  onCapture: (name: string, value: boolean) => void;
  onEdit: (index: number) => void;
  onDelete: (index: number) => void;
  policy?: (group: SegmentGroup) => ReactNode;
  details: (group: SegmentGroup) => ReactNode;
};

function destination(rule: RoutingRule, full: string) {
  if (isCatchAll(rule)) return ["Остальное", "0.0.0.0/0"];
  const fields: [string, string[]][] = [
    ["Домены", rule.domain_suffix], ["Точный домен", rule.domain_exact], ["Сеть", rule.ip_cidr],
    ["Списки", rule.rule_sets], ["Группы", rule.rule_groups ?? []],
  ];
  const active = fields.filter(([, items]) => items.length);
  if (active.length !== 1) return [active.length ? "Условия" : "—", full];
  const [label, items] = active[0];
  return [label, items.slice(0, 3).join(", ") + (items.length > 3 ? ` и ещё ${items.length - 3}` : "")];
}

// A move is reversible only while the exact result is still being edited.
// A later edit/delete or a successful save invalidates the previous snapshots.
type Move = { previous: RoutingRule[] | null; result: RoutingRule[]; from: number; to: number };

export function RoutingRuleTable({ groups, rules, editing, disabled, exitText, destinationText,
  onChange, onCapture, onEdit, onDelete, policy, details }: Props) {
  const [expanded, setExpanded] = useState<string[]>([]);
  const [search, setSearch] = useState("");
  const [moves, setMoves] = useState<Move[]>([]);
  const term = search.trim().toLowerCase();
  const locked = disabled || !!term;
  const last = moves.at(-1);
  const undo = editing && last?.result === rules ? last : undefined;
  useEffect(() => {
    if (last && !undo) setMoves([]);
  }, [last, undo]);
  const root = useRef<HTMLDivElement>(null);
  useEffect(() => {
    const body = root.current;
    const actions = body?.closest(".main")?.querySelector(".page-actions");
    if (!body || !actions || typeof ResizeObserver === "undefined") return;
    // The admin action bar can wrap; viewers have no bar at all.
    const update = () => body.style.setProperty("--rule-offset", `${actions.getBoundingClientRect().height}px`);
    update();
    const observer = new ResizeObserver(update);
    observer.observe(actions);
    return () => observer.disconnect();
  }, []);
  const focus = useRef<{ index: number; direction: number } | null>(null);
  useEffect(() => {
    const pending = focus.current;
    if (!pending) return;
    focus.current = null;
    const row = root.current?.querySelector(`[data-rule-index="${pending.index}"]`)?.closest("tr");
    const target = row?.querySelector<HTMLButtonElement>(`[data-direction="${pending.direction}"]:enabled`)
      ?? row?.querySelector<HTMLButtonElement>("[data-direction]:enabled");
    target?.focus({ preventScroll: true });
    target?.scrollIntoView?.({ block: "nearest" });
  }, [rules]);
  function move(from: number, to: number) {
    if (locked || from === to || !canMoveRuleTo(rules, from, to)) return;
    const result = rules.slice();
    result.splice(to, 0, ...result.splice(from, 1));
    setMoves([...moves.slice(-49), { previous: editing ? rules : null, result, from, to }]);
    focus.current = { index: to, direction: Math.sign(to - from) };
    onChange(result);
  }
  const drag = useRuleDrag(rules, locked, move);
  const rows: DataTableRow[] = [];
  let count = 0;
  for (const group of groups) {
    const { key, title, meta, captured } = group;
    const name = group.subject.kind === "interface" ? group.subject.interface : null;
    const visible = !term ? group.rules : group.rules.filter(({ rule }) =>
      [title, meta, rule.name, destinationText(rule), exitText(rule), ...rule.ip_cidr, ...rule.domain_suffix,
        ...rule.domain_exact, ...rule.rule_sets, ...(rule.rule_groups ?? [])]
        .some((value) => value.toLowerCase().includes(term)));
    if (!visible.length) continue;
    count += visible.length;
    const open = !!term || expanded.includes(key);
    const numbers = group.rules.map(({ index }) => index + 1);
    const range = numbers.length > 1 && numbers.at(-1)! - numbers[0] === numbers.length - 1
      ? `${numbers[0]}–${numbers.at(-1)}` : numbers.join(", ");
    const rest = group.rules.find(({ rule }) => isCatchAll(rule));
    rows.push({ key: `header:${key}`, span: true, className: "rule-heading", cells: [
      <div className="rule-group">
        <Button className="rule-fold" aria-label={`Группа правил: ${title}`} aria-expanded={open}
          aria-disabled={!!term} onClick={() => {
            if (!term) setExpanded(open ? expanded.filter((k) => k !== key) : [...expanded, key]);
          }}>
          <span className="rule-name"><strong>{title}</strong><span>№ {range}</span></span>
          <span className="rule-meta"><span>{meta}</span>
            <span>{group.unbounded ? "Общее правило" : rest ? `Остальное: ${exitText(rest.rule)}` : "Нет общего правила"}</span>
          </span>
        </Button>
        {name && <Toggle label={captured ? "Перехват включён" : "Перехват выключен"} context={title}
          value={!!captured} disabled={disabled || editing || drag.from !== null}
          onChange={(on) => onCapture(name, on)} />}
      </div>,
    ] });
    if (!open) continue;
    // Search always shows matching rows, never a partial policy editor.
    const inline = !term && name && policy && (!rest || rest === group.rules.at(-1));
    for (const { rule, index } of visible) {
      if (inline && rest?.index === index) continue;
      const [type, text] = destination(rule, destinationText(rule));
      const movable = !locked && (canMoveRoutingRule(rules, index, 1) || canMoveRoutingRule(rules, index, -1));
      const target = drag.to === index && drag.from !== null && drag.from !== index;
      const classes = ["rule-line", captured === false && "rule-muted", !disabled && "rule-editable",
        isCatchAll(rule) && "rule-rest", drag.from === index && "rule-moving",
        target && (drag.from! < index ? "rule-after" : "rule-before"),
        undo?.to === index && drag.from === null && "rule-moved"].filter(Boolean).join(" ");
      rows.push({ key: `rule:${rule.name}`, className: classes,
        onActivate: disabled ? undefined : () => onEdit(index), cells: [
          <span className="rule-index" data-rule-index={index} data-no-activate>
            {movable && <span className="rule-handle" aria-hidden="true" title="Перетащите правило"
              onPointerDown={(event) => drag.start(event, index)} />}
            <span className="routing-rule-num">{index + 1}</span>
          </span>,
          type,
          <span className="rule-destination" data-type={type}>{text}</span>,
          exitText(rule),
          <div className="rule-actions" data-no-activate>
            {target && <span className="rule-landing">На № {index + 1}</span>}
            {([-1, 1] as const).map((direction) => <IconButton key={direction} size="small"
              data-direction={direction} aria-label={`Правило ${index + 1} ${direction < 0 ? "выше" : "ниже"}`}
              disabled={locked || !canMoveRoutingRule(rules, index, direction)}
              onClick={() => move(index, index + direction)}><span className="rule-chevron" /></IconButton>)}
            <Button size="small" disabled={disabled} onClick={() => onEdit(index)}>Изменить</Button>
            <DeleteButton label={`Удалить правило ${rule.name}`} disabled={disabled} onClick={() => onDelete(index)} />
          </div>,
        ] });
    }
    rows.push({ key: `details:${key}`, className: "rule-details", span: true, cells: [<>
      {inline && policy?.(group)}
      {details(group)}
    </>] });
  }
  const anyOpen = groups.some(({ key }) => expanded.includes(key));
  return <div ref={root} className="routing-group-body">
    <div className="rule-tools">
      <Field label="Поиск правил" type="search" value={search} onChange={setSearch} autoComplete="off"
        placeholder="Сеть, назначение или выход…" />
      <span role="status">{term ? `Найдено: ${count} из ${rules.length}` : `Правил: ${rules.length}`}</span>
      {term ? <Button onClick={() => setSearch("")}>Очистить поиск</Button> :
        <Button onClick={() => setExpanded(anyOpen ? [] : groups.map(({ key }) => key))}>
          {anyOpen ? "Свернуть все" : "Раскрыть все"}</Button>}
      {undo && <Button disabled={locked} onClick={() => {
        setMoves(moves.slice(0, -1));
        focus.current = { index: undo.from, direction: Math.sign(undo.to - undo.from) };
        onChange(undo.previous);
      }}>Отменить перемещение</Button>}
    </div>
    {term && <p className="routing-subtitle">Чтобы изменить порядок, очистите поиск.</p>}
    <DataTable heads={["№", "Тип", "Назначение", "Выход", "Действия"]} rows={rows}
      empty={<EmptyState>Правила не найдены. Измените запрос.</EmptyState>} />
  </div>;
}
