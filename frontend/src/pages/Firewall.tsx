import { useState } from "react";
import { Alert, Button, Dialog, DialogContent, DialogTitle } from "@mui/material";
import { useConfiguration } from "../state";
import { api } from "../api";
import type { ImportPreview } from "../types";
import type { Configuration, FirewallRule, Alias } from "../types";
import { Badge } from "../components/Badge";
import { Card } from "../components/Card";
import { DataTable } from "../components/DataTable";
import { DeleteButton } from "../components/DeleteButton";
import { EmptyState } from "../components/EmptyState";
import { ValueTabs } from "../components/Tabs";
import { ErrorNotice } from "../components/ErrorNotice";
import { InfoNote } from "../components/InfoNote";
import { PageHeader } from "../components/PageHeader";
import { PageSection } from "../components/PageSection";
import { Field } from "../components/Field";
import { Select, SelectField, InterfaceSelect, interfaceLabel } from "../components/Select";
import { Toggle } from "../components/Toggle";
import { EditorFooter, EditorFieldset } from "../components/EditorShell";
import { FormGrid } from "../components/Form";
import {
  nameValid,
  endpointValid,
  ipValid,
  portValid,
  addressElementValid,
  portElementValid,
} from "../components/validators";
import { useDraftEditor } from "../hooks/useDraftEditor";

type Editable = Pick<
  Configuration,
  | "firewall_rules"
  | "port_forwards"
  | "outbound_nat"
  | "outbound_nat_mode"
  | "aliases"
>;
const ruleActions: { value: FirewallRule["action"]; label: string }[] = [
  { value: "pass", label: "Разрешить" },
  { value: "block", label: "Запретить" },
  { value: "reject", label: "Отклонить с ответом" },
];
const ruleActionLabel = (action: FirewallRule["action"]) =>
  ruleActions.find((option) => option.value === action)?.label ?? action;
const endpointLabel = (value: string) =>
  value === "any" ? "Любой"
    : value === "zone:lan" ? "Домашняя сеть"
    : value === "zone:router" ? "Роутер"
    : value.startsWith("zone:") ? `Зона ${value.slice(5)}`
    : value;

const protocols: { value: FirewallRule["protocol"]; label: string }[] = [
  { value: "any", label: "any" },
  { value: "tcp", label: "tcp" },
  { value: "udp", label: "udp" },
  { value: "tcp_udp", label: "TCP/UDP" },
  { value: "icmp", label: "icmp" },
  { value: "ipv6-icmp", label: "ipv6-icmp" },
];
const uniqueName = (name: string, rows: { name: string }[]) =>
  nameValid(name) && rows.filter((r) => r.name === name).length === 1;
const aliasValid = (a: Alias, aliases: Alias[]) =>
  uniqueName(a.name, aliases) &&
  a.elements
    .filter(Boolean)
    .every(a.type === "address" ? addressElementValid : portElementValid) &&
  a.includes.filter(Boolean).every(nameValid);

export default function Firewall() {
  const {
    configuration: c,
    version,
    saveDraft,
    error: apiError,
    draftDirty,
  } = useConfiguration();
  const editor = useDraftEditor<Editable>();
  const [exportFormat,setExportFormat]=useState<"json"|"txt"|"csv">("json"); const [importText,setImportText]=useState(""); const [preview,setPreview]=useState<ImportPreview|null>(null); const [importMode,setImportMode]=useState<"replace"|"skip">("skip");
  const downloadAliases=async()=>{editor.setError(null);try{const blob=await api.exportAliases(exportFormat,null);const url=URL.createObjectURL(blob);const a=document.createElement("a");a.href=url;a.download=`aliases.${exportFormat}`;a.click();URL.revokeObjectURL(url);}catch(e){editor.setError(e);}};
  const previewAliases=async(data:string)=>{editor.setError(null);try{let body:{aliases:Alias[]}|{data:string}={data};try{const parsed=JSON.parse(data);const imported=Array.isArray(parsed)?parsed:parsed?.aliases;if(Array.isArray(imported))body={aliases:imported as Alias[]};}catch{/* TXT/CSV input */}setPreview(await api.previewAliases(body));}catch(e){editor.setError(e);}};
  const importAliases=async()=>{if(!preview)return;editor.setError(null);try{await api.importAliases(preview.aliases,importMode);const aliases=importMode==="replace"?preview.aliases:[...c.aliases,...preview.aliases.filter(a=>!c.aliases.some(x=>x.name===a.name))];await saveDraft({...c,aliases});editor.setValue(editor.value?{...editor.value,aliases}:null);setPreview(null);}catch(e){editor.setError(e);}};
  const [tab, setTab] = useState("Правила");
  const [interfaceChoice, setInterfaceChoice] = useState("");
  const [composerIndex, setComposerIndex] = useState<number | null>(null);
  // Server tunnels that open their listen port on the WAN (generated rules).
  const openTunnels = c.tunnels.filter(
    (t) => t.role === "server" && t.open_port && t.listen_port,
  );
  const rows: Editable = editor.value ?? c;
  const isEditMode = editor.isEdit;
  const patch = (value: Partial<Editable>) => editor.setValue({ ...rows, ...value });
  const assigned = c.interfaces.filter((i) => !!i.zone);
  const preferred = assigned.find((i) => i.zone === "wan") ?? assigned[0];
  const specialTabs = ["Правила", "Port Forward", "Outbound NAT", "Псевдонимы"];
  const activeInterface = assigned.find((i) => i.name === interfaceChoice)?.name ?? preferred?.name ?? "";
  const selectedInterface = assigned.find((i) => i.name === activeInterface);
  const wan = c.interfaces.filter((i) => i.zone === "wan").map((i) => i.name);
  const rules = rows.firewall_rules
    .map((r, index) => ({ ...r, index }))
    .filter((r) => r.ingress_interface === activeInterface)
    .sort((a, b) => a.order - b.order);
  const orphanRules = rows.firewall_rules.filter(
    (r) => !assigned.some((i) => i.name === r.ingress_interface),
  );
  const updateRule = (index: number, value: Partial<FirewallRule>) =>
    patch({
      firewall_rules: rows.firewall_rules.map((r, i) =>
        i === index ? { ...r, ...value } : r,
      ),
    });
  const setInterfaceRules = (ordered: FirewallRule[]) =>
    patch({
      firewall_rules: [
        ...rows.firewall_rules.filter((r) => r.ingress_interface !== activeInterface),
        ...ordered.map((r, order) => ({ ...r, order })),
      ],
    });
  const allValid =
    rows.firewall_rules.every(
      (r) =>
        assigned.some((i) => i.name === r.ingress_interface) &&
        uniqueName(r.name, rows.firewall_rules) &&
        endpointValid(r.src) &&
        endpointValid(r.dst),
    ) &&
    rows.port_forwards.every(
      (p) =>
        uniqueName(p.name, rows.port_forwards) &&
        wan.includes(p.interface) &&
        portValid(p.external_port) &&
        portValid(p.target_port) &&
        ipValid(p.target) &&
        (!p.wan_address || ipValid(p.wan_address)),
    ) &&
    rows.outbound_nat.every(
      (n) =>
        uniqueName(n.name, rows.outbound_nat) &&
        nameValid(n.egress_zone) &&
        endpointValid(n.src) &&
        endpointValid(n.dst) &&
        (n.translation === "primary" || ipValid(n.translation)),
    ) &&
    rows.aliases.every((a) => aliasValid(a, rows.aliases));
  const save = async () => {
    if (!allValid) return;
    await editor.save((value) => ({
      ...c,
      ...value,
      aliases: value.aliases.map((a) => ({
        ...a,
        elements: a.elements.filter(Boolean),
        includes: a.includes.filter(Boolean),
      })),
    }));
  };
  const remove = (fn: () => void, label: string) => (
    <DeleteButton label={label} onClick={fn} />
  );
  return (
    <>
      <PageHeader>Firewall</PageHeader>
      {composerIndex === null && <ErrorNotice error={editor.error ?? apiError} />}
      {!isEditMode && (
        <div className="toolbar-actions">
          <Button
            disabled={!version}
            onClick={() => {
              editor.begin({
                firewall_rules: c.firewall_rules,
                port_forwards: c.port_forwards,
                outbound_nat: [...c.outbound_nat].sort(
                  (a, b) => a.order - b.order,
                ),
                outbound_nat_mode: c.outbound_nat_mode,
                aliases: c.aliases,
              });
            }}
          >
            Редактировать
          </Button>
        </div>
      )}
      {orphanRules.length > 0 && (
        <InfoNote severity="warning">
          Правила ссылаются на интерфейс без зоны или отсутствующий интерфейс:{" "}
          {orphanRules.map((r) => `${r.name || "без имени"} → ${r.ingress_interface}`).join("; ")}.
          Назначьте ему зону в разделе «Сеть» или удалите эти правила.
        </InfoNote>
      )}
      <ValueTabs
        value={tab}
        change={(value) => { setTab(value); setComposerIndex(null); }}
        tabs={specialTabs.map((value) => ({ value, label: value }))}
      />
      <EditorFieldset disabled={editor.saving}>
        {tab === "Правила" && assigned.length === 0 && (
          <Card title="Правила firewall">
            <InfoNote>
              Правила привязываются к интерфейсу входа. Назначьте зону хотя бы одному
              интерфейсу в разделе «Сеть» — после этого появится выбор интерфейса.
            </InfoNote>
          </Card>
        )}
        {tab === "Правила" && selectedInterface && (
          <Card title="Правила firewall">
            <Select
              label="Интерфейс"
              value={activeInterface}
              options={assigned.map((i) => ({ value: i.name, label: interfaceLabel(i.name, c.interfaces) }))}
              onChange={(value) => { setInterfaceChoice(value); setComposerIndex(null); }}
              sx={{ maxWidth: 380, mb: 2 }}
            />
            <InfoNote>
              Правила проверяются сверху вниз; первое совпадение решает. Затем запретить всё остальное.
              «Куда: Роутер» (zone:router) — трафик на сам роутер.
            </InfoNote>
            {selectedInterface.zone === "wan" && openTunnels.length > 0 && (
              <InfoNote>
                Сгенерированные правила туннелей (не редактируются здесь):{" "}
                {openTunnels
                  .map((t) => `${t.name} — udp/${t.listen_port} accept`)
                  .join("; ")}
              </InfoNote>
            )}
            {rules.length === 0 ? (
              <EmptyState title="Нет правил.">
                Действует только неявное правило: запретить всё остальное.
              </EmptyState>
            ) : (
              <div className="table-wide">
                <DataTable
                  heads={["№", "Имя", "Действие", "Протокол", "Откуда", "Куда", "Порт", "Состояние", "Действия"]}
                  rows={[
                  ...rules.map((r, position) => [
                    position + 1,
                    r.name || "Без имени",
                    ruleActionLabel(r.action),
                    r.protocol.toUpperCase(),
                    endpointLabel(r.src),
                    endpointLabel(r.dst),
                    r.destination_ports,
                    r.enabled ? (r.log ? "Включено · журнал" : "Включено") : "Выключено",
                    isEditMode ? <>
                      <Button onClick={() => setComposerIndex(r.index)}>Изменить</Button>
                      {remove(() => {
                        setInterfaceRules(rules.filter(item => item.index !== r.index).map(({ index: _index, ...rule }) => rule));
                        if (composerIndex === r.index) setComposerIndex(null);
                      }, `Удалить правило ${r.name || `#${position + 1}`}`)}
                    </> : null,
                  ]),
                  [null, null, "Запретить (по умолчанию)", null, null, null, null, null, null],
                ]}
                />
              </div>
            )}
            {isEditMode && <Button onClick={() => {
              const next = rows.firewall_rules.length;
              patch({ firewall_rules: [...rows.firewall_rules, { name: "", ingress_interface: activeInterface,
                protocol: "any", src: "any", dst: "any", destination_ports: null,
                action: "block", order: Math.max(-1, ...rules.map(r => r.order)) + 1,
                enabled: false, log: false, counters: { states: 0, packets: 0, bytes: 0 },
              }] }); setComposerIndex(next);
            }}>Добавить правило</Button>}
            {selectedInterface.zone === "lan" && (
              <Badge>
                Anti-lockout: доступ к панели с lan —{" "}
                {c.anti_lockout ? "вкл" : "выкл"}
              </Badge>
            )}
          </Card>
        )}
        {tab === "Port Forward" && (
          <Card title="Port Forward">
            <DataTable
              heads={[
                "Имя",
                "Интерфейс",
                "Протокол",
                "Внешний порт",
                "Цель",
                "Порт цели",
                "WAN-адрес",
                "",
              ]}
              rows={rows.port_forwards.map((p, index) => {
                const update = (v: Partial<typeof p>) =>
                  patch({
                    port_forwards: rows.port_forwards.map((row, i) =>
                      i === index ? { ...row, ...v } : row,
                    ),
                  });
                return isEditMode
                  ? [
                      <Field
                        ariaLabel="Имя Port Forward"
                        value={p.name}
                        valid={uniqueName(p.name, rows.port_forwards)}
                        onChange={(name) => update({ name })}
                      />,
                      <InterfaceSelect
                        ariaLabel="WAN-интерфейс"
                        value={p.interface}
                        interfaces={c.interfaces.filter((i) => i.zone === "wan")}
                        emptyLabel="Выберите интерфейс"
                        error={!p.interface}
                        helperText={!p.interface ? "Выберите значение" : undefined}
                        onChange={(value) => update({ interface: value })}
                      />,
                      <SelectField
                        ariaLabel="Протокол"
                        value={p.protocol}
                        options={["tcp", "udp"]}
                        onChange={(protocol) => update({ protocol })}
                      />,
                      <Field
                        ariaLabel="Внешний порт"
                        type="number"
                        value={p.external_port}
                        valid={portValid(p.external_port)}
                        onChange={(v) => update({ external_port: Number(v) })}
                      />,
                      <Field
                        ariaLabel="Цель"
                        value={p.target}
                        valid={ipValid(p.target)}
                        onChange={(target) => update({ target })}
                      />,
                      <Field
                        ariaLabel="Порт цели"
                        type="number"
                        value={p.target_port}
                        valid={portValid(p.target_port)}
                        onChange={(v) => update({ target_port: Number(v) })}
                      />,
                      <Field
                        ariaLabel="WAN-адрес (опционально)"
                        value={p.wan_address ?? ""}
                        valid={!p.wan_address || ipValid(p.wan_address)}
                        onChange={(v) => update({ wan_address: v || null })}
                      />,
                      <>
                        <Toggle
                          label="Включено"
                          value={p.enabled}
                          onChange={(enabled) => update({ enabled })}
                        />
                        {remove(
                          () =>
                            patch({
                              port_forwards: rows.port_forwards.filter(
                                (_, i) => i !== index,
                              ),
                            }),
                          `Удалить перенаправление портов ${p.name || `#${index + 1}`}`,
                        )}
                      </>,
                    ]
                  : [
                      p.name,
                      p.interface,
                      p.protocol,
                      p.external_port,
                      p.target,
                      p.target_port,
                      p.wan_address ?? "основной",
                      <Badge>авто{!p.enabled && " · выкл"}</Badge>,
                    ];
              })}
            />
            {isEditMode && (
              <Button
                onClick={() =>
                  patch({
                    port_forwards: [
                      ...rows.port_forwards,
                      {
                        name: "",
                        interface: wan[0] ?? "",
                        protocol: "tcp",
                        external_port: 80,
                        target: "",
                        target_port: 80,
                        wan_address: null,
                        enabled: true,
                      },
                    ],
                  })
                }
              >
                + Добавить Port Forward
              </Button>
            )}
            <p className="sub">
              Port forward приоритетнее локальных сервисов роутера на том же
              порту. FW-правило создаётся автоматически.
            </p>
          </Card>
        )}
        {tab === "Outbound NAT" && (
          <Card title="Outbound NAT">
            {isEditMode ? (
              <SelectField
                label="Режим NAT"
                value={rows.outbound_nat_mode}
                options={["automatic", "hybrid", "manual", "disabled"]}
                onChange={(outbound_nat_mode) => patch({ outbound_nat_mode })}
              />
            ) : (
              <Badge>{rows.outbound_nat_mode}</Badge>
            )}
            <DataTable
              heads={[
                "Имя",
                "Зона выхода",
                "Источник",
                "Назначение",
                "Протокол",
                "Translation",
                "Do not NAT",
                "",
              ]}
              rows={rows.outbound_nat.map((n, index) => {
                const update = (v: Partial<typeof n>) =>
                  patch({
                    outbound_nat: rows.outbound_nat.map((row, i) =>
                      i === index ? { ...row, ...v } : row,
                    ),
                  });
                return isEditMode
                  ? [
                      <Field
                        ariaLabel="Имя NAT"
                        value={n.name}
                        valid={uniqueName(n.name, rows.outbound_nat)}
                        onChange={(name) => update({ name })}
                      />,
                      <Field
                        ariaLabel="Зона выхода"
                        value={n.egress_zone}
                        valid={nameValid(n.egress_zone)}
                        onChange={(egress_zone) => update({ egress_zone })}
                      />,
                      <Field
                        ariaLabel="Источник NAT"
                        value={n.src}
                        valid={endpointValid(n.src)}
                        hint="any, IP/CIDR, @алиас, zone:lan"
                        onChange={(src) => update({ src })}
                      />,
                      <Field
                        ariaLabel="Назначение NAT"
                        value={n.dst}
                        valid={endpointValid(n.dst)}
                        hint="any, IP/CIDR, @алиас, zone:lan"
                        onChange={(dst) => update({ dst })}
                      />,
                      <SelectField
                        ariaLabel="Протокол NAT"
                        value={n.protocol}
                        options={["any", "tcp", "udp", "icmp"]}
                        onChange={(protocol) => update({ protocol })}
                      />,
                      <Field
                        ariaLabel="Translation"
                        value={n.translation}
                        valid={
                          n.translation === "primary" || ipValid(n.translation)
                        }
                        hint="primary или IP-адрес"
                        onChange={(translation) => update({ translation })}
                      />,
                      <Toggle
                        label="Do not NAT"
                        value={n.do_not_nat}
                        onChange={(do_not_nat) => update({ do_not_nat })}
                      />,
                      remove(
                        () =>
                          patch({
                            outbound_nat: rows.outbound_nat.filter(
                              (_, i) => i !== index,
                            ),
                          }),
                        `Удалить правило NAT ${n.name || `#${index + 1}`}`,
                      ),
                    ]
                  : [
                      n.name,
                      n.egress_zone,
                      n.src,
                      n.dst,
                      n.protocol,
                      n.translation,
                      n.do_not_nat ? "да" : "нет",
                      "",
                    ];
              })}
            />
            {isEditMode && (
              <Button
                onClick={() =>
                  patch({
                    outbound_nat: [
                      ...rows.outbound_nat,
                      {
                        name: "",
                        egress_zone: "wan",
                        src: "any",
                        dst: "any",
                        protocol: "any",
                        translation: "primary",
                        do_not_nat: false,
                        order:
                          Math.max(
                            -1,
                            ...rows.outbound_nat.map((n) => n.order),
                          ) + 1,
                      },
                    ],
                  })
                }
              >
                + Добавить NAT
              </Button>
            )}
            <p className="sub">
              First match wins. Путь выбирает таблица маршрутизации.
            </p>
          </Card>
        )}
        {tab === "Псевдонимы" && (
          <Card title="Псевдонимы (алиасы)">
            <div className="footer-actions"><Select label="Формат экспорта" value={exportFormat} options={[{value:"json",label:"JSON"},{value:"txt",label:"TXT"},{value:"csv",label:"CSV"}]} onChange={v=>setExportFormat(v as "json"|"txt"|"csv")}/><Button onClick={()=>void downloadAliases()}>Экспорт</Button></div>
            <div className="footer-actions"><Button component="label">Выбрать файл<input hidden type="file" accept=".json,.txt,.csv,text/plain,application/json" onChange={e=>{const file=e.target.files?.[0];if(file)void file.text().then(text=>{setImportText(text);void previewAliases(text);});}}/></Button><Field label="Данные для импорта (TXT/CSV)" multiline value={importText} onChange={setImportText}/><Button onClick={()=>void previewAliases(importText)}>Предпросмотр</Button></div>
            {preview&&<><DataTable heads={["Строка","Ошибка"]} rows={preview.errors.map(x=>[x.line,x.message])}/><DataTable heads={["Имя","Тип","Элементы","Includes"]} rows={preview.aliases.map(a=>[a.name,a.type,a.elements.join(", "),a.includes.join(", ")])}/><div className="footer-actions"><Select label="Режим импорта" value={importMode} options={[{value:"replace",label:"Заменить"},{value:"skip",label:"Пропустить совпадения"}]} onChange={v=>setImportMode(v as "replace"|"skip")}/><Button disabled={!preview.ok||preview.errors.length>0} onClick={()=>void importAliases()}>Импортировать и сохранить</Button></div>{!preview.ok&&<Alert severity="warning">Исправьте ошибки импорта перед продолжением.</Alert>}</>}
            <DataTable
              heads={["Имя", "Тип", "Содержимое", "Вложение", ""]}
              rows={rows.aliases.map((a, index) => {
                const update = (v: Partial<Alias>) =>
                  patch({
                    aliases: rows.aliases.map((row, i) =>
                      i === index ? { ...row, ...v } : row,
                    ),
                  });
                return isEditMode
                  ? [
                      <Field
                        ariaLabel="Имя алиаса"
                        value={a.name}
                        valid={uniqueName(a.name, rows.aliases)}
                        hint="Латиница, цифры, _; до 31 символа; уникальное имя"
                        onChange={(name) => update({ name })}
                      />,
                      <SelectField
                        ariaLabel="Тип алиаса"
                        value={a.type}
                        options={["address", "port"]}
                        onChange={(type) => update({ type })}
                      />,
                      <Field
                        ariaLabel="Элементы (построчно)"
                        multiline
                        value={a.elements.join("\n")}
                        valid={a.elements
                          .filter(Boolean)
                          .every(
                            a.type === "address"
                              ? addressElementValid
                              : portElementValid,
                          )}
                        hint={
                          a.type === "address"
                            ? "IP, CIDR или IP-IP"
                            : "tcp/80, udp/53, tcp/1000-2000"
                        }
                        onChange={(v) => update({ elements: v.split("\n") })}
                      />,
                      <Field
                        ariaLabel="Includes (построчно)"
                        multiline
                        value={a.includes.join("\n")}
                        valid={a.includes.filter(Boolean).every(nameValid)}
                        onChange={(v) => update({ includes: v.split("\n") })}
                      />,
                      remove(
                        () =>
                          patch({
                            aliases: rows.aliases.filter((_, i) => i !== index),
                          }),
                        `Удалить псевдоним ${a.name || `#${index + 1}`}`,
                      ),
                    ]
                  : [
                      a.name,
                      a.type,
                      a.elements.join(", "),
                      a.includes.join(", "),
                      "",
                    ];
              })}
            />
            {isEditMode && (
              <Button
                onClick={() =>
                  patch({
                    aliases: [
                      ...rows.aliases,
                      { name: "", type: "address", elements: [], includes: [] },
                    ],
                  })
                }
              >
                + Добавить алиас
              </Button>
            )}
          </Card>
        )}
      </EditorFieldset>
      {isEditMode && tab === "Правила" && composerIndex !== null && rows.firewall_rules[composerIndex]?.ingress_interface === activeInterface && (() => {
        const r = rows.firewall_rules[composerIndex];
        const position = rules.findIndex(item => item.index === composerIndex);
        return <Dialog open onClose={editor.saving ? undefined : () => setComposerIndex(null)} fullWidth maxWidth="md" aria-labelledby="firewall-rule-editor-title">
          <DialogTitle id="firewall-rule-editor-title">Правило: {r.name || "Новое правило"}</DialogTitle>
          <DialogContent>
            <ErrorNotice error={editor.error} />
            <EditorFieldset disabled={editor.saving}>
              <PageSection title="Идентификация"><FormGrid>
                <Field label="Имя" value={r.name} valid={uniqueName(r.name, rows.firewall_rules)} onChange={name => updateRule(composerIndex, { name })} />
                <Toggle label="Включено" value={r.enabled} onChange={enabled => updateRule(composerIndex, { enabled })} />
              </FormGrid></PageSection>
              <PageSection title="Условие"><FormGrid>
                <Field label="Откуда" value={r.src} valid={endpointValid(r.src)} hint="any, IP/CIDR, @алиас, zone:lan (сеть), zone:router (роутер)" onChange={src => updateRule(composerIndex, { src })} />
                <Field label="Куда" value={r.dst} valid={endpointValid(r.dst)} hint="any, IP/CIDR, @алиас, zone:lan (сеть), zone:router (роутер)" onChange={dst => updateRule(composerIndex, { dst })} />
                <Select label="Протокол" value={r.protocol} options={protocols} onChange={protocol => updateRule(composerIndex, { protocol: protocol as FirewallRule["protocol"] })} />
                <Field label="Порт / @алиас" value={r.destination_ports ?? ""} onChange={destination_ports => updateRule(composerIndex, { destination_ports: destination_ports || null })} />
              </FormGrid></PageSection>
              <PageSection title="Решение"><FormGrid>
                <Select label="Действие" value={r.action} options={ruleActions} onChange={action => updateRule(composerIndex, { action: action as FirewallRule["action"] })} />
                <Select label="Позиция" value={String(position)} options={rules.map((_, i) => ({ value: String(i), label: `${i + 1}` }))} onChange={value => {
                  const ordered = rules.map(({ index: _index, ...rule }) => rule);
                  const [moving] = ordered.splice(position, 1);
                  ordered.splice(Number(value), 0, moving);
                  setInterfaceRules(ordered); setComposerIndex(null);
                }} />
                <Toggle label="Записывать совпадения" value={r.log} onChange={log => updateRule(composerIndex, { log })} />
              </FormGrid></PageSection>
              <InfoNote>Правила выше проверяются раньше. Новое правило выключено до включения вручную.</InfoNote>
            </EditorFieldset>
            <EditorFooter saving={editor.saving} valid={allValid && !!version}
              cancel={() => setComposerIndex(null)} save={() => void save()} />
          </DialogContent>
        </Dialog>;
      })()}
      {isEditMode && composerIndex === null && (
        <EditorFooter
          saving={editor.saving}
          valid={allValid && !!version}
          cancel={editor.cancel}
          save={() => void save()}
        />
      )}
      {draftDirty && version?.status === "draft" && (
        <p className="sub">
          Изменения сохранены и ожидают применения (экран «Применение»).
        </p>
      )}
    </>
  );
}