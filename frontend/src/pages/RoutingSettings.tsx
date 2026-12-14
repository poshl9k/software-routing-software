import { Button, Dialog, DialogContent, DialogTitle, Typography } from "@mui/material";
import { EditorFooter } from "../components/EditorShell";
import { ErrorNotice } from "../components/ErrorNotice";
import { FormGrid, FormWide } from "../components/Form";
import { Select } from "../components/Select";
import { useDraftEditor } from "../hooks/useDraftEditor";
import type { Configuration, TProxy } from "../types";

type FinalSettings = Pick<TProxy, "final" | "final_outbound">;

// Mirror singbox._default_outbound_tag: legacy `direct` can select a proxy group.
function defaultGroup({ proxies }: Configuration) {
  if (!proxies.enabled) return undefined;
  const groups = [...proxies.groups].sort((a, b) => a.tag < b.tag ? -1 : a.tag > b.tag ? 1 : 0);
  return groups.find(group => group.type === "selector") ?? groups.find(group => group.type === "urltest");
}

export function finalExit(configuration: Configuration) {
  const { final, final_outbound } = configuration.tproxy;
  if (final === "block") return "заблокировать";
  if (final === "route") return final_outbound ? `через выход ${final_outbound}` : "выход не выбран";
  const group = defaultGroup(configuration);
  return group ? `через группу ${group.tag}` : "напрямую";
}

export function RoutingSettings({ configuration, disabled }: { configuration: Configuration; disabled: boolean }) {
  const editor = useDraftEditor<FinalSettings>();
  const { proxies, tproxy } = configuration;
  const { final, final_outbound } = editor.value ?? tproxy;
  const group = defaultGroup(configuration);
  const targets = proxies.enabled ? [
    ...proxies.outbounds.map(({ tag, type }) => ({ value: tag, label: `${tag} · ${type}` })),
    ...proxies.groups.map(({ tag }) => ({ value: tag, label: `${tag} · группа` })),
  ] : [];
  const available = targets.some(target => target.value === final_outbound);
  const changed = final !== tproxy.final || final_outbound !== tproxy.final_outbound;
  const locked = disabled || editor.saving;
  return <>
    <Button aria-haspopup="dialog" disabled={locked} onClick={() => editor.begin({
      final: tproxy.final, final_outbound: tproxy.final_outbound,
    })}>Настройки маршрутизации</Button>
    <Dialog open={editor.isEdit} onClose={editor.saving ? undefined : editor.cancel}
      fullWidth maxWidth="sm" aria-labelledby="routing-settings-title">
      <DialogTitle id="routing-settings-title">Настройки маршрутизации</DialogTitle>
      <DialogContent>
        <ErrorNotice error={editor.error} />
        <Typography variant="body2" color="text.secondary" sx={{ mb: 2 }}>
          Конечный выход используется, если ни одно правило не подошло. Правила «Остальное» в сетях имеют приоритет.
        </Typography>
        <FormGrid>
          <FormWide><Select label="Конечный выход" value={final} disabled={locked}
            options={[
              { value: "direct", label: group ? `По умолчанию: через группу ${group.tag}` : "Напрямую" },
              { value: "block", label: "Заблокировать" },
              { value: "route", label: "Через выход или группу", disabled: !targets.length },
            ]}
            helperText={!targets.length ? "Для выбора прокси включите и настройте прокси-выходы."
              : group && final === "direct" ? "Для прямого соединения выберите отдельный выход типа direct." : undefined}
            onChange={value => {
              if (value === "block" || value === "direct" || value === "route") {
                editor.setValue({ final: value, final_outbound: value === "route" ? tproxy.final_outbound : null });
              }
            }} /></FormWide>
          {final === "route" && <FormWide><Select label="Выход или группа" disabled={locked}
            options={targets} value={available ? final_outbound ?? "" : ""}
            placeholder={{ label: "Выберите выход или группу", disabled: true }}
            error={!!final_outbound && !available}
            helperText={final_outbound && !available ? `Выход ${final_outbound} недоступен` : undefined}
            onChange={tag => editor.setValue({ final, final_outbound: tag })} /></FormWide>}
        </FormGrid>
      </DialogContent>
      <EditorFooter saving={editor.saving} valid={!locked && changed && (final !== "route" || available)}
        cancel={editor.cancel} save={() => void editor.save(value => ({
          ...configuration, tproxy: { ...tproxy, ...value },
        }))} />
    </Dialog>
  </>;
}
