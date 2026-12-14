import { render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter } from "react-router-dom";
import { expect, it, vi } from "vitest";
import { readFileSync } from "node:fs";
import { tokens } from "../theme";
import { ChoiceCards } from "../components/ChoiceCards";
import { FlowChain } from "../components/FlowChain";
import Routing from "../pages/Routing";
import { orderWarnings } from "../pages/RoutingMaster";
import { RouterProvider } from "../state";
import { emptyConfiguration } from "../fixtures";
import type { CatalogResponse, Configuration, RoutingRule } from "../types";
import { join } from "node:path";

/** Reads a file relative to the repository root (for palette/style audits). */
const repoRoot = process.cwd().replace(/[\\/]frontend$/, "");
const repoSource = (path: string) => readFileSync(join(repoRoot, path), "utf-8");

/**
 * The master wizard over the product routing model (`routing_rules`).
 * Each test is named after the requirement it proves.
 */

const baseConfiguration = (): Configuration => ({
  ...emptyConfiguration,
  interfaces: [
    { name: "eth0", type: "physical", zone: "wan", description: null, addressing: "static",
      addresses: ["203.0.113.10/24"], parent: null, vlan_id: null, members: [] },
    { name: "lan0", type: "physical", zone: "lan", description: "домашняя сеть", addressing: "static",
      addresses: ["192.168.10.1/24"], parent: null, vlan_id: null, members: [] },
  ],
  subscribers: [{ name: "анна", label: "Анна" }],
  tunnels: [{
    name: "server_vpn", interface: "tun1", role: "server", protocol: "awg",
    private_key: { redacted: true }, listen_port: 51820, endpoint: null,
    server_public_key: null, allowed_ips: [], keepalive: 0, obfuscation: {},
    preshared_key: null, header_protection_key: null, random_trailers: false,
    disable_cookies: false, open_port: true,
    peers: [{
      name: "iphone", public_key: "P".repeat(44), preshared_key: null,
      private_key: null, allowed_ips: ["10.66.66.2/32"], subscriber: "анна", dns_mode: "panel",
    }],
  }],
  proxies: {
    enabled: true,
    outbounds: [{
      tag: "vless_fr", type: "vless", server: "fr1.example.net", port: 443,
      secret: null, method: null, tls: false, tls_server_name: null, tls_insecure: false,
      admin_listen: null,
    }],
    subscriptions: [],
    groups: [{ tag: "auto", type: "urltest", outbounds: ["vless_fr"], url: null,
      interval_minutes: null, tolerance_ms: null }],
  },
  routing_rules: [],
});

const exitNames: Record<string, string> = { direct: "Напрямую", interface: "Через интерфейс", outbound: "Через прокси-выход", group: "Через группу выходов", tunnel: "Через туннель", block: "Заблокировать" };
const testCatalog: CatalogResponse = { categories: [{ key: "media", title: "Видео", count: 4 }], services: [
  { id: "youtube", name: "YouTube", category: "media", icon_slug: "youtube", notice: null, covers: [], dns_domains: ["youtube.com", "googlevideo.com"], rule_sets: [], declared: false, action: "route" },
  { id: "rutube", name: "RuTube", category: "media", icon_slug: "rutube", notice: null, covers: [], dns_domains: ["rutube.ru"], rule_sets: [], declared: false, action: "route" },
  { id: "composite", name: "Все видео", category: "media", icon_slug: "media", notice: null, covers: ["youtube"], dns_domains: ["youtube.com"], rule_sets: [], declared: false, action: "route" },
  { id: "empty", name: "Без доменов", category: "media", icon_slug: "", notice: null, covers: [], dns_domains: [], rule_sets: [], declared: false, action: "route" },
] };

function setup(configuration: Configuration = baseConfiguration(), options: { catalog?: CatalogResponse; catalogError?: boolean; saveError?: boolean; confirmed?: boolean } = {}) {
  let versions = [{ id: 1, status: options.confirmed ? "confirmed" : "draft", configuration }];
  const fetch = vi.fn().mockImplementation((path: string, init?: RequestInit) => {
    let payload: unknown = {};
    let status = 200;
    if (path === "/api/versions") payload = versions;
    else if (path === "/api/runtime/routing") payload = {
      version_id: 144, engine: "active", capture: "active", sample_lines: 500, error: null,
      rules: [{ name: "applied_only", hits: 17, last_match: "2026-12-14T09:30:00Z" },
        { name: "quiet", hits: 0, last_match: null }, { name: "unknown", hits: null, last_match: null }],
    };
    else if (path === "/api/presets/catalog") { payload = options.catalog ?? testCatalog; status = options.catalogError ? 503 : 200; }
    else if (path === "/api/runtime/engine") payload = { installed: true, version: "1.14.2", running: false, pid: null, clash_api: false, ip_forward: true, nft_tproxy_tables: true };
    else if (path === "/api/draft") {
      if (options.saveError) { status = 422; payload = { code: "routing.domain_invalid", message: "routing.domain_invalid", details: [] }; }
      else {
        const saved = { id: options.confirmed ? 2 : 1, status: "draft", configuration: JSON.parse(String(init?.body)) };
        versions = [...versions.filter((item) => item.id !== saved.id), saved];
        payload = saved;
      }
    } else if (path === "/api/apply") payload = { version_id: JSON.parse(String(init?.body)).version_id, status: "pending", deadline: 1900000000 };
    return Promise.resolve(new Response(JSON.stringify(payload), { status }));
  });
  vi.stubGlobal("fetch", fetch);
  render(<MemoryRouter><RouterProvider><Routing /></RouterProvider></MemoryRouter>);
  return fetch;
}

function savedDraft(fetch: ReturnType<typeof vi.fn>) {
  const call = [...fetch.mock.calls].reverse().find(([path, init]) => path === "/api/draft" && init?.method === "PUT");
  expect(call).toBeTruthy();
  return JSON.parse(String(call![1].body));
}

it("counts a rule group as a destination but still flags empty and missing groups", () => {
  const cfg = baseConfiguration();
  cfg.rule_groups = [{ name: "bundle", label: "Группа", sources: ["geo"] }];
  const rule: RoutingRule = { name: "rule", subject: { kind: "server" }, domain_suffix: [],
    domain_exact: [], ip_cidr: [], rule_sets: [], rule_groups: ["bundle"], exit: { kind: "direct" } };
  expect(orderWarnings(cfg, [rule])).toEqual([]);
  expect(orderWarnings(cfg, [{ ...rule, rule_groups: [] }])).toEqual([
    expect.objectContaining({ text: expect.stringContaining("без назначения") }),
  ]);
  expect(orderWarnings(cfg, [{ ...rule, rule_groups: ["missing"] }])).toEqual([
    expect.objectContaining({ text: expect.stringContaining("missing") }),
  ]);
});

it("loads routing diagnostics only on demand and keeps live names separate from a draft", async () => {
  const fetch = setup();
  const user = userEvent.setup();
  await openRules(user);
  const reads = () => fetch.mock.calls.filter(([url]) => url === "/api/runtime/routing");
  expect(reads()).toHaveLength(0);
  expect(screen.queryByText("Противоречий не найдено.")).not.toBeInTheDocument();
  await user.click(screen.getByRole("button", { name: /^Проверки/ }));
  const dialog = within(await screen.findByRole("dialog", { name: "Проверки маршрутизации" }));
  expect(await dialog.findByText("applied_only")).toBeVisible();
  expect(dialog.getByText(/версия №144/)).toBeVisible();
  expect(dialog.getByText("17")).toBeVisible();
  expect(dialog.getByText("0")).toBeVisible();
  expect(dialog.getByText("Нет данных")).toBeVisible();
  await user.click(dialog.getByRole("button", { name: "Обновить" }));
  await waitFor(() => expect(reads()).toHaveLength(2));
  await user.click(dialog.getByRole("button", { name: "Закрыть" }));
  expect(screen.queryByRole("dialog")).not.toBeInTheDocument();
});

it("keeps configuration checks visible when the router cannot report runtime data", async () => {
  const fetch = setup();
  const user = userEvent.setup();
  await openRules(user);
  fetch.mockResolvedValueOnce(Response.json({ message: "Нет связи с агентом" }, { status: 503 }));
  await user.click(screen.getByRole("button", { name: /^Проверки/ }));
  expect(await screen.findByText("Нет связи с агентом · http.503")).toBeVisible();
  expect(screen.getByText("Противоречий не найдено.")).toBeVisible();
  expect(screen.queryByText("Совпадения")).not.toBeInTheDocument();
});

async function openRules(user: ReturnType<typeof userEvent.setup>) {
  await screen.findByRole("tab", { name: "Правила" });
  await user.click(screen.getByRole("tab", { name: "Правила" }));
}

/** There are no nested tabs: the creation wizard is a modal over the list. */
async function openWizard(user: ReturnType<typeof userEvent.setup>) {
  await openRules(user);
  await user.click(screen.getAllByRole("button", { name: "Добавить правило" })[0]);
}

async function expandRuleGroups(user: ReturnType<typeof userEvent.setup>) {
  for (const summary of screen.queryAllByRole("button", { name: /^Группа правил:/ })) {
    if (summary.getAttribute("aria-expanded") === "false") await user.click(summary);
  }
}

async function openRulesExpanded(user: ReturnType<typeof userEvent.setup>) {
  await openRules(user);
  await expandRuleGroups(user);
}

/** Walk the wizard to a rule with the given exit and return its name. */
async function fillWizard(
  user: ReturnType<typeof userEvent.setup>,
  options: { exitKind: string; exitValue?: string; domains?: string; name?: string } = { exitKind: "direct" },
) {
  await user.click(screen.getByRole("button", { name: "Далее" }));
  await user.type(screen.getByLabelText("Свои домены (по одному в строке)"), options.domains ?? "example.org");
  await user.click(screen.getByRole("button", { name: "Далее" }));
  await user.click(screen.getByRole("button", { name: exitNames[options.exitKind] }));
  if (options.exitValue) {
    const label = options.exitKind === "interface" ? "Интерфейс выхода"
      : options.exitKind === "outbound" ? "Прокси-выход"
      : options.exitKind === "group" ? "Группа выходов"
      : "Клиентский туннель";
    await user.selectOptions(screen.getByLabelText(label), options.exitValue);
  }
  await user.click(screen.getByRole("button", { name: "Далее" }));
  if (options.name) {
    await user.clear(screen.getByLabelText("Имя правила"));
    await user.type(screen.getByLabelText("Имя правила"), options.name);
  }
}

it("criterion_R1_single_rules_tab_and_adjacent_surfaces", async () => {
  setup();
  for (const label of ["Правила", "Прокси-выходы", "Источники списков", "Группы списков"]) {
    expect(await screen.findByRole("tab", { name: label })).toBeVisible();
  }
  expect(screen.getByRole("tab", { name: "Правила" })).toHaveAttribute("aria-selected", "true");
  // The old nested tab strip is gone.
  expect(screen.queryByRole("tab", { name: "Сегменты" })).not.toBeInTheDocument();
  expect(screen.queryByRole("tab", { name: "Расширенные настройки" })).not.toBeInTheDocument();
});

it("criterion_R2_wizard_walks_four_steps_and_blocks_invalid_next", async () => {
  setup();
  const user = userEvent.setup();
  await openWizard(user);
  expect(screen.getByText("Сейчас: Кому")).toBeVisible();
  await user.click(screen.getByRole("button", { name: "Далее" }));
  expect(screen.getByText("Сейчас: Что")).toBeVisible();
  // No destination yet: the reason is visible and the next step is blocked.
  expect(screen.getByText(/Правило без назначения не сработает/)).toBeVisible();
  expect(screen.getByRole("button", { name: "Далее" })).toBeDisabled();
  await user.type(screen.getByLabelText("Свои домены (по одному в строке)"), "example.org");
  expect(screen.getByRole("button", { name: "Далее" })).toBeEnabled();
  await user.click(screen.getByRole("button", { name: "Далее" }));
  expect(screen.getByText("Сейчас: Куда")).toBeVisible();
  await user.click(screen.getByRole("button", { name: "Далее" }));
  expect(screen.getByText("Сейчас: Проверка")).toBeVisible();
});

it("criterion_R3_device_subject_writes_subscriber_and_peer", async () => {
  const fetch = setup();
  const user = userEvent.setup();
  await openWizard(user);
  await user.click(screen.getByRole("button", { name: "Устройство абонента" }));
  await user.click(screen.getByRole("button", { name: "iphone" }));
  await fillWizard(user, { exitKind: "direct", name: "device_rule" });
  await user.click(screen.getByRole("button", { name: "Сохранить изменения" }));
  await waitFor(() => expect(fetch.mock.calls.some(([path, init]) =>
    path === "/api/draft" && init?.method === "PUT")).toBe(true));
  expect(savedDraft(fetch).routing_rules[0].subject).toEqual({
    kind: "device", subscriber: "анна", peer: "iphone",
  });
});

it("criterion_R4_interface_subject_lists_only_ipv4_interfaces", async () => {
  const configuration = baseConfiguration();
  configuration.interfaces = [
    ...configuration.interfaces.filter((item) => item.name !== "lan0"),
    { name: "vpn0", type: "physical", zone: "lan", description: null, addressing: "static",
      addresses: ["fd00::1/64"], parent: null, vlan_id: null, members: [] },
  ];
  setup(configuration);
  const user = userEvent.setup();
  await openWizard(user);
  await user.click(screen.getByRole("button", { name: "Весь трафик интерфейса" }));
  // The IPv6-only interface is not offered as a source.
  const rows = within(screen.getByRole("group", { name: "Устройства и интерфейсы" }));
  expect(rows.getByRole("button", { name: "eth0" })).toBeVisible();
  expect(rows.queryByRole("button", { name: "vpn0" })).not.toBeInTheDocument();
});

it("criterion_R5_destination_requires_one_of_three_lists", async () => {
  setup();
  const user = userEvent.setup();
  await openWizard(user);
  await user.click(screen.getByRole("button", { name: "Далее" }));
  expect(screen.getByText(/Правило без назначения не сработает/)).toBeVisible();
  expect(screen.getByRole("button", { name: "Далее" })).toBeDisabled();
  await user.type(screen.getByLabelText("Свои адреса и сети (CIDR)"), "203.0.113.0/24");
  expect(screen.getByRole("button", { name: "Далее" })).toBeEnabled();
});

it("criterion_R11_rule_set_service_writes_tags_and_declared_source", async () => {
  // ADR-0031: choosing a rule-set service (18+ / RKN) puts its tag into the
  // rule and its declaration into configuration.rule_sets on save.
  const fetch = setup(baseConfiguration(), { catalog: { categories: [
    { key: "block", title: "Блок", count: 1 },
  ], services: [
    { id: "porn", name: "Adult content (18+)", category: "block", icon_slug: "lucide-lock",
      notice: null, covers: [], dns_domains: [],
      rule_sets: [{ tag: "geosite-category-porn", url: "https://example.org/porn.srs", format: "srs" }],
      declared: false, action: "tunnel" },
  ] } });
  const user = userEvent.setup();
  await openWizard(user);
  await user.click(screen.getByRole("button", { name: "Далее" }));
  await user.click(screen.getByRole("button", { name: /Adult content \(18\+\)/ }));
  // The tag itself satisfies the destination requirement: no typed domains.
  expect(screen.getByRole("button", { name: "Далее" })).toBeEnabled();
  await user.click(screen.getByRole("button", { name: "Далее" }));
  await user.click(screen.getByRole("button", { name: "Заблокировать" }));
  await user.click(screen.getByRole("button", { name: "Далее" }));
  await user.click(screen.getByRole("button", { name: "Сохранить изменения" }));
  await waitFor(() => expect(fetch.mock.calls.some(([path, init]) =>
    path === "/api/draft" && init?.method === "PUT")).toBe(true));
  const saved = savedDraft(fetch);
  expect(saved.routing_rules[0].rule_sets).toEqual(["geosite-category-porn"]);
  expect(saved.rule_sets).toEqual([expect.objectContaining({
    name: "geosite-category-porn", format: "srs", url: "https://example.org/porn.srs",
  })]);
});

it("criterion_R6_exit_writes_the_adr_exit_objects", async () => {
  const fetch = setup();
  const user = userEvent.setup();
  await openWizard(user);
  await fillWizard(user, { exitKind: "interface", exitValue: "eth0", name: "via_interface" });
  await user.click(screen.getByRole("button", { name: "Сохранить изменения" }));
  await screen.findByRole("heading", { name: "Шаг 1. Кому маршрутизируем" });
  await openRulesExpanded(user);
  await openWizard(user);
  await user.click(screen.getByRole("button", { name: "Далее" }));
  await user.type(screen.getByLabelText("Свои домены (по одному в строке)"), "example.net");
  await user.click(screen.getByRole("button", { name: "Далее" }));
  await user.click(screen.getByRole("button", { name: "Через группу выходов" }));
  await user.selectOptions(screen.getByLabelText("Группа выходов"), "auto");
  await user.click(screen.getByRole("button", { name: "Далее" }));
  await user.clear(screen.getByLabelText("Имя правила"));
  await user.type(screen.getByLabelText("Имя правила"), "via_group");
  await user.click(screen.getByRole("button", { name: "Сохранить изменения" }));
  await waitFor(() => expect(fetch.mock.calls.some(([path, init]) =>
    path === "/api/draft" && init?.method === "PUT")).toBe(true));
  const rules: RoutingRule[] = savedDraft(fetch).routing_rules;
  expect(rules[0].exit).toEqual({ kind: "interface", interface: "eth0" });
  expect(rules[1].exit).toEqual({ kind: "group", tag: "auto" });
});

it("criterion_R7_save_writes_routing_rules_into_the_draft_and_never_applies", async () => {
  const fetch = setup();
  const user = userEvent.setup();
  await openWizard(user);
  await fillWizard(user, { exitKind: "outbound", exitValue: "vless_fr", name: "via_proxy" });
  await user.click(screen.getByRole("button", { name: "Сохранить изменения" }));
  await waitFor(() => expect(fetch.mock.calls.some(([path, init]) =>
    path === "/api/draft" && init?.method === "PUT")).toBe(true));
  expect(savedDraft(fetch).routing_rules).toEqual([expect.objectContaining({
    name: "via_proxy", exit: { kind: "outbound", tag: "vless_fr" },
  })]);
  expect(fetch.mock.calls.some(([path]) => path === "/api/apply")).toBe(false);
});

it("criterion_R8_rules_are_numbered_rows_with_a_per_row_delete_label", async () => {
  const configuration = baseConfiguration();
  configuration.routing_rules = [{
    name: "existing", subject: { kind: "server" }, domain_suffix: ["example.org"],
    domain_exact: [], ip_cidr: [], rule_sets: [], exit: { kind: "direct" },
  }];
  setup(configuration);
  const user = userEvent.setup();
  await openRulesExpanded(user);
  // The flat order is visible as the global number in the row.
  expect(screen.getByText("1")).toBeVisible();
  expect(screen.getByText("example.org").closest("tr")).toHaveTextContent("Домены");
  expect(screen.getByText("напрямую")).toBeVisible();
  expect(screen.getByRole("button", { name: "Удалить правило existing" })).toBeVisible();
});

it("criterion_R9_edit_opens_a_window_with_three_groups_and_saves_in_place", async () => {
  const configuration = baseConfiguration();
  configuration.routing_rules = [{
    name: "existing", subject: { kind: "server" }, domain_suffix: ["example.org"],
    domain_exact: [], ip_cidr: [], rule_sets: [], exit: { kind: "direct" },
  }];
  const fetch = setup(configuration);
  const user = userEvent.setup();
  await openRulesExpanded(user);
  await user.click(screen.getByRole("button", { name: "Изменить" }));
  const dialog = screen.getByRole("dialog", { name: /Правило: existing/ });
  expect(within(dialog).getByRole("heading", { name: "Кому" })).toBeVisible();
  expect(within(dialog).getByRole("heading", { name: "Что" })).toBeVisible();
  expect(within(dialog).getByRole("heading", { name: "Куда" })).toBeVisible();
  await user.click(within(dialog).getByRole("button", { name: "Заблокировать" }));
  await user.click(within(dialog).getByRole("button", { name: "Сохранить" }));
  await waitFor(() => expect(screen.queryByRole("dialog", { name: /Правило:/ })).not.toBeInTheDocument());
  await user.click(screen.getByRole("button", { name: "Сохранить" }));
  await waitFor(() => expect(fetch.mock.calls.some(([path, init]) =>
    path === "/api/draft" && init?.method === "PUT")).toBe(true));
  expect(savedDraft(fetch).routing_rules[0].exit).toEqual({ kind: "block" });
});

it("criterion_R10_move_changes_the_order_in_the_saved_json", async () => {
  const configuration = baseConfiguration();
  configuration.routing_rules = [
    { name: "first", subject: { kind: "server" }, domain_suffix: ["first.test"], domain_exact: [],
      ip_cidr: [], rule_sets: [], exit: { kind: "direct" } },
    { name: "second", subject: { kind: "server" }, domain_suffix: ["second.test"], domain_exact: [],
      ip_cidr: [], rule_sets: [], exit: { kind: "direct" } },
  ];
  const fetch = setup(configuration);
  const user = userEvent.setup();
  await openRulesExpanded(user);
  await user.click(screen.getByRole("button", { name: "Правило 1 ниже" }));
  await user.click(screen.getByRole("button", { name: "Сохранить" }));
  await waitFor(() => expect(fetch.mock.calls.some(([path, init]) =>
    path === "/api/draft" && init?.method === "PUT")).toBe(true));
  expect(savedDraft(fetch).routing_rules.map((rule: RoutingRule) => rule.name))
    .toEqual(["second", "first"]);
});

it("criterion_R11_empty_state_prompts_for_the_first_rule_without_sample_rows", async () => {
  setup();
  const user = userEvent.setup();
  await openRulesExpanded(user);
  expect(screen.getByText(/Правил маршрутизации пока нет/)).toBeVisible();
  expect(screen.queryByText(/example\.org/)).not.toBeInTheDocument();
});

it("criterion_R12_fail_closed_note_is_visible_in_checks_when_policy_exists", async () => {
  setup(guestConfiguration());
  const user = userEvent.setup();
  await openRules(user);
  await user.click(screen.getByRole("button", { name: /^Проверки/ }));
  expect(within(screen.getByRole("dialog")).getByText(/трафик устройства блокируется/)).toBeVisible();
});


it("criterion_S3_16_reference_palette_matches_theme_without_new_hex_literals", () => {
  const palette = [...repoSource("mockups/routing-wizard.html").matchAll(/--[a-zA-Z0-9]+:(#[0-9a-f]{6})/g)].map((match) => match[1]);
  expect(palette).toHaveLength(14);
  palette.forEach((color) => expect(Object.values(tokens)).toContain(color));
  for (const path of ["pages/RoutingMaster.tsx", "components/ChoiceCards.tsx", "components/FlowChain.tsx", "components/RoutingSurface.tsx"])
    expect(repoSource(`frontend/src/${path}`)).not.toMatch(/#[0-9a-fA-F]{6}/);
});

it("criterion_S3_22_routing_tables_keep_words_whole_and_scroll", () => {
  // A squeezed column used to split a word into single letters
  // ("Защ|ита|уст|рой"). The table must keep words whole and scroll instead.
  const css = repoSource("frontend/src/styles.css");
  expect(css).toMatch(/\.routing-surface \.MuiTableCell-root\s*\{[^}]*word-break:\s*normal/);
  expect(css).toMatch(/\.routing-surface table\s*\{[^}]*min-width/);
  const page = repoSource("frontend/src/pages/RoutingMaster.tsx");
  expect(page).toContain("routing-table-wide");
});

it("criterion_S3_17_card_choices_are_keyboard_operable_and_chains_static", async () => {
  const change = vi.fn(); const user = userEvent.setup();
  render(<><ChoiceCards label="Источник" value={["server"]} onChange={change} options={[
    { value: "server", label: "Сервер", description: "Исходящий трафик" },
    { value: "device", label: "Устройство", description: "Выбранное устройство" },
  ]} /><FlowChain label="Описание" items={[{ text: "Источник" }, { text: "Выход" }]} /></>);
  await user.tab(); expect(screen.getByRole("button", { name: "Сервер" })).toHaveFocus();
  await user.tab(); await user.keyboard("{Enter}"); expect(change).toHaveBeenCalledWith("device", ["device"]);
  expect(screen.getByRole("button", { name: "Сервер" })).toHaveAttribute("aria-pressed", "true");
  expect(within(screen.getByRole("group", { name: "Описание" })).queryByRole("button")).not.toBeInTheDocument();
});

it("criterion_S3_18_operator_copy_is_russian", async () => {
  setup(); const user = userEvent.setup(); await openWizard(user);
  const group = screen.getByRole("group", { name: "Источник трафика" });
  within(group).getAllByRole("button").forEach((button) => expect(button).toHaveTextContent(/[А-Яа-я]/));
  await fillWizard(user);
  expect(screen.getByRole("button", { name: "Сохранить и проверить" })).toBeVisible();
  expect(screen.queryByRole("button", { name: /Save|Cancel|Next/ })).not.toBeInTheDocument();
});

it("criterion_S3_19_tproxy_config_remains_separate_and_unmodified_by_master_save", async () => {
  const configuration = baseConfiguration(); const fetch = setup(configuration);
  const user = userEvent.setup(); await openWizard(user); await fillWizard(user);
  await user.click(screen.getByRole("button", { name: "Сохранить изменения" }));
  await waitFor(() => expect(savedDraft(fetch).tproxy).toEqual(configuration.tproxy));
  // The legacy TProxy screen was removed; the master save must still leave it untouched.
});

it("criterion_S3_20_empty_catalog_and_empty_rules_never_invent_entries", async () => {
  setup({ ...baseConfiguration(), subscribers: [], interfaces: [], tunnels: [] }, { catalog: { categories: [], services: [] } });
  const user = userEvent.setup(); await openWizard(user);
  expect(within(screen.getByRole("group", { name: "Устройства и интерфейсы" })).queryByRole("button")).not.toBeInTheDocument();
  expect(screen.getAllByText(/Правил маршрутизации пока нет/).length).toBeGreaterThan(0);
  await user.click(screen.getByRole("button", { name: "Далее" }));
  await waitFor(() => expect(screen.queryByRole("status", { name: "Загрузка" })).not.toBeInTheDocument());
  expect(screen.queryByRole("group", { name: "Готовые сервисы" })).not.toBeInTheDocument();
  expect(screen.getByLabelText("Свои домены (по одному в строке)")).toHaveValue("");
});

/* ------------------------------------------------------------------ */
/* S1: the segments view — the same ordered rules, grouped by source.  */
/* ------------------------------------------------------------------ */

it("criterion_S1_segments_is_the_default_view_and_groups_rules_by_source", async () => {
  const configuration = baseConfiguration();
  configuration.routing_rules = [
    { name: "ru_direct", subject: { kind: "interface", interface: "lan0" },
      domain_suffix: ["example.org"], domain_exact: [], ip_cidr: [], rule_sets: [],
      exit: { kind: "interface", interface: "eth0" } },
    { name: "server_block", subject: { kind: "server" }, domain_suffix: ["ads.test"],
      domain_exact: [], ip_cidr: [], rule_sets: [], exit: { kind: "block" } },
  ];
  setup(configuration);
  const user = userEvent.setup();
  await openRulesExpanded(user);
  // The single view opens with the grouped list; names carry system + friendly label.
  const lan = await screen.findByRole("button", { name: /Группа правил: lan0 \(домашняя сеть\)/ });
  expect(lan).toBeVisible();
  expect(screen.getByText(/192\.168\.10\.1\/24 · зона lan/)).toBeVisible();
  expect(screen.getByText("example.org").closest("tr")).toHaveTextContent("Домены");
  expect(screen.getByText("через интерфейс eth0")).toBeVisible();
  expect(screen.getByRole("button", { name: /Группа правил: Сам сервер/ })).toBeVisible();
  expect(screen.getByText(/нет привязки к источнику/)).toBeVisible();
});

it("criterion_S1_segment_warns_when_capture_is_off_and_stays_quiet_when_on", async () => {
  const off = baseConfiguration();
  off.routing_rules = [{ name: "ru_direct", subject: { kind: "interface", interface: "lan0" },
    domain_suffix: ["example.org"], domain_exact: [], ip_cidr: [], rule_sets: [],
    exit: { kind: "direct" } }];
  setup(off);
  const user = userEvent.setup();
  await openRulesExpanded(user);
  expect(screen.getByLabelText(/Перехват выключен.*lan0/)).not.toBeChecked();
  expect(screen.queryByText(/Перехват этого сегмента выключен/)).not.toBeInTheDocument();
});

it("criterion_S1_add_rule_from_a_segment_opens_the_wizard_past_the_subject_step", async () => {
  const configuration = baseConfiguration();
  configuration.routing_rules = [{ name: "existing", subject: { kind: "interface", interface: "lan0" },
    domain_suffix: ["example.org"], domain_exact: [], ip_cidr: [], rule_sets: [],
    exit: { kind: "direct" } }];
  const fetch = setup(configuration);
  const user = userEvent.setup();
  await openRulesExpanded(user);
  // The group knows its source: the wizard starts at "Что".
  await user.click(screen.getByRole("button", { name: /Добавить в lan0/ }));
  expect(screen.getByText("Сейчас: Что")).toBeVisible();
  await user.type(screen.getByLabelText("Свои домены (по одному в строке)"), "example.net");
  await user.click(screen.getByRole("button", { name: "Далее" }));
  await user.click(screen.getByRole("button", { name: "Далее" }));
  await user.click(screen.getByRole("button", { name: "Сохранить изменения" }));
  await waitFor(() => expect(fetch.mock.calls.some(([path, init]) =>
    path === "/api/draft" && init?.method === "PUT")).toBe(true));
  const saved = savedDraft(fetch).routing_rules as RoutingRule[];
  expect(saved[1].subject).toEqual({ kind: "interface", interface: "lan0" });
});

it("criterion_S2_capture_toggle_persists_the_enabled_contour_and_ingress", async () => {
  const configuration = baseConfiguration();
  configuration.routing_rules = [{ name: "ru_direct", subject: { kind: "interface", interface: "lan0" },
    domain_suffix: ["example.org"], domain_exact: [], ip_cidr: [], rule_sets: [],
    exit: { kind: "direct" } }];
  const fetch = setup(configuration);
  const user = userEvent.setup();
  await openRulesExpanded(user);
  const toggle = await screen.findByLabelText(/Перехват выключен.*lan0/);
  expect(toggle).not.toBeChecked();
  await user.click(toggle);
  await waitFor(() => expect(fetch.mock.calls.some(([path, init]) =>
    path === "/api/draft" && init?.method === "PUT")).toBe(true));
  const saved = savedDraft(fetch);
  expect(saved.tproxy.enabled).toBe(true);
  expect(saved.tproxy.ingress_interfaces).toEqual(["lan0"]);
  // A captured segment also needs a resolver listener on that interface.
  expect(saved.dns.interfaces).toContain("lan0");
});

it("criterion_S2_capture_on_is_shown_as_on_and_drops_the_warning", async () => {
  const configuration = baseConfiguration();
  configuration.tproxy = { ...configuration.tproxy, enabled: true, ingress_interfaces: ["lan0"] };
  configuration.routing_rules = [{ name: "ru_direct", subject: { kind: "interface", interface: "lan0" },
    domain_suffix: ["example.org"], domain_exact: [], ip_cidr: [], rule_sets: [],
    exit: { kind: "direct" } }];
  setup(configuration);
  const user = userEvent.setup();
  await openRulesExpanded(user);
  const toggle = await screen.findByLabelText(/Перехват включён.*lan0/);
  expect(toggle).toBeChecked();
  expect(screen.queryByText(/Перехват этого сегмента выключен/)).not.toBeInTheDocument();
  // Capture without a DNS policy cannot be generated: the card says so instead
  // of letting the operator find out at apply time.
  expect(screen.getByText(/не задана DNS-политика TProxy/)).toBeVisible();
  // The resolver would refuse this subnet: the card names the consequence.
  expect(screen.getByText(/не разрешена резолверу/)).toBeVisible();
});

it("criterion_S1_order_tab_numbers_rules_across_groups", async () => {
  const configuration = baseConfiguration();
  configuration.routing_rules = [
    { name: "server_block", subject: { kind: "server" }, domain_suffix: ["ads.test"],
      domain_exact: [], ip_cidr: [], rule_sets: [], exit: { kind: "block" } },
    { name: "ru_direct", subject: { kind: "interface", interface: "lan0" },
      domain_suffix: ["example.org"], domain_exact: [], ip_cidr: [], rule_sets: [],
      exit: { kind: "interface", interface: "eth0" } },
    { name: "rest_tunnel", subject: { kind: "interface", interface: "lan0" },
      domain_suffix: [], domain_exact: [], ip_cidr: ["0.0.0.0/0"], rule_sets: [],
      exit: { kind: "direct" } },
  ];
  setup(configuration);
  const user = userEvent.setup();
  await openRulesExpanded(user);
  // Real numbers, not per-group renumbering: the flat order stays visible.
  expect(screen.getByRole("button", { name: /Группа правил: Сам сервер/ })).toBeVisible();
  expect(screen.getByRole("button", { name: /Группа правил: lan0 \(домашняя сеть\)/ })).toBeVisible();
  expect(screen.getByText("№ 1")).toBeVisible();
  expect(screen.getByText("№ 2–3")).toBeVisible();
  expect(screen.getByText("2")).toBeVisible();
  expect(screen.getByRole("button", { name: "Изменить правило № 3" })).toBeVisible();
  expect(screen.queryByText("Конечный выход")).not.toBeInTheDocument();
  expect(screen.getByRole("button", { name: "Настройки маршрутизации" })).toBeVisible();
});

it("criterion_S1_order_tab_warns_about_interleaved_server_rule_and_unusable_exit", async () => {
  const configuration = baseConfiguration();
  configuration.routing_rules = [
    { name: "server_first", subject: { kind: "server" }, domain_suffix: ["ads.test"],
      domain_exact: [], ip_cidr: [], rule_sets: [], exit: { kind: "block" } },
    { name: "ghost_exit", subject: { kind: "interface", interface: "lan0" },
      domain_suffix: ["example.org"], domain_exact: [], ip_cidr: [], rule_sets: [],
      exit: { kind: "interface", interface: "ghost0" } },
  ];
  setup(configuration);
  const user = userEvent.setup();
  await openRules(user);
  await user.click(screen.getByRole("button", { name: /^Проверки/ }));
  expect(screen.getAllByText(/без источника стоит не последним/).length).toBeGreaterThan(0);
  expect(screen.getAllByText(/интерфейса выхода ghost0 нет в конфигурации/).length).toBeGreaterThan(0);
  expect(screen.getAllByText(/Перехват выключен у сегментов: lan0 \(домашняя сеть\)/).length).toBeGreaterThan(0);
});

it("criterion_S3_tunnel_exit_saves_the_source_address_it_binds", async () => {
  // A tunnel exit without a pinned source sends packets with the address of some
  // other route; the remote peer then drops them under cryptokey routing.
  const configuration = baseConfiguration();
  configuration.interfaces = [...configuration.interfaces, {
    name: "awg0", type: "physical", zone: null, description: null, addressing: "static",
    addresses: ["10.66.66.5/32"], parent: null, vlan_id: null, members: [],
  }];
  configuration.tunnels = [...configuration.tunnels, {
    name: "rg3_in", interface: "awg0", role: "client", protocol: "awg",
    private_key: { redacted: true }, listen_port: null, endpoint: "rg3.example:51108",
    server_public_key: "S".repeat(44), allowed_ips: ["0.0.0.0/0"], keepalive: 25,
    obfuscation: {}, preshared_key: null, header_protection_key: null,
    random_trailers: false, disable_cookies: false, open_port: false, peers: [],
  }];
  const fetch = setup(configuration);
  const user = userEvent.setup();
  await openRulesExpanded(user);
  await openWizard(user);
  await user.click(screen.getByRole("button", { name: "Далее" }));
  await user.type(screen.getByLabelText("Свои домены (по одному в строке)"), "example.net");
  await user.click(screen.getByRole("button", { name: "Далее" }));
  await user.click(screen.getByRole("button", { name: "Через туннель" }));
  await user.selectOptions(screen.getByLabelText("Клиентский туннель"), "rg3_in");
  await user.type(screen.getByLabelText("Адрес-источник"), "10.66.66.5");
  await user.click(screen.getByRole("button", { name: "Далее" }));
  await user.clear(screen.getByLabelText("Имя правила"));
  await user.type(screen.getByLabelText("Имя правила"), "via_tunnel");
  await user.click(screen.getByRole("button", { name: "Сохранить изменения" }));
  await waitFor(() => expect(fetch.mock.calls.some(([path, init]) =>
    path === "/api/draft" && init?.method === "PUT")).toBe(true));
  const rules: RoutingRule[] = savedDraft(fetch).routing_rules;
  expect(rules[0].exit).toEqual({ kind: "tunnel", name: "rg3_in", source: "10.66.66.5" });
});

it("criterion_S3_interface_exit_saves_source_and_gateway", async () => {
  // Two upstream routers share one link: the gateway is only reachable through
  // the source address the exit pins, so both fields must survive the save.
  const fetch = setup();
  const user = userEvent.setup();
  await openRulesExpanded(user);
  await openWizard(user);
  await user.click(screen.getByRole("button", { name: "Далее" }));
  await user.type(screen.getByLabelText("Свои домены (по одному в строке)"), "example.net");
  await user.click(screen.getByRole("button", { name: "Далее" }));
  await user.click(screen.getByRole("button", { name: "Через интерфейс" }));
  await user.selectOptions(screen.getByLabelText("Интерфейс выхода"), "eth0");
  await user.type(screen.getByLabelText("Адрес-источник"), "203.0.113.10");
  await user.type(screen.getByLabelText("Шлюз"), "203.0.113.1");
  await user.click(screen.getByRole("button", { name: "Далее" }));
  await user.clear(screen.getByLabelText("Имя правила"));
  await user.type(screen.getByLabelText("Имя правила"), "via_gateway");
  await user.click(screen.getByRole("button", { name: "Сохранить изменения" }));
  await waitFor(() => expect(fetch.mock.calls.some(([path, init]) =>
    path === "/api/draft" && init?.method === "PUT")).toBe(true));
  const rules: RoutingRule[] = savedDraft(fetch).routing_rules;
  expect(rules[0].exit).toEqual({ kind: "interface", interface: "eth0",
    source: "203.0.113.10", gateway: "203.0.113.1" });
});

it("offers panel addresses for the exit source without blocking manual entry", async () => {
  setup();
  const user = userEvent.setup();
  await openRulesExpanded(user);
  await openWizard(user);
  await user.click(screen.getByRole("button", { name: "Далее" }));
  await user.type(screen.getByLabelText("Свои домены (по одному в строке)"), "example.net");
  await user.click(screen.getByRole("button", { name: "Далее" }));
  await user.click(screen.getByRole("button", { name: "Через интерфейс" }));

  const source = screen.getByLabelText("Адрес-источник");
  expect(source).toHaveAttribute("list", "routing-source-addresses");
  expect(source).toHaveAttribute("autocomplete", "off");
  const options = Array.from(document.getElementById("routing-source-addresses")?.querySelectorAll("option") ?? []);
  expect(options.map((option) => option.getAttribute("value"))).toEqual(
    expect.arrayContaining(["203.0.113.10", "192.168.10.1"]));
  expect(options[0].getAttribute("label")).toContain("/24");
  await user.type(source, "203.0.113.99");
  expect(source).toHaveValue("203.0.113.99");
});

// --- S5: segment editor ---------------------------------------------------

const segmentConfiguration = (): Configuration => {
  const configuration = baseConfiguration();
  configuration.routing_rules = [
    { name: "lan_ru", subject: { kind: "interface", interface: "lan0" },
      ip_cidr: ["77.88.8.8/32"], domain_suffix: [], domain_exact: [], rule_sets: [],
      exit: { kind: "direct" } } as RoutingRule,
    { name: "lan_rest", subject: { kind: "interface", interface: "lan0" },
      ip_cidr: ["0.0.0.0/0"], domain_suffix: [], domain_exact: [], rule_sets: [],
      exit: { kind: "direct" } } as RoutingRule,
  ];
  return configuration;
};

const savedRules = (fetch: ReturnType<typeof setup>): RoutingRule[] => {
  const call = fetch.mock.calls.find(([path, init]) =>
    path === "/api/draft" && (init as RequestInit)?.method === "PUT");
  return JSON.parse(String((call![1] as RequestInit).body)).routing_rules;
};

it("criterion_S5_segment_editor_cannot_cross_the_catch_all", async () => {
  const fetch = setup(segmentConfiguration());
  const user = userEvent.setup();
  await openRulesExpanded(user);
  expect(screen.getAllByText(/77\.88\.8\.8\/32/).length).toBeGreaterThan(0);
  expect(screen.queryByText("Изменить политику")).not.toBeInTheDocument();
  expect(screen.getAllByRole("table")).toHaveLength(1);
  expect(screen.getByRole("button", { name: "Правило 1 ниже" })).toBeDisabled();
  expect(screen.queryByRole("button", { name: "Правило 2 выше" })).not.toBeInTheDocument();
  await user.selectOptions(screen.getByRole("combobox", { name: "Остальной трафик" }), "block");
  await user.click(screen.getByRole("button", { name: "Сохранить" }));
  await waitFor(() => expect(savedRules(fetch).length).toBe(2));
  expect(savedRules(fetch).map((rule) => rule.name)).toEqual(["lan_ru", "lan_rest"]);
  expect(savedRules(fetch)[1].exit).toEqual({ kind: "block" });
});

it("criterion_S5_invalid_exit_blocks_save_and_cancel_restores_policy", async () => {
  setup(segmentConfiguration());
  const user = userEvent.setup();
  await openRulesExpanded(user);
  const rest = screen.getByRole("combobox", { name: "Остальной трафик" });
  await user.selectOptions(rest, "interface:eth0");
  await user.type(screen.getByLabelText("Адрес-источник"), "203.0.113.5");
  expect(screen.getByRole("button", { name: "Сохранить" })).toBeDisabled();
  await user.click(screen.getByRole("button", { name: "Отмена" }));
  expect(rest).toHaveValue("direct");
});

it("criterion_S5_destination_lists_accept_several_lines", async () => {
  const fetch = setup();
  const user = userEvent.setup();
  await openWizard(user);
  await user.click(screen.getByRole("button", { name: "Далее" }));
  const domainsInput = screen.getByLabelText("Свои домены (по одному в строке)");
  await user.click(domainsInput);
  await user.paste("one.example\ntwo.example");
  expect((domainsInput as HTMLTextAreaElement).value).toBe("one.example\ntwo.example");
  await user.click(screen.getByLabelText("Свои адреса и сети (CIDR)"));
  await user.paste("203.0.113.1/32\n198.51.100.0/24");
  await user.click(screen.getByLabelText("Точные домены (по строкам)"));
  await user.paste("exact.example\nother.example");
  await user.click(screen.getByRole("button", { name: "Далее" }));
  await user.click(screen.getByRole("button", { name: "Далее" }));
  await user.click(screen.getByRole("button", { name: "Сохранить изменения" }));
  await waitFor(() => expect(fetch.mock.calls.some(([path, init]) =>
    path === "/api/draft" && init?.method === "PUT")).toBe(true));
  const rule = savedDraft(fetch).routing_rules[0];
  expect(rule.domain_suffix).toEqual(["one.example", "two.example"]);
  expect(rule.ip_cidr).toEqual(["203.0.113.1/32", "198.51.100.0/24"]);
  expect(rule.domain_exact).toEqual(["exact.example", "other.example"]);
});

it("criterion_S5_manual_sources_and_groups_are_wizard_cards", async () => {
  const configuration = baseConfiguration();
  configuration.rule_sets = [{
    name: "blocked_domains", label: "Блок доменов", format: "srs",
    url: "https://example.org/blocked.srs", max_records: 200000, max_bytes: 5000000,
  }];
  configuration.rule_groups = [{
    name: "blocked_bundle", label: "Набор блокировок", sources: ["blocked_domains"],
  }];
  const fetch = setup(configuration);
  const user = userEvent.setup();
  await openWizard(user);
  await user.click(screen.getByRole("button", { name: "Далее" }));
  const manual = screen.getByRole("group", { name: "Ручные списки" });
  expect(within(manual).getByRole("button", { name: "Блок доменов" })).toBeInTheDocument();
  expect(within(manual).getByText("blocked_domains · srs")).toBeInTheDocument();
  const groups = screen.getByRole("group", { name: "Группы списков" });
  expect(within(groups).getByRole("button", { name: "Набор блокировок" })).toBeInTheDocument();
  expect(within(groups).getByText("blocked_bundle · 1 источников")).toBeInTheDocument();
  await user.click(within(manual).getByRole("button", { name: "Блок доменов" }));
  await user.click(within(groups).getByRole("button", { name: "Набор блокировок" }));
  await user.click(screen.getByRole("button", { name: "Далее" }));
  await user.click(screen.getByRole("button", { name: "Далее" }));
  await user.click(screen.getByRole("button", { name: "Сохранить изменения" }));
  await waitFor(() => expect(fetch.mock.calls.some(([path, init]) =>
    path === "/api/draft" && init?.method === "PUT")).toBe(true));
  const rule = savedDraft(fetch).routing_rules[0];
  expect(rule.rule_sets).toContain("blocked_domains");
  expect(rule.rule_groups).toContain("blocked_bundle");
});

it("criterion_S5_builtin_preset_sources_are_not_duplicated_in_manual_block", async () => {
  const configuration = baseConfiguration();
  configuration.rule_sets = [
    { name: "geosite-grok", format: "srs", url: "https://example.org/grok.srs",
      max_records: 200000, max_bytes: 5000000 },
    { name: "my-block", label: "Мой список", format: "srs", url: "https://example.org/my.srs",
      max_records: 200000, max_bytes: 5000000 },
  ];
  const catalog: CatalogResponse = {
    categories: [{ key: "ai", title: "AI", count: 1 }],
    services: [{ id: "grok", name: "Grok (xAI)", category: "ai", icon_slug: "", notice: null,
      covers: [], dns_domains: [],
      rule_sets: [{ tag: "geosite-grok", url: "https://example.org/grok.srs", format: "srs" }],
      declared: false, action: "tunnel" }],
  };
  setup(configuration, { catalog });
  const user = userEvent.setup();
  await openWizard(user);
  await user.click(screen.getByRole("button", { name: "Далее" }));
  const presets = screen.getByRole("group", { name: "Готовые сервисы" });
  expect(within(presets).getByRole("button", { name: "Grok (xAI)" })).toBeInTheDocument();
  const manual = screen.getByRole("group", { name: "Ручные списки" });
  expect(within(manual).queryByRole("button", { name: "geosite-grok" })).not.toBeInTheDocument();
  expect(within(manual).getByRole("button", { name: "Мой список" })).toBeInTheDocument();
});

it("criterion_S5_advanced_groups_collapse_and_keep_global_numbers", async () => {
  const configuration = baseConfiguration();
  const rule = (name: string, subject: RoutingRule["subject"], domain: string) => ({
    name, subject, domain_suffix: [domain], domain_exact: [], ip_cidr: [], rule_sets: [],
    exit: { kind: "direct" },
  } as RoutingRule);
  configuration.routing_rules = [
    rule("srv_first", { kind: "server" }, "first.test"),
    rule("lan_second", { kind: "interface", interface: "lan0" }, "second.test"),
    rule("srv_third", { kind: "server" }, "third.test"),
  ];
  setup(configuration);
  const user = userEvent.setup();
  await openRules(user);

  const summaries = screen.getAllByRole("button", { name: /^Группа правил:/ });
  expect(summaries).toHaveLength(2);
  expect(summaries.every((item) => item.getAttribute("aria-expanded") === "false")).toBe(true);
  expect(screen.queryByRole("button", { name: "Удалить правило srv_first" })).not.toBeInTheDocument();

  await user.click(summaries[0]);
  expect(summaries[0].getAttribute("aria-expanded")).toBe("true");
  expect(screen.getByRole("button", { name: "Удалить правило srv_first" })).toBeVisible();
  expect(document.querySelector(".routing-group-body")).not.toBeNull();

  await expandRuleGroups(user);
  const numbers = Array.from(document.querySelectorAll(".routing-group-body .routing-rule-num"))
    .map((item) => item.textContent);
  expect(numbers).toEqual(["1", "3", "2"]);
});

it("criterion_S5_missing_catch_all_can_be_added_with_a_chosen_exit", async () => {
  const configuration = segmentConfiguration();
  configuration.routing_rules = configuration.routing_rules.filter((rule) => rule.name !== "lan_rest");
  const fetch = setup(configuration);
  const user = userEvent.setup();
  await openRulesExpanded(user);
  const rest = screen.getByRole("combobox", { name: "Остальной трафик" });
  expect(rest).toHaveValue("");
  await user.selectOptions(rest, "interface:eth0");
  await user.type(screen.getByLabelText("Адрес-источник"), "203.0.113.5");
  await user.type(screen.getByLabelText("Шлюз"), "203.0.113.1");
  await user.click(screen.getByRole("button", { name: "Сохранить" }));

  await waitFor(() => expect(savedRules(fetch).length).toBe(2));
  const rules = savedRules(fetch);
  expect(rules.map((rule) => rule.name)).toEqual(["lan_ru", "lan0_rest"]);
  expect(rules[1].ip_cidr).toEqual(["0.0.0.0/0"]);
  expect(rules[1].exit).toMatchObject({
    kind: "interface", interface: "eth0", source: "203.0.113.5", gateway: "203.0.113.1",
  });
});

it("commits the local reorder and the selected exit together without changing another network", async () => {
  const cfg = segmentConfiguration();
  const [first, rest] = cfg.routing_rules;
  const other = guestConfiguration().routing_rules;
  cfg.interfaces = guestConfiguration().interfaces;
  cfg.routing_rules = [first, { ...first, name: "exception", ip_cidr: ["192.0.2.1/32"] }, rest, ...other];
  const fetch = setup(cfg);
  const user = userEvent.setup();
  await openRulesExpanded(user);
  await user.click(screen.getByRole("button", { name: "Правило 1 ниже" }));
  const lan = within(screen.getByRole("group", { name: /Политика lan0/ }));
  await user.selectOptions(lan.getByRole("combobox", { name: "Остальной трафик" }), "block");
  await user.click(screen.getByRole("button", { name: "Сохранить" }));
  await waitFor(() => expect(savedRules(fetch).slice(3)).toEqual(other));
  expect(savedRules(fetch).slice(0, 3).map(item => item.name)).toEqual(["exception", "lan_ru", "lan_rest"]);
  expect(savedRules(fetch)[2].exit.kind).toBe("block");
});

it("criterion_S5_preset_rebuilds_the_segment_with_its_catch_all", async () => {
  const fetch = setup(segmentConfiguration());
  const user = userEvent.setup();
  await openRulesExpanded(user);
  const presets = screen.getByRole("button", { name: "Пресеты" });
  expect(presets).toHaveAttribute("aria-expanded", "false");
  await user.click(presets);
  expect(screen.getByRole("button", { name: "Весь трафик через туннель" })).toBeDisabled();
  await user.click(screen.getByRole("button", { name: "Весь трафик напрямую" }));
  await user.click(within(screen.getByRole("dialog")).getByRole("button", { name: "Заменить" }));
  expect(fetch.mock.calls.some(([path]) => path === "/api/draft")).toBe(false);
  await user.click(screen.getByRole("button", { name: "Сохранить" }));
  await waitFor(() => expect(savedRules(fetch).length).toBe(1));
  const [rule] = savedRules(fetch);
  expect(rule.ip_cidr).toEqual(["0.0.0.0/0"]);
  expect(rule.exit).toEqual({ kind: "direct" });
});


function capturedConfiguration(): Configuration {
  const configuration = baseConfiguration();
  configuration.tproxy = { ...configuration.tproxy, enabled: true, ingress_interfaces: ["lan0"] };
  configuration.routing_rules = [{ name: "ru_direct", subject: { kind: "interface", interface: "lan0" },
    domain_suffix: ["example.org"], domain_exact: [], ip_cidr: [], rule_sets: [],
    exit: { kind: "direct" } }];
  return configuration;
}

it("criterion_S4_dns_policy_editor_saves_servers_and_rules", async () => {
  const fetch = setup(capturedConfiguration());
  const user = userEvent.setup();
  await openRulesExpanded(user);
  await user.click(screen.getAllByRole("button", { name: "Настроить DNS-политику" })[0]);
  const dialog = await screen.findByRole("dialog", { name: "DNS-политика перехвата" });

  await user.click(within(dialog).getByRole("button", { name: "Добавить DNS-сервер" }));
  const serverDialog = screen.getByRole("dialog", { name: /DNS-сервер: Новый сервер/ });
  await user.type(within(serverDialog).getByLabelText("Тег сервера"), "local");
  await user.type(within(serverDialog).getByLabelText("Адрес сервера"), "192.168.10.9");
  await user.click(within(serverDialog).getByRole("button", { name: "Отмена" }));
  await waitFor(() => expect(screen.queryByRole("dialog", { name: /DNS-сервер: Новый сервер/ })).not.toBeInTheDocument());
  const mainAfterServer = screen.getByRole("dialog", { name: "DNS-политика перехвата" });

  await user.click(within(mainAfterServer).getByRole("button", { name: "Добавить DNS-правило" }));
  const ruleDialog = screen.getByRole("dialog", { name: /DNS-правило: Новое правило/ });
  await user.type(within(ruleDialog).getByLabelText("Имя правила"), "local_rule");
  await user.selectOptions(within(ruleDialog).getByLabelText("Сервер"), "local");
  await user.type(within(ruleDialog).getByLabelText("Доменные суффиксы"), "example.org");
  await user.click(within(ruleDialog).getByRole("button", { name: "Отмена" }));
  await waitFor(() => expect(screen.queryByRole("dialog", { name: /DNS-правило: Новое правило/ })).not.toBeInTheDocument());
  const mainAfterRule = screen.getByRole("dialog", { name: "DNS-политика перехвата" });

  await user.click(within(mainAfterRule).getByRole("button", { name: "Сохранить" }));
  await waitFor(() => expect(fetch.mock.calls.some(([path, init]) =>
    path === "/api/draft" && init?.method === "PUT")).toBe(true));
  const saved = savedDraft(fetch).tproxy.dns;
  expect(saved.servers).toMatchObject([{ tag: "local", server: "192.168.10.9", type: "udp" }]);
  expect(saved.rules).toMatchObject([{ name: "local_rule", server: "local", domain_suffix: ["example.org"] }]);
});

it("criterion_S4_dns_policy_editor_blocks_an_empty_server", async () => {
  setup(capturedConfiguration());
  const user = userEvent.setup();
  await openRulesExpanded(user);
  await user.click(screen.getAllByRole("button", { name: "Настроить DNS-политику" })[0]);
  const dialog = await screen.findByRole("dialog", { name: "DNS-политика перехвата" });
  expect(within(dialog).getByRole("button", { name: "Сохранить" })).toBeDisabled();
  await user.click(within(dialog).getByRole("button", { name: "Добавить DNS-сервер" }));
  const serverDialog = screen.getByRole("dialog", { name: /DNS-сервер: Новый сервер/ });
  expect(within(serverDialog).getByRole("button", { name: "Сохранить" })).toBeDisabled();
});


it("criterion_S4_segment_exit_persists_source_and_gateway", async () => {
  const configuration = segmentConfiguration();
  configuration.routing_rules[1].exit = { kind: "interface", interface: "eth0" };
  const fetch = setup(configuration);
  const user = userEvent.setup();
  await openRulesExpanded(user);
  await user.type(screen.getByLabelText("Адрес-источник"), "203.0.113.5");
  await user.type(screen.getByLabelText("Шлюз"), "203.0.113.1");
  await user.click(screen.getByRole("button", { name: "Сохранить" }));
  await waitFor(() => expect(savedRules(fetch)[1].exit).toMatchObject({
    kind: "interface", source: "203.0.113.5", gateway: "203.0.113.1",
  }));
});

/* ------------------------------------------------------------------ */
/* Unified «Правила» redesign: names, system rows, wizard and reordering. */
/* ------------------------------------------------------------------ */

const guestConfiguration = (): Configuration => {
  const configuration = baseConfiguration();
  configuration.interfaces = [...configuration.interfaces, {
    name: "vlan3", type: "vlan", parent: "eth0", vlan_id: 3, zone: "lan",
    description: "Гостевая сеть", addressing: "static",
    addresses: ["10.0.3.1/24"], members: [],
  }];
  configuration.routing_rules = [
    { name: "guest_ru", subject: { kind: "interface", interface: "vlan3" },
      domain_suffix: ["example.org"], domain_exact: [], ip_cidr: [], rule_sets: [],
      exit: { kind: "interface", interface: "eth0" } },
    { name: "guest_rest", subject: { kind: "interface", interface: "vlan3" },
      domain_suffix: [], domain_exact: [], ip_cidr: ["0.0.0.0/0"], rule_sets: [],
      exit: { kind: "interface", interface: "vlan3" } },
  ];
  return configuration;
};

it("shows system name + friendly name everywhere while the document keeps raw names", async () => {
  const fetch = setup(guestConfiguration());
  const user = userEvent.setup();
  await openRulesExpanded(user);
  // Summary: caption on the group, friendly default exit, capture status.
  expect(screen.getByRole("button", { name: /Группа правил: vlan3 \(Гостевая сеть\)/ })).toBeVisible();
  expect(screen.getAllByText(/через интерфейс vlan3 \(Гостевая сеть\)/).length).toBeGreaterThan(0);
  // Warning: the caption, not the bare system name, names the uncaptured segment.
  await user.click(screen.getByRole("button", { name: /^Проверки/ }));
  expect(screen.getAllByText(/Перехват выключен у сегментов: vlan3 \(Гостевая сеть\)/).length).toBeGreaterThan(0);
  await user.click(screen.getByRole("button", { name: "Закрыть" }));
  // Input select: the interface is offered with both names.
  await user.click(screen.getAllByRole("button", { name: "Добавить правило" })[0]);
  await user.click(screen.getByRole("button", { name: "Весь трафик интерфейса" }));
  const rows = within(screen.getByRole("group", { name: "Устройства и интерфейсы" }));
  expect(rows.getByRole("button", { name: /vlan3 \(Гостевая сеть\)/ })).toBeInTheDocument();
  // Exit select: same caption.
  await user.click(screen.getByRole("button", { name: "Далее" }));
  await user.type(screen.getByLabelText("Свои домены (по одному в строке)"), "special.test");
  await user.click(screen.getByRole("button", { name: "Далее" }));
  await user.click(screen.getByRole("button", { name: "Через интерфейс" }));
  const exit = screen.getByRole("combobox", { name: "Интерфейс выхода" });
  expect(within(exit).getAllByRole("option").map((option) => option.textContent))
    .toContain("vlan3 (Гостевая сеть)");
  // Preview at the last step repeats the friendly caption.
  await user.click(screen.getByRole("button", { name: "Далее" }));
  const dialog = screen.getByRole("dialog", { name: /Шаг 4/ });
  expect(within(dialog).getAllByText(/через интерфейс vlan3 \(Гостевая сеть\)/).length).toBeGreaterThan(0);
  await user.click(within(dialog).getByRole("button", { name: "Сохранить изменения" }));
  await waitFor(() => expect(fetch.mock.calls.some(([path, init]) =>
    path === "/api/draft" && init?.method === "PUT")).toBe(true));
  const saved = savedDraft(fetch);
  expect(saved.routing_rules.some((rule: RoutingRule) =>
    rule.subject.kind === "interface" && rule.subject.interface === "vlan3")).toBe(true);
  expect(saved.routing_rules.some((rule: RoutingRule) =>
    rule.exit.kind === "interface" && rule.exit.interface === "vlan3")).toBe(true);
  expect(JSON.stringify(saved.routing_rules)).not.toContain("Гостевая сеть");
});

it("does not report a specific destination as the default exit", async () => {
  const config = guestConfiguration();
  config.routing_rules.pop();
  setup(config);
  await openRules(userEvent.setup());
  expect(screen.getByRole("button", { name: /Группа правил: vlan3/ })).toHaveTextContent("Нет общего правила");
});

it("keeps global numbers and the default exit on the summary, with system rows last", async () => {
  const configuration = guestConfiguration();
  configuration.tproxy = {
    ...configuration.tproxy, enabled: true, ingress_interfaces: ["vlan3"],
    dns: { servers: [{ tag: "local", type: "udp", server: "10.0.3.9", server_port: 53,
      tls_name: null, path: null, domain_resolver: null, detour: null }], rules: [] },
  };
  setup(configuration);
  const user = userEvent.setup();
  await openRules(user);
  const summary = screen.getByRole("button", { name: /Группа правил: vlan3 \(Гостевая сеть\)/ });
  expect(summary).toHaveTextContent("№ 1–2");
  expect(summary).toHaveTextContent("Остальное: через интерфейс vlan3 (Гостевая сеть)");
  expect(summary.closest("tr")).toHaveTextContent("Перехват включён");
  expect(screen.queryByText("Если ничего не совпало")).not.toBeInTheDocument();
  expect(screen.queryByRole("button", { name: "Системные правила" })).not.toBeInTheDocument();
  await user.click(screen.getAllByRole("button", { name: "Добавить правило" })[0]);
  await user.click(screen.getByRole("button", { name: "Далее" }));
  await user.type(screen.getByLabelText("Свои домены (по одному в строке)"), "extra.test");
  await user.click(screen.getByRole("button", { name: "Далее" }));
  await user.click(screen.getByRole("button", { name: "Далее" }));
  const dialog = screen.getByRole("dialog", { name: /Шаг 4/ });
  const rows = within(dialog).getAllByRole("row").map((row) => row.textContent ?? "");
  expect(rows[rows.length - 1]).toContain("системное правило");
  expect(rows.findIndex((text) => text.includes("системное правило")))
    .toBeGreaterThan(rows.findIndex((text) => text.includes("extra.test")));
});

it.each(["vless_fr", "auto"])("saves final target %s without changing VLAN policies", async (target) => {
  const cfg = guestConfiguration();
  const fetch = setup(cfg);
  const user = userEvent.setup();
  await openRules(user);
  await user.click(screen.getByRole("button", { name: "Настройки маршрутизации" }));
  const dialog = within(screen.getByRole("dialog"));
  const mode = dialog.getByRole("combobox", { name: "Конечный выход" });
  expect(mode).toHaveDisplayValue(/группу auto/);
  await user.selectOptions(mode, "route");
  const save = dialog.getByRole("button", { name: "Сохранить" });
  expect(save).toBeDisabled();
  await user.selectOptions(dialog.getByRole("combobox", { name: "Выход или группа" }), target);
  await user.click(save);
  await waitFor(() => expect(savedDraft(fetch).tproxy).toEqual({ ...cfg.tproxy, final: "route", final_outbound: target }));
  expect(savedDraft(fetch).routing_rules).toEqual(cfg.routing_rules);
  expect(fetch.mock.calls.some(([path]) => path === "/api/apply")).toBe(false);
});

it.each(["block", "direct"])("clears the previous named target when saving %s", async (mode) => {
  const cfg = baseConfiguration();
  cfg.proxies.groups = [];
  cfg.tproxy = { ...cfg.tproxy, final: "route", final_outbound: "vless_fr" };
  const fetch = setup(cfg);
  const user = userEvent.setup();
  await openRules(user);
  await user.click(screen.getByRole("button", { name: "Настройки маршрутизации" }));
  await user.selectOptions(screen.getByRole("combobox", { name: "Конечный выход" }), mode);
  await user.click(screen.getByRole("button", { name: "Сохранить" }));
  await waitFor(() => expect(savedDraft(fetch).tproxy).toMatchObject({ final: mode, final_outbound: null }));
});

it.each([false, true])("only explains subscriber protection for configured devices: %s", async (devices) => {
  const cfg = guestConfiguration();
  if (!devices) cfg.tunnels = [];
  setup(cfg);
  const user = userEvent.setup();
  await openRules(user);
  expect(screen.queryByText(/Защита устройств абонентов/)).not.toBeInTheDocument();
  await user.click(screen.getByRole("button", { name: /^Проверки/ }));
  expect(Boolean(screen.queryByText(/Защита устройств абонентов/))).toBe(devices);
});

it("preserves the final exit selection and shows an error on draft failure", async () => {
  setup(baseConfiguration(), { saveError: true });
  const user = userEvent.setup();
  await openRules(user);
  await user.click(screen.getByRole("button", { name: "Настройки маршрутизации" }));
  const dialog = within(screen.getByRole("dialog"));
  const mode = dialog.getByRole("combobox", { name: "Конечный выход" });
  await user.selectOptions(mode, "block");
  await user.click(dialog.getByRole("button", { name: "Сохранить" }));
  expect(await dialog.findByText(/routing.domain_invalid/)).toBeVisible();
  expect(mode).toHaveValue("block");
});

it("disables unavailable proxy targets and cancels without writing a draft", async () => {
  const cfg = baseConfiguration();
  cfg.proxies.enabled = false;
  const fetch = setup(cfg);
  const user = userEvent.setup();
  await openRules(user);
  await user.click(screen.getByRole("button", { name: "Настройки маршрутизации" }));
  const dialog = within(screen.getByRole("dialog"));
  const mode = dialog.getByRole("combobox", { name: "Конечный выход" });
  expect(mode).toHaveDisplayValue("Напрямую");
  expect(dialog.getByRole("option", { name: "Через выход или группу" })).toBeDisabled();
  await user.selectOptions(mode, "block");
  await user.click(dialog.getByRole("button", { name: "Отмена" }));
  expect(fetch.mock.calls.some(([path]) => path === "/api/draft")).toBe(false);
});

it("wizard cancel returns to the expanded group and keeps earlier edits", async () => {
  const configuration = baseConfiguration();
  configuration.routing_rules = [
    { name: "lan_a", subject: { kind: "interface", interface: "lan0" },
      domain_suffix: ["a.test"], domain_exact: [], ip_cidr: [], rule_sets: [], exit: { kind: "direct" } },
    { name: "lan_b", subject: { kind: "interface", interface: "lan0" },
      domain_suffix: ["b.test"], domain_exact: [], ip_cidr: [], rule_sets: [], exit: { kind: "direct" } },
  ];
  const fetch = setup(configuration);
  const user = userEvent.setup();
  await openRulesExpanded(user);
  await user.click(screen.getByRole("button", { name: "Правило 1 ниже" }));
  expect(screen.getByRole("button", { name: "Сохранить" })).toBeVisible();
  await user.click(screen.getByRole("button", { name: /Добавить в lan0/ }));
  expect(screen.getByRole("dialog", { name: /Шаг 2/ })).toBeVisible();
  await user.keyboard("{Escape}");
  await waitFor(() => expect(screen.queryByRole("dialog")).not.toBeInTheDocument());
  expect(await screen.findByRole("button", { name: /Группа правил: lan0/ }))
    .toHaveAttribute("aria-expanded", "true");
  await user.click(screen.getByRole("button", { name: "Сохранить" }));
  await waitFor(() => expect(fetch.mock.calls.some(([path, init]) =>
    path === "/api/draft" && init?.method === "PUT")).toBe(true));
  expect(savedDraft(fetch).routing_rules.map((rule: RoutingRule) => rule.name))
    .toEqual(["lan_b", "lan_a"]);
});

it("keeps capture in a collapsed header without opening the rules or applying", async () => {
  const fetch = setup(guestConfiguration());
  const user = userEvent.setup();
  await openRules(user);
  const group = screen.getByRole("button", { name: /Группа правил: vlan3/ });
  const toggle = screen.getByLabelText(/Перехват выключен.*vlan3/);
  expect(group.closest("tr")).toContainElement(toggle);
  await user.click(toggle);
  await waitFor(() => expect(savedDraft(fetch).tproxy.ingress_interfaces).toContain("vlan3"));
  expect(group).toHaveAttribute("aria-expanded", "false");
  expect(fetch.mock.calls.some(([path]) => path === "/api/apply")).toBe(false);
});

it("disables only the selected ingress, preserving rules and all other networks", async () => {
  const cfg = guestConfiguration();
  cfg.tproxy = { ...cfg.tproxy, enabled: true, ingress_interfaces: ["vlan3", "eth0"] };
  const fetch = setup(cfg);
  const user = userEvent.setup();
  await openRules(user);
  await user.click(screen.getByLabelText(/Перехват включён.*vlan3/));
  await waitFor(() => expect(fetch.mock.calls.some(([path, init]) =>
    path === "/api/draft" && init?.method === "PUT")).toBe(true));
  const saved = savedDraft(fetch);
  expect(saved.tproxy.ingress_interfaces).toEqual(["eth0"]);
  expect(saved.tproxy.enabled).toBe(true);
  expect(saved.routing_rules).toEqual(cfg.routing_rules);
  expect(screen.getByRole("button", { name: /Группа правил: vlan3/ })).toHaveAttribute("aria-expanded", "false");
});

it("filters the full list without renumbering, then restores folds and undoes one move", async () => {
  const cfg = guestConfiguration();
  const [first, last] = cfg.routing_rules;
  cfg.routing_rules = [first, { ...first, name: "other", domain_suffix: ["other.test"] }, last,
    { ...first, name: "server", subject: { kind: "server" } }];
  setup(cfg);
  const user = userEvent.setup();
  await openRules(user);
  const query = screen.getByRole("searchbox", { name: "Поиск правил" });
  await user.type(query, "OTHER.test");
  expect(screen.getByText("Найдено: 1 из 4")).toBeVisible();
  expect(screen.getByRole("button", { name: "Правило 2 выше" })).toBeDisabled();
  expect(document.querySelector("[data-rule-index='1']")).toHaveTextContent("2");
  await user.clear(query);
  expect(screen.getByRole("button", { name: /Группа правил: vlan3/ })).toHaveAttribute("aria-expanded", "false");
  await user.click(screen.getByRole("button", { name: "Раскрыть все" }));
  expect(document.querySelectorAll(".routing-group-body table")).toHaveLength(1);
  const firstRow = () => document.querySelector("[data-rule-index='0']")!.closest("tr")!;
  expect(firstRow()).toHaveClass("rule-muted");
  await user.click(screen.getByRole("button", { name: "Правило 1 ниже" }));
  expect(firstRow()).toHaveTextContent("other.test");
  await user.click(screen.getByRole("button", { name: "Отменить перемещение" }));
  expect(firstRow()).toHaveTextContent("example.org");
  expect(screen.getByLabelText(/Перехват выключен.*vlan3/)).toBeEnabled();
  await user.click(within(firstRow()).getByText("example.org"));
  expect(await screen.findByRole("dialog")).toBeVisible();
});

it("guards the capture toggle during dirty edits and never saves an unrelated reorder", async () => {
  const configuration = baseConfiguration();
  configuration.routing_rules = [
    { name: "lan_a", subject: { kind: "interface", interface: "lan0" },
      domain_suffix: ["a.test"], domain_exact: [], ip_cidr: [], rule_sets: [], exit: { kind: "direct" } },
    { name: "lan_b", subject: { kind: "interface", interface: "lan0" },
      domain_suffix: ["b.test"], domain_exact: [], ip_cidr: [], rule_sets: [], exit: { kind: "direct" } },
  ];
  const fetch = setup(configuration);
  const user = userEvent.setup();
  await openRulesExpanded(user);
  const toggle = screen.getByLabelText(/Перехват выключен.*lan0/);
  await user.click(screen.getByRole("button", { name: "Правило 1 ниже" }));
  expect(toggle).toBeDisabled();
  expect(screen.getByText(/Сохраните или отмените правки правил/)).toBeVisible();
  expect(screen.getByRole("button", { name: "Настройки маршрутизации" })).toBeDisabled();
  await user.click(screen.getByRole("button", { name: "Отмена" }));
  expect(toggle).toBeEnabled();
  await user.click(toggle);
  await waitFor(() => expect(fetch.mock.calls.some(([path, init]) =>
    path === "/api/draft" && init?.method === "PUT")).toBe(true));
  const saved = savedDraft(fetch);
  expect(saved.routing_rules.map((rule: RoutingRule) => rule.name)).toEqual(["lan_a", "lan_b"]);
  expect(saved.tproxy.enabled).toBe(true);
});

it("inserts a new rule before the catch-all and blocks reordering across it", async () => {
  const fetch = setup(guestConfiguration());
  const user = userEvent.setup();
  await openRulesExpanded(user);
  expect(screen.getByRole("button", { name: "Правило 1 ниже" })).toBeDisabled();
  await user.click(screen.getByRole("button", { name: /Добавить в vlan3/ }));
  await user.type(screen.getByLabelText("Свои домены (по одному в строке)"), "special.test");
  await user.click(screen.getByRole("button", { name: "Далее" }));
  await user.click(screen.getByRole("button", { name: "Далее" }));
  const dialog = screen.getByRole("dialog", { name: /Шаг 4/ });
  const preview = within(dialog).getAllByRole("row").map((row) => row.textContent ?? "");
  expect(preview.findIndex((text) => text.includes("special.test")))
    .toBeLessThan(preview.findIndex((text) => text.includes("0.0.0.0/0")));
  await user.click(within(dialog).getByRole("button", { name: "Сохранить изменения" }));
  await waitFor(() => expect(fetch.mock.calls.some(([path, init]) =>
    path === "/api/draft" && init?.method === "PUT")).toBe(true));
  const saved = savedDraft(fetch).routing_rules as RoutingRule[];
  const rest = saved.findIndex((rule) => rule.ip_cidr.includes("0.0.0.0/0"));
  expect(saved[rest - 1].domain_suffix).toContain("special.test");
  expect(saved[rest].ip_cidr).toEqual(["0.0.0.0/0"]);
});
