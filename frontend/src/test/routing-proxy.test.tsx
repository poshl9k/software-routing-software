import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter } from "react-router-dom";
import { useEffect } from "react";
import { expect, it, vi } from "vitest";
import Routing from "../pages/Routing";
import { RouterProvider, useRouterState } from "../state";
import { emptyConfiguration } from "../fixtures";
import type { CatalogResponse, Configuration, ProxyOutbound, ProxySettings, RuleSetStatus, TProxy } from "../types";

type Role = "admin" | "operator";

function setup(options?: {
  fail?: boolean;
  proxies?: ProxySettings;
  tproxy?: TProxy;
  role?: Role;
  rulesets?: RuleSetStatus[];
  updateFails?: boolean;
  updatePending?: boolean;
  preview?: unknown;
  refresh?: unknown;
  sources?: Configuration["rule_sets"];
  groups?: Configuration["rule_groups"];
  catalog?: CatalogResponse;
}) {
  const configuration = {
    ...emptyConfiguration,
    proxies: options?.proxies ?? emptyConfiguration.proxies,
    tproxy: options?.tproxy ?? emptyConfiguration.tproxy,
    rule_sets: options?.sources ?? [],
    rule_groups: options?.groups ?? [],
  };
  const fetch = vi.fn().mockImplementation((path: string, init?: RequestInit) => {
    if (path === "/api/versions")
      return Promise.resolve(
        new Response(JSON.stringify([{ id: 1, status: "draft", configuration }])),
      );
    if (path === "/api/auth/me")
      return Promise.resolve(
        new Response(
          JSON.stringify({ id: 1, username: options?.role ?? "admin", role: options?.role ?? "admin" }),
        ),
      );
    if (path === "/api/rulesets")
      return Promise.resolve(
        new Response(JSON.stringify(options?.rulesets ?? [])),
      );
    if (path === "/api/presets/sources")
      return Promise.resolve(new Response(JSON.stringify({ sources: [{
        key: "sing_geoip_ru", name: "SagerNet sing-geoip (geoip-ru, CIDR)", format: "srs",
        url: "https://raw.githubusercontent.com/SagerNet/sing-geoip/rule-set/geoip-ru.srs",
        kind: "rule_set", license: "GPL-3.0 (не подтверждена)", license_verified: false,
        provenance: "SagerNet/sing-geoip, ветка rule-set", notes: null,
        warning: "preset.license_unverified" }] })));
    if (path === "/api/presets/catalog")
      return Promise.resolve(new Response(JSON.stringify(
        options?.catalog ?? { categories: [], services: [] })));
    if (path === "/api/rulesets/update") {
      if (options?.updatePending) return new Promise<Response>(() => {});
      if (options?.updateFails)
        return Promise.resolve(
          new Response(
            JSON.stringify({ code: "download.http_error", message: "Ошибка загрузки", details: [] }),
            { status: 409 },
          ),
        );
      return Promise.resolve(new Response(JSON.stringify({ status: "ok", name: "geo" })));
    }
    if (path === "/api/proxy/subscriptions/preview")
      return Promise.resolve(new Response(JSON.stringify(options?.preview ?? { members: [], skipped: [], outbounds: [], groups: [] })));
    if (path === "/api/proxy/subscriptions/sub1/refresh")
      return Promise.resolve(new Response(JSON.stringify(options?.refresh ?? { added: [], updated: [], unchanged: [], orphans: [], skipped: [], outbounds: [], groups: [] })));
    if (options?.fail)
      return Promise.resolve(
        new Response(
          JSON.stringify({
            code: "validation.failed",
            message: "Ошибка проверки конфигурации",
            details: [],
          }),
          { status: 422 },
        ),
      );
    return Promise.resolve(
      new Response(
        JSON.stringify({
          id: 1,
          status: "draft",
          configuration: JSON.parse(String(init?.body)),
        }),
      ),
    );
  });
  vi.stubGlobal("fetch", fetch);
  function Session() {
    const { loadUser } = useRouterState();
    useEffect(() => {
      void loadUser();
    }, [loadUser]);
    return null;
  }
  render(
    <MemoryRouter>
      <RouterProvider>
        <Session />
        <Routing />
      </RouterProvider>
    </MemoryRouter>,
  );
  return fetch;
}

const openTab = async (user: ReturnType<typeof userEvent.setup>, name: string) =>
  user.click(screen.getByRole("tab", { name }));
const saveButton = () => screen.getByRole("button", { name: "Сохранить" });
const sentProxies = (fetch: ReturnType<typeof setup>) => {
  const call = fetch.mock.calls.find(
    ([path, init]) => path === "/api/draft" && (init as RequestInit)?.method === "PUT",
  );
  return JSON.parse(String((call![1] as RequestInit).body)).proxies as ProxySettings;
};

it("saves proxy outbound, subscription and group as a draft with a write-only secret", async () => {
  const fetch = setup();
  const user = userEvent.setup();
  await screen.findByRole("tab", { name: "Прокси-выходы" });
  await openTab(user, "Прокси-выходы");
  expect(screen.queryByRole("button", { name: "Редактировать" })).not.toBeInTheDocument();

  await user.click(screen.getByRole("button", { name: "Добавить выход" }));
  await user.type(screen.getByLabelText("Тег выхода"), "ss1");
  await user.type(screen.getByLabelText("Сервер"), "exit.example.com");
  await user.type(screen.getByLabelText("Порт"), "8388");
  await user.type(screen.getByLabelText("Секрет (пароль / UUID)"), "topsecret");
  await user.click(screen.getByRole("button", { name: "Готово" }));

  await user.click(screen.getByRole("button", { name: "Добавить подписку" }));
  await user.type(screen.getByLabelText("Имя подписки"), "sub1");
  await user.type(screen.getByLabelText("URL подписки"), "https://sub.example.com/list");
  await user.selectOptions(screen.getByLabelText("Формат"), "clash");
  await user.click(screen.getByRole("button", { name: "Готово" }));

  await user.click(screen.getByRole("button", { name: "Добавить группу" }));
  await user.type(screen.getByLabelText("Тег группы"), "grp");
  await user.click(screen.getByRole("checkbox", { name: "ss1" }));
  await user.click(screen.getByRole("button", { name: "Готово" }));

  await user.click(saveButton());
  await waitFor(() => expect(sentProxies(fetch)).toBeTruthy());
  const proxies = sentProxies(fetch);
  expect(proxies.outbounds).toEqual([
    {
      tag: "ss1",
      type: "shadowsocks",
      server: "exit.example.com",
      port: 8388,
      secret: { plaintext: "topsecret" },
      method: null,
      tls: false,
      tls_server_name: null,
      tls_insecure: false,
      admin_listen: null,
    },
  ]);
  expect(proxies.subscriptions).toEqual([
    expect.objectContaining({ name: "sub1", url: "https://sub.example.com/list", format: "clash", interval_hours: 24, enabled: false }),
  ]);
  expect(proxies.groups).toEqual([
    expect.objectContaining({ tag: "grp", type: "selector", outbounds: ["ss1"], url: null, interval_minutes: null }),
  ]);
  // The secret is sent as write-only plaintext, never as a redacted marker.
  expect(JSON.stringify(proxies)).not.toContain("redacted");
  // Read-only view keeps the exit but never renders the secret.
  expect((await screen.findAllByText("ss1")).length).toBeGreaterThan(0);
  expect(screen.queryByText("topsecret")).not.toBeInTheDocument();
  expect(screen.queryByDisplayValue("topsecret")).not.toBeInTheDocument();
});

it("imports pasted links into the saved draft and clears the input", async () => {
  const fetch = setup();
  const user = userEvent.setup();
  await screen.findByRole("tab", { name: "Прокси-выходы" });
  await openTab(user, "Прокси-выходы");
  await user.click(screen.getByRole("button", { name: "Импортировать ссылки" }));
  const input = screen.getByLabelText("Ссылки для импорта (по одной в строке)");
  await user.type(input, "vless://uuid-one@exit.example.com:443?security=tls#alpha{enter}trojan://pass-two@other.example.com:443#beta");
  await user.click(screen.getByRole("button", { name: "Импортировать" }));
  expect(input).toHaveValue("");
  expect(screen.getByText("Импортировано выходов: 2")).toBeVisible();
  await user.click(screen.getByRole("button", { name: "Отмена" }));
  await waitFor(() => expect(screen.queryByRole("dialog")).not.toBeInTheDocument());
  await user.click(saveButton());
  await waitFor(() => expect(sentProxies(fetch).outbounds).toHaveLength(2));
  expect(sentProxies(fetch).outbounds).toMatchObject([
    { tag: "alpha", type: "vless", server: "exit.example.com", port: 443, tls: true, secret: { plaintext: "uuid-one" } },
    { tag: "beta", type: "trojan", server: "other.example.com", port: 443, secret: { plaintext: "pass-two" } },
  ]);
});

it("warns about policy and group references before deleting an outbound", async () => {
  const outbound: ProxyOutbound = { tag: "exit_a", type: "vless", server: "example.org", port: 443,
    secret: null, method: null, tls: false, tls_server_name: null, tls_insecure: false, admin_listen: null };
  const fetch = setup({ proxies: { ...emptyConfiguration.proxies, outbounds: [outbound],
    groups: [{ tag: "pool", type: "selector", outbounds: ["exit_a"], url: null, interval_minutes: null }] },
    tproxy: { ...emptyConfiguration.tproxy, final: "route", final_outbound: "exit_a",
      rules: [{ name: "sites", domain_suffix: ["example.org"], ip_cidr: [], source_ip_cidr: [],
        rule_sets: [], protocol: "any", ports: [], action: "route", outbound: "exit_a", order: 0 }] } });
  const user = userEvent.setup();
  await openTab(user, "Прокси-выходы");
  await user.click(await screen.findByRole("button", { name: "Удалить выход exit_a" }));
  expect(screen.getByText(/правило sites, конечное действие, группа pool/)).toBeVisible();
  await user.click(screen.getByRole("button", { name: "Отмена" }));
  await waitFor(() => expect(screen.queryByRole("dialog")).not.toBeInTheDocument());
  expect(screen.getByRole("button", { name: "Изменить выход exit_a" })).toBeVisible();
  expect(fetch.mock.calls.some(([path]) => path === "/api/draft")).toBe(false);
});

it("removes one outbound from the working copy and saves the rest", async () => {
  const base: ProxyOutbound = {
    tag: "first", type: "shadowsocks", server: "exit.example.com", port: 8388,
    secret: { redacted: true }, method: "aes-256-gcm", tls: false,
    tls_server_name: null, tls_insecure: false, admin_listen: null,
  };
  const fetch = setup({ proxies: {
    ...emptyConfiguration.proxies,
    outbounds: [base, { ...base, tag: "second" }, { ...base, tag: "third" }],
  } });
  const user = userEvent.setup();
  await screen.findByRole("tab", { name: "Прокси-выходы" });
  await openTab(user, "Прокси-выходы");
  await user.click(screen.getByRole("button", { name: "Удалить выход third" }));
  expect(screen.getByText(/Ссылки на third: нет/)).toBeVisible();
  await user.click(screen.getByRole("button", { name: "Удалить" }));
  await waitFor(() => expect(screen.queryByRole("dialog")).not.toBeInTheDocument());
  expect(screen.queryByRole("button", { name: "Изменить выход third" })).not.toBeInTheDocument();
  await user.click(saveButton());
  await waitFor(() => expect(sentProxies(fetch).outbounds).toHaveLength(2));
  expect(sentProxies(fetch).outbounds.map((o) => o.tag)).toEqual(["first", "second"]);
});

it("duplicates an outbound from its dialog with a unique backend-valid tag", async () => {
  const base: ProxyOutbound = {
    tag: "first", type: "shadowsocks", server: "exit.example.com", port: 8388,
    secret: { redacted: true }, method: "aes-256-gcm", tls: false,
    tls_server_name: null, tls_insecure: false, admin_listen: null,
  };
  const fetch = setup({ proxies: {
    ...emptyConfiguration.proxies,
    outbounds: [base, { ...base, tag: "first_copy" }],
  } });
  const user = userEvent.setup();
  await screen.findByRole("tab", { name: "Прокси-выходы" });
  await openTab(user, "Прокси-выходы");
  await user.click(screen.getByRole("button", { name: "Изменить выход first" }));
  await user.click(screen.getByRole("button", { name: "Дублировать" }));
  expect(screen.getByRole("dialog", { name: /Прокси-выход: first_copy2/ })).toBeVisible();
  await user.click(screen.getByRole("button", { name: "Готово" }));
  await user.click(saveButton());
  await waitFor(() => expect(sentProxies(fetch).outbounds).toHaveLength(3));
  expect(sentProxies(fetch).outbounds[2]).toMatchObject({ tag: "first_copy2", method: "aes-256-gcm" });
});

it("blocks a dialog when its fields are invalid and closes it without touching the draft", async () => {
  setup();
  const user = userEvent.setup();
  await screen.findByRole("tab", { name: "Прокси-выходы" });
  await openTab(user, "Прокси-выходы");
  await user.click(screen.getByRole("button", { name: "Добавить выход" }));
  await user.type(screen.getByLabelText("Тег выхода"), "ss1");
  expect(screen.getByRole("button", { name: "Готово" })).toBeDisabled();
  await user.type(screen.getByLabelText("Сервер"), "exit.example.com");
  await user.type(screen.getByLabelText("Порт"), "70000");
  expect(screen.getByRole("button", { name: "Готово" })).toBeDisabled();
  await user.clear(screen.getByLabelText("Порт"));
  await user.type(screen.getByLabelText("Порт"), "8388");
  expect(screen.getByRole("button", { name: "Готово" })).toBeEnabled();
  await user.click(screen.getByRole("button", { name: "Отмена" }));
  expect(screen.queryByRole("button", { name: "Сохранить" })).not.toBeInTheDocument();
  expect(screen.queryByText("ss1")).not.toBeInTheDocument();
  await user.click(screen.getByRole("button", { name: "Добавить подписку" }));
  await user.type(screen.getByLabelText("Имя подписки"), "sub1");
  await user.type(screen.getByLabelText("URL подписки"), "http://not-secure.example.com");
  expect(screen.getByRole("button", { name: "Готово" })).toBeDisabled();
  await user.clear(screen.getByLabelText("URL подписки"));
  await user.type(screen.getByLabelText("URL подписки"), "https://secure.example.com/list");
  expect(screen.getByRole("button", { name: "Готово" })).toBeEnabled();
});

it("validates inline subscription content and header and filter syntax", async () => {
  setup();
  const user = userEvent.setup();
  await screen.findByRole("tab", { name: "Прокси-выходы" });
  await openTab(user, "Прокси-выходы");
  await user.click(screen.getByRole("button", { name: "Добавить подписку" }));
  await user.type(screen.getByLabelText("Имя подписки"), "sub1");
  await user.click(screen.getByLabelText("Ввести список вручную"));
  expect(screen.queryByLabelText("URL подписки")).not.toBeInTheDocument();
  expect(screen.getByRole("button", { name: "Готово" })).toBeDisabled();
  await user.type(screen.getByLabelText("Содержимое списка"), "vless://example");
  expect(screen.getByRole("button", { name: "Готово" })).toBeEnabled();
  await user.click(screen.getByRole("button", { name: "Проверка и фильтры" }));
  const headers = screen.getByLabelText("Заголовки (Name: value, по одному на строку)");
  await user.type(headers, "Bad header: value");
  expect(screen.getByRole("button", { name: "Готово" })).toBeDisabled();
  await user.clear(headers);
  fireEvent.change(headers, { target: { value: "Authorization: Bearer token" } });
  expect(screen.getByRole("button", { name: "Готово" })).toBeEnabled();
  fireEvent.change(screen.getByLabelText("Включить по regex"), { target: { value: "[" } });
  expect(screen.getByRole("button", { name: "Готово" })).toBeDisabled();
  await user.clear(screen.getByLabelText("Включить по regex"));
  await user.type(screen.getByLabelText("Включить по regex"), "^eu-");
  await user.type(screen.getByLabelText("Исключить по regex"), "(");
  expect(screen.getByRole("button", { name: "Готово" })).toBeDisabled();
  await user.clear(screen.getByLabelText("Исключить по regex"));
  expect(screen.getByRole("button", { name: "Готово" })).toBeEnabled();
});

it("saves subscription selection, URL test, filters and member fields", async () => {
  const fetch = setup();
  const user = userEvent.setup();
  await screen.findByRole("tab", { name: "Прокси-выходы" });
  await openTab(user, "Прокси-выходы");
  await user.click(screen.getByRole("button", { name: "Добавить подписку" }));
  await user.type(screen.getByLabelText("Имя подписки"), "sub1");
  await user.type(screen.getByLabelText("URL подписки"), "https://sub.example.com/list");
  await user.click(screen.getByRole("button", { name: "Проверка и фильтры" }));
  await user.selectOptions(screen.getByLabelText("Режим выбора"), "urltest");
  const tolerance = screen.getByLabelText("Допуск проверки, мс");
  await user.type(screen.getByLabelText("URL проверки скорости"), "https://probe.example.com/204");
  await user.type(screen.getByLabelText("Интервал проверки, минут"), "30");
  await user.type(tolerance, "5001");
  expect(screen.getByRole("button", { name: "Готово" })).toBeDisabled();
  fireEvent.change(tolerance, { target: { value: "-1" } });
  expect(screen.getByRole("button", { name: "Готово" })).toBeDisabled();
  await user.clear(tolerance);
  await user.type(tolerance, "0");
  expect(screen.getByRole("button", { name: "Готово" })).toBeEnabled();
  await user.clear(tolerance);
  await user.type(tolerance, "5000");
  expect(screen.getByRole("button", { name: "Готово" })).toBeEnabled();
  fireEvent.change(screen.getByLabelText("Заголовки (Name: value, по одному на строку)"), { target: { value: "Authorization: Bearer token" } });
  await user.type(screen.getByLabelText("Включить по regex"), "^eu-");
  await user.type(screen.getByLabelText("Исключить по regex"), "deprecated$");
  await user.type(screen.getByLabelText("Активный участник"), "eu-1");
  fireEvent.change(screen.getByLabelText("Исключённые участники (по одному на строку)"), { target: { value: "old-1\nold-2" } });
  await user.click(screen.getByRole("button", { name: "Готово" }));
  await user.click(saveButton());
  await waitFor(() => expect(sentProxies(fetch).subscriptions).toHaveLength(1));
  expect(sentProxies(fetch).subscriptions[0]).toMatchObject({
    mode: "urltest", url_test: "https://probe.example.com/204", test_interval_minutes: 30,
    test_tolerance_ms: 5000, headers: ["Authorization: Bearer token"],
    filter_include: "^eu-", filter_exclude: "deprecated$", active_member: "eu-1",
    excluded_members: ["old-1", "old-2"],
  });
});

it("hides stored subscription headers and preserves them unless replaced", async () => {
  const fetch = setup({ proxies: { ...emptyConfiguration.proxies, subscriptions: [{
    name: "sub1", url: "https://sub.example.com/list", format: "auto", interval_hours: 24,
    enabled: false, headers: ["Authorization: Bearer ***"],
  }] } });
  const user = userEvent.setup();
  await screen.findByRole("tab", { name: "Прокси-выходы" });
  await openTab(user, "Прокси-выходы");
  expect(screen.queryByText(/private-token/)).not.toBeInTheDocument();
  await user.click(screen.getByRole("button", { name: "Изменить подписку sub1" }));
  await user.click(screen.getByRole("button", { name: "Проверка и фильтры" }));
  expect(screen.getByLabelText("Заголовки (Name: value, по одному на строку)")).toHaveValue("");
  expect(screen.queryByDisplayValue(/private-token/)).not.toBeInTheDocument();
  await user.click(screen.getByRole("button", { name: "Готово" }));
  await user.click(saveButton());
  await waitFor(() => expect(sentProxies(fetch).subscriptions).toHaveLength(1));
  expect(sentProxies(fetch).subscriptions[0].headers).toEqual(["Authorization: Bearer ***"]);
});

it("saves inline content without requiring a subscription URL", async () => {
  const fetch = setup();
  const user = userEvent.setup();
  await screen.findByRole("tab", { name: "Прокси-выходы" });
  await openTab(user, "Прокси-выходы");
  await user.click(screen.getByRole("button", { name: "Добавить подписку" }));
  await user.type(screen.getByLabelText("Имя подписки"), "manual");
  await user.click(screen.getByLabelText("Ввести список вручную"));
  await user.type(screen.getByLabelText("Содержимое списка"), "vless://node");
  await user.click(screen.getByRole("button", { name: "Готово" }));
  await user.click(saveButton());
  await waitFor(() => expect(sentProxies(fetch).subscriptions).toHaveLength(1));
  expect(sentProxies(fetch).subscriptions[0]).toMatchObject({ inline: true, inline_content: "vless://node", url: "" });
});

it("shows group tolerance only for urltest and enforces the 0..5000 ms bounds", async () => {
  const fetch = setup();
  const user = userEvent.setup();
  await screen.findByRole("tab", { name: "Прокси-выходы" });
  await openTab(user, "Прокси-выходы");
  await user.click(screen.getByRole("button", { name: "Добавить выход" }));
  await user.type(screen.getByLabelText("Тег выхода"), "exit1");
  await user.selectOptions(screen.getByLabelText("Тип"), "direct");
  await user.click(screen.getByRole("button", { name: "Готово" }));
  await user.click(screen.getByRole("button", { name: "Добавить группу" }));
  await user.type(screen.getByLabelText("Тег группы"), "pool");
  await user.click(screen.getByRole("checkbox", { name: "exit1" }));
  expect(screen.queryByLabelText("Допуск, мс")).not.toBeInTheDocument();
  await user.selectOptions(screen.getByLabelText("Тип группы"), "urltest");
  await user.click(screen.getByRole("button", { name: "Проверка URL-test" }));
  const tolerance = screen.getByLabelText("Допуск, мс");
  expect(tolerance).toHaveValue(null);
  await user.type(tolerance, "5001");
  expect(screen.getByRole("button", { name: "Готово" })).toBeDisabled();
  fireEvent.change(tolerance, { target: { value: "-1" } });
  expect(screen.getByRole("button", { name: "Готово" })).toBeDisabled();
  await user.clear(tolerance);
  await user.type(tolerance, "0");
  expect(screen.getByRole("button", { name: "Готово" })).toBeEnabled();
  await user.clear(tolerance);
  await user.type(tolerance, "5000");
  expect(screen.getByRole("button", { name: "Готово" })).toBeEnabled();
  await user.click(screen.getByRole("button", { name: "Готово" }));
  await user.click(saveButton());
  await waitFor(() => expect(sentProxies(fetch).groups).toHaveLength(1));
  expect(sentProxies(fetch).groups[0]).toMatchObject({ type: "urltest", tolerance_ms: 5000 });
});

it("rejects duplicate outbound tags and a reserved direct tag", async () => {
  setup();
  const user = userEvent.setup();
  await screen.findByRole("tab", { name: "Прокси-выходы" });
  await openTab(user, "Прокси-выходы");
  await user.click(screen.getByRole("button", { name: "Добавить выход" }));
  await user.type(screen.getByLabelText("Тег выхода"), "dup");
  await user.type(screen.getByLabelText("Сервер"), "a.example.com");
  await user.type(screen.getByLabelText("Порт"), "8388");
  await user.click(screen.getByRole("button", { name: "Готово" }));
  await user.click(screen.getByRole("button", { name: "Добавить выход" }));
  await user.type(screen.getByLabelText("Тег выхода"), "dup");
  await user.type(screen.getByLabelText("Сервер"), "b.example.com");
  await user.type(screen.getByLabelText("Порт"), "8389");
  // Both exits are otherwise valid, so only the duplicate tag keeps the dialog closed.
  expect(screen.getByRole("button", { name: "Готово" })).toBeDisabled();
  await user.clear(screen.getByLabelText("Тег выхода"));
  await user.type(screen.getByLabelText("Тег выхода"), "direct");
  expect(screen.getByRole("button", { name: "Готово" })).toBeDisabled();
});

it("shows empty-state prompts for every proxy collection and the rule-set list", async () => {
  setup();
  const user = userEvent.setup();
  await screen.findByRole("tab", { name: "Прокси-выходы" });
  await openTab(user, "Прокси-выходы");
  expect(screen.getByText("Нет прокси-выходов")).toBeVisible();
  expect(screen.getByText("Нет групп")).toBeVisible();
  expect(screen.getByText("Нет подписок")).toBeVisible();
  await openTab(user, "Источники списков");
  expect(screen.getByText("Источники списков не настроены")).toBeVisible();
  expect(screen.getAllByRole("table")).toHaveLength(1);
});

it("surfaces a rejected draft and retains the local outbound for retry", async () => {
  setup({ fail: true });
  const user = userEvent.setup();
  await screen.findByRole("tab", { name: "Прокси-выходы" });
  await openTab(user, "Прокси-выходы");
  await user.click(screen.getByRole("button", { name: "Добавить выход" }));
  await user.type(screen.getByLabelText("Тег выхода"), "keep");
  await user.type(screen.getByLabelText("Сервер"), "exit.example.com");
  await user.type(screen.getByLabelText("Порт"), "8388");
  await user.click(screen.getByRole("button", { name: "Готово" }));
  await user.click(saveButton());
  expect(await screen.findByText(/Ошибка проверки конфигурации/)).toBeVisible();
  expect(screen.getByRole("button", { name: "Изменить выход keep" })).toBeVisible();
  expect(saveButton()).toBeEnabled();
});

it("keeps proxy exits read-only for an operator", async () => {
  const fetch = setup({ role: "operator" });
  const user = userEvent.setup();
  await openTab(user, "Прокси-выходы");
  // `loadUser` resolves asynchronously; the edit controls disappear once the
  // operator role is known.
  await waitFor(() =>
    expect(screen.queryByRole("button", { name: "Добавить выход" })).not.toBeInTheDocument(),
  );
  expect(screen.queryByRole("button", { name: "Импортировать ссылки" })).not.toBeInTheDocument();
  expect(screen.queryByRole("button", { name: "Добавить группу" })).not.toBeInTheDocument();
  expect(fetch.mock.calls.filter(([, init]) => (init as RequestInit)?.method)).toHaveLength(0);
});

const SUB_OUT: ProxyOutbound = { tag: "sub_node", type: "vless", server: "exit.example.org", port: 443,
  secret: { plaintext: "uuid-secret" }, method: null, tls: true, tls_server_name: "front.example.org",
  tls_insecure: false, admin_listen: null };
const SUB_GROUP = { tag: "sub1", type: "selector" as const, outbounds: ["sub_node"],
  url: null, interval_minutes: null, tolerance_ms: null };
const SUB = { name: "sub1", url: "https://provider.example.org/feed?token=hidden", format: "auto" as const,
  interval_hours: 24, enabled: false, mode: "selector" as const, inline: false, inline_content: null };
const MEMBER = { tag: "sub_node", label: "Узел Европа", protocol: "vless", server: "exit.example.org",
  port: 443, transport: "grpc", sni: "front.example.org", security: "tls" };

it("previews URL on agent with authorization and shows server details", async () => {
  const fetch = setup({ proxies: { ...emptyConfiguration.proxies, subscriptions: [SUB] },
    preview: { members: [MEMBER], skipped: [], outbounds: [SUB_OUT], groups: [SUB_GROUP] } });
  const user = userEvent.setup();
  await openTab(user, "Прокси-выходы");
  await user.click(await screen.findByRole("button", { name: "Изменить подписку sub1" }));
  await user.click(screen.getByRole("button", { name: "Серверы из подписки" }));
  await user.click(screen.getByRole("button", { name: "Просмотр" }));
  expect((await screen.findAllByText("Узел Европа")).length).toBeGreaterThan(0);
  expect(screen.getByText("grpc")).toBeVisible();
  expect(screen.getByText("front.example.org / tls")).toBeVisible();
  const call = fetch.mock.calls.find(([path]) => path === "/api/proxy/subscriptions/preview")!;
  expect(JSON.parse(String((call[1] as RequestInit).body))).toMatchObject({ authorized: true, subscription: { url: SUB.url } });
  expect(fetch.mock.calls.some(([path]) => path === "/api/draft")).toBe(false);
});

it("applies preview outbounds and selector group into enabled draft without applying engine", async () => {
  const fetch = setup({ proxies: { ...emptyConfiguration.proxies, subscriptions: [SUB] },
    preview: { members: [MEMBER], skipped: [], outbounds: [SUB_OUT], groups: [SUB_GROUP] } });
  const user = userEvent.setup();
  await openTab(user, "Прокси-выходы");
  await user.click(await screen.findByRole("button", { name: "Изменить подписку sub1" }));
  await user.click(screen.getByRole("button", { name: "Серверы из подписки" }));
  await user.click(screen.getByRole("button", { name: "Просмотр" }));
  await screen.findAllByText("Узел Европа");
  await user.click(screen.getByRole("button", { name: "Добавить выбранное" }));
  await user.click(screen.getByRole("button", { name: "Готово" }));
  await user.click(saveButton());
  await waitFor(() => expect(sentProxies(fetch).groups).toHaveLength(1));
  expect(sentProxies(fetch)).toMatchObject({ enabled: true, outbounds: [SUB_OUT], groups: [SUB_GROUP],
    subscriptions: [expect.objectContaining({ enabled: true, url: SUB.url })] });
  expect(fetch.mock.calls.some(([path]) => path === "/api/apply")).toBe(false);
});

it("keeps URL masked and intact after inline toggle cycle", async () => {
  const fetch = setup({ proxies: { ...emptyConfiguration.proxies, subscriptions: [SUB] } });
  const user = userEvent.setup();
  await openTab(user, "Прокси-выходы");
  await user.click(await screen.findByRole("button", { name: "Изменить подписку sub1" }));
  await user.click(screen.getByLabelText("Ввести список вручную"));
  await user.type(screen.getByLabelText("Содержимое списка"), "vless://node");
  await user.click(screen.getByLabelText("Ввести список вручную"));
  expect(screen.getByText(/URL подписки: https:\/\/•••/)).toBeVisible();
  expect(screen.queryByDisplayValue(SUB.url)).not.toBeInTheDocument();
  await user.click(screen.getByRole("button", { name: "Готово" }));
  await user.click(saveButton());
  await waitFor(() => expect(sentProxies(fetch).subscriptions[0].url).toBe(SUB.url));
});

it("refresh shows diff and orphan warning without deleting anything", async () => {
  const fetch = setup({ proxies: { ...emptyConfiguration.proxies, subscriptions: [SUB] },
    refresh: { added: [MEMBER], updated: [], unchanged: [], orphans: [{ ...MEMBER, tag: "sub_old", label: "Сирота" }],
      skipped: [{ line: 3, reason: "vmess.unsupported" }], outbounds: [SUB_OUT], groups: [SUB_GROUP] } });
  const user = userEvent.setup();
  await openTab(user, "Прокси-выходы");
  await user.click(await screen.findByRole("button", { name: "Изменить подписку sub1" }));
  await user.click(screen.getByRole("button", { name: "Серверы из подписки" }));
  await user.click(screen.getByRole("button", { name: "Проверить обновления" }));
  expect(await screen.findByText(/Изменения: добавлено 1, обновлено 0, без изменений 0, сирот 1/)).toBeVisible();
  expect(screen.getByText(/Пропущено: 1/)).toBeVisible();
  expect(screen.getByText(/не удаляются автоматически/)).toBeVisible();
  expect(fetch.mock.calls.some(([path]) => path === "/api/draft")).toBe(false);
});

const GEO: RuleSetStatus = {
  name: "geo",
  format: "geosite",
  url: "https://raw.githubusercontent.com/v2fly/domain-list-community/master/data/x",
  kind: "rule_set",
  status: "ok",
  stale: false,
  last_attempt: 100,
  last_success: 100,
  sha256: "abc",
  declared: true,
};

it("paginates sources and filters across pages without changing the target", async () => {
  setup({ rulesets: Array.from({ length: 26 }, (_, i): RuleSetStatus => ({
    ...GEO, name: `feed-${i + 1}`, label: i === 25 ? "Почта" : null,
    format: i === 25 ? "json" : "geosite", stale: i === 25,
  })) });
  const user = userEvent.setup();
  await screen.findByRole("tab", { name: "Прокси-выходы" });
  await openTab(user, "Источники списков");
  expect(await screen.findByText("feed-1")).toBeVisible();
  expect(screen.queryByText("feed-11")).not.toBeInTheDocument();
  await user.click(screen.getByRole("button", { name: "Далее" }));
  expect(screen.getByText("11–20 из 26")).toBeVisible();
  const search = screen.getByLabelText("Поиск источников");
  await user.type(search, "ПОЧТА");
  expect(screen.getByText("1–1 из 1")).toBeVisible();
  await user.clear(search);
  await user.type(search, "FEED-2");
  await user.selectOptions(screen.getByRole("combobox", { name: "Статус" }), "stale");
  expect(screen.getByRole("button", { name: "Обновить feed-26" })).toBeVisible();
  await user.selectOptions(screen.getByRole("combobox", { name: "Формат списка" }), "geosite");
  expect(screen.getByText("Источники не найдены")).toBeVisible();
  await user.click(screen.getByRole("button", { name: "Сбросить" }));
  expect(search).toHaveValue("");
  await user.selectOptions(screen.getByRole("combobox", { name: "Строк на странице" }), "25");
  await user.click(screen.getByRole("button", { name: "Далее" }));
  expect(screen.getByText("26–26 из 26")).toBeVisible();
  expect(screen.getByRole("button", { name: "Далее" })).toBeDisabled();
  await user.click(screen.getByRole("button", { name: "Изменить" }));
  expect(await screen.findByDisplayValue("feed-26")).toBeVisible();
});

it("lists rule-set sources with status/stale and refreshes via the typed RPC", async () => {
  const fetch = setup({ rulesets: [GEO] });
  const user = userEvent.setup();
  await screen.findByRole("tab", { name: "Прокси-выходы" });
  await openTab(user, "Источники списков");

  expect(await screen.findByText("geo")).toBeVisible();
  expect(screen.getByText("ок")).toBeVisible();
  expect(screen.getAllByText(/01\.01\.1970/)).toHaveLength(2);
  expect(screen.getByText(/Обновление доступно только для сетевых источников/)).toBeVisible();
  expect(screen.getByRole("button", { name: "Обновить geo" })).toBeEnabled();

  await user.click(screen.getByRole("button", { name: "Обновить geo" }));
  await waitFor(() => {
    const call = fetch.mock.calls.find(([path]) => path === "/api/rulesets/update");
    expect(call).toBeTruthy();
    expect(JSON.parse(String((call![1] as RequestInit).body))).toMatchObject({
      name: "geo",
      authorized: true,
      format: "geosite",
      url: GEO.url,
      via_tunnels: false,
    });
  });
});

it("asks the agent for a tunnel retry only where the source declares it", async () => {
  const fetch = setup({ rulesets: [{ ...GEO, tunnel_fallback: true }] });
  const user = userEvent.setup();
  await screen.findByRole("tab", { name: "Прокси-выходы" });
  await openTab(user, "Источники списков");

  await user.click(await screen.findByRole("button", { name: "Обновить geo" }));
  await waitFor(() => {
    const call = fetch.mock.calls.find(([path]) => path === "/api/rulesets/update");
    expect(call).toBeTruthy();
    expect(JSON.parse(String((call![1] as RequestInit).body)))
      .toMatchObject({ name: "geo", via_tunnels: true });
  });
});

it("toggles the tunnel fallback next to a declared source and saves the draft", async () => {
  const fetch = setup({ sources: [{ name: "tg-cidr", format: "text-cidr",
    url: "https://example.org/tg.txt", max_records: 200000, max_bytes: 5000000 }] });
  const user = userEvent.setup();
  await screen.findByRole("tab", { name: "Прокси-выходы" });
  await openTab(user, "Источники списков");

  await user.click(await screen.findByRole("button", { name: "Изменить" }));
  await user.click(await screen.findByRole("switch", { name: /через туннель/i }));
  await user.click(screen.getByRole("button", { name: "Сохранить" }));
  await waitFor(() => expect(fetch.mock.calls.some(([path, init]) =>
    path === "/api/draft" && (init as RequestInit)?.method === "PUT")).toBe(true));
  const call = fetch.mock.calls.find(([path, init]) =>
    path === "/api/draft" && (init as RequestInit)?.method === "PUT");
  const body = JSON.parse(String((call![1] as RequestInit).body));
  expect(body.rule_sets[0]).toMatchObject({ name: "tg-cidr", tunnel_fallback: true });
});

it("offers manual refresh for binary srs sources", async () => {
  setup({ rulesets: [{ ...GEO, name: "geosite-grok", format: "srs" }] });
  const user = userEvent.setup();
  await screen.findByRole("tab", { name: "Прокси-выходы" });
  await openTab(user, "Источники списков");
  expect(await screen.findByText("geosite-grok")).toBeVisible();
  // The agent now keeps a validated local copy of .srs, so refresh is available.
  expect(screen.getByRole("button", { name: "Обновить geosite-grok" })).toBeEnabled();
});

it("shows a stale rule-set source with an honest status badge", async () => {
  setup({ rulesets: [{ ...GEO, status: "never", stale: true, sha256: null }] });
  const user = userEvent.setup();
  await screen.findByRole("tab", { name: "Прокси-выходы" });
  await openTab(user, "Источники списков");
  expect(await screen.findByText("не обновлялся")).toBeVisible();
  expect(screen.getByText("устарел")).toBeVisible();
});

it("surfaces a rejected rule-set update", async () => {
  setup({ rulesets: [GEO], updateFails: true });
  const user = userEvent.setup();
  await screen.findByRole("tab", { name: "Прокси-выходы" });
  await openTab(user, "Источники списков");
  await user.click(await screen.findByRole("button", { name: "Обновить geo" }));
  expect(await screen.findByText(/Ошибка загрузки/)).toBeVisible();
});

it("keeps the rule-set list read-only for an operator", async () => {
  setup({ role: "operator", rulesets: [GEO] });
  const user = userEvent.setup();
  await openTab(user, "Источники списков");
  expect(await screen.findByText("geo")).toBeVisible();
  expect(screen.queryByRole("button", { name: "Обновить geo" })).not.toBeInTheDocument();
  expect(screen.getByRole("button", { name: "Изменить" })).toBeDisabled();
  expect(screen.getByRole("button", { name: "Добавить источник" })).toBeDisabled();
});

const LOCAL_SOURCE = {
  name: "mixed", label: "Смешанный список", format: "local" as const, url: "",
  entries: [{ type: "domain" as const, value: "ads.example.org" }],
  max_records: 200_000, max_bytes: 5_000_000,
};
const localStatus = {
  ...GEO, name: "mixed", label: "Смешанный список", format: "local",
  status: "local" as const, updatable: false, stale: false, url: "",
  last_attempt: null, last_success: null, entries: LOCAL_SOURCE.entries,
};

it("renders one merged table with statuses, local rows and per-row refresh busy state", async () => {
  setup({ updatePending: true, rulesets: [
    { ...GEO, label: "Геоданные" },
    { ...GEO, name: "tg", format: "text-cidr", status: "failed" },
    localStatus,
  ] });
  const user = userEvent.setup();
  await screen.findByRole("tab", { name: "Прокси-выходы" });
  await openTab(user, "Источники списков");

  expect(screen.getAllByRole("table")).toHaveLength(1);
  expect(await screen.findByText("Геоданные · geo")).toBeVisible();
  expect(screen.getByText("ошибка")).toBeVisible();
  expect(screen.getAllByText("локальный")).toHaveLength(2); // type column + status badge
  expect(screen.queryByRole("button", { name: "Обновить mixed" })).not.toBeInTheDocument();

  const geoRefresh = screen.getByRole("button", { name: "Обновить geo" });
  const otherRefresh = screen.getByRole("button", { name: "Обновить tg" });
  expect(geoRefresh).toBeEnabled();
  await user.click(geoRefresh);
  await waitFor(() => expect(geoRefresh).toBeDisabled());
  expect(otherRefresh).toBeEnabled();
});

it("hides refresh when the agent marks a row non-updatable", async () => {
  setup({ rulesets: [{ ...GEO, updatable: false }] });
  const user = userEvent.setup();
  await screen.findByRole("tab", { name: "Прокси-выходы" });
  await openTab(user, "Источники списков");
  expect(await screen.findByText("geo")).toBeVisible();
  expect(screen.queryByRole("button", { name: "Обновить geo" })).not.toBeInTheDocument();
});

it("sends the whole row when refreshing a rule-set source", async () => {
  const row = { ...GEO, max_bytes: 1_234_567, max_records: 42, tunnel_fallback: true };
  const fetch = setup({ rulesets: [row] });
  const user = userEvent.setup();
  await screen.findByRole("tab", { name: "Прокси-выходы" });
  await openTab(user, "Источники списков");
  await user.click(await screen.findByRole("button", { name: "Обновить geo" }));
  await waitFor(() => {
    const call = fetch.mock.calls.find(([path]) => path === "/api/rulesets/update");
    expect(call).toBeTruthy();
    expect(JSON.parse(String((call![1] as RequestInit).body))).toMatchObject({
      name: row.name, url: row.url, format: row.format, authorized: true,
      max_bytes: row.max_bytes, max_records: row.max_records, via_tunnels: true,
    });
  });
});

it("hides the URL field and catalog for a local source", async () => {
  setup({ sources: [LOCAL_SOURCE], rulesets: [localStatus] });
  const user = userEvent.setup();
  await screen.findByRole("tab", { name: "Прокси-выходы" });
  await openTab(user, "Источники списков");
  await user.click(await screen.findByRole("button", { name: "Изменить" }));

  expect(await screen.findByText("Записи списка")).toBeVisible();
  expect(screen.queryByLabelText("Адрес (https)")).not.toBeInTheDocument();
  expect(screen.queryByText("Из каталога")).not.toBeInTheDocument();
  expect(screen.getByLabelText("Значение записи 1")).toHaveValue("ads.example.org");
  expect(screen.getByText(/Локальный список не скачивается/)).toBeVisible();
});

it("keeps an explicitly chosen entry type while the value keeps changing", async () => {
  setup();
  const user = userEvent.setup();
  await screen.findByRole("tab", { name: "Прокси-выходы" });
  await openTab(user, "Источники списков");
  await user.click(screen.getByRole("button", { name: "Добавить источник" }));
  await user.type(screen.getByLabelText("Имя источника"), "mixed");
  await user.selectOptions(screen.getByLabelText("Формат"), "local");
  await user.click(screen.getByRole("button", { name: "Добавить запись" }));

  const value = screen.getByLabelText("Значение записи 1");
  const type = screen.getByLabelText("Тип записи 1");
  await user.type(value, "example.org");
  expect(type).toHaveValue("domain"); // a blank row follows the suggestion
  await user.selectOptions(type, "domain_suffix"); // explicit choice wins from now on
  await user.clear(value);
  await user.type(value, "1.2.3.4");
  expect(type).toHaveValue("domain_suffix");
  expect(screen.getByText(/Укажите домен/)).toBeVisible();
  expect(saveButton()).toBeDisabled();
});

it("explains how to write a regex entry and reminds it under the row", async () => {
  const withRegex = {
    ...LOCAL_SOURCE,
    entries: [{ type: "regex" as const, value: "^ads?\\..*\\.example$" }],
  };
  setup({ sources: [withRegex], rulesets: [{ ...localStatus, entries: withRegex.entries }] });
  const user = userEvent.setup();
  await screen.findByRole("tab", { name: "Прокси-выходы" });
  await openTab(user, "Источники списков");
  await user.click(await screen.findByRole("button", { name: "Изменить" }));

  // The row hints at the syntax instead of guessing a type it already has.
  expect(await screen.findByText(/синтаксисе RE2, например/)).toBeVisible();

  await user.click(screen.getByRole("button", { name: "Справка по регулярным выражениям" }));
  expect(await screen.findByText(/Шаблон проверяется по имени домена/)).toBeVisible();
  expect(screen.getByText(/Не поддерживаются lookahead и lookbehind/)).toBeVisible();
  expect(screen.getByText(/tracker7, tracker12/)).toBeVisible();
  expect(screen.getByText(/шаблон нужен только когда без него не обойтись/)).toBeVisible();
});

it("blocks saving a local source with invalid entries and saves a valid one", async () => {
  const invalid = { ...LOCAL_SOURCE, entries: [{ type: "domain" as const, value: "not a domain" }] };
  const fetch = setup({ sources: [invalid], rulesets: [{ ...localStatus, entries: invalid.entries }] });
  const user = userEvent.setup();
  await screen.findByRole("tab", { name: "Прокси-выходы" });
  await openTab(user, "Источники списков");
  await user.click(await screen.findByRole("button", { name: "Изменить" }));

  expect(await screen.findByText("Некорректное доменное имя")).toBeVisible();
  expect(saveButton()).toBeDisabled();

  const value = screen.getByLabelText("Значение записи 1");
  await user.clear(value);
  await user.type(value, "ads.example.org");
  expect(saveButton()).toBeEnabled();
  await user.click(saveButton());
  await waitFor(() => expect(fetch.mock.calls.some(([path, init]) =>
    path === "/api/draft" && (init as RequestInit)?.method === "PUT")).toBe(true));
  const call = fetch.mock.calls.find(([path, init]) =>
    path === "/api/draft" && (init as RequestInit)?.method === "PUT");
  expect(JSON.parse(String((call![1] as RequestInit).body)).rule_sets[0]).toMatchObject({
    name: "mixed", format: "local", url: "",
    entries: [{ type: "domain", value: "ads.example.org" }],
  });
});

it("declares a rule-set source in the draft and never fetches it from the panel", async () => {
  const fetch = setup();
  const user = userEvent.setup();
  await screen.findByRole("tab", { name: "Источники списков" });
  await openTab(user, "Источники списков");
  await user.click(screen.getByRole("button", { name: "Добавить источник" }));
  await user.type(screen.getByLabelText("Имя источника"), "ru-ips");
  await user.type(screen.getByLabelText("Адрес (https)"), "https://example.com/geoip-ru.json");
  await user.selectOptions(screen.getByLabelText("Формат"), "json");
  await user.click(saveButton());
  await waitFor(() => expect(fetch.mock.calls.some(([path, init]) =>
    path === "/api/draft" && (init as RequestInit)?.method === "PUT")).toBe(true));
  const call = fetch.mock.calls.find(([path, init]) =>
    path === "/api/draft" && (init as RequestInit)?.method === "PUT");
  const body = JSON.parse(String((call![1] as RequestInit).body));
  expect(body.rule_sets).toEqual([{ name: "ru-ips", label: null, format: "json",
    url: "https://example.com/geoip-ru.json", max_records: 200000, max_bytes: 5000000 }]);
  // The panel declares; it never downloads.
  expect(fetch.mock.calls.some(([path]) => String(path).includes("/api/rulesets/update"))).toBe(false);
});

it("declares a text-cidr source for agent materialization", async () => {
  const fetch = setup();
  const user = userEvent.setup();
  await screen.findByRole("tab", { name: "Прокси-выходы" });
  await openTab(user, "Источники списков");
  await user.click(screen.getByRole("button", { name: "Добавить источник" }));
  await user.type(screen.getByLabelText("Имя источника"), "ru-ips");
  await user.type(screen.getByLabelText("Адрес (https)"), "https://example.org/ru.txt");
  await user.selectOptions(screen.getByLabelText("Формат"), "text-cidr");
  await user.click(saveButton());
  await waitFor(() => expect(fetch.mock.calls.some(([path, init]) =>
    path === "/api/draft" && (init as RequestInit)?.method === "PUT")).toBe(true));
  const call = fetch.mock.calls.find(([path, init]) =>
    path === "/api/draft" && (init as RequestInit)?.method === "PUT");
  const body = JSON.parse(String((call![1] as RequestInit).body));
  expect(body.rule_sets[0]).toMatchObject({ name: "ru-ips", format: "text-cidr" });
});

it("creates a reusable rule group from declared sources", async () => {
  const fetch = setup({ sources: [{
    name: "blocked_domains", label: "Блок доменов", format: "srs",
    url: "https://example.org/blocked.srs", max_records: 200000, max_bytes: 5000000,
  }] });
  const user = userEvent.setup();
  await openTab(user, "Группы списков");
  await user.click(screen.getByRole("button", { name: "Добавить группу" }));
  await user.type(screen.getByLabelText("Имя группы"), "blocked_bundle");
  await user.type(screen.getByLabelText("Понятное название"), "Набор блокировок");
  expect(screen.queryByLabelText("Источники (по одному тегу в строке)")).not.toBeInTheDocument();
  const chip = screen.getByRole("button", { name: "Блок доменов · blocked_domains" });
  await user.click(chip);
  expect(chip).toHaveAttribute("aria-pressed", "true");
  await user.click(saveButton());
  await waitFor(() => expect(fetch.mock.calls.some(([path, init]) =>
    path === "/api/draft" && (init as RequestInit)?.method === "PUT")).toBe(true));
  const call = fetch.mock.calls.find(([path, init]) =>
    path === "/api/draft" && (init as RequestInit)?.method === "PUT");
  const body = JSON.parse(String((call![1] as RequestInit).body));
  expect(body.rule_groups).toEqual([{
    name: "blocked_bundle", label: "Набор блокировок", sources: ["blocked_domains"],
  }]);
});

it("deletes a declared source without opening the row editor", async () => {
  const fetch = setup({ sources: [
    { name: "ru-ips", label: "Российские IP", format: "json",
      url: "https://example.org/ru.json", max_records: 200000, max_bytes: 5000000 },
    { name: "my-list", format: "srs", url: "https://example.org/my.srs",
      max_records: 200000, max_bytes: 5000000 },
  ] });
  const user = userEvent.setup();
  await openTab(user, "Источники списков");
  await user.click(screen.getByRole("button", { name: "Удалить источник ru-ips" }));
  await waitFor(() => expect(fetch.mock.calls.some(([path, init]) =>
    path === "/api/draft" && (init as RequestInit)?.method === "PUT")).toBe(true));
  const call = fetch.mock.calls.find(([path, init]) =>
    path === "/api/draft" && (init as RequestInit)?.method === "PUT");
  const body = JSON.parse(String((call![1] as RequestInit).body));
  expect(body.rule_sets.map((source: { name: string }) => source.name)).toEqual(["my-list"]);
});

it("group chips use catalog preset titles for built-in sources", async () => {
  setup({
    sources: [{ name: "geosite-grok", format: "srs",
      url: "https://example.org/grok.srs", max_records: 200000, max_bytes: 5000000 }],
    catalog: {
      categories: [{ key: "ai", title: "AI", count: 1 }],
      services: [{ id: "grok", name: "Grok (xAI)", category: "ai", icon_slug: "", notice: null,
        covers: [], dns_domains: [],
        rule_sets: [{ tag: "geosite-grok", url: "https://example.org/grok.srs", format: "srs" }],
        declared: false, action: "tunnel" }],
    },
  });
  const user = userEvent.setup();
  await openTab(user, "Группы списков");
  await user.click(screen.getByRole("button", { name: "Добавить группу" }));
  expect(screen.getByRole("button", { name: "Grok (xAI) · geosite-grok" })).toBeInTheDocument();
});
