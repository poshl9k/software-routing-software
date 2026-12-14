import { render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { expect, it, vi } from "vitest";
import { emptyConfiguration } from "../fixtures";
import { DDNS, Sites } from "../pages/ConnectionEditors";
import { ProxiesEditor } from "../pages/RoutingProxy";
import { RouterProvider } from "../state";
import type { Configuration, ProxyGroup, ProxyOutbound, ProxySubscription } from "../types";

function mount(page: React.ReactNode, configuration: Configuration = emptyConfiguration) {
  vi.stubGlobal("fetch", vi.fn(async (path: string) => new Response(JSON.stringify(
    path === "/api/versions" ? [{ id: 1, status: "confirmed", configuration }] : {},
  ))));
  render(<RouterProvider>{page}</RouterProvider>);
}

it("opens a new site in a grouped dialog and removes its fields on cancel", async () => {
  mount(<Sites />);
  const add = await screen.findByRole("button", { name: "+ Добавить сайт" });
  expect(screen.queryByRole("dialog")).not.toBeInTheDocument();
  expect(screen.queryByLabelText("Имя сайта")).not.toBeInTheDocument();
  expect(screen.queryByLabelText("Hostname сайта")).not.toBeInTheDocument();

  await userEvent.click(add);
  const dialog = screen.getByRole("dialog", { name: /Сайт: Новая запись/ });
  for (const section of ["Идентификация", "Подключение", "Сертификат"]) {
    expect(within(dialog).getByRole("heading", { name: section })).toBeVisible();
  }
  expect(within(dialog).getByLabelText("Имя сайта")).toBeVisible();
  expect(within(dialog).getByLabelText("Hostname сайта")).toBeVisible();
  expect(within(dialog).getByLabelText("Upstream")).toBeVisible();

  await userEvent.click(within(dialog).getByRole("button", { name: "Отмена" }));
  await waitFor(() => expect(screen.queryByRole("dialog")).not.toBeInTheDocument());
  expect(screen.queryByLabelText("Имя сайта")).not.toBeInTheDocument();
  expect(screen.queryByLabelText("Hostname сайта")).not.toBeInTheDocument();
  expect(screen.queryByLabelText("Upstream")).not.toBeInTheDocument();
  expect(screen.getByRole("button", { name: "+ Добавить сайт" })).toBeEnabled();
});

it("opens a configured site from its list row", async () => {
  mount(<Sites />, { ...emptyConfiguration, sites: [{
    name: "web", hostname: "home.example.org", upstream: "192.0.2.10:443",
    certificate_mode: "http01", wan_address: null, certificate: null,
    private_key: null, dns_api_token: null,
  }] });
  await userEvent.click(await screen.findByRole("button", { name: "web" }));
  const dialog = screen.getByRole("dialog", { name: /Сайт: web/ });
  expect(within(dialog).getByLabelText("Hostname сайта")).toHaveValue("home.example.org");
});

it("opens a new DDNS domain with identification, connection and secret sections", async () => {
  mount(<DDNS />);
  const add = await screen.findByRole("button", { name: "+ Добавить домен" });
  expect(screen.queryByRole("dialog")).not.toBeInTheDocument();
  expect(screen.queryByLabelText("Имя DDNS")).not.toBeInTheDocument();

  await userEvent.click(add);
  const dialog = screen.getByRole("dialog", { name: /DDNS: Новая запись/ });
  for (const section of ["Идентификация", "Подключение", "Секрет"]) {
    expect(within(dialog).getByRole("heading", { name: section })).toBeVisible();
  }
  expect(within(dialog).getByLabelText("Имя DDNS")).toBeVisible();
  expect(within(dialog).getByLabelText("Hostname DDNS")).toBeVisible();
  expect(within(dialog).getByLabelText("API token / TSIG key")).toBeVisible();
});

const OUTBOUND: ProxyOutbound = {
  tag: "alpha", type: "shadowsocks", server: "exit.example.com", port: 8388,
  secret: { redacted: true }, method: "aes-256-gcm", tls: false,
  tls_server_name: null, tls_insecure: false, admin_listen: null,
};
const SUBSCRIPTION: ProxySubscription = {
  name: "sub1", url: "https://sub.example.com/list", format: "auto",
  interval_hours: 24, enabled: false, mode: "selector", inline: false, inline_content: null,
};
const GROUP: ProxyGroup = {
  tag: "pool", type: "selector", outbounds: ["alpha"], url: null,
  interval_minutes: null, tolerance_ms: null,
};

function withProxies(proxies: Partial<Configuration["proxies"]>): Configuration {
  return { ...emptyConfiguration, proxies: { ...emptyConfiguration.proxies, ...proxies } };
}

it("opens a proxy-outbound dialog from its row and discards the edits on cancel", async () => {
  mount(<ProxiesEditor />, withProxies({ outbounds: [OUTBOUND] }));
  const edit = await screen.findByRole("button", { name: "Изменить выход alpha" });
  // The page keeps only the list while no window is open: no dialog, no form.
  expect(screen.queryByRole("dialog")).not.toBeInTheDocument();
  expect(screen.queryByLabelText("Тег выхода")).not.toBeInTheDocument();

  await userEvent.click(edit);
  const dialog = screen.getByRole("dialog", { name: /Прокси-выход: alpha/ });
  expect(within(dialog).getByLabelText("Тег выхода")).toHaveValue("alpha");
  expect(within(dialog).getByRole("button", { name: "Дополнительно" })).toBeVisible();
  expect(within(dialog).getByRole("button", { name: "Готово" })).toBeEnabled();

  await userEvent.type(within(dialog).getByLabelText("Тег выхода"), "-renamed");
  await userEvent.click(within(dialog).getByRole("button", { name: "Отмена" }));
  await waitFor(() => expect(screen.queryByRole("dialog")).not.toBeInTheDocument());
  expect(screen.getByRole("button", { name: "Изменить выход alpha" })).toBeVisible();
  expect(screen.queryByRole("button", { name: "Сохранить" })).not.toBeInTheDocument();
});

it("opens a subscription dialog with base fields and expert sections", async () => {
  mount(<ProxiesEditor />, withProxies({ subscriptions: [SUBSCRIPTION] }));
  expect(screen.queryByRole("dialog")).not.toBeInTheDocument();
  await userEvent.click(await screen.findByRole("button", { name: "Изменить подписку sub1" }));
  const dialog = screen.getByRole("dialog", { name: /Подписка: sub1/ });
  expect(within(dialog).getByLabelText("Имя подписки")).toHaveValue("sub1");
  expect(within(dialog).getByRole("button", { name: "Проверка и фильтры" })).toBeVisible();
  expect(within(dialog).getByRole("button", { name: "Серверы из подписки" })).toBeVisible();
  expect(within(dialog).getByRole("button", { name: "Готово" })).toBeEnabled();

  await userEvent.click(within(dialog).getByRole("button", { name: "Отмена" }));
  await waitFor(() => expect(screen.queryByRole("dialog")).not.toBeInTheDocument());
  expect(screen.queryByLabelText("Имя подписки")).not.toBeInTheDocument();
});

it("opens a group dialog with type and members, no section headings", async () => {
  mount(<ProxiesEditor />, withProxies({ outbounds: [OUTBOUND], groups: [GROUP] }));
  await userEvent.click(await screen.findByRole("button", { name: "Изменить группу pool" }));
  const dialog = screen.getByRole("dialog", { name: /Группа выходов: pool/ });
  expect(within(dialog).getByLabelText("Тег группы")).toHaveValue("pool");
  expect(within(dialog).getByLabelText("Тип группы")).toBeVisible();
  expect(within(dialog).getByRole("checkbox", { name: "alpha" })).toBeChecked();
  expect(within(dialog).getByRole("button", { name: "Готово" })).toBeEnabled();

  await userEvent.click(within(dialog).getByRole("button", { name: "Готово" }));
  await waitFor(() => expect(screen.queryByRole("dialog")).not.toBeInTheDocument());
  expect(screen.getByRole("button", { name: "Сохранить" })).toBeVisible();
});
