import { afterEach, expect, test, vi } from "vitest";
import { render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { App } from "./App";
import type { PortalMe } from "./api";

const gib = 1024 ** 3;
const device = { id: 7, name: "master_7", label: "Телефон", status: "active",
  applied: true, allowed_ips: [], last_handshake: null };
const trial = { name: "Demo", device_limit: 1, term_days: 3 };
const account = { id: 1, display_name: "Анна" };
const usage = { demo_state: "eligible", cumulative_used_bytes: 0, cumulative_limit_bytes: 3 * gib };

function mount(initial: typeof usage, subscription: PortalMe["subscription"] = null,
  devices: typeof device[] = [], failure?: string) {
  window.history.replaceState({}, "", "/portal");
  const posts: string[] = [];
  let current = initial;
  vi.stubGlobal("fetch", vi.fn(async (path: string, init?: RequestInit) => {
    if (path === "/api/portal/me") return Response.json({ account, subscription, usage: current });
    if (path !== "/api/portal/devices") throw new Error(`Unexpected request ${path}`);
    if (!init?.method) return Response.json({ devices });
    if (init.method !== "POST") throw new Error(`Unexpected method ${init.method}`);
    posts.push(String(init.body));
    if (failure) return Response.json({ error: { code: failure } }, { status: 409 });
    current = { ...usage, demo_state: "active", cumulative_used_bytes: gib / 2 };
    subscription = { kind: "demo", tariff: trial, status: "active", expires_at: new Date(Date.now() + 72 * 3600000).toISOString() };
    devices = [device];
    return Response.json({ status: "applied", operation_id: 1, device_id: device.id });
  }));
  render(<App host="my.vell-serv.xyz" />);
  return posts;
}

afterEach(() => vi.unstubAllGlobals());
const addButton = () => screen.getByRole("button", { name: "Добавить устройство" });

async function submitDevice() {
  await userEvent.click(addButton());
  await userEvent.type(screen.getByRole("textbox", { name: "Метка устройства" }), device.label);
  await userEvent.click(screen.getByRole("button", { name: "Добавить" }));
}

test("eligible demo starts only on submitting the first device and refreshes the allowance", async () => {
  const posts = mount(usage);
  await screen.findByText("Устройств пока нет");
  expect(addButton()).toBeEnabled();
  expect(screen.getByText(/72 часа.*3 ГиБ/)).toBeInTheDocument();
  expect(screen.queryByText("Не назначена")).not.toBeInTheDocument();
  await userEvent.click(addButton());
  await userEvent.click(screen.getByRole("button", { name: "Отмена" }));
  await waitFor(() => expect(screen.queryByRole("dialog")).not.toBeInTheDocument());
  expect(posts).toHaveLength(0);
  await submitDevice();
  await waitFor(() => expect(screen.queryByRole("dialog")).not.toBeInTheDocument());
  await screen.findByText(device.label);
  expect(posts).toEqual([JSON.stringify({ label: device.label })]);
  expect(screen.getByText(/Осталось 2,5 из 3 ГиБ/)).toBeInTheDocument();
  expect(screen.queryByText(/Удалите устройство/)).not.toBeInTheDocument();
  expect(screen.getByText(/Действует до .*\d\d:\d\d/)).toBeInTheDocument();
  expect(addButton()).toBeDisabled();
});

test.each(["legacy", "exhausted", "active", "unknown"])("%s without subscription never starts a demo", async demo_state => {
  mount({ ...usage, demo_state });
  await screen.findByText("Устройств пока нет");
  expect(addButton()).toBeDisabled();
  expect(screen.queryByText(/Добавьте первое устройство/)).not.toBeInTheDocument();
});

test("eligible demo does not open exports or a second slot", async () => {
  mount(usage, null, [{ ...device, status: "inactive" }]);
  await screen.findByText(device.label);
  expect(addButton()).toBeDisabled();
  expect(screen.getByRole("button", { name: "QR" })).toBeDisabled();
});

test("active paid subscription takes precedence over a saved unused demo", async () => {
  mount(usage, { tariff: { ...trial, name: "Личный", device_limit: 2 }, status: "active",
    expires_at: "2099-12-01T00:00:00Z" }, [device]);
  await screen.findByText(device.label);
  expect(addButton()).toBeEnabled();
  expect(screen.queryByText(/ГиБ/)).not.toBeInTheDocument();
});

test("unused demo remains available after paid access expires", async () => {
  mount(usage, { tariff: { ...trial, name: "Личный" }, status: "expired", expires_at: "2025-01-01T00:00:00Z" });
  await screen.findByText("Устройств пока нет");
  expect(addButton()).toBeEnabled();
  expect(screen.queryByText(/Подписка истекла/)).not.toBeInTheDocument();
});

test("spent traffic is distinct from an expired term and never enables a new trial", async () => {
  const spent = { ...usage, demo_state: "exhausted", demo_reason: "bytes", cumulative_used_bytes: 3 * gib + 1 };
  const expired = { tariff: trial, status: "expired" as const, kind: "demo" as const, expires_at: "2099-12-01T00:00:00Z" };
  mount(spent, expired);
  await screen.findByText("Устройств пока нет");
  expect(screen.getByText(/Пробный трафик закончился/)).toBeInTheDocument();
  expect(screen.queryByText(/Подписка истекла/)).not.toBeInTheDocument();
  expect(addButton()).toBeDisabled();
});

test("a rejected demo request keeps the label and shows the reason", async () => {
  mount(usage, null, [], "demo.tariff_unavailable");
  await screen.findByText("Устройств пока нет");
  await submitDevice();
  expect(await screen.findByText(/Пробный доступ временно недоступен/)).toBeInTheDocument();
  expect(screen.getByRole("textbox", { name: "Метка устройства" })).toHaveValue(device.label);
});
