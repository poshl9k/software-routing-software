import { render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter } from "react-router-dom";
import { afterEach, describe, expect, it, vi } from "vitest";
import { RouterProvider } from "../state";
import { DHCP } from "../pages/Services";
import { Sites } from "../pages/ConnectionEditors";
import { emptyConfiguration } from "../fixtures";
import type {
  CaddySite, Configuration, ConfigurationVersion, DHCPSubnet, Reservation,
} from "../types";
import {
  classifyHotEditError,
  confirmedBase,
  hotEditableReservation,
  hotEditableSite,
  hotEditSuccessVerdict,
  hotEditVerdict,
  HOT_EDIT_CODES,
  type HotEditRequest,
  type HotEditResponse,
} from "../hotEdit";

afterEach(() => vi.unstubAllGlobals());

// --- Contract: real schema objects, real codes, honest outcomes ---

describe("object-only hot-edit contract", () => {
  const v = (id: number, status: "draft" | "confirmed"): ConfigurationVersion =>
    ({ id, status, configuration: emptyConfiguration });

  it("bases an edit on the highest confirmed revision, never the draft", () => {
    expect(confirmedBase([v(9, "draft"), v(4, "confirmed"), v(3, "confirmed")])?.id).toBe(4);
    expect(confirmedBase([v(9, "draft")])).toBeNull();
    expect(confirmedBase([])).toBeNull();
  });

  it("maps real backend codes and never invents config.* codes", () => {
    expect(JSON.stringify(HOT_EDIT_CODES)).not.toMatch(/config\./);
    const cases: [unknown, string][] = [
      [{ code: "hot_edit.before_mismatch", status: 409 }, "conflict"],
      [{ code: "hot_edit.draft_exists", status: 409 }, "conflict"],
      [{ code: "agent.apply_pending", status: 409 }, "conflict"],
      [{ code: "kea.reload_unsupported", status: 409 }, "unsupported"],
      [{ code: "hot_edit.target_unsupported", status: 409 }, "unsupported"],
      [{ code: "hot_edit.identity_change", status: 422 }, "unsafe"],
      [{ code: "hot_edit.no_change", status: 422 }, "unsafe"],
      [{ code: "hot_edit.rollback_failed", status: 409 }, "ambiguous"],
      [{ code: "agent.unavailable", status: 503 }, "ambiguous"],
      [{ code: "hot_edit.future_code", status: 409 }, "ambiguous"],
      [{ code: "network.unavailable", status: 0 }, "network"],
      [{ code: "something_new", status: 400 }, "unknown"],
    ];
    for (const [error, kind] of cases) {
      expect(classifyHotEditError(error)).toBe(kind);
      const verdict = hotEditVerdict(error);
      expect(verdict.failure).toBe(kind);
      expect(verdict.text).toMatch(/Проверить изменения/);
      expect(verdict.text).not.toMatch(/Применено на роутере/);
    }
  });

  it("marks an ambiguous outcome as possibly applied and forbids resubmission", () => {
    const verdict = hotEditVerdict({ code: "hot_edit.rollback_failed", status: 409 });
    expect(verdict.text).toMatch(/могло примениться/);
    expect(verdict.text).toMatch(/не отправляйте/);
  });

  it("reports the persisted version and target without overclaiming", () => {
    const result: HotEditResponse = {
      kind: "dhcp_reservation", version_id: 18, status: "confirmed",
      target: "kea", phases: { kea: "applied" },
    };
    const text = hotEditSuccessVerdict(result).text;
    expect(text).toMatch(/версия 18/);
    expect(text).toMatch(/сервис kea/);
    expect(text).toMatch(/только это изменение/);
    expect(text).not.toMatch(/без разрыва|zero downtime/i);
  });

  it("accepts only existing schema objects with real field names", () => {
    const reservation: Reservation = {
      hw_address: "3c:6a:a7:0d:5e:11", ip_address: "192.168.7.21", hostname: "phone",
    };
    expect(Object.keys(reservation).sort()).toEqual(["hostname", "hw_address", "ip_address"]);
    expect(hotEditableReservation(reservation)).toBe(reservation);
    expect(hotEditableReservation(null)).toBeNull();
    expect(hotEditableReservation({ ...reservation, hw_address: "" })).toBeNull();
  });
});

// --- DHCP: reservation fixtures and fetch harness ---

const reservation: Reservation = {
  hw_address: "3c:6a:a7:0d:5e:11", ip_address: "192.168.7.21", hostname: "phone",
};
const subnet: DHCPSubnet = {
  id: 7, interface: "lan0", subnet: "192.168.7.0/24", pools: [],
  reservations: [reservation], routers: ["192.168.7.1"], dns_servers: [], valid_lifetime: 3600,
};
const confirmed: Configuration = { ...emptyConfiguration, dhcp_subnets: [subnet] };
const lease = {
  ip: reservation.ip_address, mac: reservation.hw_address, hostname: "phone",
  subnet: "7", cltt: 0, valid_lft: 3600, expires_in: 3600,
};
const unknownLease = {
  ...lease, ip: "192.168.7.99", mac: "3c:6a:a7:0d:5e:99", hostname: "tablet",
};

const success = (body: HotEditRequest): HotEditResponse => ({
  kind: body.kind, version_id: body.base_version_id + 1, status: "confirmed",
  target: body.kind === "site" ? "caddy" : "kea", phases: {},
});

function dhcpFetch(
  versions: ConfigurationVersion[],
  leases: unknown[],
  hot: (body: HotEditRequest) => Response,
) {
  const fetch = vi.fn().mockImplementation((path: string, init?: RequestInit) => {
    if (path === "/api/versions")
      return Promise.resolve(new Response(JSON.stringify(versions)));
    if (path === "/api/dhcp/notes")
      return Promise.resolve(new Response(JSON.stringify({ notes: [], revision: 0 })));
    if (path === "/api/dhcp/leases")
      return Promise.resolve(new Response(JSON.stringify(leases)));
    if (path === "/api/config/hot-edit" && init?.method === "POST")
      return Promise.resolve(hot(JSON.parse(String(init.body)) as HotEditRequest));
    return Promise.resolve(new Response(JSON.stringify({ generated_at: "2026-01-01T00:00:00Z", services: [] })));
  });
  vi.stubGlobal("fetch", fetch);
  return fetch;
}

const hotCalls = (fetch: ReturnType<typeof vi.fn>) =>
  fetch.mock.calls.filter(([p, i]) =>
    p === "/api/config/hot-edit" && (i as RequestInit | undefined)?.method === "POST");

async function openDeviceDialog() {
  const user = userEvent.setup();
  render(<MemoryRouter><RouterProvider><DHCP /></RouterProvider></MemoryRouter>);
  await user.click(await screen.findByRole("tab", { name: "Устройства с постоянным IP" }));
  await user.click(await screen.findByRole("button", { name: "Изменить устройство phone" }));
  return { user, dialog: screen.getByRole("dialog") };
}

async function changeIp(user: ReturnType<typeof userEvent.setup>, dialog: HTMLElement, ip: string) {
  const field = within(dialog).getByLabelText("Постоянный IP");
  await user.clear(field);
  await user.type(field, ip);
}

it("hot-edits an existing reservation from the real device dialog, not the draft", async () => {
  const fetch = dhcpFetch(
    [{ id: 4, status: "confirmed", configuration: confirmed }],
    [lease],
    (body) => new Response(JSON.stringify(success(body))),
  );
  const { user, dialog } = await openDeviceDialog();
  await changeIp(user, dialog, "192.168.7.22");
  await user.click(within(dialog).getByRole("button", { name: "Применить сразу" }));
  await waitFor(() => expect(hotCalls(fetch)).toHaveLength(1));

  expect(JSON.parse(String(hotCalls(fetch)[0][1]!.body))).toEqual({
    kind: "dhcp_reservation",
    base_version_id: 4,
    before: reservation,
    after: { ...reservation, ip_address: "192.168.7.22" },
    subnet_id: 7,
  });
  expect(fetch.mock.calls.some(([p]) => p === "/api/draft" || p === "/api/apply")).toBe(false);
  expect(await screen.findByText(/Локальная правка применена/)).toBeVisible();
});

it("does not offer a hot action when binding an unknown lease (create)", async () => {
  const fetch = dhcpFetch(
    [{ id: 4, status: "confirmed", configuration: confirmed }],
    [unknownLease],
    () => { throw new Error("a create must not be hot-edited"); },
  );
  const user = userEvent.setup();
  render(<MemoryRouter><RouterProvider><DHCP /></RouterProvider></MemoryRouter>);
  await user.click(await screen.findByRole("button", { name: `Закрепить ${unknownLease.ip}` }));
  const dialog = screen.getByRole("dialog", { name: "Закрепить адрес" });
  expect(within(dialog).queryByRole("button", { name: "Применить сразу" })).not.toBeInTheDocument();
  expect(within(dialog).getByText(/Новая резервация сохраняется обычным путём/)).toBeVisible();
  expect(hotCalls(fetch)).toHaveLength(0);
});

it("does not offer a hot action while a draft owns the configuration", async () => {
  const draft: Configuration = {
    ...confirmed,
    dhcp_subnets: [{ ...subnet, reservations: [
      ...subnet.reservations,
      { hw_address: "aa:bb:cc:dd:ee:01", ip_address: "192.168.7.50", hostname: "printer" },
    ] }],
  };
  const fetch = dhcpFetch(
    [{ id: 9, status: "draft", configuration: draft },
      { id: 4, status: "confirmed", configuration: confirmed }],
    [lease],
    () => { throw new Error("a pending draft must not be hot-applied"); },
  );
  const { dialog } = await openDeviceDialog();
  expect(within(dialog).queryByRole("button", { name: "Применить сразу" })).not.toBeInTheDocument();
  expect(hotCalls(fetch)).toHaveLength(0);
  expect(fetch.mock.calls.some(([p]) => p === "/api/draft" || p === "/api/apply")).toBe(false);
});

it("keeps the dialog open on a real 409 and never retries automatically", async () => {
  const fetch = dhcpFetch(
    [{ id: 4, status: "confirmed", configuration: confirmed }],
    [lease],
    () => new Response(JSON.stringify({
      code: "hot_edit.before_mismatch", message: "База изменилась", details: [],
    }), { status: 409 }),
  );
  const { user, dialog } = await openDeviceDialog();
  await changeIp(user, dialog, "192.168.7.22");
  await user.click(within(dialog).getByRole("button", { name: "Применить сразу" }));
  await waitFor(() => expect(hotCalls(fetch)).toHaveLength(1));

  expect(await screen.findByText(/База изменилась, идёт применение/)).toBeVisible();
  expect(screen.getByText(/Проверить изменения/)).toBeVisible();
  expect(screen.getByRole("dialog")).toBeVisible();
  await new Promise((r) => setTimeout(r, 20));
  expect(hotCalls(fetch)).toHaveLength(1);
  expect(fetch.mock.calls.some(([p]) => p === "/api/draft" || p === "/api/apply")).toBe(false);
});

it("never claims success or retries when the agent reports an ambiguous rollback", async () => {
  const fetch = dhcpFetch(
    [{ id: 4, status: "confirmed", configuration: confirmed }],
    [lease],
    () => new Response(JSON.stringify({
      code: "hot_edit.rollback_failed", message: "Откат не подтверждён", details: [],
    }), { status: 409 }),
  );
  const { user, dialog } = await openDeviceDialog();
  await changeIp(user, dialog, "192.168.7.22");
  await user.click(within(dialog).getByRole("button", { name: "Применить сразу" }));
  await waitFor(() => expect(hotCalls(fetch)).toHaveLength(1));
  expect(await screen.findByText(/могло примениться/)).toBeVisible();
  await new Promise((r) => setTimeout(r, 20));
  expect(hotCalls(fetch)).toHaveLength(1);
});

// --- Caddy: approved sites only, refresh keeps local edits ---

const site: CaddySite = {
  name: "web", hostname: "home.example.org", upstream: "192.0.2.10:443",
  certificate_mode: "http01", wan_address: "192.0.2.1",
  certificate: null, private_key: null, dns_api_token: null,
};
const wanInterface = {
  name: "wan0", type: "physical" as const, zone: "wan", description: null,
  addressing: "static" as const, addresses: ["192.0.2.1/24"],
  parent: null, vlan_id: null, members: [],
};
const siteConfig: Configuration = { ...emptyConfiguration, interfaces: [wanInterface], sites: [site] };

function siteFetch(
  versions: ConfigurationVersion[],
  hot: (body: HotEditRequest) => Response,
  refreshed?: ConfigurationVersion[],
) {
  let versionCalls = 0;
  const fetch = vi.fn().mockImplementation((path: string, init?: RequestInit) => {
    if (path === "/api/versions") {
      versionCalls += 1;
      const payload = refreshed && versionCalls > 1 ? refreshed : versions;
      return Promise.resolve(new Response(JSON.stringify(payload)));
    }
    if (path === "/api/config/hot-edit" && init?.method === "POST")
      return Promise.resolve(hot(JSON.parse(String(init.body)) as HotEditRequest));
    return Promise.resolve(new Response("{}"));
  });
  vi.stubGlobal("fetch", fetch);
  return { fetch, versionCalls: () => versionCalls };
}

async function changeUpstream(user: ReturnType<typeof userEvent.setup>, dialog: HTMLElement, value: string) {
  const field = within(dialog).getByLabelText("Upstream");
  await user.clear(field);
  await user.type(field, value);
}

it("hot-edits an approved site without a subnet id and keeps local edits after refresh", async () => {
  const appliedSite = { ...site, upstream: "203.0.113.5:8080" };
  const { fetch, versionCalls } = siteFetch(
    [{ id: 2, status: "confirmed", configuration: siteConfig }],
    (body) => new Response(JSON.stringify(success(body))),
    [{ id: 3, status: "confirmed", configuration: { ...siteConfig, sites: [appliedSite] } }],
  );
  const user = userEvent.setup();
  render(<RouterProvider><Sites /></RouterProvider>);
  await user.click(await screen.findByRole("button", { name: "web" }));
  const dialog = screen.getByRole("dialog");
  await changeUpstream(user, dialog, "203.0.113.5:8080");
  await user.click(within(dialog).getByRole("button", { name: "Применить сайт сейчас" }));
  await waitFor(() => expect(hotCalls(fetch)).toHaveLength(1));

  const body = JSON.parse(String(hotCalls(fetch)[0][1]!.body));
  expect(body.kind).toBe("site");
  expect(body.base_version_id).toBe(2);
  expect(body.before).toEqual(site);
  expect(body.after).toMatchObject(appliedSite);
  expect(body).not.toHaveProperty("subnet_id");
  expect(await screen.findByText(/Локальная правка применена/)).toBeVisible();

  // The confirming refresh must not discard the open form or its local edits.
  await waitFor(() => expect(versionCalls()).toBeGreaterThan(1));
  expect(screen.getByRole("dialog")).toBeVisible();
  expect(within(screen.getByRole("dialog")).getByLabelText("Upstream"))
    .toHaveValue("203.0.113.5:8080");
  const appliedButton = within(screen.getByRole("dialog")).getByRole("button", { name: "Применено" });
  expect(appliedButton).toBeDisabled();
  // A completed edit cannot be resubmitted: the button is disabled.
  expect(hotCalls(fetch)).toHaveLength(1);
});

it("does not offer a hot action for a new site", async () => {
  siteFetch([{ id: 2, status: "confirmed", configuration: siteConfig }], () => {
    throw new Error("a new site must not be hot-edited");
  });
  const user = userEvent.setup();
  render(<RouterProvider><Sites /></RouterProvider>);
  await user.click(await screen.findByRole("button", { name: "+ Добавить сайт" }));
  expect(within(screen.getByRole("dialog")).queryByRole("button",
    { name: "Применить сайт сейчас" })).not.toBeInTheDocument();
});

it("does not offer a hot action when the site has redacted secrets", async () => {
  const secure: CaddySite = {
    ...site, name: "secure", certificate_mode: "manual", wan_address: "192.0.2.1",
    certificate: { redacted: true }, private_key: { redacted: true },
  };
  expect(hotEditableSite(secure, secure)).toBeNull();
  siteFetch(
    [{ id: 2, status: "confirmed", configuration: { ...siteConfig, sites: [secure] } }],
    () => { throw new Error("redacted secrets must go through the normal save path"); },
  );
  const user = userEvent.setup();
  render(<RouterProvider><Sites /></RouterProvider>);
  await user.click(await screen.findByRole("button", { name: "secure" }));
  expect(within(screen.getByRole("dialog")).queryByRole("button",
    { name: "Применить сайт сейчас" })).not.toBeInTheDocument();
});

it("keeps the real DHCP and Caddy forms free of the word черновик", async () => {
  dhcpFetch([{ id: 4, status: "confirmed", configuration: confirmed }], [lease],
    (body) => new Response(JSON.stringify(success(body))));
  await openDeviceDialog();
  siteFetch([{ id: 2, status: "confirmed", configuration: siteConfig }],
    (body) => new Response(JSON.stringify(success(body))));
  const user = userEvent.setup();
  render(<RouterProvider><Sites /></RouterProvider>);
  await user.click(await screen.findByRole("button", { name: "web" }));
  expect(document.body.textContent).not.toMatch(/черновик/i);
});
