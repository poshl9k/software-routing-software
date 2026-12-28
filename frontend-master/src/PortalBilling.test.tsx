import { afterEach, expect, test, vi } from "vitest";
import { render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { App } from "./App";

const path = "/api/portal/billing/preview";
const latestPath = "/api/portal/billing/orders/latest";
const ordersPath = "/api/portal/billing/orders";
const standard = { code: "standard", name: "Стандарт", days: 30, device_limit: 5, price: 30000,
  quote: { action: "renew", credit: 0, due: 30000, end: "2027-03-17T12:00:00Z" }, reason: null };
const family = { code: "family", name: "Семейный", days: 30, device_limit: 10, price: 50000,
  quote: { action: "upgrade", credit: 15025, due: 34975, end: "2027-03-02T12:00:00Z" }, reason: null };
const preview = { email_required: false, as_of: "2027-01-31T12:00:00Z", offers: [
  { ...standard, code: "personal", name: "Личный", device_limit: 2, price: 15000, quote: null, reason: "billing.downgrade" },
  standard, family, { ...family, days: 90, price: 135000,
    quote: { ...family.quote, due: 119975, end: "2027-05-01T12:00:00Z" } },
] };
const payPreview = { ...preview, provider: "expressoplata", test: false, checkout_enabled: true, order: null };
const uuid = "2f1a4b6c-8d9e-4f01-9a2b-3c4d5e6f7081";
const pendingOrder = { ref: "ref-1", name: "Семейный", days: 30, due: 34975, currency: "RUB",
  state: "pending", created_at: "2027-01-31T12:00:00Z", valid_until: "2027-01-31T12:15:00Z",
  provider: "expressoplata", test: false, payment_url: `https://oplata.express/pay/?order=${uuid}&method=sbp` };
const paidOrder = { ...pendingOrder, state: "paid", payment_url: null };

type Options = {
  url?: string;
  latest?: () => Response;
  post?: (body: Record<string, unknown>) => Response;
  me?: (call: number) => Response;
};

function mount(response: () => Response | Promise<Response> = () => Response.json(preview), opts: Options = {}) {
  window.history.replaceState({}, "", opts.url ?? "/portal");
  const requests: string[] = [];
  let meCalls = 0;
  vi.stubGlobal("fetch", vi.fn(async (url: string, init?: RequestInit) => {
    requests.push(`${init?.method ?? "GET"} ${url}`);
    if (url === "/api/public/meta") return Response.json({ bot_username: null, bot_url: null });
    if (url === "/api/portal/me") {
      meCalls += 1;
      return opts.me ? opts.me(meCalls) : Response.json({ account: { id: 1, display_name: "Анна" },
        subscription: { kind: "paid", status: "active", expires_at: "2027-02-15T12:00:00Z", tariff: standard } });
    }
    if (url === "/api/portal/devices") return Response.json({ devices: [] });
    if (url === path) return response();
    if (url === latestPath) return opts.latest ? opts.latest() : Response.json({ order: null });
    if (url === ordersPath && init?.method === "POST") {
      const body = JSON.parse(String(init.body)) as Record<string, unknown>;
      return opts.post ? opts.post(body) : Response.json(pendingOrder);
    }
    throw new Error(`Unexpected request ${url}`);
  }));
  render(<App host="my.vell-serv.xyz" />);
  return requests;
}

afterEach(() => vi.unstubAllGlobals());
const open = async () => userEvent.click(await screen.findByRole("button", { name: "Тарифы и расчёт" }));
const dialogBody = async () => within(await screen.findByRole("dialog", { name: "Тарифы и расчёт" }));

test("one private preview, no orders, exact server credit and dates for both terms", async () => {
  const requests = mount();
  await screen.findByText("Устройств пока нет");
  expect(requests).not.toContain(`GET ${path}`);
  await open();
  const dialog = await dialogBody();
  expect(await dialog.findByText(/17 марта 2027/)).toBeInTheDocument();
  await userEvent.click(dialog.getByRole("button", { name: /Семейный/ }));
  expect(dialog.getByText(/150,25\s*₽/)).toBeInTheDocument();
  expect(dialog.getByText(/349,75\s*₽/)).toBeInTheDocument();
  expect(dialog.getByText(/2 марта 2027/)).toBeInTheDocument();
  await userEvent.click(dialog.getByRole("button", { name: /Личный/ }));
  expect(dialog.getByText(/после окончания текущей подписки/i)).toBeInTheDocument();
  expect(dialog.queryByText(/349,75/)).toBeNull();
  await userEvent.click(dialog.getByRole("button", { name: /Семейный/ }));
  await userEvent.click(dialog.getByRole("button", { name: "90 дней" }));
  expect(dialog.getByText(/1\s?199,75\s*₽/)).toBeInTheDocument();
  expect(dialog.getByText(/1 мая 2027/)).toBeInTheDocument();
  expect(dialog.queryByRole("button", { name: /оплатить/i })).toBeNull();
  await userEvent.keyboard("{Escape}");
  await waitFor(() => expect(screen.queryByRole("dialog")).toBeNull());
  expect(screen.getByRole("button", { name: "Тарифы и расчёт" })).toHaveFocus();
  expect(requests).toEqual(["GET /api/portal/me", "GET /api/portal/devices", `GET ${path}`]);
});

test("retry after network error shows email requirement and minimum, not a bogus amount", async () => {
  let first = true;
  mount(() => {
    if (first) { first = false; throw new Error("offline"); }
    return Response.json({ ...preview, email_required: true,
      offers: [{ ...family, reason: "billing.minimum", quote: null }] });
  });
  await open();
  await userEvent.click(await screen.findByRole("button", { name: "Обновить" }));
  expect(await screen.findByText(/подтвердите почту/i)).toBeInTheDocument();
  expect(screen.getByText(/более длинный срок/i)).toBeInTheDocument();
  expect(screen.queryByText(/К оплате/)).toBeNull();
});

test("expired session returns to sign-in without a stale estimate", async () => {
  mount(() => Response.json({ error: { code: "auth.required" } }, { status: 401 }));
  await open();
  expect(await screen.findByRole("textbox", { name: "Код из бота" })).toBeVisible();
  expect(window.location.pathname).toBe("/portal/login");
  expect(screen.queryByRole("dialog")).toBeNull();
});

test("empty catalogue is explicit and reopening gets a fresh preview", async () => {
  const requests = mount(() => Response.json({ ...preview, offers: [] }));
  await open();
  await screen.findByText(/Нет доступных тарифов/);
  await userEvent.click(screen.getByRole("button", { name: "Закрыть" }));
  await waitFor(() => expect(screen.queryByRole("dialog")).toBeNull());
  await open();
  await screen.findByText(/Нет доступных тарифов/);
  expect(requests.filter(r => r === `GET ${path}`)).toHaveLength(2);
});

test("sandbox signposts simulation and never announces an entitlement", async () => {
  const posted: Record<string, unknown>[] = [];
  const requests = mount(() => Response.json({ ...payPreview, test: true }), {
    post: sent => { posted.push(sent); return Response.json({ ...paidOrder, test: true }); },
  });
  await open();
  const dialog = await dialogBody();
  await userEvent.click(await dialog.findByRole("button", { name: "Создать тестовый счёт" }));
  expect(await dialog.findByText("Тестовый платёж подтверждён. Подписка не изменилась.")).toBeVisible();
  expect(posted).toEqual([expect.objectContaining({ provider: "expressoplata", test: true })]);
  expect(requests.filter(r => r === "GET /api/portal/me")).toHaveLength(1);
});

test.each([`https://pay.1plat.cash/pay/${uuid}`, `https://oplata.express.evil.test/pay/?order=${uuid}&method=sbp`,
  `${pendingOrder.payment_url}&method=crypto`, `${pendingOrder.payment_url}#redirect`,
  `https://oplata.express/pay/?order=${uuid}&method=crypto`])("rejects unsafe checkout %s", async payment_url => {
  mount(() => Response.json({ ...payPreview, order: { ...pendingOrder, payment_url } }));
  await open();
  const dialog = await dialogBody();
  await dialog.findByText(/Счёт выставлен/);
  expect(dialog.queryByRole("link")).toBeNull();
});

test("legacy preview cannot start a real checkout", async () => {
  mount(() => Response.json({ ...preview, checkout_enabled: true }));
  await open();
  const dialog = await dialogBody();
  await dialog.findByText(/Продление до/);
  expect(dialog.queryByRole("button", { name: "Оплатить" })).toBeNull();
});

test("checkout posts the exact body once and shows only the strict ExpressOplata link", async () => {
  const captured: { body: Record<string, unknown> | null } = { body: null };
  const requests = mount(() => Response.json(payPreview), {
    post: sent => { captured.body = sent; return Response.json(pendingOrder); },
  });
  await screen.findByText("Устройств пока нет");
  await open();
  const dialog = await dialogBody();
  await userEvent.click(dialog.getByRole("button", { name: /Семейный/ }));
  await userEvent.click(dialog.getByRole("button", { name: "Оплатить" }));
  const link = await dialog.findByRole("link", { name: /счёт/i });
  expect(link).toHaveAttribute("href", pendingOrder.payment_url);
  expect(link?.getAttribute("rel")).toContain("noreferrer");
  expect(Object.keys(captured.body ?? {})).toEqual(["code", "days", "request_key", "expected_due", "provider", "test"]);
  expect(captured.body).toMatchObject({ code: "family", days: 30, expected_due: 34975, provider: "expressoplata", test: false });
  expect(String(captured.body?.request_key)).toMatch(/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i);
  expect(requests.filter(r => r.startsWith("POST"))).toHaveLength(1);
  expect(dialog.queryByRole("button", { name: "Оплатить" })).toBeNull();
  expect(window.location.pathname).toBe("/portal");
});

test("a pending order blocks a second invoice; status is checked only on demand", async () => {
  let latestCalls = 0;
  const requests = mount(() => Response.json({ ...payPreview, order: pendingOrder }), {
    latest: () => { latestCalls += 1; return Response.json({ order: paidOrder }); },
  });
  await screen.findByText("Устройств пока нет");
  await open();
  const dialog = await dialogBody();
  expect(await dialog.findByText(/оплата ещё не подтверждена/i)).toBeInTheDocument();
  expect(dialog.queryByRole("button", { name: "Оплатить" })).toBeNull();
  expect(requests.filter(r => r.startsWith("POST"))).toHaveLength(0);
  await userEvent.click(dialog.getByRole("button", { name: "Проверить статус" }));
  expect(await dialog.findByText(/оплачено/i)).toBeInTheDocument();
  expect(latestCalls).toBe(1);
  expect(requests.filter(r => r === `GET ${latestPath}`)).toHaveLength(1);
  // The ref did not change, but this preview still predates payment.
  expect(dialog.queryByRole("button", { name: "Оплатить" })).toBeNull();
  // The paid label renders before the effect requests the updated quote.
  await waitFor(() => expect(requests.filter(r => r === `GET ${path}`)).toHaveLength(2));
  expect(dialog.queryByRole("button", { name: "Оплатить" })).toBeNull();
});

test("return from payment auto-opens the dialog and trusts the server, not the query", async () => {
  mount(() => Response.json(payPreview), {
    url: "/portal?payment=success",
    latest: () => Response.json({ order: pendingOrder }),
  });
  const dialog = await dialogBody();
  expect(await dialog.findByText(/оплата ещё не подтверждена/i)).toBeInTheDocument();
  expect(dialog.queryByText(/оплачено/i)).toBeNull();
  expect(dialog.queryByRole("button", { name: "Оплатить" })).toBeNull();
});

test("a failed query with a paid server order shows paid and refreshes the cabinet once", async () => {
  let meCalls = 0;
  mount(() => Response.json(payPreview), {
    url: "/portal?payment=fail",
    latest: () => Response.json({ order: paidOrder }),
    me: call => { meCalls = call; return Response.json({ account: { id: 1, display_name: "Анна" },
      subscription: call === 1 ? null : { kind: "paid", status: "active",
        expires_at: "2027-03-17T12:00:00Z", tariff: { name: "Семейный", device_limit: 10, term_days: 30 } } }); },
  });
  const dialog = await dialogBody();
  expect(await dialog.findByText(/оплачено/i)).toBeInTheDocument();
  await waitFor(() => expect(meCalls).toBe(2));
  await new Promise(resolve => setTimeout(resolve, 60));
  expect(meCalls).toBe(2);
});

test("a network failure keeps the request key for retry and never double-submits one click", async () => {
  const keys: string[] = [];
  let first = true;
  mount(() => Response.json(payPreview), {
    post: body => {
      keys.push(String(body.request_key));
      if (first) { first = false; throw new Error("offline"); }
      return Response.json(pendingOrder);
    },
  });
  await open();
  const dialog = await dialogBody();
  await userEvent.click(dialog.getByRole("button", { name: "Оплатить" }));
  expect(await dialog.findByText(/не удалось выставить счёт/i)).toBeInTheDocument();
  await userEvent.click(dialog.getByRole("button", { name: "Повторить" }));
  expect(await dialog.findByRole("link", { name: /счёт/i })).toBeInTheDocument();
  expect(keys).toHaveLength(2);
  expect(keys[1]).toBe(keys[0]);
});

test("a changed price refreshes the estimate without creating another order", async () => {
  let attempts = 0;
  const requests = mount(() => {
    attempts += 1;
    return Response.json(attempts === 1 ? payPreview
      : { ...payPreview, offers: [{ ...family, quote: { ...family.quote, due: 45975 } }] });
  }, { post: () => Response.json({ error: { code: "billing.price_changed" } }, { status: 409 }) });
  await open();
  const dialog = await dialogBody();
  await userEvent.click(dialog.getByRole("button", { name: /Семейный/ }));
  await userEvent.click(dialog.getByRole("button", { name: "Оплатить" }));
  expect(await dialog.findByText(/цена изменилась/i)).toBeInTheDocument();
  await waitFor(() => expect(attempts).toBe(2));
  await waitFor(() => expect(dialog.getByText(/459,75\s*₽/)).toBeInTheDocument());
  expect(requests.filter(r => r.startsWith("POST"))).toHaveLength(1);
});

test.each(["billing.pending", "billing.review"])(
  "409 %s surfaces the existing order instead of opening a new invoice", async code => {
    mount(() => Response.json(payPreview), {
      post: () => Response.json({ error: { code } }, { status: 409 }),
      latest: () => Response.json({ order: { ...pendingOrder, state: code === "billing.pending" ? "pending" : "review",
        payment_url: code === "billing.pending" ? pendingOrder.payment_url : null } }),
    });
    await open();
    const dialog = await dialogBody();
    await userEvent.click(dialog.getByRole("button", { name: "Оплатить" }));
    expect(await dialog.findByText(code === "billing.pending" ? /оплата ещё не подтверждена/i
      : /ручной проверке/i)).toBeInTheDocument();
    expect(dialog.queryByRole("button", { name: "Оплатить" })).toBeNull();
  },
);

test("a fractional amount reports the reason without an invoice", async () => {
  mount(() => Response.json(payPreview), {
    post: () => Response.json({ error: { code: "billing.fractional" } }, { status: 409 }),
  });
  await open();
  const dialog = await dialogBody();
  await userEvent.click(dialog.getByRole("button", { name: "Оплатить" }));
  expect(await dialog.findByText(/дробн/i)).toBeInTheDocument();
  expect(dialog.queryByRole("link")).toBeNull();
  expect(dialog.queryByRole("button", { name: "Оплатить" })).toBeInTheDocument();
});

test("an unknown payment URL is never linked or navigated to", async () => {
  mount(() => Response.json(payPreview), {
    post: () => Response.json({ ...pendingOrder, payment_url: "https://example.org/pay/fake" }),
  });
  await open();
  const dialog = await dialogBody();
  await userEvent.click(dialog.getByRole("button", { name: "Оплатить" }));
  expect(await dialog.findByText(/оплата ещё не подтверждена/i)).toBeInTheDocument();
  expect(dialog.queryByRole("link")).toBeNull();
  expect(window.location.pathname).toBe("/portal");
});

test.each([
  { ...payPreview, email_required: true },
  { ...payPreview, offers: [{ ...family, quote: null, reason: "billing.minimum" }] },
  { ...payPreview, offers: [{ ...family, quote: { ...family.quote, due: 34975.5 } }] },
])("no money checkout without email, quote and an integer amount", async variant => {
  const requests = mount(() => Response.json(variant));
  await screen.findByText("Устройств пока нет");
  await open();
  const dialog = await dialogBody();
  expect(dialog.queryByRole("button", { name: "Оплатить" })).toBeNull();
  expect(requests.filter(r => r.startsWith("POST"))).toHaveLength(0);
});

test("503 billing.unavailable keeps the estimate and creates no invoice", async () => {
  const requests = mount(() => Response.json(payPreview), {
    post: () => Response.json({ error: { code: "billing.unavailable" } }, { status: 503 }),
  });
  await open();
  const dialog = await dialogBody();
  await userEvent.click(dialog.getByRole("button", { name: "Оплатить" }));
  expect(await dialog.findByText(/оплата временно недоступна/i)).toBeInTheDocument();
  expect(dialog.queryByRole("link")).toBeNull();
  expect(requests.filter(r => r.startsWith("POST"))).toHaveLength(1);
});

test("401 while creating an order returns to sign-in", async () => {
  mount(() => Response.json(payPreview), {
    post: () => Response.json({ error: { code: "auth.required" } }, { status: 401 }),
  });
  await open();
  const dialog = await dialogBody();
  await userEvent.click(dialog.getByRole("button", { name: "Оплатить" }));
  expect(await screen.findByRole("textbox", { name: "Код из бота" })).toBeVisible();
  expect(window.location.pathname).toBe("/portal/login");
});

test("an expired order can be replaced; a creating order offers no payment link", async () => {
  const requests = mount(() => Response.json({ ...payPreview, order: { ...pendingOrder, state: "expired" } }), {
    post: () => Response.json({ ...pendingOrder, state: "creating", payment_url: null }),
  });
  await open();
  const dialog = await dialogBody();
  expect(await dialog.findByText(/срок счёта истёк/i)).toBeInTheDocument();
  expect(dialog.getByRole("button", { name: "Оплатить" })).toBeInTheDocument();
  await userEvent.click(dialog.getByRole("button", { name: "Оплатить" }));
  expect(await dialog.findByText(/счёт создаётся/i)).toBeInTheDocument();
  expect(dialog.queryByRole("link")).toBeNull();
  expect(requests.filter(r => r.startsWith("POST"))).toHaveLength(1);
});

const raisedStandard = preview.offers.map(row => row.code === "standard"
  ? { ...row, quote: { ...row.quote!, due: 30500 } } : row);

test("reopening after payment allows renewal from the fresh preview with a new request key", async () => {
  const bodies: Record<string, unknown>[] = [];
  let previewCalls = 0;
  const requests = mount(() => {
    previewCalls += 1;
    return Response.json(previewCalls === 1 ? payPreview : { ...payPreview, order: paidOrder,
      offers: raisedStandard });
  }, {
    post: body => { bodies.push(body); return Response.json(pendingOrder); },
    latest: () => Response.json({ order: paidOrder }),
  });
  await screen.findByText("Устройств пока нет");
  await open();
  let dialog = await dialogBody();
  await userEvent.click(dialog.getByRole("button", { name: /Стандарт/ }));
  await userEvent.click(dialog.getByRole("button", { name: "Оплатить" }));
  expect(await dialog.findByRole("link", { name: /счёт/i })).toBeInTheDocument();
  await userEvent.click(dialog.getByRole("button", { name: "Проверить статус" }));
  expect(await dialog.findByText(/оплачено/i)).toBeInTheDocument();
  await userEvent.click(dialog.getByRole("button", { name: "Закрыть" }));
  await waitFor(() => expect(screen.queryByRole("dialog")).toBeNull());

  await open();
  dialog = await dialogBody();
  expect(await dialog.findByText(/оплачено/i)).toBeInTheDocument();
  await userEvent.click(dialog.getByRole("button", { name: "Оплатить" }));
  await waitFor(() => expect(bodies).toHaveLength(2));
  expect(bodies[0]).toMatchObject({ code: "standard", days: 30, expected_due: 30000 });
  expect(bodies[1]).toMatchObject({ code: "standard", days: 30, expected_due: 30500 });
  expect(bodies[1].request_key).not.toBe(bodies[0].request_key);
  expect(requests.filter(r => r.startsWith("POST"))).toHaveLength(2);
});

test("a paid status from a check makes the preview stale until it is refetched", async () => {
  const bodies: Record<string, unknown>[] = [];
  let previewCalls = 0;
  let release!: (value: Response) => void;
  const refreshed = new Promise<Response>(resolve => { release = resolve; });
  mount(() => {
    previewCalls += 1;
    return previewCalls === 1 ? Response.json(payPreview) : refreshed;
  }, {
    post: body => { bodies.push(body); return Response.json(pendingOrder); },
    latest: () => Response.json({ order: paidOrder }),
  });
  await open();
  const dialog = await dialogBody();
  await userEvent.click(dialog.getByRole("button", { name: "Оплатить" }));
  await userEvent.click(dialog.getByRole("button", { name: "Проверить статус" }));
  expect(await dialog.findByText(/оплачено/i)).toBeInTheDocument();
  await waitFor(() => expect(previewCalls).toBe(2));
  expect(dialog.queryByRole("button", { name: "Оплатить" })).toBeNull();
  expect(bodies).toHaveLength(1);

  release(Response.json({ ...payPreview, order: paidOrder, offers: raisedStandard }));
  expect(await dialog.findByRole("button", { name: "Оплатить" })).toBeInTheDocument();
  await userEvent.click(dialog.getByRole("button", { name: "Оплатить" }));
  await waitFor(() => expect(bodies).toHaveLength(2));
  expect(bodies[1].expected_due).toBe(30500);
  expect(bodies[1].request_key).not.toBe(bodies[0].request_key);
});

test("a paid order stays visible when the catalogue is empty", async () => {
  mount(() => Response.json({ ...payPreview, offers: [], order: paidOrder }));
  await open();
  const dialog = await dialogBody();
  expect(await dialog.findByText(/Нет доступных тарифов/)).toBeInTheDocument();
  expect(await dialog.findByText(/оплачено/i)).toBeInTheDocument();
});

test("a pending order stays visible when the catalogue is empty", async () => {
  mount(() => Response.json({ ...payPreview, offers: [], order: pendingOrder }));
  await open();
  const dialog = await dialogBody();
  expect(await dialog.findByText(/Нет доступных тарифов/)).toBeInTheDocument();
  expect(await dialog.findByText(/оплата ещё не подтверждена/i)).toBeInTheDocument();
});

test("onPaid fires once per paid order across a preview refresh and reopening", async () => {
  let meCalls = 0;
  let previewCalls = 0;
  mount(() => {
    previewCalls += 1;
    return Response.json(previewCalls === 1 ? payPreview : { ...payPreview, order: paidOrder });
  }, {
    url: "/portal?payment=success",
    latest: () => Response.json({ order: paidOrder }),
    me: call => {
      meCalls = call;
      return Response.json({ account: { id: 1, display_name: "Анна" },
        subscription: call === 1 ? null : { kind: "paid", status: "active",
          expires_at: "2027-03-17T12:00:00Z", tariff: { name: "Семейный", device_limit: 10, term_days: 30 } } });
    },
  });
  const dialog = await dialogBody();
  expect(await dialog.findByText(/оплачено/i)).toBeInTheDocument();
  await waitFor(() => expect(meCalls).toBe(2));
  await userEvent.click(dialog.getByRole("button", { name: "Закрыть" }));
  await waitFor(() => expect(screen.queryByRole("dialog")).toBeNull());
  await open();
  expect(await (await dialogBody()).findByText(/оплачено/i)).toBeInTheDocument();
  await new Promise(resolve => setTimeout(resolve, 60));
  expect(meCalls).toBe(2);
});
