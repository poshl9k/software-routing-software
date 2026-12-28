import { afterEach, expect, test, vi } from "vitest";
import { fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { App } from "./App";

const path = "/api/master-admin/payments/1plat";
const unbound = {
  ref: "1PLAT-2026-000123", account_id: 42, name: "Стандарт", days: 30,
  due: 30000, received: 30000, state: "review", reason: "unbound",
  at: "2026-12-17T10:30:00Z",
};
const mismatch = {
  ref: "1PLAT-2026-000124", account_id: 43, name: "Семейный", days: 90,
  due: 34975, received: 30000, state: "review", reason: "invoice_mismatch",
  at: "2026-12-16T09:15:00Z",
};
const paid = {
  ref: "1PLAT-2026-000125", account_id: null, name: null, days: null,
  due: 15000, received: null, state: "paid", reason: null,
  at: "2026-12-15T08:00:00Z",
};

// Lost attempt: no binding, invoice outcome unknown, so the quote expired.
const lost = {
  ref: "1PLAT-2026-000126", account_id: 44, name: "Стандарт", days: 30,
  due: 30000, received: null, state: "review", reason: "invoice_timeout",
  at: "2026-12-14T07:00:00Z", can_release: true,
};
const closed = {
  ref: "1PLAT-2026-000127", account_id: 45, name: "Семейный", days: 90,
  due: 34975, received: null, state: "expired", reason: null,
  at: "2026-12-13T06:00:00Z", resolution: { ticket_id: 987, at: "2026-12-14T12:00:00Z" },
};

type Reply = { status?: number; body?: unknown };
type ReleaseCall = { url: string; method: string | undefined; body: unknown };

function mount(
  reply: (url: string) => Reply = () => ({ body: { items: [unbound, mismatch], has_more: false } }),
  releaseReply: (call: ReleaseCall) => Reply | Promise<Reply> = () => ({ body: {} }),
) {
  window.history.replaceState({}, "", "/");
  const requests: string[] = [];
  const releases: ReleaseCall[] = [];
  vi.stubGlobal("fetch", vi.fn(async (url: string, init?: RequestInit) => {
    if (!(init?.method === "POST" && url.endsWith("/release"))) requests.push(url);
    if (url === "/api/master-admin/nodes") return new Response(JSON.stringify([]), { status: 200 });
    if (init?.method === "POST" && url.startsWith(`${path}/`) && url.endsWith("/release")) {
      const call: ReleaseCall = {
        url, method: init.method, body: JSON.parse(String(init.body ?? "{}")) as unknown,
      };
      releases.push(call);
      const { status = 200, body = {} } = await releaseReply(call);
      return new Response(JSON.stringify(body), { status });
    }
    if (url === "/api/master-admin/payments/expressoplata") return Response.json({
      items: [{ ref: "eo-order-42", amount: 34975, state: "paid", test: true }],
    });
    if (url.startsWith(path)) {
      const { status = 200, body = { items: [], has_more: false } } = reply(url);
      return new Response(JSON.stringify(body), { status });
    }
    throw new Error(`Unexpected request ${url}`);
  }));
  render(<App host="admin.vell-serv.xyz" />);
  return { requests, releases };
}

const showPayments = async () => userEvent.click(await screen.findByRole("tab", { name: "Платежи" }));
const open = async () => {
  await showPayments();
  await userEvent.click(await screen.findByRole("button", { name: "Архив 1Plat" }));
};

test("ExpressOplata is the default journal and never loads the old gateway automatically", async () => {
  const { requests } = mount();
  await showPayments();
  expect(await screen.findByText("eo-order-42")).toBeVisible();
  expect(screen.getByText("Тестовый")).toBeVisible();
  expect(screen.getByText(/349,75/)).toBeVisible();
  expect(requests.some(url => url.startsWith(path))).toBe(false);
});
const openRelease = async (ref: string) =>
  userEvent.click(await screen.findByRole("button", { name: `Разрешить ${ref}` }));
const ticketInput = (root: HTMLElement) =>
  within(root).getByRole("spinbutton", { name: "Номер обращения поддержки" });
const confirmBox = (root: HTMLElement) =>
  within(root).getByRole("checkbox", { name: /Подтверждаю/ });
const submitRelease = (root: HTMLElement) =>
  within(root).getByRole("button", { name: "Разрешить заказ" });

afterEach(() => vi.unstubAllGlobals());

test("payments tab shows disputed notifications with rubles, date, state and reason, read-only", async () => {
  const { requests } = mount();
  await screen.findByRole("heading", { name: "Мастер-портал" });
  await open();
  expect(await screen.findByText(unbound.ref)).toBeInTheDocument();
  expect(screen.getByText(mismatch.ref)).toBeInTheDocument();
  expect(screen.getByText("Стандарт · #42")).toBeInTheDocument();
  expect(screen.getByRole("columnheader", { name: "Тариф и аккаунт" })).toBeInTheDocument();
  expect(screen.getAllByText("На проверке").length).toBeGreaterThan(0);
  expect(screen.getByText(/Нет привязки платежа к заказу/)).toBeInTheDocument();
  expect(screen.getByText(/Идентификатор платежа не совпадает/)).toBeInTheDocument();
  expect(screen.getAllByText(/300\s*₽/).length).toBeGreaterThan(0);
  expect(screen.getByText(/349,75\s*₽/)).toBeInTheDocument();
  const time = screen.getByText(/17\s+дек/).closest("time");
  expect(time).toHaveAttribute("dateTime", unbound.at);
  expect(screen.getByText(/не подтверждает оплату/)).toBeInTheDocument();
  expect(screen.queryByRole("button", { name: /Начислить/ })).toBeNull();
  expect(screen.queryByRole("link")).toBeNull();
  expect(requests).toContain(`${path}?review_only=false&limit=50&offset=0`);
});

test("only-disputed filter reloads from the first page with review_only=true", async () => {
  const { requests } = mount(url => ({ body: {
    items: url.includes("review_only=true") ? [unbound] : [unbound, mismatch],
    has_more: false,
  } }));
  await open();
  await screen.findByText(mismatch.ref);
  await userEvent.click(screen.getByRole("checkbox", { name: "Только спорные" }));
  expect(await screen.findByText(unbound.ref)).toBeInTheDocument();
  expect(screen.queryByText(mismatch.ref)).toBeNull();
  await waitFor(() => expect(requests).toContain(`${path}?review_only=true&limit=50&offset=0`));
  expect(requests.filter(url => url.startsWith(path))).toHaveLength(2);
});

test("refresh repeats the same request and a failed load shows a safe error without server detail", async () => {
  let first = true;
  const { requests } = mount(() => {
    if (first) { first = false; return { status: 503, body: { error: { message: "secret-detail-do-not-show" } } }; }
    return { body: { items: [unbound], has_more: false } };
  });
  await open();
  const alert = await screen.findByRole("alert");
  expect(alert).toHaveTextContent(/Не удалось загрузить платежи/);
  expect(screen.queryByText("secret-detail-do-not-show")).toBeNull();
  await userEvent.click(within(alert).getByRole("button", { name: "Обновить" }));
  expect(await screen.findByText(unbound.ref)).toBeInTheDocument();
  expect(requests.filter(url => url.startsWith(path))).toHaveLength(2);
});

test("empty result states clearly that there are no disputed records", async () => {
  mount(() => ({ body: { items: [], has_more: false } }));
  await open();
  expect(await screen.findByText("Уведомлений и счетов пока нет.")).toBeInTheDocument();
  await userEvent.click(screen.getByRole("checkbox", { name: "Только спорные" }));
  expect(await screen.findByText("Спорных уведомлений и счетов пока нет.")).toBeInTheDocument();
});

test("missing event amount is shown as a dash and never as a balance", async () => {
  mount(() => ({ body: { items: [paid], has_more: false } }));
  await open();
  expect(await screen.findByText(paid.ref)).toBeInTheDocument();
  expect(screen.getByText("Без аккаунта")).toBeInTheDocument();
  expect(screen.getByText("Оплачен")).toBeInTheDocument();
  expect(screen.getByText(/150\s*₽/)).toBeInTheDocument();
  const cells = screen.getAllByRole("cell");
  const receivedCells = cells.filter(cell => cell.textContent?.trim() === "—");
  expect(receivedCells.length).toBeGreaterThan(0);
  expect(screen.queryByText(/Остаток/)).toBeNull();
});

test("unknown reason falls back to a safe explanation instead of raw detail", async () => {
  mount(() => ({ body: { items: [{ ...unbound, reason: "internal.opaque_code" }], has_more: false } }));
  await open();
  expect(await screen.findByText(unbound.ref)).toBeInTheDocument();
  expect(screen.getByText(/Причина не распознана/)).toBeInTheDocument();
  expect(screen.queryByText("internal.opaque_code")).toBeNull();
});

test("has_more offers a load-more action that requests the next offset and appends", async () => {
  const { requests } = mount(url => ({
    body: url.endsWith("offset=0")
      ? { items: [unbound], has_more: true }
      : { items: [mismatch], has_more: false },
  }));
  await open();
  expect(await screen.findByText(unbound.ref)).toBeInTheDocument();
  await userEvent.click(screen.getByRole("button", { name: "Показать ещё" }));
  expect(await screen.findByText(mismatch.ref)).toBeInTheDocument();
  expect(screen.getByText(unbound.ref)).toBeInTheDocument();
  await waitFor(() => expect(requests).toContain(`${path}?review_only=false&limit=50&offset=1`));
  await waitFor(() => expect(screen.queryByRole("button", { name: "Показать ещё" })).toBeNull());
});

test("release action appears only for a flagged lost attempt in review; closed rows show the ticket", async () => {
  mount(() => ({ body: { items: [
    lost,
    { ...lost, ref: "1PLAT-2026-000129", can_release: false },
    { ...lost, ref: "1PLAT-2026-000130", can_release: undefined },
    { ...lost, ref: "1PLAT-2026-000128", state: "expired", can_release: true },
    { ...paid, can_release: true },
    unbound,
    closed,
  ], has_more: false } }));
  await open();
  expect(await screen.findByText(lost.ref)).toBeInTheDocument();
  expect(screen.getByRole("button", { name: `Разрешить ${lost.ref}` })).toBeInTheDocument();
  expect(screen.getAllByRole("button", { name: /^Разрешить 1PLAT-/ })).toHaveLength(1);
  expect(screen.getByText("Обращение №987")).toBeInTheDocument();
  // No new wide column: the existing header set is unchanged.
  expect(screen.getAllByRole("columnheader")).toHaveLength(8);
});

test("release dialog explains the scope and blocks submit until a valid ticket and explicit confirmation", async () => {
  const { requests, releases } = mount(() => ({ body: { items: [lost], has_more: false } }));
  await open();
  await openRelease(lost.ref);
  const modal = await screen.findByRole("dialog", { name: "Разрешить новый заказ" });
  expect(within(modal).getByText(lost.ref)).toBeInTheDocument();
  expect(within(modal).getByText(/300\s*₽/)).toBeInTheDocument();
  expect(within(modal).getByText(/только новый заказ/)).toBeInTheDocument();
  expect(within(modal).getByText(/не списывает/)).toBeInTheDocument();
  expect(within(modal).getByText(/не меняет доступ/)).toBeInTheDocument();
  expect(confirmBox(modal)).not.toBeChecked();

  const submit = submitRelease(modal);
  expect(submit).toBeDisabled();
  const ticket = ticketInput(modal);
  await userEvent.type(ticket, "0");
  expect(submit).toBeDisabled();
  await userEvent.clear(ticket);
  await userEvent.type(ticket, "12.5");
  expect(submit).toBeDisabled();
  await userEvent.clear(ticket);
  await userEvent.type(ticket, "55");
  expect(submit).toBeDisabled();
  await userEvent.click(confirmBox(modal));
  expect(submit).toBeEnabled();
  expect(releases).toHaveLength(0);
  expect(requests.filter(url => url.startsWith(path))).toHaveLength(1);
});

test("successful release posts once, reloads the list and shows the ticket for the closed row", async () => {
  let read = 0;
  const { requests, releases } = mount(
    () => {
      read += 1;
      return { body: { items: read === 1 ? [lost] : [
        { ...lost, state: "expired", reason: null,
          resolution: { ticket_id: 55, at: "2026-12-17T11:00:00Z" } },
      ], has_more: false } };
    },
    () => ({ body: { ref: lost.ref, ticket_id: 55, at: "2026-12-17T11:00:00Z" } }),
  );
  await open();
  await openRelease(lost.ref);
  const modal = await screen.findByRole("dialog", { name: "Разрешить новый заказ" });
  await userEvent.type(ticketInput(modal), "55");
  await userEvent.click(confirmBox(modal));
  await userEvent.click(submitRelease(modal));

  expect(await screen.findByRole("status")).toHaveTextContent(/Обращение №55/);
  await waitFor(() => expect(screen.queryByRole("dialog")).toBeNull());
  await waitFor(() => expect(requests.filter(url => url.startsWith(path))).toHaveLength(2));
  expect(releases).toHaveLength(1);
  expect(releases[0].url).toBe(`${path}/${lost.ref}/release`);
  expect(releases[0].method).toBe("POST");
  expect(releases[0].body).toEqual({ ticket_id: 55, confirmed_unpaid: true });
  expect(screen.getByText("Обращение №55")).toBeInTheDocument();
  expect(screen.queryByRole("button", { name: `Разрешить ${lost.ref}` })).toBeNull();
});

test.each([
  ["billing.review_changed", 409, /Состояние спора изменилось/],
  ["billing.review_ticket", 409, /уже оформлено обращение/],
  ["billing.review_denied", 403, /Недостаточно прав/],
  ["billing.invalid_ticket", 422, /Проверьте номер обращения/],
  ["billing.internal", 500, /Не удалось разрешить заказ/],
])("release error %s (%i) is explained without server detail", async (code, status, pattern) => {
  const { requests, releases } = mount(
    () => ({ body: { items: [lost], has_more: false } }),
    () => ({ status, body: { error: { code, message: "secret-detail-do-not-show" } } }),
  );
  await open();
  await openRelease(lost.ref);
  const modal = await screen.findByRole("dialog", { name: "Разрешить новый заказ" });
  await userEvent.type(ticketInput(modal), "55");
  await userEvent.click(confirmBox(modal));
  await userEvent.click(submitRelease(modal));

  expect(await within(modal).findByRole("alert")).toHaveTextContent(pattern);
  expect(within(modal).queryByText("secret-detail-do-not-show")).toBeNull();
  expect(releases).toHaveLength(1);
  expect(requests.filter(url => url.startsWith(path))).toHaveLength(1);
});

test("a second click while a release is in flight sends no second request", async () => {
  let finish!: () => void;
  const gate = new Promise<void>(resolve => { finish = resolve; });
  const { releases } = mount(
    () => ({ body: { items: [lost], has_more: false } }),
    async () => { await gate; return { body: { ref: lost.ref, ticket_id: 55, at: "2026-12-17T11:00:00Z" } }; },
  );
  await open();
  await openRelease(lost.ref);
  const modal = await screen.findByRole("dialog", { name: "Разрешить новый заказ" });
  await userEvent.type(ticketInput(modal), "55");
  await userEvent.click(confirmBox(modal));
  const submit = submitRelease(modal);
  await userEvent.click(submit);
  expect(submit).toBeDisabled();
  fireEvent.click(submit);
  expect(releases).toHaveLength(1);
  finish();
  expect(await screen.findByRole("status")).toHaveTextContent(/Обращение №55/);
  expect(releases).toHaveLength(1);
});
