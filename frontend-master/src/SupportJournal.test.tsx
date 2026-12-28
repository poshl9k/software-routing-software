import { afterEach, expect, test, vi } from "vitest";
import { fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { App } from "./App";

const portal = "/api/portal/support/tickets";
const admin = "/api/master-admin/support/tickets";
const at = "2026-12-17T10:00:00Z";
const ticket = { id: 21, status: "open", source: "portal", account_id: 7, summary: null, updated_at: at, created_at: at };
const first = { id: 38, author: "user", body: "Проверьте заказ", created_at: at };
const reply = { id: 39, author: "operator", body: "Проверяем", created_at: at };
const guest = { ...ticket, account_id: null, source: "guest", delivery_status: "pending", message_count: 1 };
const fail = (status: number) => Response.json({ error: { message: "private detail" } }, { status });
const button = (name: string | RegExp) => screen.findByRole("button", { name });
const click = async (name: string | RegExp) => userEvent.click(await button(name));
const fill = async (name: string, value: string) => fireEvent.change(await screen.findByRole("textbox", { name }), { target: { value } });

type Write = { path: string; method: string; body: Record<string, string> };
function mount(base: string, handle: (path: string, method: string) => Response | Promise<Response>) {
  const writes: Write[] = [];
  const reads: string[] = [];
  window.history.replaceState({}, "", base === portal ? "/portal" : "/");
  vi.stubGlobal("fetch", vi.fn(async (path: string, init?: RequestInit) => {
    if (path === "/api/master-admin/nodes") return Response.json([]);
    if (path === "/api/portal/me") return Response.json({ account: { id: 7, display_name: "Анна" }, subscription: null });
    if (path === "/api/portal/devices") return Response.json({ devices: [] });
    if (path === "/api/public/meta") return Response.json({ bot_username: null, bot_url: null });
    if (!path.startsWith(base)) return fail(404);
    const method = init?.method ?? "GET";
    if (method === "GET") reads.push(path);
    else writes.push({ path, method, body: JSON.parse(String(init?.body)) });
    return handle(path, method);
  }));
  render(<App host={base === portal ? "my.vell-serv.xyz" : "admin.vell-serv.xyz"} />);
  return { writes, reads };
}
afterEach(() => vi.unstubAllGlobals());
const openAdmin = async () => userEvent.click(await screen.findByRole("tab", { name: "Поддержка" }));

test.each([true, false])("ссылка оператора открывает только нужное обращение, активная сессия: %s", async active => {
  window.history.replaceState({}, "", "/?ticket=21&next=https://example.org");
  const reads: string[] = [];
  vi.stubGlobal("fetch", vi.fn(async (path: string) => {
    if (path === "/api/master-admin/nodes") return active ? Response.json([]) : fail(401);
    if (path === "/api/admin/login") {
      active = true;
      return new Response(null, { status: 204 });
    }
    reads.push(path);
    return path === `${admin}/21` ? Response.json({ ...ticket, messages: [first] }) : Response.json([]);
  }));
  render(<App host="admin.vell-serv.xyz" />);
  if (!active) {
    const input = await screen.findByLabelText("Пароль", { exact: false });
    expect(location.pathname + location.search).toBe("/login?ticket=21");
    expect(reads).toEqual([]);
    fireEvent.change(input, { target: { value: "test-only" } });
    await click("Войти");
  }
  expect(await screen.findByRole("dialog", { name: "Обращение №21" })).toBeVisible();
  await screen.findByText(first.body);
  expect(reads.filter(path => path.startsWith(`${admin}/`))).toEqual([`${admin}/21`]);
  await click("К списку");
  expect(await screen.findByRole("tab", { name: "Поддержка", selected: true })).toBeVisible();
  expect(location.pathname + location.search).toBe("/");
});

test.each(["0", "21&ticket=22", "9007199254740993", "21e1", "21%2Fmessages"])(
  "ссылка оператора: недопустимый номер %s не открывает переписку", async value => {
    window.history.replaceState({}, "", `/?ticket=${value}`);
    const fetcher = vi.fn(async (_path: string) => Response.json([]));
    vi.stubGlobal("fetch", fetcher);
    render(<App host="admin.vell-serv.xyz" />);
    await waitFor(() => expect(fetcher.mock.calls.length).toBeGreaterThan(1));
    expect(fetcher.mock.calls.every(([path]) => path === "/api/master-admin/nodes")).toBe(true);
    expect(screen.getByRole("tab", { name: "Ноды", selected: true })).toBeVisible();
  });

test("кабинет: по запросу создаёт обращение без подписки и продолжает диалог по номеру", async () => {
  const messages = [first];
  const { reads, writes } = mount(portal, (path, method) => {
    if (path === portal && method === "POST") return Response.json({ id: 21, status: "open", created_at: at }, { status: 201 });
    if (path === `${portal}/21/messages`) {
      messages.push({ ...first, id: 40, body: "Уточнение" });
      return Response.json(messages[1], { status: 201 });
    }
    if (path === `${portal}/21`) return Response.json({ ticket, messages });
    return Response.json([]);
  });
  await button("Поддержка");
  expect(reads).toEqual([]);
  await click("Поддержка");
  await screen.findByText("Обращений пока нет");
  await click("Новое обращение");
  await fill("Сообщение", ` ${first.body} `);
  await click("Создать обращение");
  await screen.findByRole("dialog", { name: "Обращение №21" });
  await screen.findByText(first.body);
  await fill("Сообщение", "Уточнение");
  await click("Отправить");
  expect(await screen.findByText("Уточнение")).toBeVisible();
  expect(screen.queryByText("Закрыть обращение")).toBeNull();
  expect(writes).toEqual([
    { method: "POST", path: portal, body: { message: first.body } },
    { method: "POST", path: `${portal}/21/messages`, body: { message: "Уточнение" } },
  ]);
});

test("оператор: потеря ответа сохраняет текст и ключ, повтор не означает доставку", async () => {
  let attempts = 0;
  const { writes } = mount(admin, (path, method) => {
    if (method === "POST") {
      if (++attempts === 1) throw new Error("offline");
      return Response.json({ ...reply, ticket_id: 21, duplicate: true, status: "pending" });
    }
    if (path === `${admin}/21`) return Response.json({ ...guest, reply_email: "hidden@example.org", messages: attempts ? [first, reply] : [first] });
    return Response.json([guest]);
  });
  await openAdmin();
  await click(/№21/);
  await screen.findByText(first.body);
  expect(screen.queryByText(/hidden@example/)).toBeNull();
  await fill("Ответ", reply.body);
  await click("Отправить ответ");
  expect(await screen.findByRole("alert")).toHaveTextContent(/повторить/i);
  expect(screen.getByRole("textbox", { name: "Ответ" })).toHaveValue(reply.body);
  await click("Отправить ответ");
  await screen.findByText(reply.body);
  const dialog = within(screen.getByRole("dialog"));
  expect(dialog.getByText(/В очереди/)).toBeVisible();
  expect(dialog.getByRole("textbox", { name: "Ответ" })).toHaveValue("");
  expect(writes).toHaveLength(2);
  expect(writes[0]).toEqual({ method: "POST", path: `${admin}/21/replies`, body: {
    message: reply.body, idempotency_key: expect.stringMatching(/^[a-zA-Z0-9-]{8,128}$/),
  } });
  expect(writes[1]).toEqual(writes[0]);
});

test("оператор: открывает по номеру, правит тему, закрывает и открывает снова", async () => {
  let current = { ...ticket, summary: "Проверка" };
  const { writes } = mount(admin, (path, method) => {
    if (path !== `${admin}/21`) return Response.json([]);
    if (method === "PATCH") {
      current = { ...current, ...writes.at(-1)?.body };
      return Response.json(current);
    }
    return Response.json({ ...current, messages: [first], delivery_status: "none" });
  });
  await openAdmin();
  await fill("Номер обращения", "21");
  await click("Найти");
  await screen.findByText(first.body);
  await fill("Тема обращения", "Заказ");
  await click("Сохранить тему");
  await waitFor(async () => expect(await button("Закрыть обращение")).toBeEnabled());
  await click("Закрыть обращение");
  await button("Открыть заново");
  expect(screen.queryByRole("textbox", { name: "Ответ" })).toBeNull();
  await click("Открыть заново");
  await screen.findByRole("textbox", { name: "Ответ" });
  expect(writes.map(w => w.body)).toEqual([{ summary: "Заказ" }, { status: "closed" }, { status: "open" }]);
  expect(writes.every(w => w.path === `${admin}/21` && w.method === "PATCH")).toBe(true);
});

test("архив: загружает предыдущие обращения и сообщения без перестановки и формы ответа", async () => {
  const closed = { ...ticket, status: "closed" };
  const { reads } = mount(portal, path => {
    if (path === `${portal}/21`) return Response.json({ ticket: closed, messages: [reply], has_older: true });
    if (path === `${portal}/21?before_message_id=39`) return Response.json({ ticket: closed, messages: [first] });
    if (path.includes("before_id=22")) return Response.json([closed]);
    return Response.json(Array.from({ length: 21 }, (_, i) => ({ ...ticket, id: 41 - i })));
  });
  await click("Поддержка");
  await click("Показать ещё");
  await click(/№21/);
  await click("Ранние сообщения");
  await screen.findByText(first.body);
  expect(screen.getByRole("dialog").textContent).toMatch(/Проверьте заказ.*Проверяем/);
  expect(screen.queryByRole("textbox")).toBeNull();
  expect(reads).toContain(`${portal}?limit=21&before_id=22`);
});

test("ошибка чтения не раскрывает детали и позволяет повторить запрос; 401 ведёт на вход абонента", async () => {
  let count = 0;
  mount(portal, () => fail(++count === 1 ? 503 : 401));
  await click("Поддержка");
  expect(await screen.findByText(/Не удалось загрузить обращения/)).toBeVisible();
  expect(screen.queryByText(/private detail/)).toBeNull();
  await click("Обновить обращения");
  await screen.findByRole("textbox", { name: "Код из бота" });
  expect(location.pathname).toBe("/portal/login");
});

test("чтение можно отменить, запоздалый ответ не подменяет новый диалог", async () => {
  let release!: (response: Response) => void;
  const pending = new Promise<Response>(resolve => { release = resolve; });
  const other = { ...ticket, id: 22 };
  const { reads } = mount(portal, path => {
    if (path === `${portal}/21`) return pending;
    if (path === `${portal}/22`) return Response.json({ ticket: other, messages: [reply] });
    return Response.json([ticket, other]);
  });
  await click("Поддержка");
  await click(/№21/);
  await waitFor(() => expect(reads).toContain(`${portal}/21`));
  expect(await button("К списку")).toBeEnabled();
  await click("К списку");
  await click(/№22/);
  await screen.findByText(reply.body);
  release(Response.json({ ticket, messages: [first] }));
  expect(await screen.findByRole("dialog", { name: "Обращение №22" })).toBeVisible();
  expect(screen.queryByText(first.body)).toBeNull();
});

test("ответ сохранён, но обновление не удалось: повторяем только чтение", async () => {
  let posted = false;
  let failed = false;
  const { writes } = mount(admin, (path, method) => {
    if (method === "POST") { posted = true; return Response.json(reply, { status: 201 }); }
    if (path !== `${admin}/21`) return Response.json([ticket]);
    if (posted && !failed) { failed = true; return fail(503); }
    return Response.json({ ...ticket, messages: posted ? [first, reply] : [first] });
  });
  await openAdmin();
  await click(/№21/);
  await fill("Ответ", reply.body);
  await click("Отправить ответ");
  await screen.findByText(/Не удалось прочитать/);
  expect(screen.getByText(/Сообщение сохранено/)).toBeVisible();
  expect(screen.queryByRole("button", { name: "Отправить ответ" })).toBeNull();
  await click("Обновить переписку");
  await screen.findByText(reply.body);
  expect(writes).toHaveLength(1);
});
