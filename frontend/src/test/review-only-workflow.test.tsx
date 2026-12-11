import { render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter } from "react-router-dom";
import { expect, it, vi } from "vitest";
import App from "../App";
import { emptyConfiguration } from "../fixtures";

/**
 * One review-only apply path: saving never sends a router command, the review
 * screen asks for confirmation, and an unread state is never shown as healthy.
 */
const versions = [
  { id: 3, status: "draft", configuration: emptyConfiguration },
  { id: 2, status: "confirmed", configuration: emptyConfiguration },
];

type FetchMock = ReturnType<typeof vi.fn>;

function mockFetch(statusError = false): FetchMock {
  const fetch = vi.fn().mockImplementation((url: string, init?: RequestInit) => {
    let payload: unknown = {};
    let status = 200;
    if (url === "/api/versions") payload = versions;
    else if (url === "/api/auth/me")
      payload = { id: 1, username: "admin", role: "admin" };
    else if (url === "/api/apply/status") {
      payload = statusError
        ? { code: "agent.unavailable", message: "Агент недоступен", details: [] }
        : null;
      status = statusError ? 503 : 200;
    } else if (url === "/api/host/interfaces") payload = [];
    else if (url === "/api/host/profile")
      payload = { profile: "router", declared: true, dhcp: true, ipvlan: true };
    else if (url.startsWith("/api/diff")) payload = { changes: [], summary: [] };
    else if (url === "/api/presets/catalog")
      payload = { categories: [], services: [] };
    else if (url === "/api/draft" && init?.method === "DELETE") payload = {};
    else if (url === "/api/apply")
      payload = { version_id: 3, status: "confirmed", phases: {} };
    return Promise.resolve(new Response(JSON.stringify(payload), { status }));
  });
  vi.stubGlobal("fetch", fetch);
  return fetch;
}

function open(path: string, statusError = false) {
  const fetch = mockFetch(statusError);
  render(
    <MemoryRouter initialEntries={[path]}>
      <App />
    </MemoryRouter>,
  );
  return fetch;
}

const applyPosts = (fetch: FetchMock) =>
  fetch.mock.calls.filter(
    ([url, init]) =>
      url === "/api/apply" &&
      (init as RequestInit | undefined)?.method === "POST",
  );

it("never sends an apply command from the topbar; review is the only entry", async () => {
  const fetch = open("/");
  const review = await screen.findByRole("link", { name: "Проверить изменения" });
  expect(review).toHaveAttribute("href", "/apply");
  expect(screen.queryByRole("button", { name: "Применить" })).not.toBeInTheDocument();
  await userEvent.click(review);
  expect(
    await screen.findByRole("heading", { name: "Применение изменений", level: 1 }),
  ).toBeVisible();
  expect(applyPosts(fetch)).toHaveLength(0);
});

it("applies from the review screen only after an accessible confirmation", async () => {
  localStorage.setItem("vs-router.preferences", JSON.stringify({ safe: true, timeout: 180 }));
  const fetch = open("/apply");
  const apply = await screen.findByRole("button", { name: "Применить" });
  await waitFor(() => expect(apply).toBeEnabled());
  await userEvent.click(apply);
  const dialog = screen.getByRole("dialog", { name: "Применить изменения?" });
  expect(within(dialog).getByText(/Через 180 с потребуется подтверждение/)).toBeVisible();
  expect(applyPosts(fetch)).toHaveLength(0);
  await userEvent.click(within(dialog).getByRole("button", { name: "Отмена" }));
  expect(applyPosts(fetch)).toHaveLength(0);
  await userEvent.click(apply);
  await userEvent.click(
    within(screen.getByRole("dialog", { name: "Применить изменения?" })).getByRole(
      "button",
      { name: "Применить" },
    ),
  );
  await waitFor(() => expect(applyPosts(fetch)).toHaveLength(1));
  expect(JSON.parse(String(applyPosts(fetch)[0][1]!.body))).toMatchObject({
    version_id: 3,
    safe_mode: true,
  });
});

it("cancels unapplied changes through an accessible dialog with truthful copy", async () => {
  const fetch = open("/apply");
  const cancel = await screen.findByRole("button", {
    name: "Отменить неприменённые изменения",
  });
  await waitFor(() => expect(cancel).toBeEnabled());
  await userEvent.click(cancel);
  const dialog = screen.getByRole("dialog", {
    name: "Отменить неприменённые изменения?",
  });
  expect(within(dialog).getByText(/На роутере ничего не изменится/)).toBeVisible();
  await userEvent.click(within(dialog).getByRole("button", { name: "Отмена" }));
  expect(
    fetch.mock.calls.some(
      ([url, init]) => url === "/api/draft" && init?.method === "DELETE",
    ),
  ).toBe(false);
  await userEvent.click(cancel);
  await userEvent.click(
    within(
      screen.getByRole("dialog", { name: "Отменить неприменённые изменения?" }),
    ).getByRole("button", { name: "Отменить изменения" }),
  );
  await waitFor(() =>
    expect(screen.getByText("Неприменённые изменения отменены")).toBeVisible(),
  );
});

it("falls back to an honest status label when the apply state cannot be read", async () => {
  open("/apply", true);
  expect(await screen.findByText("Не удалось проверить состояние. Результат команды неизвестен. Проверьте состояние агента; повторное применение заблокировано в этой вкладке.")).toBeVisible();
  expect(screen.getByRole("button", { name: "Применить" })).toBeDisabled();
});

it("saves from the routing wizard and opens review without an apply command", async () => {
  const fetch = open("/routing");
  const user = userEvent.setup();
  await user.click(await screen.findByRole("tab", { name: "Мастер маршрутизации" }));
  await user.click(await screen.findByRole("tab", { name: "Мастер" }));
  await user.click(screen.getByRole("button", { name: "Далее" }));
  await user.type(
    screen.getByLabelText("Свои домены (по одному в строке)"),
    "example.org",
  );
  await user.click(screen.getByRole("button", { name: "Далее" }));
  await user.click(screen.getByRole("button", { name: "Напрямую" }));
  await user.click(screen.getByRole("button", { name: "Далее" }));
  expect(screen.queryByRole("button", { name: "Сохранить и применить" })).not.toBeInTheDocument();
  await user.click(screen.getByRole("button", { name: "Сохранить и проверить" }));
  expect(
    await screen.findByRole("heading", { name: "Применение изменений", level: 1 }),
  ).toBeVisible();
  expect(
    fetch.mock.calls.some(
      ([url, init]) => url === "/api/draft" && init?.method === "PUT",
    ),
  ).toBe(true);
  expect(applyPosts(fetch)).toHaveLength(0);
});
