import { readFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { render, screen, within } from "@testing-library/react";
import { afterEach, expect, test, vi } from "vitest";
import { App as RealApp } from "./App";
import { formatPrice, PUBLIC_CATALOG } from "./PublicPricing";

afterEach(() => {
  vi.unstubAllGlobals();
  window.history.replaceState({}, "", "/");
});

const openPublic = (path: string) => {
  window.history.replaceState({}, "", path);
  vi.stubGlobal("fetch", vi.fn(async (input: string) => {
    if (input === "/api/content/news") return new Response(JSON.stringify([]), { status: 200 });
    throw new Error(`Unexpected request ${input}`);
  }));
  render(<RealApp host="vell-serv.xyz" />);
};

// The public catalog is a mirror, not a second source of truth. Parse the real
// Python CATALOG so a price/term/limit change there breaks this suite.
test("public tariff catalog matches backend pricing.py CATALOG exactly", () => {
  const repoRoot = resolve(dirname(fileURLToPath(import.meta.url)), "../..");
  const source = readFileSync(resolve(repoRoot, "backend/src/vs_master/pricing.py"), "utf8");
  const block = source.match(/CATALOG:[\s\S]*?\n\)\n/);
  expect(block, "CATALOG block not found in pricing.py").not.toBeNull();
  const pythonRows = [...block![0].matchAll(
    /Offer\(\s*"([^"]+)",\s*"([^"]+)",\s*(\d+),\s*(\d+),\s*(\d+)\s*\)/g,
  )].map((row) => [row[1], row[2], Number(row[3]), Number(row[4]), Number(row[5])].join("|"));
  const frontendRows = PUBLIC_CATALOG.map((offer) =>
    [offer.code, offer.name, offer.devices, offer.days, offer.priceKopecks].join("|"));
  expect(pythonRows.length).toBeGreaterThan(0);
  expect([...pythonRows].sort()).toEqual([...frontendRows].sort());
});

test("price formatting is Russian rubles without invented rounding", () => {
  expect(formatPrice(15000)).toMatch(/150\s*₽/);
  expect(formatPrice(40500)).toMatch(/405\s*₽/);
  expect(formatPrice(12345)).toMatch(/123,45\s*₽/);
});

test("public home describes the VPN service and marks every condition as draft", () => {
  openPublic("/");
  expect(screen.getByRole("heading", { name: "Сервис доступа" })).toBeInTheDocument();
  expect(screen.getByText(/VPN-сервис vell-serv/)).toBeInTheDocument();
  expect(screen.getAllByText(/Черновик/).length).toBeGreaterThan(0);
  expect(screen.getByText(/Оплата не принимается/)).toBeInTheDocument();
  expect(screen.queryByRole("button", { name: /Оплатить|Купить/ })).not.toBeInTheDocument();
});

test("tariffs page lists all catalog offers with no purchase flow", () => {
  openPublic("/tariffs");
  expect(screen.getByRole("heading", { level: 1, name: "Тарифы" })).toBeInTheDocument();
  for (const offer of PUBLIC_CATALOG) {
    expect(screen.getAllByText(`${offer.days} дней`).length).toBeGreaterThan(0);
    const want = formatPrice(offer.priceKopecks).replace(/\s/g, " ");
    const matches = screen.getAllByText((_text, element) =>
      (element?.textContent ?? "").replace(/\s/g, " ") === want);
    expect(matches.length).toBeGreaterThan(0);
  }
  expect(screen.getByText(/До 2 устройств/)).toBeInTheDocument();
  expect(screen.getByText(/До 5 устройств/)).toBeInTheDocument();
  expect(screen.getByText(/До 10 устройств/)).toBeInTheDocument();
  expect(screen.queryByRole("button", { name: /Оплатить|Купить|Оформить/ })).not.toBeInTheDocument();
  expect(screen.queryByRole("link", { name: /Оплатить|Купить/ })).not.toBeInTheDocument();
});

test("offer and privacy documents are reachable by direct public links", () => {
  openPublic("/offer");
  expect(screen.getByRole("heading", { level: 1, name: "Оферта (черновик)" })).toBeInTheDocument();
  expect(screen.getAllByText(/Возврат/).length).toBeGreaterThan(0);
  expect(screen.getByText(/вручную через поддержку/)).toBeInTheDocument();
  expect(screen.getByRole("link", { name: "Поддержка" })).toHaveAttribute("href", "/support");
  for (const forbidden of [/аноним/i, /безлимит/i, /гарантир/i, /10 Мбит/i, /ИНН|ОГРН/i]) {
    expect(document.body.textContent).not.toMatch(forbidden);
  }
});

test("privacy draft states no invented storage terms", () => {
  openPublic("/privacy");
  expect(screen.getByRole("heading", { level: 1, name: "Политика обработки данных (черновик)" }))
    .toBeInTheDocument();
  expect(screen.getByText(/сроки хранения.*не согласованы/i)).toBeInTheDocument();
  expect(screen.queryByText(/Храним.*месяц/)).not.toBeInTheDocument();
  const nav = within(screen.getByRole("navigation", { name: "Разделы" }));
  expect(nav.getByRole("link", { name: "Тарифы" })).toHaveAttribute("href", "/tariffs");
});
