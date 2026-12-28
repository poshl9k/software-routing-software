// Mirrors backend/src/vs_master/pricing.py::CATALOG. PublicPricing.test.tsx
// parses the Python source and fails when the two catalogs diverge, so this
// list must never be edited alone.
export type PublicOffer = {
  code: "personal" | "standard" | "family";
  name: string;
  devices: number;
  days: 30 | 90;
  priceKopecks: number;
};

export const PUBLIC_CATALOG: readonly PublicOffer[] = [
  { code: "personal", name: "Личный", devices: 2, days: 30, priceKopecks: 15000 },
  { code: "personal", name: "Личный", devices: 2, days: 90, priceKopecks: 40500 },
  { code: "standard", name: "Стандарт", devices: 5, days: 30, priceKopecks: 30000 },
  { code: "standard", name: "Стандарт", devices: 5, days: 90, priceKopecks: 81000 },
  { code: "family", name: "Семейный", devices: 10, days: 30, priceKopecks: 50000 },
  { code: "family", name: "Семейный", devices: 10, days: 90, priceKopecks: 135000 },
];

export const PUBLIC_PLAN_CODES = ["personal", "standard", "family"] as const;

export function formatPrice(kopecks: number): string {
  const rubles = new Intl.NumberFormat("ru-RU", {
    minimumFractionDigits: 0,
    maximumFractionDigits: 2,
  }).format(kopecks / 100);
  return `${rubles} ₽`;
}
