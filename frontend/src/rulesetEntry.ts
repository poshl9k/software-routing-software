/**
 * Local rule-set entry helpers. Pure functions only: no I/O, no React, no
 * browser globals. The validation mirrors the backend's per-entry checks so
 * the dialog can refuse a draft the server would reject.
 */

export type EntryType = "domain" | "domain_suffix" | "ip" | "cidr" | "regex";

export interface RuleSetEntry {
  type: EntryType;
  value: string;
}

/** `type: ""` is the editor's "auto" sentinel; it is never saved. */
export interface DraftEntry {
  type: EntryType | "";
  value: string;
}

export const ENTRY_TYPES: readonly EntryType[] = [
  "domain", "domain_suffix", "ip", "cidr", "regex",
];

export const ENTRY_TYPE_LABELS: Record<EntryType, string> = {
  domain: "домен",
  domain_suffix: "суффикс домена",
  ip: "IP-адрес",
  cidr: "CIDR-сеть",
  regex: "регулярное выражение",
};

const DOMAIN = /^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/i;
const IPV4 = /^(?:25[0-5]|2[0-4]\d|1\d{2}|[1-9]?\d)(?:\.(?:25[0-5]|2[0-4]\d|1\d{2}|[1-9]?\d)){3}$/;
const REGEX_META = /[\\\[\]()|+?{}]|\.\*/;

export function isValidDomain(value: string): boolean {
  return DOMAIN.test(value);
}

export function isIPv4(value: string): boolean {
  return IPV4.test(value);
}

/** IPv6 literals with `::` compression; zone ids and embedded IPv4 are not accepted. */
export function isIPv6(value: string): boolean {
  if (!/^[0-9a-fA-F:.]+$/.test(value)) return false;
  const parts = value.split("::");
  if (parts.length > 2) return false;
  const groupOk = (group: string) => /^[0-9a-fA-F]{1,4}$/.test(group);
  if (parts.length === 1) {
    const groups = value.split(":");
    return groups.length === 8 && groups.every(groupOk);
  }
  const left = parts[0] ? parts[0].split(":") : [];
  const right = parts[1] ? parts[1].split(":") : [];
  return [...left, ...right].every(groupOk) && left.length + right.length <= 7;
}

function cidrParts(value: string): { addr: string; prefix: number } | null {
  const slash = value.lastIndexOf("/");
  if (slash <= 0 || slash === value.length - 1) return null;
  const addr = value.slice(0, slash);
  const prefixText = value.slice(slash + 1);
  if (!/^\d{1,3}$/.test(prefixText)) return null;
  const prefix = Number(prefixText);
  if (isIPv4(addr) && prefix <= 32) return { addr, prefix };
  if (isIPv6(addr) && prefix <= 128) return { addr, prefix };
  return null;
}

export function isValidCidr(value: string): boolean {
  return cidrParts(value) !== null;
}

export function isValidRegex(value: string): boolean {
  try {
    new RegExp(value);
    return true;
  } catch {
    return false;
  }
}

/**
 * Guess an entry type from raw text. A guess is a hint, never an override of a
 * type the operator already chose: callers apply it only to blank-type rows or
 * when the operator explicitly accepts the hint.
 */
export function suggestEntryType(value: string): EntryType | null {
  const text = value.trim();
  if (!text) return null;
  if (text.startsWith("*") || text.startsWith(".")) return "domain_suffix";
  if (isIPv4(text) || isIPv6(text)) return "ip";
  if (cidrParts(text)) return "cidr";
  if (text.startsWith("^") || REGEX_META.test(text)) return "regex";
  if (isValidDomain(text)) return "domain";
  return null;
}

/** Russian explanation of a bad value, or `null` when it is valid. */
export function validateEntryValue(type: EntryType, value: string): string | null {
  const text = value.trim();
  if (!text) return "Пустое значение";
  switch (type) {
    case "domain":
      return isValidDomain(text) ? null : "Некорректное доменное имя";
    case "domain_suffix":
      return isValidDomain(text.replace(/^\*\./, ""))
        ? null
        : "Укажите домен: example.org или *.example.org";
    case "ip":
      return isIPv4(text) || isIPv6(text) ? null : "Некорректный IP-адрес";
    case "cidr":
      return isValidCidr(text) ? null : "Некорректная CIDR-сеть IPv4 или IPv6";
    case "regex":
      return isValidRegex(text) ? null : "Некорректное регулярное выражение";
  }
}

export function entryValid(entry: DraftEntry): boolean {
  const type = entry.type || suggestEntryType(entry.value);
  return type !== null && validateEntryValue(type, entry.value) === null;
}

export function entriesValid(entries: readonly DraftEntry[]): boolean {
  return entries.length > 0 && entries.every(entryValid);
}

/** Resolve blank types and trim values before they enter the saved contract. */
export function normalizeEntries(entries: readonly DraftEntry[]): RuleSetEntry[] {
  return entries.map((entry) => ({
    type: entry.type || suggestEntryType(entry.value) || "domain",
    value: entry.value.trim(),
  }));
}
