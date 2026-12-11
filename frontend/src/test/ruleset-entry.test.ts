import { describe, expect, it } from "vitest";
import {
  ENTRY_TYPE_LABELS, entriesValid, isValidCidr, isIPv6,
  normalizeEntries, suggestEntryType, validateEntryValue,
} from "../rulesetEntry";

describe("suggestEntryType", () => {
  it.each([
    ["", null],
    ["   ", null],
    ["*.example.org", "domain_suffix"],
    [".example.org", "domain_suffix"],
    ["1.2.3.4", "ip"],
    ["2001:db8::1", "ip"],
    ["10.0.0.0/8", "cidr"],
    ["2001:db8::/32", "cidr"],
    ["^ads?\\..*\\.example$", "regex"],
    ["a|b", "regex"],
    ["[abc]+", "regex"],
    ["example.org", "domain"],
    ["not a domain", null],
  ])("suggests a type for %j", (value, expected) => {
    expect(suggestEntryType(value as string)).toBe(expected);
  });
});

describe("entry validation", () => {
  it("accepts every supported matcher shape", () => {
    expect(validateEntryValue("domain", "example.org")).toBeNull();
    expect(validateEntryValue("domain_suffix", "*.example.org")).toBeNull();
    expect(validateEntryValue("domain_suffix", "example.org")).toBeNull();
    expect(validateEntryValue("ip", "192.0.2.1")).toBeNull();
    expect(validateEntryValue("ip", "2001:db8::1")).toBeNull();
    expect(validateEntryValue("cidr", "10.0.0.0/8")).toBeNull();
    expect(validateEntryValue("regex", "^ads\\..*")).toBeNull();
    expect(isIPv6("::1")).toBe(true);
    expect(isIPv6("2001:db8:0:0:0:0:0:1")).toBe(true);
    expect(isIPv6("2001:db8::1::2")).toBe(false);
    expect(isValidCidr("10.0.0.0/33")).toBe(false);
    expect(isValidCidr("2001:db8::/129")).toBe(false);
  });

  it("names the problem for a bad value and refuses empty lists", () => {
    expect(validateEntryValue("domain", "not a domain")).toMatch(/домен/);
    expect(validateEntryValue("domain_suffix", "http://x")).toMatch(/домен/);
    expect(validateEntryValue("ip", "999.1.1.1")).toMatch(/IP/);
    expect(validateEntryValue("cidr", "10.0.0.0/x")).toMatch(/CIDR/);
    expect(validateEntryValue("regex", "[")).toMatch(/регулярное/);
    expect(validateEntryValue("regex", "")).toMatch(/Пустое/);
    expect(entriesValid([])).toBe(false);
    expect(entriesValid([{ type: "domain", value: "example.org" }])).toBe(true);
  });

  it("resolves blank types to suggestions before saving", () => {
    expect(normalizeEntries([
      { type: "", value: "example.org" },
      { type: "ip", value: " 10.0.0.1 " },
    ])).toEqual([
      { type: "domain", value: "example.org" },
      { type: "ip", value: "10.0.0.1" },
    ]);
    expect(ENTRY_TYPE_LABELS.domain).toBe("домен");
  });
});
