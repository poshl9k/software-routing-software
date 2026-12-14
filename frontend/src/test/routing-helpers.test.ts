import { describe, expect, it } from "vitest";
import { emptyConfiguration } from "../fixtures";
import type { Configuration, Interface, RoutingRule } from "../types";
import { interfaceCaption } from "../routingLabels";
import { canMoveRoutingRule, insertRoutingRule } from "../routingOrder";

const iface = (name: string, description: string | null = null): Interface => ({
  name,
  type: "physical",
  zone: "lan",
  description,
  addressing: "static",
  addresses: ["192.168.10.1/24"],
  parent: null,
  vlan_id: null,
  members: [],
});

const cfg = (interfaces: Interface[]): Configuration => ({ ...emptyConfiguration, interfaces });

const rule = (name: string, subject: string, overrides: Partial<RoutingRule> = {}): RoutingRule => ({
  name,
  subject: { kind: "interface", interface: subject },
  ip_cidr: ["203.0.113.1/32"],
  domain_suffix: [],
  domain_exact: [],
  rule_sets: [],
  exit: { kind: "direct" },
  ...overrides,
});

const catchAll = (subject: string, overrides: Partial<RoutingRule> = {}): RoutingRule =>
  rule(`${subject}_rest`, subject, { ip_cidr: ["0.0.0.0/0"], ...overrides });

const names = (rules: RoutingRule[]) => rules.map((item) => item.name);

describe("interfaceCaption", () => {
  it("combines the system name with the trimmed description", () => {
    const configuration = cfg([iface("vlan3", "Гостевая сеть")]);
    expect(interfaceCaption(configuration, "vlan3")).toBe("vlan3 (Гостевая сеть)");
  });

  it("trims surrounding whitespace from the description", () => {
    const configuration = cfg([iface("vlan3", "  Гостевая сеть \t")]);
    expect(interfaceCaption(configuration, "vlan3")).toBe("vlan3 (Гостевая сеть)");
  });

  it("falls back to the bare name for a missing, null, empty or blank description", () => {
    expect(interfaceCaption(cfg([]), "vlan3")).toBe("vlan3");
    expect(interfaceCaption(cfg([iface("vlan3", null)]), "vlan3")).toBe("vlan3");
    expect(interfaceCaption(cfg([iface("vlan3", "")]), "vlan3")).toBe("vlan3");
    expect(interfaceCaption(cfg([iface("vlan3", "   ")]), "vlan3")).toBe("vlan3");
  });

  it("keeps shared descriptions next to distinct system names", () => {
    const configuration = cfg([
      iface("vlan3", "Гостевая сеть"),
      iface("vlan4", " Гостевая сеть "),
    ]);
    expect(interfaceCaption(configuration, "vlan3")).toBe("vlan3 (Гостевая сеть)");
    expect(interfaceCaption(configuration, "vlan4")).toBe("vlan4 (Гостевая сеть)");
  });

  it("never mutates the configuration", () => {
    const configuration = cfg([iface("vlan3", "  Гостевая сеть  ")]);
    const before = JSON.stringify(configuration);
    interfaceCaption(configuration, "vlan3");
    expect(JSON.stringify(configuration)).toBe(before);
  });
});

describe("insertRoutingRule", () => {
  it("inserts an exception before an existing catch-all, keeping intra-group order", () => {
    const configuration = cfg([iface("vlan3")]);
    const existing = [
      rule("first", "vlan3"),
      catchAll("vlan3"),
    ];
    const result = insertRoutingRule(existing, rule("exception", "vlan3"), configuration);
    expect(names(result)).toEqual(["first", "exception", "vlan3_rest"]);
    expect(names(existing)).toEqual(["first", "vlan3_rest"]);
  });

  it("appends inside the group when there is no catch-all", () => {
    const configuration = cfg([iface("vlan3")]);
    expect(names(insertRoutingRule(
      [rule("first", "vlan3")], rule("second", "vlan3"), configuration,
    ))).toEqual(["first", "second"]);
  });

  it("only inserts before a catch-all of the new rule's own subject group", () => {
    const configuration = cfg([iface("vlan3"), iface("vlan4")]);
    const existing = [catchAll("vlan3"), catchAll("vlan4")];
    expect(names(insertRoutingRule(
      existing, rule("guest_exception", "vlan4"), configuration,
    ))).toEqual(["vlan3_rest", "guest_exception", "vlan4_rest"]);
  });

  it("mirrors ordered_routing_rules: interfaces follow interfaces[], server goes last", () => {
    const configuration = cfg([iface("vlan1"), iface("vlan3")]);
    const existing = [
      rule("server", "server", { subject: { kind: "server" } }),
      rule("three", "vlan3"),
      rule("one", "vlan1"),
    ];
    const result = insertRoutingRule(existing, rule("one_exception", "vlan1"), configuration);
    expect(names(result)).toEqual(["one", "one_exception", "three", "server"]);
    expect(names(existing)).toEqual(["server", "three", "one"]);
  });

  it("places a new subject group stably after existing groups of the same rank", () => {
    const configuration = cfg([iface("vlan1")]);
    const existing = [
      rule("dev_anna", "vlan1", {
        subject: { kind: "device", subscriber: "anna", peer: "laptop" },
      }),
      rule("server", "server", { subject: { kind: "server" } }),
    ];
    const result = insertRoutingRule(existing, rule("dev_boris", "vlan1", {
      subject: { kind: "device", subscriber: "boris", peer: "phone" },
    }), configuration);
    expect(names(result)).toEqual(["dev_anna", "dev_boris", "server"]);
  });

  it("puts an interface group missing from interfaces[] after the declared ones", () => {
    const configuration = cfg([iface("vlan1")]);
    const result = insertRoutingRule(
      [rule("one", "vlan1")], rule("ghost", "ghost0"), configuration,
    );
    expect(names(result)).toEqual(["one", "ghost"]);
  });

  it("checks every destination matcher before recognising a catch-all", () => {
    const configuration = cfg([iface("vlan3")]);
    const withDomain = catchAll("vlan3", { domain_suffix: ["example.org"] });
    const withGroup = catchAll("vlan3", { rule_groups: ["bundle"] });
    const ipv6Only = catchAll("vlan3", { ip_cidr: ["::/0"] });
    // A rule with no destination is inert ("disabled"), not a catch-all.
    const disabled = rule("empty", "vlan3", { ip_cidr: [] });
    expect(names(insertRoutingRule([withDomain], rule("exception", "vlan3"), configuration)))
      .toEqual(["vlan3_rest", "exception"]);
    expect(names(insertRoutingRule([withGroup], rule("exception", "vlan3"), configuration)))
      .toEqual(["vlan3_rest", "exception"]);
    expect(names(insertRoutingRule([ipv6Only], rule("exception", "vlan3"), configuration)))
      .toEqual(["vlan3_rest", "exception"]);
    expect(names(insertRoutingRule([disabled], rule("exception", "vlan3"), configuration)))
      .toEqual(["empty", "exception"]);
  });

  it("never mutates the configuration or the incoming rules", () => {
    const configuration = cfg([iface("vlan3")]);
    const existing = [catchAll("vlan3")];
    const before = { config: JSON.stringify(configuration), rules: JSON.stringify(existing) };
    insertRoutingRule(existing, rule("exception", "vlan3"), configuration);
    expect(JSON.stringify(configuration)).toBe(before.config);
    expect(JSON.stringify(existing)).toBe(before.rules);
  });
});

describe("canMoveRoutingRule", () => {
  it("allows a swap between adjacent rules of the same group", () => {
    const rules = [rule("first", "vlan3"), rule("second", "vlan3")];
    expect(canMoveRoutingRule(rules, 0, 1)).toBe(true);
    expect(canMoveRoutingRule(rules, 1, -1)).toBe(true);
  });

  it("rejects boundary and out-of-range positions", () => {
    const rules = [rule("first", "vlan3"), rule("second", "vlan3")];
    expect(canMoveRoutingRule(rules, 0, -1)).toBe(false);
    expect(canMoveRoutingRule(rules, 1, 1)).toBe(false);
    expect(canMoveRoutingRule(rules, -1, 1)).toBe(false);
    expect(canMoveRoutingRule(rules, 2, -1)).toBe(false);
  });

  it("blocks moves across subject groups", () => {
    const rules = [rule("one", "vlan3"), rule("two", "vlan4")];
    expect(canMoveRoutingRule(rules, 0, 1)).toBe(false);
    expect(canMoveRoutingRule(rules, 1, -1)).toBe(false);
    const mixed = [
      rule("device", "vlan3", { subject: { kind: "device", subscriber: "anna", peer: "laptop" } }),
      rule("server", "server", { subject: { kind: "server" } }),
    ];
    expect(canMoveRoutingRule(mixed, 0, 1)).toBe(false);
  });

  it("blocks moving a catch-all rule in either direction", () => {
    const rules = [rule("first", "vlan3"), catchAll("vlan3")];
    expect(canMoveRoutingRule(rules, 1, -1)).toBe(false);
    expect(canMoveRoutingRule([catchAll("vlan3"), rule("last", "vlan3")], 0, 1))
      .toBe(false);
  });

  it("blocks moving an exception past a catch-all", () => {
    const rules = [rule("first", "vlan3"), rule("exception", "vlan3"), catchAll("vlan3")];
    expect(canMoveRoutingRule(rules, 1, 1)).toBe(false);
  });

  it("does not treat a catch-all that is narrowed by another matcher as final", () => {
    const rules = [
      rule("narrowed", "vlan3", { ip_cidr: ["0.0.0.0/0"], domain_suffix: ["example.org"] }),
      rule("exception", "vlan3"),
    ];
    expect(canMoveRoutingRule(rules, 1, -1)).toBe(true);
  });

  it("treats a rule without a destination as movable rather than final", () => {
    const rules = [rule("empty", "vlan3", { ip_cidr: [] }), rule("exception", "vlan3")];
    expect(canMoveRoutingRule(rules, 1, -1)).toBe(true);
  });
});
