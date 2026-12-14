/** Ordering helpers for the unified routing rules screen.
 *
 * This is the browser-side mirror of `ordered_routing_rules` /
 * `routing_group_key` in backend/src/vs_router/validators.py. Groups stay
 * contiguous and follow the same rank (interfaces in `interfaces[]` order,
 * then devices, then inbounds, then the source-less server group); inside a
 * group the operator's first-match-wins order is untouched. The only deliberate
 * insertion is an explicit exception ahead of the group's "everything else"
 * rule — the IPv4 default with no narrowing matcher — because a later rule can
 * never be reached once the catch-all matches.
 */
import type { Configuration, RoutingRule } from "./types";

export const hasDestination = (rule: RoutingRule) =>
  rule.ip_cidr.length + rule.domain_suffix.length +
  rule.domain_exact.length + rule.rule_sets.length + (rule.rule_groups?.length ?? 0) > 0;

type GroupKind = "interface" | "device" | "inbound" | "server";

interface Group {
  /** Stable identity of a subject; NUL cannot occur in a declared name. */
  key: string;
  kind: GroupKind;
  /** Interface name for interface groups, empty for the other kinds. */
  name: string;
  rules: RoutingRule[];
}

type Rank = readonly [number, number, string];

/** Subject descriptor, mirroring `routing_group_key` on the backend. */
function describeGroup(rule: RoutingRule): Omit<Group, "rules"> {
  // The frontend union lags the backend by the `inbound` kind; read it
  // defensively so an inbound rule still lands in its own group.
  const subject = rule.subject as unknown as {
    kind: string;
    interface?: string | null;
    subscriber?: string | null;
    peer?: string | null;
    inbound?: string | null;
  };
  if (subject.kind === "interface") {
    const name = subject.interface ?? "";
    return { key: `interface:${name}`, kind: "interface", name };
  }
  if (subject.kind === "device") {
    const subscriber = subject.subscriber ?? "";
    const peer = subject.peer ?? "";
    return { key: `device:${subscriber}\u0000${peer}`, kind: "device", name: "" };
  }
  if (subject.kind === "inbound") {
    return { key: `inbound:${subject.inbound ?? ""}`, kind: "inbound", name: "" };
  }
  return { key: "server:", kind: "server", name: "" };
}

/** A rule is the final "everything else" only when its destination is exactly
 * the IPv4 default and no other destination family narrows it. A rule with no
 * destination at all is inert (the editor rejects it as disabled/invalid), not
 * a catch-all — treating it as final would hide the real catch-all behind it.
 */
export function isCatchAll(rule: RoutingRule): boolean {
  return rule.ip_cidr.length === 1
    && rule.ip_cidr[0] === "0.0.0.0/0"
    && rule.domain_suffix.length === 0
    && rule.domain_exact.length === 0
    && rule.rule_sets.length === 0
    && (rule.rule_groups ?? []).length === 0;
}

function rank(group: Group, interfaces: readonly string[]): Rank {
  if (group.kind === "interface") {
    const position = interfaces.indexOf(group.name);
    return [0, position < 0 ? interfaces.length : position, group.name];
  }
  if (group.kind === "device") return [1, 0, ""];
  if (group.kind === "inbound") return [2, 0, ""];
  return [3, 0, ""];
}

function compareRank(left: Rank, right: Rank): number {
  for (let i = 0; i < left.length; i += 1) {
    if (left[i] !== right[i]) return left[i] < right[i] ? -1 : 1;
  }
  return 0;
}

/** Return a new rules list with `rule` inserted into its subject group.
 *
 * An explicit exception goes immediately before the group's catch-all, or at
 * the end of the group when it has none. A subject not yet present starts a new
 * group after the existing groups of the same rank (first appearance), so the
 * result is deterministic. Neither input array nor the configuration is
 * mutated.
 */
export function insertRoutingRule(
  rules: RoutingRule[],
  rule: RoutingRule,
  configuration: Configuration,
): RoutingRule[] {
  const interfaces = (configuration.interfaces ?? []).map((item) => item.name);
  const groups: Group[] = [];
  const byKey = new Map<string, Group>();
  const ensure = (item: RoutingRule): Group => {
    const descriptor = describeGroup(item);
    let group = byKey.get(descriptor.key);
    if (!group) {
      group = { ...descriptor, rules: [] };
      byKey.set(descriptor.key, group);
      groups.push(group);
    }
    return group;
  };

  rules.forEach((item) => ensure(item).rules.push(item));
  const target = ensure(rule);
  const catchAll = target.rules.findIndex(isCatchAll);
  target.rules.splice(catchAll < 0 ? target.rules.length : catchAll, 0, rule);

  return [...groups]
    .sort((left, right) => compareRank(rank(left, interfaces), rank(right, interfaces)))
    .flatMap((group) => group.rules);
}

/** Whether the rule at `index` may swap one place in `direction`.
 *
 * Reordering is confined to a single subject group, and a catch-all is never
 * moved: it must stay last in its group, and no exception may be pushed behind
 * it where first-match evaluation would make it dead.
 */
export function canMoveRoutingRule(
  rules: RoutingRule[],
  index: number,
  direction: -1 | 1,
): boolean {
  if (direction !== -1 && direction !== 1) return false;
  if (!Number.isInteger(index) || index < 0 || index >= rules.length) return false;
  const target = index + direction;
  if (target < 0 || target >= rules.length) return false;
  const moving = rules[index];
  const neighbour = rules[target];
  if (!moving || !neighbour) return false;
  if (isCatchAll(moving) || isCatchAll(neighbour)) return false;
  return describeGroup(moving).key === describeGroup(neighbour).key;
}
