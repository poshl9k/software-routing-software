"""Validation and rendering of ``local`` rule-set entries (no I/O, no network).

A ``local`` source carries its rows in the configuration snapshot. The sing-box
generator renders them as an **inline** rule-set, so a version switch — including
rollback — regenerates exactly the entries stored in that version. There is no
downloaded file, no cache identity and no schedule to get out of step with the
active policy.

Invariants enforced here, once, for every consumer:

* **RE2 gate.** sing-box matches with Go's RE2, not Python :mod:`re`. Lookaround,
  back-references, conditionals, atomic groups and pathological nested
  quantifiers are rejected before a pattern reaches the pinned engine.
* **Separate alternatives.** Each entry type is rendered as its own headless
  rule. sing-box ORs separate rules (and ORs the values inside one rule), so a
  mixed list can never silently degrade into an AND of a domain and an IP.
* **Deterministic normalization.** Domains are canonical, IPv6 and CIDRs are
  accepted, overlapping CIDRs collapse, and row order never changes the output.
"""
from __future__ import annotations

import re
from ipaddress import collapse_addresses, ip_address, ip_network
from typing import Iterable

#: Bounded so one declaration cannot blow up an applied config or the API.
MAX_LOCAL_ENTRIES = 10_000
MAX_VALUE_LENGTH = 1024
MAX_PATTERN_LENGTH = 256

LOCAL_RULE_TYPES = ("domain", "domain_suffix", "ip", "cidr", "regex")


class LocalRuleError(ValueError):
    """Typed, operator-facing validation error for one local-list row."""

    def __init__(self, code: str, detail: str = "") -> None:
        self.code = code
        self.detail = detail
        super().__init__(f"{code}: {detail}" if detail else code)


# Constructs Python `re` accepts but Go RE2 does not, plus a nested-quantifier
# shape that is a ReDoS risk anywhere the pattern is evaluated by Python.
_RE2_UNSAFE = re.compile(
    r"\(\?(?:[=!<>@P]|\()|"      # lookaround, conditionals, named groups
    r"\\[1-9]|"                   # numeric backreferences
    r"\\[gk]|"                    # named backreferences
    r"\(\?>|"                     # atomic groups
    r"\(\?#[^)]*\)"               # comments (RE2 syntax differs)
)
_NESTED_QUANTIFIER = re.compile(r"\([^)]*[+*][^)]*\)[+*{]")

_LABEL = r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?"
_DOMAIN = re.compile(rf"(?:{_LABEL}\.)+{_LABEL}")

# Deterministic order, independent of the order rows were typed in. Each kind
# is its own headless rule so unlike matchers can never combine into an AND.
_RENDER_ORDER = ("domain", "domain_suffix", "regex", "cidr", "ip")
_RENDER_KEY = {"domain": "domain", "domain_suffix": "domain_suffix",
               "regex": "domain_regex", "cidr": "ip_cidr", "ip": "ip_cidr"}


def validate_re2(pattern: str) -> str:
    """Return a pattern only if the pinned RE2 engine can compile it."""
    if not isinstance(pattern, str) or not pattern.strip():
        raise LocalRuleError("ruleset.local_regex_invalid", "empty pattern")
    if len(pattern) > MAX_PATTERN_LENGTH:
        raise LocalRuleError("ruleset.local_regex_too_long",
                             f"{len(pattern)} > {MAX_PATTERN_LENGTH}")
    if _RE2_UNSAFE.search(pattern) or _NESTED_QUANTIFIER.search(pattern):
        raise LocalRuleError("ruleset.local_regex_not_re2", pattern)
    try:
        re.compile(pattern)
    except re.error as exc:
        raise LocalRuleError("ruleset.local_regex_invalid", str(exc)) from None
    return pattern


def _domain(value: str) -> str:
    text = value.strip().lower().rstrip(".")
    if not text or len(text) > 253 or not _DOMAIN.fullmatch(text):
        raise LocalRuleError("ruleset.local_domain_invalid", value)
    try:
        ip_address(text)  # 1.2.3.4 is an IP row, not an FQDN.
    except ValueError:
        return text
    raise LocalRuleError("ruleset.local_domain_invalid", value)


def validate_local_entry(kind: str, value: str) -> str:
    """Validate one ``{type, value}`` row and return its normalized value.

    The returned string is what the generator renders, so validation and
    generation can never disagree about an entry.
    """
    if kind not in LOCAL_RULE_TYPES:
        raise LocalRuleError("ruleset.local_entry_type", str(kind))
    if not isinstance(value, str) or not value.strip():
        raise LocalRuleError("ruleset.local_entry_empty", str(value))
    if len(value) > MAX_VALUE_LENGTH:
        raise LocalRuleError("ruleset.local_entry_too_long", f"{len(value)}")
    raw = value.strip()
    if kind == "domain":
        return _domain(raw)
    if kind == "domain_suffix":
        # Both `example.org` and `*.example.org` are stored bare.
        return _domain(raw[2:] if raw.startswith("*.") else raw)
    if kind == "ip":
        try:
            # Stored bare (`203.0.113.7`, not `203.0.113.7/32`): the editor shows
            # exactly what the operator typed, and the /32 mask is applied when
            # the rule-set is rendered. A pasted `addr/32` is accepted too.
            address = ip_address(raw.split("/", 1)[0] if "/" in raw else raw)
        except ValueError:
            raise LocalRuleError("ruleset.local_ip_invalid", value) from None
        return str(address)
    if kind == "cidr":
        try:
            return str(ip_network(raw, strict=False))
        except ValueError:
            raise LocalRuleError("ruleset.local_cidr_invalid", value) from None
    return validate_re2(raw)


def render_local_rules(entries: Iterable) -> list[dict]:
    """Render entries as sing-box headless rules, one alternative group each.

    Values sharing a matcher key are deduplicated; row order never changes the
    output, so two versions with the same set of rows generate identical JSON.
    """
    groups: dict[str, tuple[str, list[str]]] = {}
    for entry in entries:
        kind = getattr(entry, "type", None)
        value = getattr(entry, "value", None)
        if not isinstance(kind, str) or not isinstance(value, str):
            raise LocalRuleError("ruleset.local_entry_invalid")
        rendered = validate_local_entry(kind, value)
        if kind == "ip":
            # A single host is a /32 (IPv4) or /128 (IPv6) address network.
            address = ip_address(rendered)
            rendered = f"{address}/{address.max_prefixlen}"
        bucket = groups.setdefault(kind, (_RENDER_KEY[kind], []))[1]
        if rendered not in bucket:
            bucket.append(rendered)
    if "cidr" in groups:
        # Equivalent IP set, smaller rule-set: merge contained/adjacent
        # networks per IP version, in stable order.
        networks = [ip_network(value) for value in groups["cidr"][1]]
        collapsed: list[str] = []
        for version in (4, 6):
            same = [net for net in networks if net.version == version]
            collapsed.extend(str(net) for net in
                             collapse_addresses(sorted(set(same))))
        groups["cidr"] = ("ip_cidr", collapsed)
    return [{groups[kind][0]: groups[kind][1]}
            for kind in _RENDER_ORDER if kind in groups]
