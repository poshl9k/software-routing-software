"""Stable on-disk locations for rule-set sources owned by the agent."""
from pathlib import Path

SOURCES_DIR = Path("/var/lib/vs-router/sources")


def active_rule_set_path(name: str, kind: str = "rule_set") -> Path:
    """Path of the atomically activated rule-set file used by sing-box."""
    return SOURCES_DIR / "active" / f"{name}.{kind}"


#: Binary sing-box rule-sets are stored byte-exact under a distinct kind.
BINARY_RULE_SET_KIND = "srs"


def rule_set_kind(format: str) -> str:
    """Store/active-file kind for a declared source format.

    Binary ``.srs`` payloads are kept byte-exact under ``srs`` so the engine can
    load them as a local ``binary`` rule-set. Every textual format (including a
    JSON rule-set document) is validated into a sing-box ``source`` document
    under ``rule_set``. A ``local`` declaration is inline in the generated
    config and never reaches this path.
    """
    return BINARY_RULE_SET_KIND if format == "srs" else "rule_set"
