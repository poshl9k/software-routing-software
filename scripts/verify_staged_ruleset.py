"""Read-only verification of a staged vs_router overlay. Prints no secrets.

Run on the host with PYTHONPATH pointing at the private /var/tmp stage. It
loads the applied snapshot, regenerates the sing-box document in memory and
reports structural counts only -- never the document, the configuration or any
exception text that could carry a credential.
"""
from __future__ import annotations

import json
import sys
from pathlib import Path


def main() -> int:
    if len(sys.argv) < 2:
        print("VERIFY_FAILED missing_stage_argument")
        return 1
    stage = Path(sys.argv[1]).resolve()
    try:
        import vs_router

        loaded = Path(vs_router.__file__).resolve()
        if not str(loaded).startswith(str(stage)):
            print("VERIFY_FAILED imported_installed_package_instead_of_stage")
            return 1

        from vs_router.schema import ConfigurationVersion
        from vs_router.generators.singbox import generate_singbox
        from vs_router.agent import tunnel_policy

        snapshot = json.loads(Path("/etc/vs-router/applied/snapshot.json").read_text())
        version = ConfigurationVersion.model_validate(snapshot)
        generated = generate_singbox(version)

        rule_sets = generated.get("route", {}).get("rule_set", [])
        print("rule_set_entries", len(rule_sets))
        print("remote_rule_set_entries", sum(1 for entry in rule_sets if "url" in entry))
        print("detoured_rule_set_entries",
              sum(1 for entry in rule_sets if "download_detour" in entry))

        entries = tunnel_policy.plan(version.configuration)
        print("tunnel_policy_entries", len(entries))
        print("selectors_before_main_default",
              all(entry["priority"] < tunnel_policy.MAIN_TABLE_RULE_PRIORITY
                  for entry in entries))
        print("tables_in_tunnel_range",
              all(1100 <= entry["table"] < 1200 for entry in entries))

        source = (stage / "vs_router" / "agent" / "daemon.py").read_text(encoding="utf-8")
        body = source.split("def source_bind_address():", 1)[1].split("\n    def ", 1)[0]
        print("direct_fetch_by_default",
              "os.environ" in body and "Session(" not in body
              and "ConfigurationRow" not in body)
    except Exception as exc:
        # Type only: the message could contain a secret-bearing document.
        print("VERIFY_FAILED", type(exc).__name__)
        return 1

    print("VERIFY_OK")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
