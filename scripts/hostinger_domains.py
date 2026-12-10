#!/usr/bin/env python3
"""Manage Hostinger domains and DNS from the command line.

The API token is read from HOSTINGER_API_TOKEN or HOSTINGER_API_TOKEN_FILE.
It is never printed, logged, embedded in this file, or sent anywhere except
the Hostinger API base URL.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import stat
import subprocess
import sys
import tempfile
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

DEFAULT_BASE = "https://developers.hostinger.com"
DEFAULT_DOMAIN = "vell-serv.xyz"
MASTER_IP = "48.103.254.105"
ENTRY_IP = "153.52.77.182"
EXIT_IP = "212.193.0.141"
PLAN_TTL = 300
RECORD_TYPES = {"A", "AAAA", "CNAME", "ALIAS", "MX", "TXT", "NS", "SOA", "SRV", "CAA"}
NAME_RE = re.compile(r"^(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?|[*])(?:\.[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?)*$")
DOMAIN_RE = re.compile(r"^(?=.{1,253}$)(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,63}$")
# Каскад: `my`/`admin` — мастер (единственная БД), `entry` — московский вход
# (публичный адрес абонентов, не интернет-выход), `exit` — зарубежная выходная
# нода. Существующие имена хостов (rg2/rg3) остаются на своих провайдерских зонах.
PLAN_RECORDS = (
    ("@", "A", MASTER_IP),
    ("my", "A", MASTER_IP),
    ("admin", "A", MASTER_IP),
    ("entry", "A", ENTRY_IP),
    ("exit", "A", EXIT_IP),
)


class HostingerError(RuntimeError):
    def __init__(self, status: int, code: str, message: str, request_id: str | None = None):
        super().__init__(f"Hostinger API {status} {code}: {message}")
        self.status = status
        self.code = code
        self.message = message
        self.request_id = request_id


def _token_from_file(path_text: str) -> str:
    path = Path(path_text).expanduser()
    if not path.is_file():
        raise RuntimeError(f"token file missing: {path}")
    if os.name == "nt":
        _check_windows_acl(path)
    else:
        mode = stat.S_IMODE(path.stat().st_mode)
        if mode & 0o077:
            raise RuntimeError(f"token file must be owner-only (got {mode:04o}): {path}")
    token = path.read_text(encoding="utf-8").strip()
    if not token:
        raise RuntimeError(f"token file is empty: {path}")
    return token


def _check_windows_acl(path: Path) -> None:
    """Refuse a token file readable by broad groups on Windows."""
    try:
        result = subprocess.run(
            ["icacls", str(path)], capture_output=True, check=True
        )
    except (OSError, subprocess.CalledProcessError) as exc:
        raise RuntimeError(f"cannot verify token file ACL: {exc}") from exc
    output = result.stdout.decode("utf-8", errors="replace")
    denied = (
        "Everyone", "BUILTIN\\Users", "Authenticated Users",
        "*S-1-1-0", "*S-1-5-11", "CodexSandboxUsers", "SandboxUsers",
    )
    for line in output.splitlines():
        if any(name.lower() in line.lower() for name in denied):
            if "(F)" in line or "(M)" in line or "(RX)" in line or "(R)" in line:
                raise RuntimeError("token file grants access to a broad Windows group")


def _load_token() -> str:
    env_token = os.environ.get("HOSTINGER_API_TOKEN")
    if env_token:
        return env_token.strip()
    token_file = os.environ.get("HOSTINGER_API_TOKEN_FILE")
    if token_file:
        return _token_from_file(token_file)
    raise RuntimeError(
        "set HOSTINGER_API_TOKEN or HOSTINGER_API_TOKEN_FILE "
        "(file must be owner-only); never put the token on a command line"
    )


def _api(method: str, path: str, body: dict[str, Any] | None = None) -> Any:
    base = os.environ.get("HOSTINGER_API_BASE", DEFAULT_BASE).rstrip("/")
    url = base + path
    data = json.dumps(body).encode("utf-8") if body is not None else None
    headers = {
        "Authorization": "Bearer " + _load_token(),
        "Accept": "application/json",
        # Cloudflare on developers.hostinger.com rejects urllib's default UA
        # with 1010 browser_signature_banned before the API sees the request.
        "User-Agent": os.environ.get(
            "HOSTINGER_USER_AGENT",
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
            "(KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
        ),
    }
    if data is not None:
        headers["Content-Type"] = "application/json"
    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=30) as response:
            raw = response.read().decode("utf-8")
    except urllib.error.HTTPError as exc:
        raw = exc.read().decode("utf-8", errors="replace")
        try:
            payload = json.loads(raw)
        except json.JSONDecodeError:
            payload = {}
        if not isinstance(payload, dict):
            payload = {}
        code = str(payload.get("code") or payload.get("error") or "http_error")
        message = str(payload.get("message") or payload.get("error_message") or raw[:200])
        raise HostingerError(exc.code, code, message, payload.get("request_id")) from exc
    except urllib.error.URLError as exc:
        raise HostingerError(0, "network_error", str(exc.reason)) from exc
    if not raw:
        return {}
    return json.loads(raw)


def _validate_domain(domain: str) -> str:
    domain = domain.strip().lower().rstrip(".")
    if not DOMAIN_RE.match(domain):
        raise RuntimeError(f"invalid domain: {domain}")
    return domain


def _validate_name(name: str) -> str:
    name = name.strip().lower().rstrip(".")
    if name == "@":
        return name
    if not NAME_RE.match(name):
        raise RuntimeError(f"invalid record name: {name}")
    return name


def _validate_type(record_type: str) -> str:
    record_type = record_type.strip().upper()
    if record_type not in RECORD_TYPES:
        raise RuntimeError(f"unsupported record type: {record_type}")
    return record_type


def _validate_content(record_type: str, content: str) -> str:
    content = content.strip()
    if not content:
        raise RuntimeError("record content is empty")
    if record_type in {"A", "AAAA"}:
        import ipaddress

        ipaddress.ip_address(content)
    return content


def _save_backup(domain: str, records: Any) -> Path:
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S.%fZ")
    directory = Path(tempfile.gettempdir()) / "hostinger-dns-backups"
    directory.mkdir(parents=True, exist_ok=True)
    path = directory / f"{domain}-{stamp}.json"
    payload = json.dumps({"domain": domain, "records": records}, indent=2, sort_keys=True)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as stream:
        stream.write(payload + "\n")
    return path


def _read_zone(domain: str) -> list[dict[str, Any]]:
    result = _api("GET", f"/api/dns/v1/zones/{urllib.parse.quote(domain)}")
    if not isinstance(result, list):
        raise RuntimeError("unexpected DNS zone response shape")
    return result


def _desired_zone(ttl: int) -> dict[str, Any]:
    return {
        "overwrite": True,
        "zone": [
            {"name": name, "type": kind, "ttl": ttl, "records": [{"content": content}]}
            for name, kind, content in PLAN_RECORDS
        ],
    }


def _print_zone(records: list[dict[str, Any]]) -> None:
    for item in records:
        name = item.get("name", "?")
        kind = item.get("type", "?")
        ttl = item.get("ttl", "?")
        contents = item.get("records", [])
        values = ", ".join(
            str(v.get("content", "?")) if isinstance(v, dict) else str(v) for v in contents
        )
        print(f"{name}\t{kind}\t{ttl}\t{values}")


def _cmd_domains(_args: argparse.Namespace) -> None:
    result = _api("GET", "/api/domains/v1/portfolio")
    if isinstance(result, dict):
        result = result.get("data", result.get("domains", []))
    if not isinstance(result, list):
        raise RuntimeError("unexpected domain portfolio response shape")
    for item in result:
        if isinstance(item, dict):
            domain = item.get("domain_name") or item.get("domain") or item.get("name")
            if domain:
                print(f"{domain}\t{item.get('status', '')}\t{item.get('expires_at', '')}")
        else:
            print(item)


def _cmd_domain(args: argparse.Namespace) -> None:
    domain = _validate_domain(args.domain)
    result = _api("GET", f"/api/domains/v1/portfolio/{urllib.parse.quote(domain)}")
    print(json.dumps(result, indent=2, sort_keys=True))


def _cmd_records(args: argparse.Namespace) -> None:
    domain = _validate_domain(args.domain)
    _print_zone(_read_zone(domain))


def _cmd_snapshots(args: argparse.Namespace) -> None:
    domain = _validate_domain(args.domain)
    result = _api("GET", f"/api/dns/v1/snapshots/{urllib.parse.quote(domain)}")
    print(json.dumps(result, indent=2, sort_keys=True))


def _cmd_snapshot(args: argparse.Namespace) -> None:
    domain = _validate_domain(args.domain)
    result = _api(
        "GET",
        f"/api/dns/v1/snapshots/{urllib.parse.quote(domain)}/{urllib.parse.quote(args.snapshot_id)}",
    )
    if isinstance(result, dict) and "records" in result:
        _print_zone(result["records"])
    else:
        print(json.dumps(result, indent=2, sort_keys=True))


def _cmd_plan(args: argparse.Namespace) -> None:
    domain = _validate_domain(args.domain)
    print(f"Domain: {domain}")
    print("Targets: master/entry/exit are fixed by PLAN_RECORDS.")
    print("Records (only these names/types are touched):")
    for name, kind, content in PLAN_RECORDS:
        print(f"  {name}\t{kind}\t{content}\tTTL={args.ttl}")
    print("MX/TXT/NS/SOA and all other records are preserved.")


def _cmd_diff(args: argparse.Namespace) -> None:
    domain = _validate_domain(args.domain)
    current = _read_zone(domain)
    desired = {(name, kind): content for name, kind, content in PLAN_RECORDS}
    existing: dict[tuple[str, str], list[str]] = {}
    for item in current:
        name = str(item.get("name", "")).lower().rstrip(".")
        kind = str(item.get("type", "")).upper()
        values = [
            str(v.get("content", "")) if isinstance(v, dict) else str(v)
            for v in item.get("records", [])
        ]
        existing.setdefault((name, kind), []).extend(values)
    for (name, kind), content in desired.items():
        actual = existing.get((name, kind), [])
        status = "OK" if actual == [content] else "CHANGE"
        print(f"{status}\t{name}\t{kind}\twant={content}\thave={','.join(actual) or '-'}")


def _cmd_apply_plan(args: argparse.Namespace) -> None:
    domain = _validate_domain(args.domain)
    if domain != DEFAULT_DOMAIN and not args.allow_other_domain:
        raise RuntimeError(
            f"this plan is defined for {DEFAULT_DOMAIN}; pass --allow-other-domain to override"
        )
    if not args.confirm:
        raise RuntimeError("refusing to write without --confirm")
    current = _read_zone(domain)
    backup = _save_backup(domain, current)
    payload = _desired_zone(args.ttl)
    path = urllib.parse.quote(domain)
    _api("POST", f"/api/dns/v1/zones/{path}/validate", payload)
    _api("PUT", f"/api/dns/v1/zones/{path}", payload)
    print(f"Applied {len(payload['zone'])} records on {domain}.")
    print(f"Zone backup: {backup}")


def _cmd_set_record(args: argparse.Namespace) -> None:
    domain = _validate_domain(args.domain)
    name = _validate_name(args.name)
    kind = _validate_type(args.type)
    content = _validate_content(kind, args.content)
    if not args.confirm:
        raise RuntimeError("refusing to write without --confirm")
    payload = {
        "overwrite": args.overwrite,
        "zone": [
            {
                "name": name,
                "type": kind,
                "ttl": args.ttl,
                "records": [{"content": content}],
            }
        ],
    }
    path = urllib.parse.quote(domain)
    _api("POST", f"/api/dns/v1/zones/{path}/validate", payload)
    _api("PUT", f"/api/dns/v1/zones/{path}", payload)
    print(f"Set {name}.{domain} {kind} = {content} (ttl={args.ttl}).")


def _cmd_delete_record(args: argparse.Namespace) -> None:
    domain = _validate_domain(args.domain)
    name = _validate_name(args.name)
    kind = _validate_type(args.type)
    if not args.confirm or not args.i_understand:
        raise RuntimeError("destructive delete requires both --confirm and --i-understand")
    current = _read_zone(domain)
    backup = _save_backup(domain, current)
    payload = {"filters": [{"name": name, "type": kind}]}
    _api("DELETE", f"/api/dns/v1/zones/{urllib.parse.quote(domain)}", payload)
    print(f"Deleted {name}.{domain} {kind}.")
    print(f"Zone backup: {backup}")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)

    sub.add_parser("domains", help="list domains on the account").set_defaults(func=_cmd_domains)

    p = sub.add_parser("domain-info", help="show domain details")
    p.add_argument("domain", nargs="?", default=DEFAULT_DOMAIN)
    p.set_defaults(func=_cmd_domain)

    p = sub.add_parser("records", help="show DNS records")
    p.add_argument("domain", nargs="?", default=DEFAULT_DOMAIN)
    p.set_defaults(func=_cmd_records)

    p = sub.add_parser("snapshots", help="list DNS snapshots")
    p.add_argument("domain", nargs="?", default=DEFAULT_DOMAIN)
    p.set_defaults(func=_cmd_snapshots)

    p = sub.add_parser("snapshot", help="show one DNS snapshot")
    p.add_argument("domain", nargs="?", default=DEFAULT_DOMAIN)
    p.add_argument("snapshot_id")
    p.set_defaults(func=_cmd_snapshot)

    p = sub.add_parser("plan", help="show the agreed vell-serv DNS plan (no API call)")
    p.add_argument("domain", nargs="?", default=DEFAULT_DOMAIN)
    p.add_argument("--ttl", type=int, default=PLAN_TTL)
    p.set_defaults(func=_cmd_plan)

    p = sub.add_parser("diff", help="compare live records with the plan (read-only)")
    p.add_argument("domain", nargs="?", default=DEFAULT_DOMAIN)
    p.set_defaults(func=_cmd_diff)

    p = sub.add_parser("apply-plan", help="validate and apply the agreed DNS plan")
    p.add_argument("domain", nargs="?", default=DEFAULT_DOMAIN)
    p.add_argument("--ttl", type=int, default=PLAN_TTL)
    p.add_argument("--confirm", action="store_true")
    p.add_argument("--allow-other-domain", action="store_true")
    p.set_defaults(func=_cmd_apply_plan)

    p = sub.add_parser("set-record", help="validate and set one DNS record")
    p.add_argument("domain")
    p.add_argument("name")
    p.add_argument("type")
    p.add_argument("content")
    p.add_argument("--ttl", type=int, default=PLAN_TTL)
    p.add_argument("--overwrite", action="store_true", default=True)
    p.add_argument("--confirm", action="store_true")
    p.set_defaults(func=_cmd_set_record)

    p = sub.add_parser("delete-record", help="delete DNS records by name and type")
    p.add_argument("domain")
    p.add_argument("name")
    p.add_argument("type")
    p.add_argument("--confirm", action="store_true")
    p.add_argument("--i-understand", action="store_true")
    p.set_defaults(func=_cmd_delete_record)
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    if getattr(args, "ttl", PLAN_TTL) < 60:
        print("TTL must be at least 60 seconds", file=sys.stderr)
        return 2
    try:
        args.func(args)
    except (HostingerError, RuntimeError, ValueError) as exc:
        print(str(exc), file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
