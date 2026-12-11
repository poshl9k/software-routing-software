"""Pure, shared reconstruction of one bounded object edit.

Both the web process (early, typed refusal) and the privileged agent (the
authority) call :func:`build_bounded_edit`. This module does no I/O: callers
pass the Configuration they loaded and an *object-level* request. The agent
never accepts a whole after-document, a status or a target from the web — it
loads its own confirmed DB row and derives all three here.

Scope proof: after reconstruction the resulting document is compared to the
base with deterministic JSON-pointer paths, and every changed path must live
inside the single allowed object. That is what proves no listener, management
policy or cross-service artifact was touched, not an incidental field match.
"""
from dataclasses import dataclass
from typing import Any, Literal

from .schema import CaddySite, Configuration, Reservation

#: The web sees secrets as this marker (api/configuration.redact), never as a
#: decrypted value. A hot edit must not invent or decode secrets: it either
#: echoes the stored ciphertext exactly or sends the redacted marker.
REDACTED = {"redacted": True}
SECRET_FIELDS = ("certificate", "private_key", "dns_api_token")
SITE_EDITABLE = ("upstream",)  # Publication, listeners and TLS require review.


class HotEditRefused(Exception):
    """A typed refusal carrying the HTTP status and stable error code."""

    def __init__(self, status: int, code: str):
        super().__init__(code)
        self.status = status
        self.code = code


@dataclass(frozen=True)
class ObjectEdit:
    """An object-level hot-edit request: never a whole document or a target."""

    kind: Literal["dhcp_reservation", "site"]
    before: dict[str, Any]
    after: dict[str, Any]
    subnet_id: int | None = None


@dataclass(frozen=True)
class BoundedEdit:
    target: Literal["kea", "caddy"]
    configuration: Configuration
    changed_paths: tuple[str, ...]


def diff_paths(before: Any, after: Any, prefix: str = "") -> tuple[str, ...]:
    """Deterministic JSON-pointer-ish paths for every difference."""
    out: list[str] = []
    if isinstance(before, dict) and isinstance(after, dict):
        for key in sorted(set(before) | set(after)):
            path = f"{prefix}.{key}" if prefix else key
            if key not in before or key not in after:
                out.append(path)
            else:
                out.extend(diff_paths(before[key], after[key], path))
    elif isinstance(before, list) and isinstance(after, list):
        if len(before) != len(after):
            out.append(prefix)
        else:
            for index, (old, new) in enumerate(zip(before, after)):
                out.extend(diff_paths(old, new, f"{prefix}[{index}]"))
    elif before != after:
        out.append(prefix)
    return tuple(out)


def _check_secret(sent: Any, stored: Any, code: str) -> None:
    """Accept only the stored ciphertext or the redacted marker.

    A plaintext/partially resolved value must never be persisted, and a
    changed ciphertext is not a narrow edit: both are refused. An absent
    secret is only acceptable when nothing is stored at that identity.
    """
    if stored is None:
        if sent is None or sent == REDACTED:
            return
        raise HotEditRefused(422, code)
    if sent == REDACTED:
        return
    if isinstance(sent, dict) and sent.get("encrypted") is True and sent == stored:
        return
    raise HotEditRefused(422, code)


def _validate_document(document: dict[str, Any]) -> Configuration:
    try:
        # No skip_domain_validation: the result must satisfy every domain rule
        # before it can become a confirmed version or reach a generator.
        return Configuration.model_validate(document)
    except Exception:
        raise HotEditRefused(422, "hot_edit.after_invalid") from None


def _reservation_key(item) -> tuple[str, str, str | None]:
    return (item.hw_address.lower(), item.ip_address, item.hostname)


def _build_reservation(configuration: Configuration, request: ObjectEdit) -> BoundedEdit:
    if request.subnet_id is None:
        raise HotEditRefused(422, "hot_edit.subnet_required")
    try:
        old = Reservation.model_validate(request.before)
        new = Reservation.model_validate(request.after)
    except Exception:
        raise HotEditRefused(422, "hot_edit.reservation_invalid") from None
    if old.hw_address.lower() != new.hw_address.lower():
        # Changing a MAC is add+remove, not a bound single-object edit.
        raise HotEditRefused(422, "hot_edit.identity_change")

    subnets = configuration.dhcp_subnets
    subnet_index = next((i for i, s in enumerate(subnets)
                         if s.id == request.subnet_id), None)
    if subnet_index is None:
        raise HotEditRefused(404, "hot_edit.subnet_not_found")
    current = [r for r in subnets[subnet_index].reservations
               if r.hw_address.lower() == old.hw_address.lower()]
    if len(current) != 1 or _reservation_key(current[0]) != _reservation_key(old):
        raise HotEditRefused(409, "hot_edit.before_mismatch")
    if old == new:
        raise HotEditRefused(422, "hot_edit.no_change")
    # Raw request fields may only be ip_address/hostname; a MAC change was
    # refused above and strict Reservation parsing forbids extra fields.
    if any(path not in ("ip_address", "hostname")
           for path in diff_paths(request.before, request.after)):
        raise HotEditRefused(422, "hot_edit.scope")

    base_document = configuration.model_dump(mode="json")
    document = configuration.model_copy(deep=True).model_dump(mode="json")
    reservations = document["dhcp_subnets"][subnet_index]["reservations"]
    reservation_index = next(i for i, r in enumerate(reservations)
                             if r["hw_address"].lower() == old.hw_address.lower())
    # Keep the stored MAC spelling; only address/name may be edited.
    reservations[reservation_index] = new.model_copy(
        update={"hw_address": current[0].hw_address}).model_dump(mode="json")
    after = _validate_document(document)

    prefix = f"dhcp_subnets[{subnet_index}].reservations[{reservation_index}]"
    changed = diff_paths(base_document, document)
    if any(not path.startswith(prefix + ".") for path in changed):
        # A listener, management or cross-service field moved with the object.
        raise HotEditRefused(422, "hot_edit.scope")
    return BoundedEdit("kea", after, changed)


def _build_site(configuration: Configuration, request: ObjectEdit) -> BoundedEdit:
    sent_before = request.before
    sent_after = request.after
    if not isinstance(sent_before, dict) or not isinstance(sent_after, dict):
        raise HotEditRefused(422, "hot_edit.site_invalid")
    name = sent_before.get("name")
    if not isinstance(name, str) or name != sent_after.get("name"):
        raise HotEditRefused(422, "hot_edit.identity_change")

    sites = configuration.sites
    index = next((i for i, s in enumerate(sites) if s.name == name), None)
    if index is None:
        raise HotEditRefused(404, "hot_edit.site_not_found")
    stored = sites[index].model_dump(mode="json")

    # `before` must be the exact base object once secrets are resolved from
    # storage. Anything else means the client read a different revision.
    for key in set(stored) | set(sent_before):
        if key in SECRET_FIELDS:
            _check_secret(sent_before.get(key), stored.get(key),
                          "hot_edit.secret_unsupported")
        elif sent_before.get(key) != stored.get(key):
            raise HotEditRefused(409, "hot_edit.before_mismatch")
    # Secrets are never taken from the request for `after`: no plaintext may
    # enter storage and a changed ciphertext is not a bounded edit.
    for key in SECRET_FIELDS:
        _check_secret(sent_after.get(key), stored.get(key),
                      "hot_edit.secret_unsupported")
    if any(path not in SITE_EDITABLE
           for path in diff_paths(sent_before, sent_after)):
        raise HotEditRefused(422, "hot_edit.scope")

    new_raw = dict(stored)
    for key in SITE_EDITABLE:
        if key in sent_after:
            new_raw[key] = sent_after[key]
        else:
            new_raw.pop(key, None)
    for key in SECRET_FIELDS:
        if stored.get(key) is not None:
            new_raw[key] = stored[key]
        else:
            new_raw.pop(key, None)
    try:
        new_site = CaddySite.model_validate(new_raw)
    except Exception:
        raise HotEditRefused(422, "hot_edit.site_invalid") from None
    if sites[index] == new_site:
        raise HotEditRefused(422, "hot_edit.no_change")

    base_document = configuration.model_dump(mode="json")
    document = configuration.model_copy(deep=True).model_dump(mode="json")
    document["sites"][index] = new_site.model_dump(mode="json")
    after = _validate_document(document)

    prefix = f"sites[{index}]"
    changed = diff_paths(base_document, document)
    if any(not path.startswith(prefix + ".") for path in changed):
        raise HotEditRefused(422, "hot_edit.scope")
    return BoundedEdit("caddy", after, changed)


def build_bounded_edit(configuration: Configuration, request: ObjectEdit) -> BoundedEdit:
    """Reconstruct one bounded edit or raise :class:`HotEditRefused`."""
    if request.kind == "dhcp_reservation":
        return _build_reservation(configuration, request)
    if request.kind == "site":
        return _build_site(configuration, request)
    raise HotEditRefused(422, "hot_edit.request.invalid")
