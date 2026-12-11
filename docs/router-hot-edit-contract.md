# Hot edit contract (backend → frontend)

Scope: one DHCP address reservation in an existing subnet, or one Caddy site.
Offline-only evidence: unit tests with spy adapters; **no host/VM proof of zero
downtime**. See `docs/router-hot-apply-audit.md` for the measured baseline.

## Two changes

1. **General apply keeps reconciling every phase.** The earlier broad skip of
   SSH/networkd/Unbound/Caddy/Kea/DDNS on byte-identical artifacts was reverted:
   byte equality cannot prove that an interface policy, a listener or a
   dependent service survived a reboot or rollback. Only the original,
   live-state-proven phases (nftables, WireGuard, TProxy, subscriber peers,
   sing-box) may be skipped; SSH is always closed/reopened. The narrow
   one-object path below is what avoids a full apply — it never runs one.
2. **Narrow persisted endpoint** below: an explicit action that stores a new
   confirmed version and reloads only the owning service. The web sends an
   *object request*; the privileged agent loads the confirmed version from its
   own DB, reconstructs the bounded edit with a shared pure helper and derives
   the new snapshot, its status, its id and the target engine. It never trusts
   a full after-document, a status or a target from the web.

## Endpoint

`POST /api/config/hot-edit` — authenticated **admin** session
(`Secure`/`HttpOnly`/`SameSite=Strict` cookie), same auth as the other config
routes. Body:

```jsonc
{
  "kind": "dhcp_reservation" | "site",
  "base_version_id": 17,        // id of the newest confirmed version
  "before": { ... },            // exact object as read from that version
  "after":  { ... },            // same object with the narrow change
  "subnet_id": 7                // required for dhcp_reservation: DHCPSubnet.id
                                // omit for site (identity is CaddySite.name)
}
```

Real schema IDs: `DHCPSubnet.id` (`int`, 1..4294967294) for `subnet_id`;
`CaddySite.name` is the site identity inside `before`/`after`.

`before` / `after` for a reservation are `Reservation` objects:
`{hw_address, ip_address, hostname}`. `hw_address` must be identical in both
(it is the object's identity — changing a MAC is add+remove, not a hot edit).
Only `ip_address` / `hostname` may change.

`before` / `after` for a site are `CaddySite` objects: `{name, hostname,
upstream, certificate_mode, wan_address?, certificate?, private_key?,
dns_api_token?}`. Only `upstream` may change. Changes to the public hostname,
TLS mode or listening address require full review. Encrypted secret fields
(`certificate`, `private_key`, `dns_api_token`) are **never taken from the
request**: send them exactly as read (`{"redacted": true}` in version views,
or the unchanged stored ciphertext). A plaintext/partially resolved secret or
a changed ciphertext is refused (`hot_edit.secret_unsupported`) — the agent
restores the stored value at the same site identity.

Successful response (HTTP 200):

```jsonc
{
  "kind": "dhcp_reservation",
  "version_id": 18,             // new confirmed version, persisted by the agent
  "status": "confirmed",
  "target": "kea",              // "kea" or "caddy"
  "phases": { "kea": "applied" }
}
```

The edit becomes a new **confirmed** version (so backup/restore and the next
general apply keep it). No draft is created, changed or applied.

## Errors (no submitted values or exception text are echoed)

| Status | Code | Meaning / UI action |
| --- | --- | --- |
| 401 | `auth.required` | session gone → login |
| 403 | `auth.forbidden` | not admin → hide the action |
| 404 | `hot_edit.subnet_not_found` / `hot_edit.site_not_found` | object gone → reload the base |
| 409 | `hot_edit.base_not_confirmed`, `hot_edit.drift` | the base is stale → refresh versions, re-open the editor |
| 409 | `hot_edit.draft_exists` | an unrelated draft is pending → don't hot-edit; finish or discard it first |
| 409 | `hot_edit.before_mismatch` | `before` no longer matches the base → refresh and retry |
| 409 | `kea.reload_unsupported` | Kea control channel unavailable; **no restart was attempted**, nothing was written → fall back to explicit full apply |
| 409 | `agent.apply_pending`, `agent.no_confirmed_version` | host state not ready → retry after status settles |
| 422 | `hot_edit.subnet_required`, `reservation_invalid`, `site_invalid`, `identity_change`, `no_change`, `after_invalid`, `request.invalid` | bad request → fix the form |
| 422 | `hot_edit.scope`, `hot_edit.secret_unsupported` | the edit leaves the one allowed object or resolves/rewrites a secret → revert to full review/apply |
| 409 | `hot_edit.rollback_failed`, `hot_edit.journal_unresolved` | the host could not be restored to the base → stop; an operator must resolve the durable journal before any further apply |

## Trust and durability

The RPC `hot_edit` method carries only `kind`, `base_version_id`, `before`,
`after` and `subnet_id`. A `target`, a `status`, a version id or a whole
`configuration` field is rejected at the typed contract boundary. The agent
re-checks that the named base is the newest confirmed row with no draft,
reconstructs the bounded edit with `vs_router.hot_edit.build_bounded_edit`
(schema **and** domain validation), proves with a deterministic path diff that
no other configuration field moved, and validates management/site bindings
again before generating the one target artifact.

Before the first host mutation the agent writes a durable journal at
`/etc/vs-router/hot-edit.json` containing the original artifact, snapshots and
marker. The journal is cleared only after the new version is committed to the
DB. If the commit fails, the agent restores the artifact, both snapshots and
the marker and re-asserts the old live service (reliable compensation). After a
crash/reboot the daemon reconciles the journal against the DB at startup: a
committed row keeps the host; a missing row triggers the same compensation. A
failed compensation leaves the journal in place and all further apply/hot-edit
calls fail closed.

`409 kea.reload_unsupported` is the fail-closed case for "unsupported Kea
reload": the agent probes `config-get` before writing anything and never runs
`systemctl restart kea-dhcp4-server` on this path. A site edit whose generated
Caddy artifact does not change, or a Kea edit whose generated config does not
change, is rejected with `hot_edit.no_change` — no silent success.

## UI guidance

- Offer this as an explicit button next to the reservation/site form
  ("Save and apply now"), never on every keystroke or on a plain save that
  would previously have gone through the draft.
- Read `before` from the newest confirmed version shown to the user; send the
  full object back with only the intended field changed. Do not invent IDs.
- Show a distinct result: "saved and applied" (with `version_id` and `target`)
  versus a conflict that asks for a refresh. Do not report success on a `409`.
- If a draft exists, do not call this endpoint: route the user to the normal
  review/apply flow so unrelated pending work is neither applied nor erased.
- Do not claim "no interruption" or "zero downtime" in copy. Long-lived
  DHCP/Caddy connections were not tested on a live host.
