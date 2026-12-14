"""JSON-RPC 2.0 over an injected message-framed, synchronous transport."""
from threading import Lock
from typing import Annotated, Any, Literal, Protocol
from uuid import uuid4

from pydantic import Field, StrictBool, StrictInt, StrictStr, model_validator
from ..management import HOSTNAME_PATTERN
from ..schema import Model, ProxySubscription, ProxyOutbound

RequestID = StrictInt | StrictStr
VersionID = Annotated[int, Field(strict=True, ge=1)]
Method = Literal["apply_version", "confirm_version", "rollback", "status",
                 "diag_ping", "diag_traceroute", "nft_counters", "list_interfaces",
                 "list_addresses", "management", "profile", "tunnel_activity", "tunnel_peers_sync",
                 "update_status", "apply_update",
                 "update_source", "source_status", "service_status",
                 "engine_status", "engine_control", "clash_connections", "clash_close",
                 "clash_logs", "clash_proxies", "clash_select", "clash_delay",
                 "subscription_preview", "subscription_refresh", "set_panel_domain",
                 "set_master_bridge_publication", "master_bridge_publication_status",
                 "hot_edit", "routing_status"]


class ApplyParams(Model):
    version_id: VersionID
    safe_mode: StrictBool = False
    confirmation_timeout: int = Field(default=180, strict=True, ge=60, le=600)


class ConfirmParams(Model):
    version_id: VersionID


class EmptyParams(Model):
    pass


# A WireGuard/AmneziaWG key or preshared key: 32 base64-encoded bytes.
WG_KEY = r'^[A-Za-z0-9+/]{43}=$'
WG_INTERFACE = r'^[a-zA-Z][a-zA-Z0-9_.-]{0,14}$'


class TunnelPeerSpec(Model):
    """One peer as the live device must carry it.

    ``allowed_ips`` may not be empty: ``setconf`` rejects an empty ``AllowedIPs``
    line and the whole wireguard phase then fails on the next apply.
    """
    public_key: Annotated[str, Field(strict=True, pattern=WG_KEY)]
    allowed_ips: tuple[Annotated[str, Field(strict=True, min_length=1, max_length=64)], ...] = \
        Field(min_length=1, max_length=16)
    preshared_key: Annotated[str, Field(strict=True, pattern=WG_KEY)] | None = None


class TunnelPeersSyncParams(Model):
    interface: Annotated[str, Field(strict=True, pattern=WG_INTERFACE)]
    peers: tuple[TunnelPeerSpec, ...] = Field(default=(), max_length=64)


class PanelDomainParams(Model):
    """Publish the panel under a public name, or clear it (``null``).

    The name is validated against the management contract; the agent resolves it
    and only keeps the change once an ACME certificate answers over HTTPS.
    """
    hostname: Annotated[str, Field(strict=True, pattern=HOSTNAME_PATTERN)] | None = None


class MasterBridgePublicationParams(Model):
    """Exact panel TLS name and the master's egress IP for the bridge route."""
    hostname: Annotated[str, Field(strict=True, pattern=HOSTNAME_PATTERN)]
    source_ip: Annotated[str, Field(strict=True, min_length=3, max_length=45)]


class PingParams(Model):
    host: StrictStr
    count: StrictInt = Field(ge=1, le=5)
    source_interface: StrictStr | None = None


class HostParams(Model):
    host: StrictStr


class ApplyUpdateParams(Model):
    # A pinned release commit; validated again against the host manifest before
    # anything runs (never an arbitrary value or a branch).
    release: StrictStr = Field(pattern=r'^[0-9a-f]{40}$')


class UpdateSourceParams(Model):
    """Manual subscription/rule-set update (typed; no shell, no free-form args).

    Only data crosses the RPC: a source name, an https URL, a kind/format and
    the explicit user-source authorization flag plus limits. The agent decides
    allowlisting and SSRF policy; the URL is never passed to a shell.
    """
    # Same shape as the contract's EngineTag (RuleSetSource.name): a source an
    # operator declares as `ru-ips` must be updatable, or the declaration is dead.
    name: Annotated[str, Field(strict=True, pattern=r'^[a-zA-Z][a-zA-Z0-9_-]{0,30}$')]
    url: StrictStr
    kind: Literal["subscription", "rule_set"] = "rule_set"
    format: Literal["auto", "sing-box", "clash", "v2ray", "base64",
                    "json", "rule-set", "text", "text-domain", "text-cidr",
                    "geosite", "geoip", "srs", "local"] = "auto"
    # Explicit, separate permission for a user-supplied (non-built-in) source.
    authorized: StrictBool = False
    scheduled: StrictBool = False
    max_bytes: StrictInt = Field(default=5_000_000, ge=1024, le=50_000_000)
    max_records: StrictInt = Field(default=200_000, ge=1, le=5_000_000)
    timeout: StrictInt = Field(default=20, ge=1, le=120)
    #: Retry through a configured client tunnel when the default path fails.
    via_tunnels: StrictBool = False


class EngineControlParams(Model):
    action: Literal['start', 'stop', 'restart']


ClashTag = Annotated[str, Field(strict=True, min_length=1, max_length=128,
                                pattern=r'^[a-zA-Z0-9_][a-zA-Z0-9_.-]*$')]


class ClashCloseParams(Model):
    id: Annotated[str, Field(strict=True, min_length=1, max_length=128,
                             pattern=r'^[a-zA-Z0-9_-]+$')]


class ClashLogsParams(Model):
    level: Literal['debug', 'info', 'warning', 'error'] = 'info'
    limit: Annotated[int, Field(strict=True, ge=1, le=200)] = 50


class ClashSelectParams(Model):
    group: ClashTag
    name: ClashTag


class ClashDelayParams(Model):
    tag: ClashTag
    url: Annotated[str, Field(strict=True, min_length=10, max_length=2048)]
    timeout_ms: Annotated[int, Field(strict=True, ge=100, le=10000)] = 3000


class SubscriptionPreviewParams(Model):
    subscription: ProxySubscription
    authorized: StrictBool


class SubscriptionRefreshParams(SubscriptionPreviewParams):
    current_members: tuple[ProxyOutbound, ...]


class HotEditParams(Model):
    """Object-level request: the agent owns the snapshot and the target.

    Only the confirmed base id and the one changed object cross the boundary.
    The agent loads the base from its own DB, reconstructs the bounded edit
    with the shared helper, and derives ``after``, ``status``, the version id
    and the target engine. A web process that supplies those itself is either
    buggy or hostile, so none of them are fields here.
    """
    kind: Literal["dhcp_reservation", "site"]
    base_version_id: VersionID
    before: dict[str, Any]
    after: dict[str, Any]
    subnet_id: Annotated[int, Field(strict=True, ge=1, le=4294967294)] | None = None


PARAMS = {"apply_version": ApplyParams, "confirm_version": ConfirmParams,
          "rollback": EmptyParams, "status": EmptyParams,
          "diag_ping": PingParams, "diag_traceroute": HostParams,
          "nft_counters": EmptyParams, "list_interfaces": EmptyParams,
          "list_addresses": EmptyParams, "management": EmptyParams, "profile": EmptyParams,
          "tunnel_activity": EmptyParams,
          "tunnel_peers_sync": TunnelPeersSyncParams,
          "update_status": EmptyParams,
          "apply_update": ApplyUpdateParams,
          "update_source": UpdateSourceParams, "source_status": EmptyParams,
          "service_status": EmptyParams,
          "engine_status": EmptyParams, "engine_control": EngineControlParams,
          "clash_connections": EmptyParams, "clash_close": ClashCloseParams,
          "clash_logs": ClashLogsParams, "clash_proxies": EmptyParams,
          "clash_select": ClashSelectParams, "clash_delay": ClashDelayParams,
          "subscription_preview": SubscriptionPreviewParams,
          "subscription_refresh": SubscriptionRefreshParams,
          "set_panel_domain": PanelDomainParams,
          "set_master_bridge_publication": MasterBridgePublicationParams,
          "master_bridge_publication_status": EmptyParams,
          "hot_edit": HotEditParams, "routing_status": EmptyParams}


class RPCRequest(Model):
    jsonrpc: Literal["2.0"] = "2.0"
    id: RequestID
    method: Method
    params: dict[str, Any] = Field(default_factory=dict)

    @model_validator(mode="after")
    def validate_params(self):
        PARAMS[self.method].model_validate(self.params)
        return self


class RPCError(Model):
    code: StrictInt
    message: StrictStr
    data: Any = None


class RPCResponse(Model):
    jsonrpc: Literal["2.0"] = "2.0"
    id: RequestID | None
    result: Any = None
    error: RPCError | None = None

    @model_validator(mode="after")
    def exactly_one_payload(self):
        fields = self.model_fields_set
        if ("result" in fields) == ("error" in fields):
            raise ValueError("rpc.result_or_error_required")
        if "error" in fields and self.error is None:
            raise ValueError("rpc.invalid_error")
        return self


def build_request(method: Method, params: dict | Model | None = None,
                  request_id: RequestID | None = None) -> RPCRequest:
    if isinstance(params, Model):
        params = params.model_dump(mode="json")
    return RPCRequest(id=uuid4().hex if request_id is None else request_id,
                      method=method, params={} if params is None else params)


def parse_response(payload: str | bytes | dict,
                   expected_id: RequestID | None = None) -> RPCResponse:
    response = (RPCResponse.model_validate(payload) if isinstance(payload, dict)
                else RPCResponse.model_validate_json(payload))
    if expected_id is not None and (type(response.id) is not type(expected_id)
                                    or response.id != expected_id):
        raise ValueError("rpc.id_mismatch")
    return response


class Transport(Protocol):
    """Each send/recv transfers one full JSON message; framing/timeouts belong here."""
    def send(self, message: bytes) -> None: ...
    def recv(self) -> bytes: ...


class AgentRPCError(Exception):
    def __init__(self, error: RPCError):
        super().__init__("agent.rpc_error")
        self.error = error


class AgentClient:
    def __init__(self, transport: Transport):
        self.transport = transport
        self._lock = Lock()

    def call(self, method: Method, params: dict | Model | None = None):
        request = build_request(method, params)
        with self._lock:
            self.transport.send(request.model_dump_json().encode())
            response = parse_response(self.transport.recv(), request.id)
        if response.error is not None:
            raise AgentRPCError(response.error)
        return response.result
