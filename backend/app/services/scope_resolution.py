"""Shared, configurable trusted resource scope resolution and gateway attestation.

Rules:
- Never trust caller-supplied X-RBAC-Scope headers or request-body scope as authoritative.
- Never treat an organization/project identifier in a URL path as proof of resource ownership.
- Resolve ownership from an authenticated, application-bound resolver API or explicit global classification.
- Validate resolver URLs against SSRF, private/loopback/metadata IPs (unless explicitly opted in outside production),
  embedded credentials, and unsafe HTTP redirects (follow_redirects=False).
- Fail closed (403/503) whenever required resource ownership cannot be established.
- Never embed application-specific business rules (e.g. provAI/nexyomAI logic) in the generic RBAC engine.
"""
from __future__ import annotations

from dataclasses import dataclass
import hashlib
import hmac
import ipaddress
import re
import socket
import time
from typing import Any
from urllib.parse import urlsplit

from fastapi import HTTPException
import httpx
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.core.security import decrypt
from app.core.url_validation import validate_http_url
from app.models.tenant import AuditEvent, Resource, ResourceEndpoint, ScopeInstance


_PATH_PARAM_RE = re.compile(r"\{([a-zA-Z_][a-zA-Z0-9_]*)\}")
_GATEWAY_HEADER_PREFIX = "X-RBAC-"
UNTRUSTED_INBOUND_HEADERS = (
    "X-RBAC-Scope",
    "X-RBAC-Decision",
    "X-RBAC-Principal",
    "X-RBAC-App-Id",
    "X-RBAC-Resolved-Scope",
    "X-RBAC-Gateway-Signature",
    "X-RBAC-Timestamp",
    "X-User-Id",
)


@dataclass(frozen=True)
class ScopeResolutionResult:
    scope: str
    scope_mode: str
    source: str
    resource_id: str | None = None
    parent_scopes: tuple[str, ...] = ()
    is_global: bool = False


def _is_disallowed_ip(ip_obj: ipaddress.IPv4Address | ipaddress.IPv6Address, *, allow_private: bool) -> bool:
    if ip_obj.is_link_local or ip_obj.is_unspecified or ip_obj.is_multicast:
        return True
    if not allow_private and (ip_obj.is_private or ip_obj.is_loopback or ip_obj.is_reserved):
        return True
    return False


def validate_resolver_url(raw_url: str, *, allow_private: bool = False) -> str:
    """Validate a scope resolver endpoint URL against SSRF, private/metadata IPs, and malformed schemes."""
    cleaned = validate_http_url(raw_url, label="Scope resolver")
    parsed = urlsplit(cleaned)
    host = (parsed.hostname or "").lower().strip("[]")
    settings = get_settings()
    is_prod = str(settings.environment).strip().lower() == "production"
    eff_allow_private = bool(allow_private and not is_prod)

    if not eff_allow_private and host in {"localhost", "ip6-localhost", "host.docker.internal"}:
        raise ValueError("Scope resolver URL must not target loopback or internal hostnames")

    # Literal IP check
    try:
        ip_obj = ipaddress.ip_address(host)
        if _is_disallowed_ip(ip_obj, allow_private=eff_allow_private):
            raise ValueError("Scope resolver URL host IP is not allowed")
        return cleaned
    except ValueError as exc:
        if "not allowed" in str(exc):
            raise

    # DNS resolution check (best-effort defense against hostnames resolving to metadata/private IPs)
    try:
        infos = socket.getaddrinfo(host, parsed.port or (443 if parsed.scheme == "https" else 80), type=socket.SOCK_STREAM)
        for info in infos:
            addr = info[4][0]
            try:
                resolved_ip = ipaddress.ip_address(addr)
            except ValueError:
                continue
            if _is_disallowed_ip(resolved_ip, allow_private=eff_allow_private):
                raise ValueError(f"Scope resolver hostname resolves to disallowed IP address: {addr}")
    except socket.gaierror:
        # Defer unreachable DNS errors to runtime fail-closed resolution (do not silently accept private literals).
        pass
    return cleaned


def extract_endpoint_path_params(template_path: str | None, actual_path: str) -> tuple[dict[str, str], str | None]:
    """Extract named path parameters from an endpoint template (identifies resource only; never proves ownership)."""
    clean_actual = (actual_path or "").split("?", 1)[0].rstrip("/") or "/"
    if not template_path or "{" not in template_path:
        return {}, None
    clean_tpl = template_path.split("?", 1)[0].rstrip("/") or "/"
    param_names: list[str] = []

    def _replace(match: re.Match[str]) -> str:
        name = match.group(1)
        param_names.append(name)
        return f"(?P<{name}>[^/]+)"

    pattern = "^" + re.sub(r"\\\{([a-zA-Z_][a-zA-Z0-9_]*)\\\}", _replace, re.escape(clean_tpl)) + "$"
    m = re.match(pattern, clean_actual)
    if not m:
        return {}, None
    params = {k: v for k, v in m.groupdict().items() if v}
    resource_id = (
        params.get("resourceId")
        or params.get("resource_id")
        or params.get("id")
        or next((v for k, v in params.items() if k.lower().endswith("id")), None)
    )
    return params, resource_id


def _audit_scope_failure(
    db: Session,
    actor_subject: str,
    action: str,
    target: str,
    detail: str,
    *,
    app_id: str,
    requested_scope: str = "",
    resolved_scope: str = "",
) -> None:
    db.add(AuditEvent(
        actor=actor_subject or "unknown",
        subject=actor_subject or "unknown",
        action=action,
        target=target or "scope_resolver",
        result="Denied",
        source="Scope Resolver",
        category="Security",
        metadata_json={
            "appId": app_id,
            "detail": detail,
            "requestedScope": requested_scope,
            "resolvedScope": resolved_scope,
        },
    ))


def _determine_scope_config(
    app: Any,
    resource: Resource | None,
    endpoint: ResourceEndpoint | None,
) -> tuple[str, str, bool, str | None, str | None]:
    """Return (scope_mode, resolver_url, allow_private, resolver_secret, resource_id_param)."""
    ep_meta = (getattr(endpoint, "metadata_json", None) or {}) if endpoint else {}
    res_cfg = (getattr(resource, "config", None) or {}) if resource else {}
    app_cfg = (getattr(app, "authorization_config", None) or {}) if app else {}
    settings = get_settings()

    raw_mode = str(
        ep_meta.get("scopeMode")
        or ep_meta.get("scope_mode")
        or res_cfg.get("scopeMode")
        or res_cfg.get("scope_mode")
        or ""
    ).strip().lower()
    if raw_mode in {"global", "none", "unscoped"}:
        scope_mode = "global"
    elif raw_mode in {"scoped", "required", "organization", "project", "tenant"}:
        scope_mode = "scoped"
    else:
        scope_mode = "unspecified"

    resolver_url = str(
        ep_meta.get("resolverUrl")
        or res_cfg.get("resolverUrl")
        or app_cfg.get("resolverUrl")
        or ""
    ).strip()
    allow_private = bool(
        ep_meta.get("allowPrivateResolver")
        or res_cfg.get("allowPrivateResolver")
        or app_cfg.get("allowPrivateResolver")
        or settings.allow_private_scope_resolvers
    )
    if str(settings.environment).strip().lower() == "production":
        allow_private = False

    enc_token = str(
        ep_meta.get("encryptedResolverToken")
        or res_cfg.get("encryptedResolverToken")
        or app_cfg.get("encryptedResolverToken")
        or ""
    ).strip()
    secret = decrypt(enc_token) if enc_token else ""
    resource_id_param = str(ep_meta.get("resourceIdParam") or res_cfg.get("resourceIdParam") or "").strip() or None
    return scope_mode, resolver_url, allow_private, secret, resource_id_param


def _verify_scope_hierarchy(db: Session, resolved_scope: str, parent_scopes: list[str]) -> bool:
    """Confirm the resolved ScopeInstance exists and matches any declared parent scope chain."""
    inst = db.scalar(select(ScopeInstance).where(ScopeInstance.value == resolved_scope))
    if not inst:
        return False
    if not parent_scopes:
        return True
    # Walk actual parent chain in DB to ensure declared parent_scopes are authentic ancestors.
    ancestors: set[str] = set()
    cur = inst
    visited: set[str] = set()
    while cur and cur.parent_id and cur.parent_id not in visited:
        visited.add(cur.parent_id)
        parent = db.get(ScopeInstance, cur.parent_id)
        if not parent:
            break
        ancestors.add(parent.value)
        cur = parent
    return all(ps in ancestors for ps in parent_scopes if ps)


def _validate_and_pin_resolver_url(raw_url: str, *, allow_private: bool = False) -> tuple[str, str | None]:
    """Validate a scope resolver URL against SSRF & DNS rebinding for both HTTP and HTTPS.

    Returns (url_to_connect, original_host_header). Rewrites hostname URLs to the first validated
    IP address so httpx cannot re-resolve DNS to an internal/metadata IP during connect. For HTTPS,
    callers pass ``sni_hostname`` derived from ``original_host_header`` so TLS SNI and certificate
    hostname verification still validate against the real hostname.
    """
    cleaned = validate_http_url(raw_url, label="Scope resolver")
    parsed = urlsplit(cleaned)
    host = (parsed.hostname or "").lower().strip("[]")
    settings = get_settings()
    is_prod = str(settings.environment).strip().lower() == "production"
    eff_allow_private = bool(allow_private and not is_prod)

    if not eff_allow_private and host in {"localhost", "ip6-localhost", "host.docker.internal"}:
        raise ValueError("Scope resolver URL must not target loopback or internal hostnames")

    try:
        ip_obj = ipaddress.ip_address(host)
        if _is_disallowed_ip(ip_obj, allow_private=eff_allow_private):
            raise ValueError("Scope resolver URL host IP is not allowed")
        return cleaned, None
    except ValueError as exc:
        if "not allowed" in str(exc):
            raise

    resolved_ips: list[str] = []
    try:
        infos = socket.getaddrinfo(host, parsed.port or (443 if parsed.scheme == "https" else 80), type=socket.SOCK_STREAM)
    except socket.gaierror as exc:
        raise ValueError(f"Scope resolver hostname could not be resolved: {host}") from exc
    for info in infos:
        addr = info[4][0]
        try:
            resolved_ip = ipaddress.ip_address(addr)
        except ValueError:
            continue
        if _is_disallowed_ip(resolved_ip, allow_private=eff_allow_private):
            raise ValueError(f"Scope resolver hostname resolves to disallowed IP address: {addr}")
        resolved_ips.append(addr)

    if not resolved_ips:
        raise ValueError(f"Scope resolver hostname resolved to no valid IP addresses: {host}")

    pinned_ip = resolved_ips[0]
    ip_netloc = f"[{pinned_ip}]" if ":" in pinned_ip else pinned_ip
    if parsed.port:
        ip_netloc = f"{ip_netloc}:{parsed.port}"
    pinned_url = f"{parsed.scheme}://{ip_netloc}{parsed.path}" + (f"?{parsed.query}" if parsed.query else "")
    host_header = f"{host}:{parsed.port}" if parsed.port else host
    return pinned_url, host_header


def _call_trusted_resolver(
    resolver_url: str,
    *,
    allow_private: bool,
    secret: str,
    payload: dict[str, Any],
    timeout_seconds: float = 4.0,
) -> dict[str, Any]:
    try:
        safe_url, host_header = _validate_and_pin_resolver_url(resolver_url, allow_private=allow_private)
    except ValueError as exc:
        raise HTTPException(status_code=403, detail=f"Invalid scope resolver configuration: {exc}") from exc

    headers = {"Content-Type": "application/json", "X-Nexyom-App-Id": str(payload.get("appId") or "")}
    if host_header:
        headers["Host"] = host_header
    if secret:
        headers["Authorization"] = f"Bearer {secret}"
        headers["X-Nexyom-Resolver-Key"] = secret

    # Preserve TLS SNI & certificate hostname check when connecting to a pinned IP over HTTPS.
    extensions: dict[str, Any] = {}
    if safe_url.startswith("https://") and host_header:
        sni_host = host_header.split(":", 1)[0]
        extensions["sni_hostname"] = sni_host

    try:
        with httpx.Client(timeout=timeout_seconds, follow_redirects=False, trust_env=False) as client:
            resp = client.post(safe_url, json=payload, headers=headers, extensions=extensions)
    except httpx.HTTPError as exc:
        raise HTTPException(status_code=503, detail="Trusted scope resolver unavailable") from exc

    if 300 <= resp.status_code < 400:
        raise HTTPException(status_code=403, detail="Scope resolver returned an unsafe redirect")
    if resp.status_code in (401, 403):
        raise HTTPException(status_code=403, detail="Scope resolver rejected authentication or denied ownership")
    if resp.status_code == 404:
        raise HTTPException(status_code=403, detail="Resource ownership not found")
    if resp.status_code != 200:
        raise HTTPException(status_code=503, detail=f"Trusted scope resolver failed with HTTP {resp.status_code}")

    try:
        data = resp.json()
    except ValueError as exc:
        raise HTTPException(status_code=503, detail="Trusted scope resolver returned invalid JSON") from exc
    if not isinstance(data, dict):
        raise HTTPException(status_code=503, detail="Trusted scope resolver returned invalid payload")
    return data


def resolve_authoritative_scope(
    db: Session,
    app: Any,
    resource: Resource | None,
    endpoint: ResourceEndpoint | None,
    *,
    method: str,
    path: str,
    actor_subject: str,
    requested_scope: str = "",
    from_gateway: bool = False,
    resource_id_override: str | None = None,
) -> ScopeResolutionResult:
    """Resolve the authoritative resource scope from configured application metadata or authenticated resolver.

    Never trusts caller-provided X-RBAC-Scope headers, request-body scope, or URL org segments alone.
    """
    app_id = str(getattr(app, "id", "") or "")
    cleaned_req = (requested_scope or "").strip()
    scope_mode, resolver_url, allow_private, secret, resource_id_param = _determine_scope_config(app, resource, endpoint)
    target_label = f"{method.upper()} {path}" if path else (resource.name if resource else "unknown")

    # 1. Explicitly classified global resources cannot be overridden by caller-supplied scopes.
    if scope_mode == "global":
        if cleaned_req:
            _audit_scope_failure(db, actor_subject, "scope:conflict", target_label, "Caller supplied scope for a global resource", app_id=app_id, requested_scope=cleaned_req)
            db.commit()
            raise HTTPException(status_code=403, detail="Scope cannot be supplied for an explicitly global resource")
        return ScopeResolutionResult(scope="", scope_mode="global", source="explicit-global", is_global=True)

    # 2. Extract resource identifier ONLY to identify the resource for the trusted resolver (never as ownership proof).
    path_params, extracted_id = extract_endpoint_path_params(endpoint.path if endpoint else None, path)
    resource_id = resource_id_override or (path_params.get(resource_id_param) if resource_id_param else None) or extracted_id

    # 3. If a trusted resolver URL is configured, ALWAYS consult it (even for admins and service accounts).
    if resolver_url:
        payload = {
            "appId": app_id,
            "method": method.upper(),
            "path": path,
            "resource": resource.name if resource else "",
            "resourceId": resource_id,
            "pathParams": path_params,
            "principal": actor_subject,
            "requestedScope": cleaned_req,
        }
        try:
            data = _call_trusted_resolver(resolver_url, allow_private=allow_private, secret=secret, payload=payload)
        except HTTPException as exc:
            _audit_scope_failure(db, actor_subject, "scope:resolve-failed", target_label, str(exc.detail), app_id=app_id, requested_scope=cleaned_req)
            db.commit()
            raise

        # Bind resolver response strictly to the registered application.
        resp_app = str(data.get("appId") or "").strip()
        if resp_app and resp_app != app_id:
            _audit_scope_failure(db, actor_subject, "scope:cross-app", target_label, f"Resolver returned appId={resp_app} expected={app_id}", app_id=app_id, requested_scope=cleaned_req)
            db.commit()
            raise HTTPException(status_code=403, detail="Resolved resource belongs to a different application")

        if data.get("found") is False or data.get("owned") is False:
            _audit_scope_failure(db, actor_subject, "scope:unknown-ownership", target_label, "Resolver reported unknown or unowned resource", app_id=app_id, requested_scope=cleaned_req)
            db.commit()
            raise HTTPException(status_code=403, detail="Unknown resource ownership")

        if data.get("isGlobal") is True and scope_mode != "scoped":
            if cleaned_req:
                _audit_scope_failure(db, actor_subject, "scope:conflict", target_label, "Caller scope conflicts with global resource", app_id=app_id, requested_scope=cleaned_req)
                db.commit()
                raise HTTPException(status_code=403, detail="Requested scope conflicts with global resource")
            return ScopeResolutionResult(scope="", scope_mode="global", source="resolver", resource_id=str(data.get("resourceId") or resource_id or "") or None, is_global=True)

        resolved_scope = str(data.get("scope") or "").strip()
        if not resolved_scope:
            _audit_scope_failure(db, actor_subject, "scope:missing", target_label, "Resolver returned empty scope for scoped resource", app_id=app_id, requested_scope=cleaned_req)
            db.commit()
            raise HTTPException(status_code=403, detail="Authoritative resource scope could not be resolved")

        parent_raw = data.get("parentScopes") or data.get("parent_scopes") or []
        parent_scopes = [str(p).strip() for p in parent_raw if str(p).strip()] if isinstance(parent_raw, list) else []
        if not _verify_scope_hierarchy(db, resolved_scope, parent_scopes):
            _audit_scope_failure(db, actor_subject, "scope:invalid-hierarchy", target_label, f"Resolved scope '{resolved_scope}' or parent chain not registered in application", app_id=app_id, requested_scope=cleaned_req, resolved_scope=resolved_scope)
            db.commit()
            raise HTTPException(status_code=403, detail="Resolved resource scope is invalid or does not match registered scope hierarchy")

        # Never allow caller-supplied scope to disagree with authoritative resource ownership.
        if cleaned_req and cleaned_req != resolved_scope:
            _audit_scope_failure(db, actor_subject, "scope:conflict", target_label, f"Caller scope '{cleaned_req}' conflicts with authoritative '{resolved_scope}'", app_id=app_id, requested_scope=cleaned_req, resolved_scope=resolved_scope)
            db.commit()
            raise HTTPException(status_code=403, detail="Requested scope conflicts with authoritative resource ownership")

        return ScopeResolutionResult(
            scope=resolved_scope,
            scope_mode="scoped",
            source="resolver",
            resource_id=str(data.get("resourceId") or resource_id or "") or None,
            parent_scopes=tuple(parent_scopes),
        )

    # 4. No resolver configured.
    if scope_mode == "scoped":
        # Scoped resources without an authoritative resolver MUST fail closed!
        _audit_scope_failure(db, actor_subject, "scope:missing", target_label, "Scoped resource requires an authoritative resolver", app_id=app_id, requested_scope=cleaned_req)
        db.commit()
        raise HTTPException(status_code=403, detail="Authoritative scope cannot be determined without a configured resource resolver")

    if from_gateway and cleaned_req:
        _audit_scope_failure(db, actor_subject, "scope:untrusted-header", target_label, "Untrusted X-RBAC-Scope rejected at gateway", app_id=app_id, requested_scope=cleaned_req)
        db.commit()
        raise HTTPException(status_code=403, detail="Untrusted scope header cannot be supplied without an authoritative resource resolver")

    # Legacy direct-API calls on unclassified endpoints with no resolver preserve explicit scope validation in evaluate().
    return ScopeResolutionResult(scope=cleaned_req, scope_mode="unspecified", source="legacy-unclassified")


def verify_gateway_secret(presented_secret: str) -> None:
    """Verify gateway-to-RBAC shared secret; mandatory in production (fails closed)."""
    settings = get_settings()
    expected = (settings.gateway_shared_secret or "").strip()
    if not expected:
        if str(settings.environment).strip().lower() == "production":
            raise HTTPException(status_code=503, detail="GATEWAY_SHARED_SECRET must be configured in production")
        return
    if not presented_secret or not hmac.compare_digest(presented_secret.strip(), expected):
        raise HTTPException(status_code=403, detail="Invalid or missing gateway authentication credential")


def sign_gateway_attestation(
    *,
    method: str,
    path: str,
    subject: str,
    app_id: str,
    resolved_scope: str,
    decision: str,
    timestamp: int | None = None,
) -> tuple[str, str]:
    """Generate HMAC-SHA256 attestation signature & timestamp so backends can reject direct un-attested bypasses."""
    secret = (get_settings().gateway_shared_secret or "").strip()
    ts = str(int(time.time()) if timestamp is None else int(timestamp))
    if not secret:
        return "", ts
    msg = f"{method.upper()}|{path}|{subject}|{app_id}|{resolved_scope}|{decision}|{ts}".encode("utf-8")
    sig = hmac.new(secret.encode("utf-8"), msg, hashlib.sha256).hexdigest()
    return sig, ts


def verify_gateway_attestation(
    *,
    signature: str,
    timestamp: str,
    method: str,
    path: str,
    subject: str,
    app_id: str,
    resolved_scope: str,
    decision: str,
    max_age_seconds: int = 60,
    seen_nonces: set[str] | None = None,
    redis_client=None,
) -> bool:
    """Verify HMAC-SHA256 gateway attestation signature, timestamp freshness, and single- or multi-worker replay protection."""
    secret = (get_settings().gateway_shared_secret or "").strip()
    if not secret or not signature or not timestamp:
        return False
    try:
        ts_int = int(str(timestamp).strip())
    except ValueError:
        return False
    now_int = int(time.time())
    if abs(now_int - ts_int) > max_age_seconds:
        return False
    msg = f"{method.upper()}|{path}|{subject}|{app_id}|{resolved_scope}|{decision}|{ts_int}".encode("utf-8")
    expected = hmac.new(secret.encode("utf-8"), msg, hashlib.sha256).hexdigest()
    if not hmac.compare_digest(signature.strip(), expected):
        return False
    replay_key = f"gw_attest_seen:{expected}:{ts_int}"
    if redis_client is not None:
        # Atomic cross-worker replay check in Redis (SET NX EX).
        try:
            stored = redis_client.set(replay_key, "1", nx=True, ex=max(1, max_age_seconds * 2))
            if not stored:
                return False
        except Exception:
            # Fail closed on Redis replay-store outage.
            return False
    if seen_nonces is not None:
        if replay_key in seen_nonces:
            return False
        seen_nonces.add(replay_key)
    return True
