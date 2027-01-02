import hashlib
import re
import time
from datetime import datetime, timezone
from urllib.parse import urlsplit
import httpx
from fastapi import HTTPException
from sqlalchemy import func, select
from sqlalchemy.orm import Session
from app.core.naming import to_snake_case
from app.models.tenant import Action, AuditEvent, DiscoverySyncRun, Permission, Resource, ResourceAction, ResourceEndpoint
from app.services.endpoint_rules import is_authentication_endpoint


VALID_HTTP_METHODS = {"GET", "POST", "PUT", "PATCH", "DELETE"}
METHOD_ACTION_MAP = {
    "GET": "read",
    "POST": "write",
    "PUT": "write",
    "PATCH": "write",
    "DELETE": "write",
}


def http_method_to_action(method: str) -> str:
    """Map HTTP verbs to canonical 2-action RBAC model (GET=read, POST/PUT/PATCH/DELETE=write)."""
    return METHOD_ACTION_MAP.get(str(method or "").upper(), "read")


def infer_resource_from_path(path: str) -> str | None:
    """Derive the most specific RBAC resource name from a normalized API path (skipping health/auth routes).

    For nested paths like /api/orgs/{org_id}/members/{member_id}, returns 'members' instead of 'orgs'
    so deleting a member/connector/API key is never collapsed into 'orgs:write'.
    """
    cleaned = normalize_path(path)
    if is_authentication_endpoint(cleaned) or cleaned in {"/", "/health", "/health/live", "/health/ready", "/api/health"}:
        return None
    segments = [s for s in cleaned.split("/") if s and not s.startswith("{")]
    # Skip common API version/prefix segments
    while segments and re.match(r"^(api|v\d+)$", segments[0], re.IGNORECASE):
        segments.pop(0)
    if not segments:
        return None
    return to_snake_case(segments[-1])


def _ensure_resource_action_permission(db: Session, resource_name: str, action_name: str, service_name: str = "") -> str:
    resource_name = to_snake_case(resource_name)
    action_name = to_snake_case(action_name)
    res = db.scalar(select(Resource).where(func.lower(Resource.name) == resource_name))
    if not res:
        res = Resource(
            name=resource_name,
            description=f"Auto-discovered from {service_name or 'API discovery'}",
            status="Active",
            type="API resource",
        )
        db.add(res)
        db.flush()
    act = db.scalar(select(Action).where(func.lower(Action.name) == action_name))
    if not act:
        act = Action(
            name=action_name,
            description=f"HTTP {action_name} operation",
            status="Active",
            type="Standard",
        )
        db.add(act)
        db.flush()
    link = db.scalar(select(ResourceAction).where(ResourceAction.resource_id == res.id, ResourceAction.action_id == act.id))
    if not link:
        link = ResourceAction(resource_id=res.id, action_id=act.id)
        db.add(link)
        db.flush()
    perm_name = f"{to_snake_case(res.name)}:{to_snake_case(act.name)}"
    if not db.scalar(select(Permission).where(func.lower(Permission.name) == perm_name)):
        db.add(Permission(
            name=perm_name,
            resource_action_id=link.id,
            description=f"Allows {action_name} on {resource_name}",
            status="Active",
            type="Resource action",
        ))
        db.flush()
    return link.id


def normalize_path(raw: str) -> str:
    """Normalize API paths: strip query/fragment, collapse slashes, remove trailing slash, standardize param placeholders."""
    cleaned = str(raw or "").strip()
    if cleaned.startswith("//"):
        cleaned = "/" + cleaned.lstrip("/")
    path = urlsplit(cleaned).path or "/"
    if not path.startswith("/"):
        path = "/" + path
    path = re.sub(r"/{2,}", "/", path)
    # Convert wildcard APISIX/Express style params like /users/:id or /users/* to canonical /users/{id}
    path = re.sub(r"/:([a-zA-Z_][a-zA-Z0-9_]*)", r"/{\1}", path)
    if path.endswith("/*"):
        path = path[:-2] + "/{wildcard}"
    if len(path) > 1 and path.endswith("/"):
        path = path.rstrip("/")
    return path[:500]


def endpoint_fingerprint(method: str, path: str, operation: str, service_name: str = "") -> str:
    digest_input = f"{method.upper()}|{path}|{operation}|{service_name}"
    return hashlib.sha256(digest_input.encode("utf-8")).hexdigest()


def _extract_apisix_items(payload: dict) -> list[dict]:
    """Handle both APISIX v2 (node.nodes) and v3 (list) Admin API response shapes."""
    if isinstance(payload.get("list"), list):
        return [item.get("value", item) for item in payload["list"] if isinstance(item, dict)]
    node = payload.get("node")
    if isinstance(node, dict) and isinstance(node.get("nodes"), list):
        return [item.get("value", item) for item in node["nodes"] if isinstance(item, dict)]
    return []


class APISIXClient:
    """Optional Apache APISIX Admin API connector for hybrid route/service discovery."""

    def __init__(self, base_url: str, api_key: str = "", verify_tls: bool = True):
        from app.core.config import get_settings
        self.base_url = base_url.strip().rstrip("/")
        self.api_key = api_key
        is_prod = str(get_settings().environment).strip().lower() == "production"
        self.verify_tls = True if is_prod else verify_tls

    def _headers(self) -> dict:
        headers = {"Accept": "application/json"}
        if self.api_key:
            headers["X-API-KEY"] = self.api_key
        return headers

    def _validate_url(self) -> None:
        if not self.base_url:
            raise HTTPException(status_code=422, detail="APISIX Admin URL is required")
        parsed = urlsplit(self.base_url)
        if parsed.scheme not in {"http", "https"} or not parsed.hostname:
            raise HTTPException(status_code=422, detail="APISIX Admin URL must be a valid HTTP(S) URL")

    def _pinned_target(self, path: str) -> tuple[str, dict, dict]:
        from app.services.scope_resolution import _validate_and_pin_resolver_url
        full_url = f"{self.base_url}{path}"
        try:
            pinned_url, host_header = _validate_and_pin_resolver_url(full_url, allow_private=True)
        except ValueError as exc:
            raise HTTPException(status_code=422, detail=f"Blocked APISIX Admin URL: {exc}") from exc
        headers = self._headers()
        if host_header:
            headers["Host"] = host_header
        extensions: dict = {}
        if pinned_url.startswith("https://") and host_header:
            extensions["sni_hostname"] = host_header.split(":", 1)[0]
        return pinned_url, headers, extensions

    def test_connection(self) -> dict:
        self._validate_url()
        try:
            pinned_url, headers, extensions = self._pinned_target("/apisix/admin/routes")
            with httpx.Client(timeout=6, verify=self.verify_tls, follow_redirects=False, trust_env=False) as client:
                resp = client.get(pinned_url, headers=headers, extensions=extensions)
            if resp.status_code == 401:
                return {"success": False, "message": "APISIX Admin API rejected the X-API-KEY credential"}
            if resp.status_code == 403:
                return {"success": False, "message": "APISIX Admin API denied access"}
            if resp.status_code < 200 or resp.status_code >= 300:
                return {"success": False, "message": f"APISIX Admin API returned HTTP {resp.status_code}"}
            routes = _extract_apisix_items(resp.json() if resp.content else {})
            return {"success": True, "message": f"Connected to APISIX Admin API ({len(routes)} routes visible)", "routeCount": len(routes)}
        except HTTPException as exc:
            return {"success": False, "message": str(exc.detail)}
        except httpx.HTTPError:
            return {"success": False, "message": "Unable to reach APISIX Admin API"}

    def discover_endpoints(self) -> list[dict]:
        """Fetch APISIX routes and services and normalize into RBAC endpoint records."""
        self._validate_url()
        routes_url, routes_hdrs, routes_ext = self._pinned_target("/apisix/admin/routes")
        svcs_url, svcs_hdrs, svcs_ext = self._pinned_target("/apisix/admin/services")
        try:
            with httpx.Client(timeout=10, verify=self.verify_tls, follow_redirects=False, trust_env=False) as client:
                routes_resp = client.get(routes_url, headers=routes_hdrs, extensions=routes_ext)
                routes_resp.raise_for_status()
                services_resp = client.get(svcs_url, headers=svcs_hdrs, extensions=svcs_ext)
                services_data = _extract_apisix_items(services_resp.json()) if services_resp.status_code == 200 else []
                routes_data = _extract_apisix_items(routes_resp.json())
        except httpx.HTTPError as exc:
            raise HTTPException(status_code=503, detail="Apache APISIX Admin API unavailable") from exc

        services_by_id = {str(svc.get("id")): svc for svc in services_data if svc.get("id")}
        discovered: list[dict] = []
        seen: set[tuple[str, str]] = set()

        for route in routes_data:
            route_id = str(route.get("id") or "")
            service = services_by_id.get(str(route.get("service_id") or ""), {})
            service_name = str(service.get("name") or route.get("name") or route.get("desc") or route_id or "apisix-service")
            raw_uris = route.get("uris") or ([route.get("uri")] if route.get("uri") else [])
            raw_methods = route.get("methods") or ["GET", "POST", "PUT", "PATCH", "DELETE"]
            methods = [m.upper() for m in raw_methods if isinstance(m, str) and m.upper() in VALID_HTTP_METHODS]
            if not methods:
                methods = ["GET"]

            for raw_uri in raw_uris:
                if not raw_uri:
                    continue
                path = normalize_path(raw_uri)
                for method in methods:
                    if (method, path) in seen:
                        continue
                    seen.add((method, path))
                    operation = str(route.get("name") or route.get("desc") or f"{method} {path}")[:180]
                    discovered.append({
                        "method": method,
                        "path": path,
                        "operation": operation,
                        "source": "apisix",
                        "source_ref": route_id,
                        "service_name": service_name[:180],
                        "metadata_json": {
                            "routeId": route_id,
                            "serviceId": route.get("service_id"),
                            "hosts": route.get("hosts") or ([route.get("host")] if route.get("host") else []),
                            "plugins": sorted((route.get("plugins") or {}).keys()),
                        },
                    })
        return discovered


def reconcile_discovered_endpoints(
    db: Session,
    source: str,
    discovered: list[dict],
    actor_subject: str,
    mark_missing_deprecated: bool = True,
    auto_map: bool = True,
) -> dict:
    """Normalize, deduplicate, insert/update endpoints, auto-map HTTP verbs (GET=read, POST/PUT/PATCH/DELETE=write), reconcile removed routes, and record sync history."""
    started = time.monotonic()
    now = datetime.now(timezone.utc)
    created = updated = unchanged = deprecated = mapped = 0
    seen_keys: set[tuple[str, str]] = set()

    for item in discovered:
        method = str(item.get("method", "GET")).upper()
        if method not in VALID_HTTP_METHODS:
            continue
        path = normalize_path(item.get("path", "/"))
        if is_authentication_endpoint(path):
            continue
        key = (method, path)
        if key in seen_keys:
            continue
        seen_keys.add(key)
        operation = str(item.get("operation") or f"{method} {path}")[:180]
        service_name = str(item.get("service_name") or "")[:180] or None
        source_ref = str(item.get("source_ref") or "")[:240] or None
        fp = endpoint_fingerprint(method, path, operation, service_name or "")
        meta = item.get("metadata_json") or {}

        link_id = None
        if auto_map:
            res_name = infer_resource_from_path(path)
            if res_name:
                act_name = http_method_to_action(method)
                link_id = _ensure_resource_action_permission(db, res_name, act_name, service_name or "")
                mapped += 1

        existing = db.scalar(select(ResourceEndpoint).where(ResourceEndpoint.method == method, ResourceEndpoint.path == path))
        if not existing:
            db.add(ResourceEndpoint(
                method=method,
                path=path,
                operation=operation,
                resource_action_id=link_id,
                source=source,
                source_ref=source_ref,
                service_name=service_name,
                sync_status="Active",
                fingerprint=fp,
                last_seen_at=now,
                metadata_json=meta,
            ))
            created += 1
        else:
            needs_map = bool(auto_map and link_id and not existing.resource_action_id)
            changed = (existing.fingerprint != fp) or (existing.sync_status != "Active") or needs_map
            existing.last_seen_at = now
            existing.sync_status = "Active"
            if needs_map:
                existing.resource_action_id = link_id
            if changed:
                existing.operation = operation
                existing.source = source if existing.source == "manual" or existing.source == source else existing.source
                existing.source_ref = source_ref or existing.source_ref
                existing.service_name = service_name or existing.service_name
                existing.fingerprint = fp
                existing.metadata_json = {**(existing.metadata_json or {}), **meta}
                updated += 1
            else:
                unchanged += 1

    if mark_missing_deprecated:
        existing_from_source = db.scalars(
            select(ResourceEndpoint).where(ResourceEndpoint.source == source, ResourceEndpoint.sync_status == "Active")
        ).all()
        for ep in existing_from_source:
            if (ep.method, ep.path) not in seen_keys:
                ep.sync_status = "Deprecated"
                deprecated += 1

    duration_ms = int((time.monotonic() - started) * 1000)
    run = DiscoverySyncRun(
        source=source,
        status="Success",
        discovered=len(seen_keys),
        created_count=created,
        updated_count=updated,
        deprecated_count=deprecated,
        unchanged_count=unchanged,
        duration_ms=duration_ms,
        actor=actor_subject,
        errors={},
    )
    db.add(run)
    db.add(AuditEvent(
        actor=actor_subject,
        action=f"discovery:{source}-sync",
        target=source,
        result="Changed",
        source=f"Discovery ({source})",
        category="Discovery",
        duration_ms=duration_ms,
        metadata_json={"discovered": len(seen_keys), "created": created, "updated": updated, "deprecated": deprecated, "unchanged": unchanged},
    ))
    db.commit()
    return {
        "runId": run.id,
        "source": source,
        "status": "Success",
        "discovered": len(seen_keys),
        "created": created,
        "updated": updated,
        "deprecated": deprecated,
        "unchanged": unchanged,
        "mapped": mapped,
        "durationMs": duration_ms,
    }
