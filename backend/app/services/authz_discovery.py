from datetime import datetime, timezone
from fastapi import HTTPException
from sqlalchemy import func, select
from sqlalchemy.orm import Session
from app.core.naming import normalize_permission_name, to_snake_case
from app.models.tenant import (
    Action,
    AuditEvent,
    AuthzDiscoveryItem,
    AuthzDiscoveryRun,
    Permission,
    Policy,
    Resource,
    ResourceAction,
    Role,
    RolePermission,
    Scope,
)
from app.services.cache import cache
from app.services.keycloak import KeycloakAdminClient


SUPPORTED_KC_POLICY_TYPES = {"role", "group", "user", "aggregate", "positive", "scope", "resource"}
UNSUPPORTED_KC_POLICY_TYPES = {"js", "drools", "regex", "client-scope"}


def _classify_policy(raw_policy: dict) -> tuple[str, str | None]:
    ptype = str(raw_policy.get("type") or "").lower()
    if ptype in UNSUPPORTED_KC_POLICY_TYPES:
        return "Unsupported", f"Keycloak policy type '{ptype}' cannot be automatically translated and will NOT be silently imported."
    if ptype not in SUPPORTED_KC_POLICY_TYPES and ptype:
        return "Unsupported", f"Unsupported condition type '{ptype}' requires manual policy configuration."
    return "New", None


def stage_keycloak_discovery(db: Session, actor_subject: str, client_id_filter: str | None = None) -> AuthzDiscoveryRun:
    """Discover Keycloak realm roles, client roles, and authorization resources/scopes/permissions/policies into a review run."""
    kc = KeycloakAdminClient()
    realm_roles = kc.list_realm_roles()
    clients = kc.list_clients()

    target_clients = clients
    if client_id_filter:
        target_clients = [c for c in clients if c.get("clientId") == client_id_filter or c.get("id") == client_id_filter]

    run = AuthzDiscoveryRun(
        connector="keycloak",
        source_ref=f"{kc.realm}:{client_id_filter or 'all-clients'}",
        status="PendingReview",
        actor=actor_subject,
    )
    db.add(run)
    db.flush()

    existing_roles = {r.name.lower() for r in db.scalars(select(Role)).all()}
    existing_resources = {r.name.lower() for r in db.scalars(select(Resource)).all()}
    existing_scopes = {s.name.lower() for s in db.scalars(select(Scope)).all()}
    existing_permissions = {p.name.lower() for p in db.scalars(select(Permission)).all()}
    existing_policies = {p.name.lower() for p in db.scalars(select(Policy)).all()}

    items: list[AuthzDiscoveryItem] = []

    def add_item(kind: str, ext_id: str, name: str, payload: dict, exists: bool, warning: str | None = None, force_status: str | None = None):
        status = force_status or ("Conflict" if exists else "New")
        item_warning = warning or (f"A {kind} named '{name}' already exists; default action is Skip to avoid overwriting." if exists else None)
        review_action = "Skip" if status in {"Conflict", "Unsupported"} else "Approve"
        items.append(AuthzDiscoveryItem(
            run_id=run.id,
            item_kind=kind,
            external_id=ext_id[:240],
            name=name[:240],
            payload=payload,
            status=status,
            review_action=review_action,
            warning=item_warning,
        ))

    for role in realm_roles:
        name = str(role.get("name") or "").strip()
        if not name or name.startswith("default-roles-") or name in {"offline_access", "uma_authorization"}:
            continue
        add_item("role", str(role.get("id") or name), name, {"description": role.get("description") or "Imported from Keycloak realm role", "source": "realm"}, name.lower() in existing_roles)

    for client in target_clients:
        cid = str(client.get("id") or "")
        cname = str(client.get("clientId") or cid)
        if not cid or cname in {"realm-management", "account", "account-console", "admin-cli", "broker", "security-admin-console"}:
            continue
        try:
            croles = kc.list_client_roles(cid)
        except HTTPException:
            croles = []
        for role in croles:
            rname = str(role.get("name") or "").strip()
            if not rname:
                continue
            qualified = f"{cname}:{rname}"
            add_item("role", str(role.get("id") or qualified), qualified, {"description": role.get("description") or f"Keycloak client role ({cname})", "source": f"client:{cname}"}, qualified.lower() in existing_roles)

        if client.get("authorizationServicesEnabled"):
            try:
                authz = kc.get_client_authz_snapshot(cid)
            except HTTPException:
                authz = {"resources": [], "scopes": [], "permissions": [], "policies": []}
            for res in authz["resources"]:
                res_name = str(res.get("name") or "").strip()
                if not res_name:
                    continue
                res_scopes = [s.get("name") for s in (res.get("scopes") or []) if isinstance(s, dict) and s.get("name")]
                add_item("resource", str(res.get("_id") or res_name), res_name, {"description": res.get("displayName") or f"Keycloak resource ({cname})", "actions": res_scopes, "uris": res.get("uris") or []}, res_name.lower() in existing_resources)
            for sc in authz["scopes"]:
                sc_name = str(sc.get("name") or "").strip()
                if not sc_name:
                    continue
                add_item("scope", str(sc.get("id") or sc_name), sc_name, {"description": sc.get("displayName") or f"Keycloak scope ({cname})"}, sc_name.lower() in existing_scopes)
            for perm in authz["permissions"]:
                perm_name = str(perm.get("name") or "").strip()
                if not perm_name:
                    continue
                status, warn = _classify_policy(perm)
                add_item("permission", str(perm.get("id") or perm_name), perm_name, {"description": perm.get("description") or "", "type": perm.get("type"), "decisionStrategy": perm.get("decisionStrategy")}, perm_name.lower() in existing_permissions, warning=warn, force_status=status if status == "Unsupported" else None)
            for pol in authz["policies"]:
                pol_name = str(pol.get("name") or "").strip()
                if not pol_name:
                    continue
                status, warn = _classify_policy(pol)
                add_item("policy", str(pol.get("id") or pol_name), pol_name, {"description": pol.get("description") or "", "type": pol.get("type"), "logic": pol.get("logic")}, pol_name.lower() in existing_policies, warning=warn, force_status=status if status == "Unsupported" else None)

    for item in items:
        db.add(item)

    run.total_items = len(items)
    run.new_count = sum(1 for i in items if i.status == "New")
    run.conflict_count = sum(1 for i in items if i.status == "Conflict")
    run.unsupported_count = sum(1 for i in items if i.status == "Unsupported")

    db.add(AuditEvent(
        actor=actor_subject,
        action="authz-discovery:scan",
        target=run.id,
        result="Changed",
        source="Keycloak Admin API",
        category="Discovery",
        metadata_json={"total": run.total_items, "new": run.new_count, "conflicts": run.conflict_count, "unsupported": run.unsupported_count},
    ))
    db.commit()
    return run


def stage_connector_bundle(db: Session, actor_subject: str, connector_name: str, bundle: dict) -> AuthzDiscoveryRun:
    """Stage an external connector JSON authorization bundle (roles, resources, scopes, permissions, policies) for review."""
    run = AuthzDiscoveryRun(
        connector=connector_name[:40] or "connector",
        source_ref=str(bundle.get("source") or connector_name)[:240],
        status="PendingReview",
        actor=actor_subject,
    )
    db.add(run)
    db.flush()

    existing = {
        "role": {r.name.lower() for r in db.scalars(select(Role)).all()},
        "resource": {r.name.lower() for r in db.scalars(select(Resource)).all()},
        "scope": {s.name.lower() for s in db.scalars(select(Scope)).all()},
        "permission": {p.name.lower() for p in db.scalars(select(Permission)).all()},
        "policy": {p.name.lower() for p in db.scalars(select(Policy)).all()},
    }

    items: list[AuthzDiscoveryItem] = []
    for plural, kind in (("roles", "role"), ("resources", "resource"), ("scopes", "scope"), ("permissions", "permission"), ("policies", "policy")):
        for entry in bundle.get(plural) or []:
            if not isinstance(entry, dict) or not entry.get("name"):
                continue
            name = str(entry["name"]).strip()
            exists = name.lower() in existing[kind]
            unsupported = bool(entry.get("unsupported")) or entry.get("type") in UNSUPPORTED_KC_POLICY_TYPES
            status = "Unsupported" if unsupported else ("Conflict" if exists else "New")
            warning = (
                "Unsupported policy condition detected; cannot be imported automatically."
                if unsupported
                else (f"Existing {kind} '{name}' found; review required before overwriting." if exists else None)
            )
            items.append(AuthzDiscoveryItem(
                run_id=run.id,
                item_kind=kind,
                external_id=str(entry.get("id") or name)[:240],
                name=name[:240],
                payload=entry,
                status=status,
                review_action="Skip" if status in {"Conflict", "Unsupported"} else "Approve",
                warning=warning,
            ))

    for item in items:
        db.add(item)
    run.total_items = len(items)
    run.new_count = sum(1 for i in items if i.status == "New")
    run.conflict_count = sum(1 for i in items if i.status == "Conflict")
    run.unsupported_count = sum(1 for i in items if i.status == "Unsupported")
    db.add(AuditEvent(actor=actor_subject, action="authz-discovery:stage-bundle", target=run.id, result="Changed", source=connector_name, category="Discovery", metadata_json={"total": run.total_items}))
    db.commit()
    return run


def apply_discovery_run(db: Session, run_id: str, app_id: str, actor_subject: str, overwrite_conflicts: bool = False) -> dict:
    """Apply ONLY approved, supported discovery items. Never silently imports unsupported conditions or overwrites without consent."""
    run = db.get(AuthzDiscoveryRun, run_id)
    if not run:
        raise HTTPException(status_code=404, detail="Discovery run not found")
    items = db.scalars(select(AuthzDiscoveryItem).where(AuthzDiscoveryItem.run_id == run_id)).all()
    imported = skipped = blocked_unsupported = 0

    for item in items:
        if item.status == "Unsupported":
            item.review_action = "Skip"
            blocked_unsupported += 1
            continue
        if item.review_action != "Approve":
            skipped += 1
            continue
        if item.status == "Conflict" and not overwrite_conflicts:
            skipped += 1
            continue

        payload = item.payload or {}
        if item.item_kind == "role":
            role = db.scalar(select(Role).where(Role.name == item.name))
            if not role:
                db.add(Role(name=item.name, description=str(payload.get("description") or ""), status="Active", type="Custom", external_source=run.connector, external_id=item.external_id))
                imported += 1
            elif overwrite_conflicts and role.type != "System":
                role.description = str(payload.get("description") or role.description)
                imported += 1
        elif item.item_kind == "resource":
            res_name = to_snake_case(item.name)
            res = db.scalar(select(Resource).where(func.lower(Resource.name) == res_name))
            actions = list(dict.fromkeys(to_snake_case(a) for a in (payload.get("actions") or []) if a))
            if not res:
                res = Resource(name=res_name, description=str(payload.get("description") or ""), status="Active", type="API resource", tags=actions)
                db.add(res)
                db.flush()
                imported += 1
            elif overwrite_conflicts:
                res.tags = sorted({to_snake_case(a) for a in (res.tags or [])} | set(actions))
                imported += 1
            for action_name in actions:
                act = db.scalar(select(Action).where(func.lower(Action.name) == action_name))
                if not act:
                    act = Action(name=action_name, description=f"{action_name} action", status="Active", type="Action")
                    db.add(act)
                    db.flush()
                link = db.scalar(select(ResourceAction).where(ResourceAction.resource_id == res.id, ResourceAction.action_id == act.id))
                if not link:
                    link = ResourceAction(resource_id=res.id, action_id=act.id)
                    db.add(link)
                    db.flush()
                pname = f"{to_snake_case(res.name)}:{action_name}"
                if not db.scalar(select(Permission).where(func.lower(Permission.name) == pname)):
                    db.add(Permission(name=pname, description=f"{action_name} {res_name}", status="Active", type="Resource action", resource_action_id=link.id))
        elif item.item_kind == "scope":
            existing_scope = db.scalar(select(Scope).where(Scope.name == item.name))
            if not existing_scope:
                db.add(Scope(name=item.name, description=str(payload.get("description") or ""), status="Active", type="Custom"))
                imported += 1
        elif item.item_kind == "permission":
            pname = normalize_permission_name(item.name)
            existing_perm = db.scalar(select(Permission).where(func.lower(Permission.name) == pname))
            if not existing_perm:
                db.add(Permission(name=pname, description=str(payload.get("description") or ""), status="Draft", type="Imported"))
                imported += 1
        elif item.item_kind == "policy":
            existing_pol = db.scalar(select(Policy).where(Policy.name == item.name))
            effect = "Deny" if str(payload.get("logic") or "").upper() == "NEGATIVE" else "Allow"
            if not existing_pol:
                db.add(Policy(name=item.name, description=str(payload.get("description") or ""), status="Draft", type="Imported", effect=effect))
                imported += 1

        item.status = "Imported"

    run.status = "Applied"
    run.imported_count = imported
    run.applied_at = datetime.now(timezone.utc)
    db.add(AuditEvent(
        actor=actor_subject,
        action="authz-discovery:apply",
        target=run.id,
        result="Changed",
        source=run.connector,
        category="Discovery",
        metadata_json={"imported": imported, "skipped": skipped, "blockedUnsupported": blocked_unsupported, "overwriteConflicts": overwrite_conflicts},
    ))
    cache.invalidate_app(app_id)
    db.commit()
    return {"runId": run.id, "imported": imported, "skipped": skipped, "blockedUnsupported": blocked_unsupported}
