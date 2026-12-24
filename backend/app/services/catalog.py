import re
from urllib.parse import urljoin, urlsplit
import httpx
from sqlalchemy import func, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session
from fastapi import HTTPException
from pydantic import ValidationError
from app.api.schemas import ApplicationIntegrationConfig, RecordPatch, RecordRead, RecordWrite
from app.core.audit import redact_sensitive
from app.core.config import get_settings
from app.core.naming import is_snake_case_identifier, normalize_permission_name, to_snake_case
from app.core.security import Principal, decrypt, encrypt
from app.models import central as c, tenant as t
from app.services.cache import cache
from app.services.identity_brokering import IdentityBroker
from app.services.provisioning import has_immutable_assignment, role_has_immutable_references, scope_has_immutable_references
from app.services.tenants import ensure_primary_application, provision_database, resolve_app_id, tenant_db
from app.services.vault_client import build_outbound_auth_headers


CENTRAL_MODELS = {"applications": c.Application, "identity-providers": c.IdentityProvider}
TENANT_MODELS = {"users": t.User, "groups": t.Group, "roles": t.Role, "permissions": t.Permission, "resources": t.Resource, "scopes": t.Scope, "policies": t.Policy}
ALL_KINDS = set(CENTRAL_MODELS) | set(TENANT_MODELS)


def check_application_connection(app_id: str, central: Session) -> dict:
    app = central.get(c.Application, app_id)
    if not app:
        raise HTTPException(status_code=404, detail="Application not found")
    config = app.config or {}
    base_url = config.get("backendBaseUrl") or ""
    health_path = config.get("healthCheckEndpoint") or ""
    if not base_url or not health_path:
        return {"success": False, "message": "Configure a backend URL and health-check path first", "statusCode": None}
    try:
        base = urlsplit(base_url)
        target_url = urljoin(base_url.rstrip("/") + "/", health_path)
        target = urlsplit(target_url)
        valid = (
            base.scheme in {"http", "https"}
            and bool(base.hostname)
            and not base.username
            and not base.password
            and not base.fragment
            and health_path.startswith("/")
            and not health_path.startswith("//")
            and ".." not in health_path.split("/")
            and target.scheme == base.scheme
            and target.netloc == base.netloc
        )
    except ValueError:
        valid = False
    if not valid:
        return {"success": False, "message": "Saved backend URL or health-check path is invalid", "statusCode": None}
    auth_headers, auth_error = build_outbound_auth_headers(app)
    if auth_error:
        return {"success": False, "message": f"Credential error: {auth_error}", "statusCode": None}
    try:
        with httpx.Client(timeout=3.0, follow_redirects=False, trust_env=False) as client:
            with client.stream("GET", target_url, headers=auth_headers) as response:
                status_code = response.status_code
    except (httpx.RequestError, httpx.InvalidURL):
        return {"success": False, "message": "Cannot reach the saved backend health endpoint from the RBAC server", "statusCode": None}
    if 200 <= status_code < 300:
        auth_method = getattr(app, "auth_method", "None") or "None"
        suffix = f" (authenticated via {auth_method})" if auth_method != "None" else ""
        return {"success": True, "message": f"Connection successful{suffix}", "statusCode": status_code}
    return {"success": False, "message": f"Health endpoint returned HTTP {status_code}", "statusCode": status_code}


def _application_config(config: dict) -> dict:
    try:
        return ApplicationIntegrationConfig.model_validate(config).model_dump()
    except ValidationError as exc:
        messages = [f"{'.'.join(str(part) for part in error['loc'])}: {error['msg']}" for error in exc.errors()]
        raise HTTPException(status_code=422, detail="; ".join(messages)) from exc


def serialize(item, app_id: str) -> RecordRead:
    config = redact_sensitive({k: v for k, v in (item.config or {}).items() if "secret" not in k.lower() and "password" not in k.lower() and "token" not in k.lower()})
    if isinstance(item, t.Policy):
        config = {
            **config,
            "effect": item.effect,
            "priority": str(item.priority),
            "unconditional": "true" if item.unconditional else "false",
            "allowWithoutRole": "true" if item.allow_without_role else "false",
        }
    if isinstance(item, t.User):
        config = {
            **config,
            "accessRevoked": "true" if getattr(item, "access_revoked", False) else "false",
            "provisionedAt": item.provisioned_at.isoformat() if getattr(item, "provisioned_at", None) else "",
        }
    return RecordRead(
        id=item.id,
        name=item.name,
        description=item.description,
        status=item.status,
        type=item.type,
        detail=item.detail,
        appId=app_id,
        updatedAt=item.updated_at,
        config=config,
        tags=item.tags or [],
        owner=config.get("owner"),
    )


def _model(kind: str):
    if kind not in ALL_KINDS:
        raise HTTPException(status_code=404, detail="Unknown collection")
    return CENTRAL_MODELS.get(kind) or TENANT_MODELS[kind]


def _safe_config(config: dict) -> tuple[dict, str | None]:
    clean, secret = {}, None
    for key, value in config.items():
        if key.lower() in {"secret", "clientsecret", "client_secret", "password", "bindpassword", "apitoken", "api_token"}:
            if value:
                secret = encrypt(str(value))
        else:
            clean[key] = value
    return clean, secret


def _effective_app_id(app_id: str | None, central: Session) -> str:
    if app_id and app_id not in {"global", "default", "primary"}:
        return app_id
    if get_settings().single_application_mode:
        return ensure_primary_application(central).id
    return "global"


def _enrich_tenant_records(kind: str, records: list[RecordRead], db: Session) -> list[RecordRead]:
    """Attach live counts and mapped group/role names from PostgreSQL so UI tables never show stale dashes."""
    if not records:
        return records
    if kind == "groups":
        roles_by_id = {r.id: r.name for r in db.scalars(select(t.Role)).all()}
        users_by_id = {u.id: u.name for u in db.scalars(select(t.User)).all()}
        members_by_group: dict[str, list[str]] = {}
        for ug in db.scalars(select(t.UserGroup)).all():
            if ug.user_id in users_by_id:
                members_by_group.setdefault(ug.group_id, []).append(users_by_id[ug.user_id])
        roles_by_group: dict[str, set[str]] = {}
        for gm in db.scalars(select(t.GroupRoleMapping)).all():
            if gm.role_id in roles_by_id:
                roles_by_group.setdefault(gm.group_id, set()).add(roles_by_id[gm.role_id])
        for grsa in db.scalars(select(t.GroupRoleScopeAssignment)).all():
            if grsa.role_id in roles_by_id:
                roles_by_group.setdefault(grsa.group_id, set()).add(roles_by_id[grsa.role_id])
        for rec in records:
            members = sorted(set(members_by_group.get(rec.id, [])))
            mapped_roles = sorted(roles_by_group.get(rec.id, set()))
            rec.count = len(members)
            rec.config = {**rec.config, "memberNames": ", ".join(members), "mappedRoles": ", ".join(mapped_roles)}
    elif kind == "users":
        groups_by_id = {g.id: g.name for g in db.scalars(select(t.Group)).all()}
        roles_by_id = {r.id: r.name for r in db.scalars(select(t.Role)).all()}
        groups_by_user: dict[str, list[str]] = {}
        for ug in db.scalars(select(t.UserGroup)).all():
            if ug.group_id in groups_by_id:
                groups_by_user.setdefault(ug.user_id, []).append(groups_by_id[ug.group_id])
        roles_by_user: dict[str, set[str]] = {}
        for ur in db.scalars(select(t.UserRole)).all():
            if ur.role_id in roles_by_id:
                roles_by_user.setdefault(ur.user_id, set()).add(roles_by_id[ur.role_id])
        for rsa in db.scalars(select(t.RoleScopeAssignment)).all():
            if rsa.role_id in roles_by_id:
                roles_by_user.setdefault(rsa.user_id, set()).add(roles_by_id[rsa.role_id])
        for rec in records:
            member_groups = sorted(set(groups_by_user.get(rec.id, [])))
            assigned_roles = sorted(roles_by_user.get(rec.id, set()))
            rec.count = len(assigned_roles)
            rec.config = {**rec.config, "memberGroups": ", ".join(member_groups), "assignedRoles": ", ".join(assigned_roles)}
    elif kind == "roles":
        counts: dict[str, int] = {}
        for model_cls in (t.UserRole, t.RoleScopeAssignment, t.GroupRoleMapping, t.GroupRoleScopeAssignment):
            for row in db.scalars(select(model_cls)).all():
                counts[row.role_id] = counts.get(row.role_id, 0) + 1
        for rec in records:
            rec.count = counts.get(rec.id, 0)
    elif kind == "resources":
        counts = {}
        for ra in db.scalars(select(t.ResourceAction)).all():
            counts[ra.resource_id] = counts.get(ra.resource_id, 0) + 1
        for rec in records:
            rec.count = counts.get(rec.id, 0)
    return records


def list_records(kind: str, app_id: str | None, central: Session, page: int, page_size: int, search: str | None, status: str | None, sort: str) -> tuple[list[RecordRead], int]:
    model = _model(kind)
    if kind == "identity-providers":
        providers = IdentityBroker().list_existing()
        rows = [
            RecordRead(
                id=item["alias"],
                name=item["name"],
                description="Managed in Keycloak",
                status="Active" if item["enabled"] else "Paused",
                type=item["type"],
                appId="global",
                config={
                    "source": "Keycloak",
                    "alias": item["alias"],
                    "brokerCallbackUrl": f"{get_settings().issuer}/broker/{item['alias']}/endpoint",
                },
            )
            for item in providers
        ]
        if search:
            rows = [row for row in rows if search.lower() in f"{row.name} {row.id} {row.type}".lower()]
        if status:
            rows = [row for row in rows if row.status == status]
        rows.sort(key=lambda row: row.name.lower())
        return rows[(page - 1) * page_size:page * page_size], len(rows)

    if kind in CENTRAL_MODELS:
        stmt = select(model)
        if search:
            stmt = stmt.where(model.name.ilike(f"%{search}%"))
        if status:
            stmt = stmt.where(model.status == status)
        stmt = stmt.order_by(model.name if sort == "name" else model.updated_at.desc())
        total = central.scalar(select(func.count()).select_from(stmt.subquery())) or 0
        rows = central.scalars(stmt.offset((page - 1) * page_size).limit(page_size)).all()
        return [serialize(row, row.id if kind == "applications" else getattr(row, "application_id", "global")) for row in rows], total

    target_app_id = _effective_app_id(app_id, central)
    if target_app_id == "global":
        results: list[RecordRead] = []
        for app in central.scalars(select(c.Application).where(c.Application.status.in_(["Active", "Draft"]))).all():
            with tenant_db(app.id, central) as db:
                stmt = select(model)
                if search:
                    stmt = stmt.where(model.name.ilike(f"%{search}%"))
                if status:
                    stmt = stmt.where(model.status == status)
                results.extend(serialize(row, app.id) for row in db.scalars(stmt.limit(100)).all())
        results.sort(key=lambda row: row.name.lower() if sort == "name" else row.updatedAt, reverse=sort != "name")
        return results[(page - 1) * page_size:page * page_size], len(results)

    with tenant_db(target_app_id, central) as db:
        stmt = select(model)
        if search:
            stmt = stmt.where(model.name.ilike(f"%{search}%"))
        if status:
            stmt = stmt.where(model.status == status)
        stmt = stmt.order_by(model.name if sort == "name" else model.updated_at.desc())
        total = db.scalar(select(func.count()).select_from(stmt.subquery())) or 0
        rows = db.scalars(stmt.offset((page - 1) * page_size).limit(page_size)).all()
        return _enrich_tenant_records(kind, [serialize(row, target_app_id) for row in rows], db), total


def _apply(item, data: dict) -> None:
    for key in ("name", "description", "status", "type", "detail", "tags"):
        if key in data and data[key] is not None:
            setattr(item, key, data[key])
    if "config" in data and data["config"] is not None:
        clean, secret = _safe_config(data["config"])
        item.config = {**(item.config or {}), **clean}
        if secret and hasattr(item, "encrypted_secret"):
            item.encrypted_secret = secret
    if data.get("owner"):
        item.config = {**(item.config or {}), "owner": data["owner"]}


def _find_canonical_resource(db: Session, raw_name: str | None) -> t.Resource | None:
    if not raw_name:
        return None
    normalized = to_snake_case(raw_name)
    exact = db.scalar(select(t.Resource).where(t.Resource.name == normalized))
    if exact:
        return exact
    for row in db.scalars(select(t.Resource)).all():
        if to_snake_case(row.name) == normalized:
            return row
    return None


def _find_canonical_action(db: Session, raw_name: str | None) -> t.Action | None:
    if not raw_name:
        return None
    normalized = to_snake_case(raw_name)
    exact = db.scalar(select(t.Action).where(t.Action.name == normalized))
    if exact:
        return exact
    for row in db.scalars(select(t.Action)).all():
        if to_snake_case(row.name) == normalized:
            return row
    return None


def _ensure_singleton_resource(db: Session, name: str, exclude_id: str | None = None) -> str:
    canonical = to_snake_case(name)
    if not canonical or not is_snake_case_identifier(canonical):
        raise HTTPException(status_code=422, detail=f"Invalid resource name: {name} (must be snake_case)")
    for row in db.scalars(select(t.Resource)).all():
        if exclude_id and row.id == exclude_id:
            continue
        if to_snake_case(row.name) == canonical:
            raise HTTPException(status_code=409, detail=f"Resource '{canonical}' already exists (singleton snake_case)")
    return canonical


def _ensure_singleton_permission(db: Session, name: str, exclude_id: str | None = None) -> str:
    canonical = normalize_permission_name(name)
    if not canonical or not re.fullmatch(r"[a-z][a-z0-9_]*(:[a-z][a-z0-9_]*)?", canonical):
        raise HTTPException(status_code=422, detail=f"Invalid permission name: {name} (must be resource:action snake_case)")
    for row in db.scalars(select(t.Permission)).all():
        if exclude_id and row.id == exclude_id:
            continue
        if normalize_permission_name(row.name) == canonical:
            raise HTTPException(status_code=409, detail=f"Permission '{canonical}' already exists (singleton snake_case)")
    return canonical


def _ensure_singleton_policy(db: Session, name: str, exclude_id: str | None = None) -> str:
    canonical = to_snake_case(name)
    if not canonical or not is_snake_case_identifier(canonical):
        raise HTTPException(status_code=422, detail=f"Invalid policy name: {name} (must be snake_case)")
    for row in db.scalars(select(t.Policy)).all():
        if exclude_id and row.id == exclude_id:
            continue
        if to_snake_case(row.name) == canonical:
            raise HTTPException(status_code=409, detail=f"Policy '{canonical}' already exists (singleton snake_case)")
    return canonical


def _sync_resource_actions(db: Session, resource: t.Resource, tags: list[str]) -> None:
    normalized_tags = list(dict.fromkeys(to_snake_case(raw) for raw in tags if str(raw or "").strip()))
    resource.tags = normalized_tags
    existing = db.scalars(select(t.ResourceAction).where(t.ResourceAction.resource_id == resource.id)).all()
    for link in existing:
        action = db.get(t.Action, link.action_id)
        if action and to_snake_case(action.name) not in normalized_tags:
            db.delete(link)
    db.flush()
    canonical_res = to_snake_case(resource.name)
    for name in normalized_tags:
        if not is_snake_case_identifier(name):
            raise HTTPException(status_code=422, detail=f"Invalid action: {name}")
        action = _find_canonical_action(db, name)
        if not action:
            action = t.Action(name=name, description=f"{name} action", status="Active", type="Action")
            db.add(action)
            db.flush()
        link = db.scalar(select(t.ResourceAction).where(t.ResourceAction.resource_id == resource.id, t.ResourceAction.action_id == action.id))
        if not link:
            link = t.ResourceAction(resource_id=resource.id, action_id=action.id)
            db.add(link)
            db.flush()
        permission_name = f"{canonical_res}:{name}"
        existing_perm = db.scalar(select(t.Permission).where(t.Permission.resource_action_id == link.id))
        if not existing_perm:
            by_name = db.scalar(select(t.Permission).where(func.lower(t.Permission.name) == permission_name))
            if by_name:
                by_name.name = permission_name
                by_name.resource_action_id = link.id
            else:
                db.add(t.Permission(name=permission_name, description=f"{name} {canonical_res}", status="Active", type="Resource action", resource_action_id=link.id))


def _sync_role_grants(db: Session, role: t.Role, tags: list[str]) -> None:
    db.query(t.RolePermission).filter(t.RolePermission.role_id == role.id).delete()
    seen: set[str] = set()
    for raw_name in tags:
        name = normalize_permission_name(raw_name)
        permission = db.scalar(select(t.Permission).where(func.lower(t.Permission.name) == name, t.Permission.status == "Active"))
        if not permission:
            raise HTTPException(status_code=422, detail=f"Unknown permission: {raw_name}")
        if permission.id not in seen:
            seen.add(permission.id)
            db.add(t.RolePermission(role_id=role.id, permission_id=permission.id))


def _sync_permission(db: Session, permission: t.Permission) -> None:
    resource_name = (permission.config or {}).get("mapping")
    action_name = permission.detail
    resource = _find_canonical_resource(db, resource_name) if resource_name else None
    action = _find_canonical_action(db, action_name) if action_name else None
    if not resource or not action:
        raise HTTPException(status_code=422, detail="Choose an existing resource and action")
    link = db.scalar(select(t.ResourceAction).where(t.ResourceAction.resource_id == resource.id, t.ResourceAction.action_id == action.id))
    if not link:
        raise HTTPException(status_code=422, detail="Action is not available on this resource")
    permission.resource_action_id = link.id
    canonical_name = f"{to_snake_case(resource.name)}:{to_snake_case(action.name)}"
    permission.name = _ensure_singleton_permission(db, canonical_name, exclude_id=permission.id)


def _sync_group_mapping(db: Session, group: t.Group) -> None:
    role_name = (group.config or {}).get("owner")
    if not role_name:
        return
    role = db.scalar(select(t.Role).where(t.Role.name == role_name))
    if not role or role.type == "System" or role.status != "Active":
        raise HTTPException(status_code=422, detail="Mapped role does not exist")
    if not db.scalar(select(t.GroupRoleMapping).where(t.GroupRoleMapping.group_id == group.id, t.GroupRoleMapping.role_id == role.id)):
        db.add(t.GroupRoleMapping(group_id=group.id, role_id=role.id))


def _sync_user_role(db: Session, user: t.User, actor: Principal) -> None:
    role_name = (user.config or {}).get("owner")
    if not role_name:
        return
    role = db.scalar(select(t.Role).where(t.Role.name == role_name, t.Role.status == "Active"))
    if not role or role.type == "System":
        raise HTTPException(status_code=422, detail="Choose an active custom role")
    if user.subject == actor.subject and get_settings().environment != "development":
        raise HTTPException(status_code=403, detail="Self-assignment is not allowed")
    if has_immutable_assignment(db, user.id):
        existing_immutable = db.scalar(select(t.UserRole).where(t.UserRole.user_id == user.id, t.UserRole.is_immutable.is_(True)))
        if existing_immutable and existing_immutable.role_id != role.id:
            db.add(t.AuditEvent(actor=actor.subject, action="assignment:immutable-modify-blocked", target=user.id, result="Denied", source="Admin API", category="Security"))
            db.commit()
            raise HTTPException(status_code=403, detail="Cannot overwrite a system-managed immutable role assignment")
        # Preserve immutable assignments; only remove mutable rows if replacing non-immutable grants.
        db.query(t.UserRole).filter(t.UserRole.user_id == user.id, t.UserRole.is_immutable.is_(False)).delete()
        if not db.scalar(select(t.UserRole.id).where(t.UserRole.user_id == user.id, t.UserRole.role_id == role.id)):
            db.add(t.UserRole(user_id=user.id, role_id=role.id, assigned_by=actor.subject))
        return
    db.query(t.UserRole).filter(t.UserRole.user_id == user.id).delete()
    db.add(t.UserRole(user_id=user.id, role_id=role.id, assigned_by=actor.subject))


def _sync_policy(db: Session, policy: t.Policy) -> None:
    cfg = policy.config or {}
    effect = cfg.get("effect", "Deny")
    if effect not in {"Allow", "Deny"}:
        raise HTTPException(status_code=422, detail="Invalid policy effect")
    policy.effect = effect

    try:
        policy.priority = max(1, min(int(cfg.get("priority", policy.priority or 100)), 10000))
    except (ValueError, TypeError):
        policy.priority = 100

    unconditional = str(cfg.get("unconditional", "false")).lower() == "true" or (policy.type == "Unconditional")
    policy.unconditional = unconditional
    policy.allow_without_role = str(cfg.get("allowWithoutRole", "false")).lower() == "true"

    resource_name = cfg.get("mapping")
    if resource_name:
        resource = db.scalar(select(t.Resource).where(t.Resource.name == resource_name))
        if not resource:
            raise HTTPException(status_code=422, detail="Policy resource does not exist")
        policy.resource_id = resource.id
    else:
        policy.resource_id = None

    action_name = cfg.get("action")
    if action_name:
        action = db.scalar(select(t.Action).where(t.Action.name == action_name))
        policy.action_id = action.id if action else None

    role_name = cfg.get("role")
    if role_name:
        role = db.scalar(select(t.Role).where(t.Role.name == role_name))
        policy.role_id = role.id if role else None

    group_name = cfg.get("group")
    if group_name:
        group = db.scalar(select(t.Group).where(t.Group.name == group_name))
        policy.group_id = group.id if group else None

    scope_val = cfg.get("scopeInstance")
    if scope_val:
        inst = db.scalar(select(t.ScopeInstance).where(t.ScopeInstance.value == scope_val))
        policy.scope_instance_id = inst.id if inst else None

    policy.subject_id = str(cfg.get("subject") or "").strip() or None

    db.query(t.PolicyCondition).filter(t.PolicyCondition.policy_id == policy.id).delete()
    if unconditional:
        return
    if not policy.detail:
        raise HTTPException(status_code=422, detail="A policy condition is required unless policy is unconditional")
    pattern = re.compile(
        r"^\s*([a-zA-Z][\w.]*)\s*(>=|<=|!=|=|>|<|in|not_in|contains|starts_with|exists)\s*(.+?)\s*$",
        flags=re.IGNORECASE,
    )
    operators = {
        "=": "eq",
        "!=": "ne",
        ">": "gt",
        ">=": "gte",
        "<": "lt",
        "<=": "lte",
        "in": "in",
        "not_in": "not_in",
        "contains": "contains",
        "starts_with": "starts_with",
        "exists": "exists",
    }
    for expression in re.split(r"\s+AND\s+", policy.detail, flags=re.IGNORECASE):
        match = pattern.fullmatch(expression)
        if not match:
            raise HTTPException(status_code=422, detail=f"Unsupported condition: {expression}")
        attribute, operator, value = match.groups()
        if not any(attribute.startswith(f"{p}.") for p in ("user", "resource", "request", "client", "time", "trusted")):
            attribute = f"request.{attribute}"
        db.add(t.PolicyCondition(policy_id=policy.id, attribute=attribute, operator=operators[operator.lower()], expected_value=value.strip()))


def create_record(kind: str, body: RecordWrite, central: Session, actor: Principal) -> RecordRead:
    model = _model(kind)
    data = body.model_dump()
    if kind == "applications":
        data["config"] = _application_config(body.config)
        slug = re.sub(r"[^a-z0-9]+", "-", body.name.lower()).strip("-")[:90]
        item = c.Application(slug=slug, owner_subject=actor.subject)
        _apply(item, data)
        central.add(item)
        try:
            central.flush()
            provision_database(item, central)
            central.add(c.PlatformAuditLog(actor_subject=actor.subject, action="application:create", target=item.id, result="Changed", metadata_json=redact_sensitive({"name": body.name})))
            central.commit()
        except Exception:
            central.rollback()
            raise
        return serialize(item, item.id)

    if kind in CENTRAL_MODELS:
        app_id = "global"
        item = model()
        broker = None
        representation = None
        if kind == "identity-providers":
            item.alias = re.sub(r"[^a-z0-9]+", "-", body.name.lower()).strip("-")[:110]
            broker = IdentityBroker()
            representation, issuer, callback = broker.prepare(item.alias, body.name, body.type, body.config, str(body.config.get("clientSecret") or ""), body.status)
        _apply(item, data)
        if kind == "identity-providers":
            item.config = {**item.config, "url": issuer, "brokerCallbackUrl": callback}
        central.add(item)
        central.add(c.PlatformAuditLog(actor_subject=actor.subject, action=f"{kind}:create", target=body.name, result="Changed"))
        broker_created = False
        try:
            central.flush()
            if broker and representation:
                broker.create(representation)
                broker_created = True
            central.commit()
        except IntegrityError as exc:
            central.rollback()
            if broker_created:
                broker.delete(item.alias)
            raise HTTPException(status_code=409, detail="Record already exists") from exc
        except Exception:
            central.rollback()
            if broker_created:
                broker.delete(item.alias)
            raise
        return serialize(item, app_id)

    app_id = resolve_app_id(body.appId, central) if get_settings().single_application_mode else (body.appId or "global")
    if app_id == "global":
        raise HTTPException(status_code=400, detail="Select an application workspace")
    with tenant_db(app_id, central) as db:
        item = model()
        _apply(item, data)
        if kind == "resources":
            item.name = _ensure_singleton_resource(db, item.name)
        if kind == "permissions":
            item.name = _ensure_singleton_permission(db, item.name)
        if kind == "policies":
            item.name = _ensure_singleton_policy(db, item.name)
        if kind == "users":
            item.subject = str(body.config.get("subject") or body.description)
            item.email = body.description if "@" in body.description else None
        if kind == "groups":
            item.external_id = body.config.get("mapping") or None
        if kind == "policies":
            item.effect = body.config.get("effect") or "Deny"
        db.add(item)
        try:
            db.flush()
            if kind == "resources":
                _sync_resource_actions(db, item, body.tags)
            if kind == "roles":
                _sync_role_grants(db, item, body.tags)
            if kind == "permissions":
                _sync_permission(db, item)
            if kind == "users":
                _sync_user_role(db, item, actor)
            if kind == "groups":
                _sync_group_mapping(db, item)
            if kind == "policies":
                _sync_policy(db, item)
            db.add(t.AuditEvent(actor=actor.subject, action=f"{kind}:create", target=item.id, result="Changed", source="Admin API", category="Configuration", metadata_json=redact_sensitive({"name": item.name})))
            cache.invalidate_app(app_id)
            db.commit()
        except IntegrityError as exc:
            db.rollback()
            raise HTTPException(status_code=409, detail="Record already exists") from exc
        return serialize(item, app_id)


def update_record(kind: str, id: str, body: RecordPatch, app_id: str | None, central: Session, actor: Principal) -> RecordRead:
    model = _model(kind)
    data = body.model_dump(exclude_unset=True)
    if kind in CENTRAL_MODELS:
        item = central.get(model, id)
        if not item:
            raise HTTPException(status_code=404, detail="Record not found")
        if kind == "applications" and "config" in data:
            data["config"] = _application_config({**(item.config or {}), **data["config"]})
        if kind == "identity-providers":
            config = {**(item.config or {}), **(body.config or {})}
            secret = str((body.config or {}).get("clientSecret") or (decrypt(item.encrypted_secret) if item.encrypted_secret else ""))
            broker = IdentityBroker()
            representation, issuer, callback = broker.prepare(item.alias, body.name or item.name, body.type or item.type, config, secret, body.status or item.status)
            broker.update(item.alias, representation)
        _apply(item, data)
        if kind == "identity-providers":
            item.config = {**item.config, "url": issuer, "brokerCallbackUrl": callback}
        central.add(c.PlatformAuditLog(actor_subject=actor.subject, action=f"{kind}:update", target=id, result="Changed"))
        central.commit()
        return serialize(item, id if kind == "applications" else getattr(item, "application_id", "global"))

    target_app_id = _effective_app_id(app_id, central)
    if target_app_id == "global":
        raise HTTPException(status_code=400, detail="Select an application workspace")
    with tenant_db(target_app_id, central) as db:
        item = db.get(model, id)
        if not item:
            raise HTTPException(status_code=404, detail="Record not found")
        if kind == "roles" and item.type in {"System", "Built-in"}:
            raise HTTPException(status_code=403, detail="System roles cannot be changed")
        if kind == "scopes" and item.type in {"System", "Built-in"}:
            raise HTTPException(status_code=403, detail="System scopes cannot be changed")
        if kind == "policies" and item.type in {"System", "Built-in"}:
            raise HTTPException(status_code=403, detail="System policies cannot be changed")
        _apply(item, data)
        if kind == "resources" and "name" in data:
            item.name = _ensure_singleton_resource(db, item.name, exclude_id=item.id)
        if kind == "permissions" and "name" in data:
            item.name = _ensure_singleton_permission(db, item.name, exclude_id=item.id)
        if kind == "policies" and "name" in data:
            item.name = _ensure_singleton_policy(db, item.name, exclude_id=item.id)
        if kind == "resources" and "tags" in data:
            _sync_resource_actions(db, item, data["tags"])
        if kind == "roles" and "tags" in data:
            _sync_role_grants(db, item, data["tags"])
        if kind == "permissions" and ("config" in data or "detail" in data):
            _sync_permission(db, item)
        if kind == "users" and ("config" in data or "owner" in data):
            _sync_user_role(db, item, actor)
        if kind == "groups" and ("config" in data or "owner" in data):
            _sync_group_mapping(db, item)
        if kind == "policies":
            _sync_policy(db, item)
        db.add(t.AuditEvent(actor=actor.subject, action=f"{kind}:update", target=id, result="Changed", source="Admin API", category="Configuration", metadata_json=redact_sensitive({"name": item.name})))
        cache.invalidate_app(target_app_id)
        db.commit()
        return serialize(item, target_app_id)


def delete_record(kind: str, id: str, app_id: str | None, central: Session, actor: Principal) -> None:
    model = _model(kind)
    if kind == "applications":
        raise HTTPException(status_code=405, detail="Application deletion requires an explicit deprovisioning workflow")
    if kind in CENTRAL_MODELS:
        item = central.get(model, id)
        if not item:
            raise HTTPException(status_code=404, detail="Record not found")
        if kind == "identity-providers":
            IdentityBroker().delete(item.alias)
        central.delete(item)
        central.add(c.PlatformAuditLog(actor_subject=actor.subject, action=f"{kind}:delete", target=id, result="Changed"))
        central.commit()
        return
    target_app_id = _effective_app_id(app_id, central)
    if target_app_id == "global":
        raise HTTPException(status_code=400, detail="Select an application workspace")
    with tenant_db(target_app_id, central) as db:
        item = db.get(model, id)
        if not item:
            raise HTTPException(status_code=404, detail="Record not found")
        if kind == "roles" and item.type in {"System", "Built-in"}:
            raise HTTPException(status_code=403, detail="System roles cannot be deleted")
        if kind == "scopes" and item.type in {"System", "Built-in"}:
            raise HTTPException(status_code=403, detail="System scopes cannot be deleted")
        if kind == "policies" and item.type in {"System", "Built-in"}:
            raise HTTPException(status_code=403, detail="System policies cannot be deleted")
        if kind == "roles" and role_has_immutable_references(db, item.id):
            db.add(t.AuditEvent(actor=actor.subject, action="role:delete-blocked-immutable", target=id, result="Denied", source="Admin API", category="Security"))
            db.commit()
            raise HTTPException(status_code=409, detail="Cannot delete role referenced by immutable assignments or provisioning rules")
        if kind == "scopes" and scope_has_immutable_references(db, item.id):
            db.add(t.AuditEvent(actor=actor.subject, action="scope:delete-blocked-immutable", target=id, result="Denied", source="Admin API", category="Security"))
            db.commit()
            raise HTTPException(status_code=409, detail="Cannot delete scope referenced by immutable assignments or provisioning rules")
        db.delete(item)
        db.add(t.AuditEvent(actor=actor.subject, action=f"{kind}:delete", target=id, result="Changed", source="Admin API", category="Configuration"))
        cache.invalidate_app(target_app_id)
        db.commit()
