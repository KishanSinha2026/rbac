import time
from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session
from app.api.schemas import AssignmentWrite, DecisionRequest, DecisionResponse, GroupRoleWrite, PermissionGrantWrite
from app.core.audit import redact_sensitive
from app.core.db import get_central_db
from app.core.security import Principal, current_principal, require_admin, require_tenant_access
from app.models.central import Application
from app.models.tenant import AuditEvent, AuthorizationDecision, Group, GroupRoleMapping, Permission, Role, RolePermission, RoleScopeAssignment, ScopeInstance, User, UserRole
from app.services.cache import cache
from app.services.decisions import evaluate, resolve_endpoint_action
from app.services.tenants import ensure_primary_application, resolve_app_id, tenant_db


router = APIRouter(tags=["Authorization"])


class EndpointDecisionRequest(BaseModel):
    appId: str = "primary"
    principal: str | None = None
    method: str = Field(min_length=3, max_length=10)
    path: str = Field(min_length=1, max_length=500)
    scope: str = ""
    context: dict = Field(default_factory=dict)


class EndpointSimulationRequest(BaseModel):
    appId: str = "primary"
    principal: str = Field(min_length=1)
    method: str = Field(min_length=3, max_length=10)
    path: str = Field(min_length=1, max_length=500)
    scope: str = ""
    context: dict = Field(default_factory=dict)


@router.post("/decisions", response_model=DecisionResponse)
def decide(body: DecisionRequest, request: Request, central: Session = Depends(get_central_db), actor: Principal = Depends(current_principal)):
    started = time.monotonic()
    app_id = resolve_app_id(body.appId, central)
    require_tenant_access(app_id, actor)
    if not actor.platform_admin and actor.subject != body.principal and actor.claims.get("service_account") is not True:
        raise HTTPException(status_code=403, detail="Cannot evaluate another principal")

    try:
        verified_issuer = actor.claims.get("iss") or None
        key = cache.key(app_id, body.principal, body.resource, body.action, body.scope, extra=verified_issuer or "")
        cached = cache.get(key, app_id=app_id) if not body.context else None
    except RuntimeError as exc:
        raise HTTPException(status_code=503, detail="Authorization unavailable") from exc

    app_record = central.get(Application, app_id)
    enf_mode = app_record.enforcement_mode if app_record else "Enforced"
    matched_policy_id = None

    with tenant_db(app_id, central) as db:
        if cached:
            result = DecisionResponse.model_validate(cached)
        else:
            result, matched_policy_id = evaluate(db, body, return_policy_id=True, verified_issuer=verified_issuer)
        duration_ms = int((time.monotonic() - started) * 1000)
        db.add(AuthorizationDecision(
            actor=actor.subject,
            subject=body.principal,
            tenant_key=actor.tenant_id,
            resource=body.resource,
            action=body.action,
            scope=body.scope,
            decision=result.decision,
            reason=result.reason,
            policy_id=matched_policy_id,
            duration_ms=duration_ms,
            cache_hit=bool(cached),
            enforcement_mode=enf_mode,
        ))
        db.add(AuditEvent(
            actor=actor.subject,
            subject=body.principal,
            tenant_key=actor.tenant_id,
            policy_id=matched_policy_id,
            action=f"{body.resource}:{body.action}",
            target=body.scope,
            result="Allowed" if result.decision == "ALLOW" else "Denied",
            source="Decision API",
            category="Authorization",
            duration_ms=duration_ms,
            ip_address=request.client.host if request.client else None,
            metadata_json=redact_sensitive({"matchedPolicy": result.matchedPolicy, "cacheHit": bool(cached), "enforcementMode": enf_mode}),
        ))
        db.commit()

    if not cached and not body.context:
        try:
            cache.set(key, result.model_dump())
        except RuntimeError as exc:
            raise HTTPException(status_code=503, detail="Authorization unavailable") from exc
    return result


@router.post("/decisions/check-endpoint", response_model=DecisionResponse)
def decide_endpoint(body: EndpointDecisionRequest, request: Request, central: Session = Depends(get_central_db), actor: Principal = Depends(current_principal)):
    """Automatically resolve HTTP method + path to registered resource + action and enforce RBAC."""
    started = time.monotonic()
    app = ensure_primary_application(central)
    app_id = app.id
    principal_id = body.principal or actor.subject
    if not actor.platform_admin and actor.subject != principal_id and actor.claims.get("service_account") is not True:
        raise HTTPException(status_code=403, detail="Cannot evaluate another principal")

    with tenant_db(app_id, central) as db:
        resource, action, endpoint = resolve_endpoint_action(db, body.method, body.path)
        if not resource or not action:
            reason = (
                f"Endpoint {body.method.upper()} {body.path} is not mapped to any resource action"
                if endpoint else f"Endpoint {body.method.upper()} {body.path} is not registered"
            )
            result = DecisionResponse(decision="DENY", reason=reason, matchedPolicy="Default deny", trace=[reason])
            duration_ms = int((time.monotonic() - started) * 1000)
            db.add(AuthorizationDecision(subject=principal_id, resource="unmapped", action=body.method.upper(), scope=body.scope, method=body.method.upper(), path=body.path, decision="DENY", reason=reason, duration_ms=duration_ms, enforcement_mode=app.enforcement_mode))
            db.add(AuditEvent(actor=principal_id, action=f"{body.method.upper()} {body.path}", target=body.scope, result="Denied", source="Endpoint Enforcement", category="Authorization", duration_ms=duration_ms, ip_address=request.client.host if request.client else None))
            db.commit()
            return result

        dec_req = DecisionRequest(appId=app_id, principal=principal_id, resource=resource.name, action=action.name, scope=body.scope, context=body.context)
        verified_issuer = actor.claims.get("iss")
        try:
            ep_key = cache.key(app_id, principal_id, resource.name, action.name, body.scope, extra=verified_issuer or "")
            ep_cached = cache.get(ep_key, app_id=app_id) if not body.context else None
        except RuntimeError as exc:
            raise HTTPException(status_code=503, detail="Authorization unavailable") from exc
        if ep_cached:
            result = DecisionResponse.model_validate(ep_cached)
            policy_id = None
        else:
            result, policy_id = evaluate(db, dec_req, return_policy_id=True, verified_issuer=verified_issuer)
        duration_ms = int((time.monotonic() - started) * 1000)
        db.add(AuthorizationDecision(
            actor=actor.subject,
            subject=principal_id,
            tenant_key=actor.tenant_id,
            resource=resource.name,
            action=action.name,
            scope=body.scope,
            method=body.method.upper(),
            path=body.path,
            decision=result.decision,
            reason=result.reason,
            policy_id=policy_id,
            duration_ms=duration_ms,
            cache_hit=bool(ep_cached),
            enforcement_mode=app.enforcement_mode,
        ))
        db.add(AuditEvent(
            actor=actor.subject,
            subject=principal_id,
            tenant_key=actor.tenant_id,
            policy_id=policy_id,
            action=f"{resource.name}:{action.name}",
            target=f"{body.method.upper()} {body.path}",
            result="Allowed" if result.decision == "ALLOW" else "Denied",
            source="Endpoint Enforcement",
            category="Authorization",
            duration_ms=duration_ms,
            ip_address=request.client.host if request.client else None,
            metadata_json=redact_sensitive({"matchedPolicy": result.matchedPolicy, "cacheHit": bool(ep_cached)}),
        ))
        db.commit()
        if not ep_cached and not body.context:
            try:
                cache.set(ep_key, result.model_dump())
            except RuntimeError as exc:
                raise HTTPException(status_code=503, detail="Authorization unavailable") from exc
        return result


@router.get("/gateway/apisix/authorize", operation_id="apisix_forward_auth_get")
@router.post("/gateway/apisix/authorize", operation_id="apisix_forward_auth_post")
def apisix_forward_auth(request: Request, central: Session = Depends(get_central_db), actor: Principal = Depends(current_principal)):
    """Optional Apache APISIX forward-auth endpoint. Returns 200 for ALLOW, 403 for DENY/unmapped, 503 if RBAC/cache/DB is unavailable."""
    orig_method = request.headers.get("X-Forwarded-Method") or request.method
    orig_path = request.headers.get("X-Forwarded-Uri") or request.headers.get("X-Original-URI") or request.url.path
    scope = request.headers.get("X-RBAC-Scope", "")
    try:
        app = ensure_primary_application(central)
    except Exception as exc:
        raise HTTPException(status_code=503, detail="Authorization service unavailable") from exc
    if app.enforcement_mode == "Disabled":
        return {"decision": "ALLOW", "mode": "Disabled", "note": "Enforcement is disabled; request observed only."}
    try:
        with tenant_db(app.id, central) as db:
            resource, action, _ = resolve_endpoint_action(db, orig_method, orig_path)
            if not resource or not action:
                db.add(AuthorizationDecision(
                    actor=actor.subject,
                    subject=actor.subject,
                    tenant_key=actor.tenant_id,
                    resource="unmapped",
                    action=orig_method.upper(),
                    scope=scope,
                    method=orig_method.upper(),
                    path=orig_path,
                    decision="DENY",
                    reason=f"Endpoint {orig_method} {orig_path} is not mapped",
                    enforcement_mode=app.enforcement_mode,
                ))
                db.add(AuditEvent(
                    actor=actor.subject,
                    subject=actor.subject,
                    tenant_key=actor.tenant_id,
                    action=f"{orig_method.upper()} {orig_path}",
                    target=scope,
                    result="Denied",
                    source="APISIX Gateway",
                    category="Authorization",
                ))
                db.commit()
                if app.enforcement_mode == "Shadow":
                    return {"decision": "DENY", "mode": "Shadow", "reason": "Unmapped endpoint (shadow allow)"}
                raise HTTPException(status_code=403, detail=f"Access denied: endpoint {orig_method} {orig_path} is not mapped or granted")
            dec_req = DecisionRequest(appId=app.id, principal=actor.subject, resource=resource.name, action=action.name, scope=scope)
            verified_issuer = actor.claims.get("iss")
            cache_key = cache.key(app.id, actor.subject, resource.name, action.name, scope, extra=verified_issuer or "")
            cached = cache.get(cache_key, app_id=app.id)
            if cached:
                result = DecisionResponse.model_validate(cached)
                policy_id = None
            else:
                result, policy_id = evaluate(db, dec_req, return_policy_id=True, verified_issuer=verified_issuer)
                cache.set(cache_key, result.model_dump())
            db.add(AuthorizationDecision(
                actor=actor.subject,
                subject=actor.subject,
                tenant_key=actor.tenant_id,
                resource=resource.name,
                action=action.name,
                scope=scope,
                method=orig_method.upper(),
                path=orig_path,
                decision=result.decision,
                reason=result.reason,
                policy_id=policy_id,
                cache_hit=bool(cached),
                enforcement_mode=app.enforcement_mode,
            ))
            db.add(AuditEvent(
                actor=actor.subject,
                subject=actor.subject,
                tenant_key=actor.tenant_id,
                policy_id=policy_id,
                action=f"{resource.name}:{action.name}",
                target=f"{orig_method.upper()} {orig_path}",
                result="Allowed" if result.decision == "ALLOW" else "Denied",
                source="APISIX Gateway",
                category="Authorization",
            ))
            db.commit()
            if result.decision != "ALLOW" and app.enforcement_mode == "Enforced":
                raise HTTPException(status_code=403, detail=result.reason)
            return {"decision": result.decision, "mode": app.enforcement_mode, "resource": resource.name, "action": action.name, "reason": result.reason}
    except HTTPException:
        raise
    except Exception as exc:
        raise HTTPException(status_code=503, detail="Authorization service unavailable") from exc


@router.post("/simulate", response_model=DecisionResponse)
def simulate(body: DecisionRequest, central: Session = Depends(get_central_db), actor: Principal = Depends(require_admin)):
    app_id = resolve_app_id(body.appId, central)
    with tenant_db(app_id, central) as db:
        result = evaluate(db, body)
        db.add(AuditEvent(
            actor=actor.subject,
            action="simulator:run",
            target=f"{body.resource}:{body.action}",
            result="Allowed" if result.decision == "ALLOW" else "Denied",
            source="Policy Simulator",
            category="Simulation",
            metadata_json=redact_sensitive({"principal": body.principal, "scope": body.scope, "matchedPolicy": result.matchedPolicy}),
        ))
        db.commit()
        return result


@router.post("/simulate/endpoint", response_model=DecisionResponse)
def simulate_endpoint(body: EndpointSimulationRequest, central: Session = Depends(get_central_db), actor: Principal = Depends(require_admin)):
    app_id = resolve_app_id(body.appId, central)
    with tenant_db(app_id, central) as db:
        resource, action, endpoint = resolve_endpoint_action(db, body.method, body.path)
        if not resource or not action:
            msg = (
                f"Endpoint {body.method.upper()} {body.path} exists but is unmapped"
                if endpoint else f"No active endpoint matches {body.method.upper()} {body.path}"
            )
            return DecisionResponse(decision="DENY", reason=msg, matchedPolicy="Endpoint resolver", trace=[f"Method: {body.method.upper()}", f"Path: {body.path}", msg])
        req = DecisionRequest(appId=app_id, principal=body.principal, resource=resource.name, action=action.name, scope=body.scope, context=body.context)
        result = evaluate(db, req)
        result.trace.insert(0, f"Resolved {body.method.upper()} {body.path} -> {resource.name}:{action.name}")
        db.add(AuditEvent(actor=actor.subject, action="simulator:run", target=f"{body.method.upper()} {body.path}", result="Allowed" if result.decision == "ALLOW" else "Denied", source="Policy Simulator", category="Simulation"))
        db.commit()
        return result


@router.post("/apps/{app_id}/assignments", status_code=201)
def assign_role(app_id: str, body: AssignmentWrite, central: Session = Depends(get_central_db), actor: Principal = Depends(require_admin)):
    resolved = resolve_app_id(app_id, central)
    with tenant_db(resolved, central) as db:
        user, role = db.get(User, body.user_id), db.get(Role, body.role_id)
        if not user or not role or role.status != "Active" or role.type == "System":
            raise HTTPException(status_code=422, detail="Invalid user or assignable role")
        if user.subject == actor.subject:
            raise HTTPException(status_code=403, detail="Self-assignment is not allowed")
        if body.scope_instance_id:
            if not db.get(ScopeInstance, body.scope_instance_id):
                raise HTTPException(status_code=422, detail="Unknown scope instance")
            db.add(RoleScopeAssignment(user_id=user.id, role_id=role.id, scope_instance_id=body.scope_instance_id))
        else:
            db.add(UserRole(user_id=user.id, role_id=role.id, assigned_by=actor.subject))
        db.add(AuditEvent(actor=actor.subject, action="role:assign", target=f"{user.id}:{role.id}", result="Changed", source="Admin API", category="RBAC"))
        cache.invalidate_app(resolved)
        db.commit()
        return {"assigned": True}


@router.post("/apps/{app_id}/group-role-mappings", status_code=201)
def map_group_role(app_id: str, body: GroupRoleWrite, central: Session = Depends(get_central_db), actor: Principal = Depends(require_admin)):
    resolved = resolve_app_id(app_id, central)
    with tenant_db(resolved, central) as db:
        role = db.get(Role, body.role_id)
        if not db.get(Group, body.group_id) or not role or role.type == "System" or role.status != "Active":
            raise HTTPException(status_code=422, detail="Unknown group or role")
        db.add(GroupRoleMapping(group_id=body.group_id, role_id=body.role_id))
        db.add(AuditEvent(actor=actor.subject, action="role:assign-group", target=f"{body.group_id}:{body.role_id}", result="Changed", source="Admin API", category="RBAC"))
        cache.invalidate_app(resolved)
        db.commit()
        return {"mapped": True}


@router.post("/apps/{app_id}/role-permissions", status_code=201)
def grant_permission(app_id: str, body: PermissionGrantWrite, central: Session = Depends(get_central_db), actor: Principal = Depends(require_admin)):
    resolved = resolve_app_id(app_id, central)
    with tenant_db(resolved, central) as db:
        role, permission = db.get(Role, body.role_id), db.get(Permission, body.permission_id)
        if not role or not permission:
            raise HTTPException(status_code=422, detail="Invalid role or permission")
        if role.type in {"System", "Built-in"}:
            raise HTTPException(status_code=403, detail="System roles cannot be modified")
        db.add(RolePermission(role_id=role.id, permission_id=permission.id))
        db.add(AuditEvent(actor=actor.subject, action="role-permission:grant", target=f"{role.id}:{permission.id}", result="Changed", source="Admin API", category="RBAC"))
        cache.invalidate_app(resolved)
        db.commit()
        return {"granted": True}
