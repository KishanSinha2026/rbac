import time
from fastapi import APIRouter, Depends, HTTPException, Request, Response
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.orm import Session
from app.api.schemas import AssignmentWrite, DecisionRequest, DecisionResponse, GroupRoleWrite, PermissionGrantWrite
from app.core.audit import redact_sensitive
from app.core.config import get_settings
from app.core.db import get_central_db
from app.core.security import Principal, current_principal, extract_verified_oauth_scopes, require_admin, require_tenant_access
from app.models.central import Application
from app.models.tenant import AuditEvent, AuthorizationDecision, Group, GroupRoleMapping, Permission, Resource, Role, RolePermission, RoleScopeAssignment, Scope, ScopeInstance, User, UserRole
from app.services.authz_revision import compute_decision_ttl, read_authoritative_revision
from app.services.cache import cache
from app.services.decisions import evaluate, resolve_endpoint_action
from app.services.identity_correlation import extract_entra_tenant_id, find_correlated_user
from app.services.scope_resolution import (
    resolve_authoritative_scope,
    sign_gateway_attestation,
    verify_gateway_secret,
)
from app.services.tenants import ensure_primary_application, resolve_app_id, resolve_request_app_id, tenant_db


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
    app_id = resolve_request_app_id(request, central, explicit_app_id=body.appId, actor_subject=actor.subject)
    require_tenant_access(app_id, actor, central=central)
    verified_scopes = extract_verified_oauth_scopes(actor.claims)
    is_service_account = actor.claims.get("service_account") is True
    if is_service_account:
        token_app = str(actor.claims.get("application_id") or "").strip()
        if not token_app or token_app != app_id:
            raise HTTPException(status_code=403, detail="Service account token is not bound to this application")
        if body.principal != actor.subject and not ({"decisions:delegate", "rbac:delegate"} & verified_scopes):
            raise HTTPException(status_code=403, detail="Service account lacks delegated decision scope for another principal")
    elif not actor.platform_admin and actor.subject != body.principal:
        raise HTTPException(status_code=403, detail="Cannot evaluate another principal")

    verified_issuer = actor.claims.get("iss") or None
    is_entra = bool(verified_issuer and "login.microsoftonline.com" in verified_issuer.lower())
    verified_oid = str(actor.claims.get("oid") or "").strip() or None if is_entra else None
    verified_tid = (str(actor.claims.get("tid") or "").strip() or extract_entra_tenant_id(verified_issuer)) if is_entra else actor.tenant_id
    scopes_sig = ",".join(sorted(verified_scopes))

    app_record = central.get(Application, app_id) if central is not None else None
    enf_mode = app_record.enforcement_mode if app_record else "Enforced"
    matched_policy_id = None

    with tenant_db(app_id, central) as db:
        res_row = db.scalar(select(Resource).where(Resource.name == body.resource))
        header_scope = request.headers.get("X-RBAC-Scope", "") if getattr(request, "headers", None) is not None else ""
        if header_scope and header_scope.strip() and header_scope.strip() != (body.scope or "").strip():
            raise HTTPException(status_code=403, detail="Untrusted X-RBAC-Scope header conflicts with request scope")
        if app_record is not None:
            resolved = resolve_authoritative_scope(
                db,
                app_record,
                res_row,
                None,
                method="POST",
                path=f"/decisions/{body.resource}",
                actor_subject=body.principal,
                requested_scope=body.scope or header_scope,
                from_gateway=False,
            )
            eff_scope = resolved.scope
        else:
            eff_scope = body.scope

        eff_req = body.model_copy(update={"scope": eff_scope}) if eff_scope != body.scope else body
        # Authoritative revision from PostgreSQL FIRST — DB errors fail closed (503), never serve stale cache.
        from app.services.identity_correlation import resolve_entra_provider_alias
        verified_provider_alias = (
            resolve_entra_provider_alias(central, verified_tid, issuer=verified_issuer, app_id=app_id)
            if verified_oid else None
        )
        try:
            authz_rev = read_authoritative_revision(db, app_record)
            cache_ttl = 0 if body.context else compute_decision_ttl(
                db,
                body.principal,
                issuer=verified_issuer,
                external_id=verified_oid,
                provider_alias=verified_provider_alias,
                tenant_id=verified_tid,
            )
        except Exception as exc:
            raise HTTPException(status_code=503, detail="Authorization service unavailable") from exc

        key = cache.key(app_id, body.principal, body.resource, body.action, eff_scope, policy_version=authz_rev, extra=f"{verified_issuer or ''}|{scopes_sig}|{verified_provider_alias or ''}|{verified_oid or ''}|{verified_tid or ''}")
        cached = None
        redis_available = True
        if cache_ttl > 0:
            try:
                cached = cache.get(key, app_id=app_id)
            except RuntimeError:
                redis_available = False
                cached = None

        if cached:
            result = DecisionResponse.model_validate(cached)
            if result.decision == "ALLOW":
                try:
                    u_row = find_correlated_user(
                        db,
                        subject=body.principal,
                        issuer=verified_issuer,
                        external_id=verified_oid,
                        provider_alias=verified_provider_alias,
                        tenant_id=verified_tid,
                    )
                except HTTPException:
                    u_row = None
                if not u_row or u_row.status != "Active" or getattr(u_row, "access_revoked", False) or getattr(u_row, "deleted_in_source", False):
                    cached = None
                    result, matched_policy_id = evaluate(db, eff_req, return_policy_id=True, verified_issuer=verified_issuer, verified_oauth_scopes=verified_scopes, verified_external_id=verified_oid, verified_provider_alias=verified_provider_alias, verified_tenant_id=verified_tid)
        else:
            result, matched_policy_id = evaluate(db, eff_req, return_policy_id=True, verified_issuer=verified_issuer, verified_oauth_scopes=verified_scopes, verified_external_id=verified_oid, verified_provider_alias=verified_provider_alias, verified_tenant_id=verified_tid)
        duration_ms = int((time.monotonic() - started) * 1000)
        db.add(AuthorizationDecision(
            actor=actor.subject,
            subject=body.principal,
            tenant_key=verified_tid,
            resource=body.resource,
            action=body.action,
            scope=eff_scope,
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
            tenant_key=verified_tid,
            policy_id=matched_policy_id,
            action=f"{body.resource}:{body.action}",
            target=eff_scope,
            result="Allowed" if result.decision == "ALLOW" else "Denied",
            source="Decision API",
            category="Authorization",
            duration_ms=duration_ms,
            ip_address=request.client.host if request.client else None,
            metadata_json=redact_sensitive({"matchedPolicy": result.matchedPolicy, "cacheHit": bool(cached), "enforcementMode": enf_mode, "authzRevision": authz_rev}),
        ))
        db.commit()

    if not cached and cache_ttl > 0 and redis_available:
        cache.set_for_db_revision(app_id, authz_rev, key, result.model_dump(), ttl_seconds=cache_ttl)
    return result.model_copy(update={"enforcementMode": enf_mode})


def _extract_path_scope_instance(db: Session, orig_path: str) -> str | None:
    """Return the first registered ScopeInstance.value appearing as a path segment, if any."""
    all_instances = db.scalars(select(ScopeInstance.value)).all()
    instance_values = {str(v) for v in all_instances if v}
    path_clean = orig_path.split("?", 1)[0]
    for seg in (s.strip() for s in path_clean.split("/") if s.strip()):
        if seg in instance_values:
            return seg
    return None


def _validate_untrusted_scope_header(db: Session, orig_path: str, header_scope: str) -> str | None:
    """Validate client-supplied X-RBAC-Scope against DB scopes and detect conflicting path scope values."""
    cleaned = (header_scope or "").strip()
    if not cleaned:
        return None
    all_instances = db.scalars(select(ScopeInstance.value)).all()
    instance_values = {str(v) for v in all_instances if v}
    all_scopes = db.execute(select(Scope.id, Scope.name)).all()
    scope_tokens = {str(s[0]) for s in all_scopes if s[0]} | {str(s[1]) for s in all_scopes if s[1]}
    if cleaned not in instance_values and cleaned not in scope_tokens:
        return f"Untrusted scope header '{cleaned}' does not match any registered scope or scope instance"
    path_clean = orig_path.split("?", 1)[0]
    segments = [seg.strip() for seg in path_clean.split("/") if seg.strip()]
    path_matches = [seg for seg in segments if seg in instance_values]
    if path_matches and cleaned in instance_values and cleaned not in path_matches:
        return f"Scope header '{cleaned}' conflicts with resource path scope '{path_matches[0]}'"
    return None


@router.post("/decisions/check-endpoint", response_model=DecisionResponse)
def decide_endpoint(body: EndpointDecisionRequest, request: Request, central: Session = Depends(get_central_db), actor: Principal = Depends(current_principal)):
    """Automatically resolve HTTP method + path to registered resource + action and enforce RBAC."""
    started = time.monotonic()
    if central is None:
        app = ensure_primary_application(central)
        app_id = app.id
    else:
        app_id = resolve_request_app_id(
            request,
            central,
            explicit_app_id=body.appId,
            actor_subject=actor.subject,
            allow_primary_fallback=get_settings().single_application_mode,
        )
        app = central.get(Application, app_id)
        if not app:
            raise HTTPException(status_code=404, detail="Application not found or inactive")
        app_id = app.id
    require_tenant_access(app_id, actor, central=central)
    verified_scopes = extract_verified_oauth_scopes(actor.claims)
    principal_id = body.principal or actor.subject
    if actor.claims.get("service_account") is True:
        token_app = str(actor.claims.get("application_id") or "").strip()
        if not token_app or token_app != app_id:
            raise HTTPException(status_code=403, detail="Service account token is not bound to this application")
        if principal_id != actor.subject and not ({"decisions:delegate", "rbac:delegate"} & verified_scopes):
            raise HTTPException(status_code=403, detail="Service account lacks delegated decision scope for another principal")
    elif not actor.platform_admin and actor.subject != principal_id:
        raise HTTPException(status_code=403, detail="Cannot evaluate another principal")

    if app.enforcement_mode == "Disabled":
        reason = "Enforcement is disabled; request observed only."
        duration_ms = int((time.monotonic() - started) * 1000)
        with tenant_db(app_id, central) as db:
            db.add(AuthorizationDecision(
                actor=actor.subject,
                subject=principal_id,
                tenant_key=actor.tenant_id,
                resource="enforcement_disabled",
                action=body.method.upper(),
                scope=body.scope,
                method=body.method.upper(),
                path=body.path,
                decision="ALLOW",
                reason=reason,
                duration_ms=duration_ms,
                enforcement_mode="Disabled",
            ))
            db.add(AuditEvent(
                actor=actor.subject,
                subject=principal_id,
                tenant_key=actor.tenant_id,
                action=f"{body.method.upper()} {body.path}",
                target=body.scope or body.path,
                result="Allowed",
                source="Endpoint Enforcement",
                category="Authorization",
                duration_ms=duration_ms,
                ip_address=request.client.host if request.client else None,
                metadata_json={"enforcementMode": "Disabled", "observedOnly": True},
            ))
            db.commit()
        return DecisionResponse(
            decision="ALLOW",
            reason=reason,
            matchedPolicy="Enforcement disabled",
            trace=["Mode: Disabled", f"Method: {body.method.upper()}", f"Path: {body.path}"],
            enforcementMode="Disabled",
        )
    with tenant_db(app_id, central) as db:
        resource, action, endpoint = resolve_endpoint_action(db, body.method, body.path)
        if not resource or not action:
            reason = (
                f"Endpoint {body.method.upper()} {body.path} is not mapped to any resource action"
                if endpoint else f"Endpoint {body.method.upper()} {body.path} is not registered"
            )
            result = DecisionResponse(decision="DENY", reason=reason, matchedPolicy="Default deny", trace=[reason], enforcementMode=app.enforcement_mode)
            duration_ms = int((time.monotonic() - started) * 1000)
            db.add(AuthorizationDecision(subject=principal_id, resource="unmapped", action=body.method.upper(), scope="", method=body.method.upper(), path=body.path, decision="DENY", reason=reason, duration_ms=duration_ms, enforcement_mode=app.enforcement_mode))
            db.add(AuditEvent(actor=principal_id, action=f"{body.method.upper()} {body.path}", target="", result="Denied", source="Endpoint Enforcement", category="Authorization", duration_ms=duration_ms, ip_address=request.client.host if request.client else None))
            db.commit()
            return result

        header_scope = request.headers.get("X-RBAC-Scope", "") if getattr(request, "headers", None) is not None else ""
        if header_scope and header_scope.strip() and header_scope.strip() != (body.scope or "").strip():
            raise HTTPException(status_code=403, detail="Untrusted X-RBAC-Scope header conflicts with request scope")
        requested_scope = body.scope or header_scope
        resolved_scope_obj = resolve_authoritative_scope(
            db,
            app,
            resource,
            endpoint,
            method=body.method,
            path=body.path,
            actor_subject=principal_id,
            requested_scope=requested_scope,
            from_gateway=False,
        )
        eff_scope = resolved_scope_obj.scope
        scope_err = None if resolved_scope_obj.source in {"resolver", "explicit-global"} else _validate_untrusted_scope_header(db, body.path, eff_scope)
        if scope_err:
            duration_ms = int((time.monotonic() - started) * 1000)
            result = DecisionResponse(decision="DENY", reason=scope_err, matchedPolicy="Scope header guard", trace=[scope_err], enforcementMode=app.enforcement_mode)
            db.add(AuthorizationDecision(actor=actor.subject, subject=principal_id, tenant_key=actor.tenant_id, resource="scope_guard", action=body.method.upper(), scope=eff_scope, method=body.method.upper(), path=body.path, decision="DENY", reason=scope_err, duration_ms=duration_ms, enforcement_mode=app.enforcement_mode))
            db.add(AuditEvent(actor=actor.subject, subject=principal_id, action=f"{body.method.upper()} {body.path}", target=eff_scope, result="Denied", source="Endpoint Enforcement", category="Security", duration_ms=duration_ms, ip_address=request.client.host if request.client else None))
            db.commit()
            return result

        dec_req = DecisionRequest(appId=app_id, principal=principal_id, resource=resource.name, action=action.name, scope=eff_scope, context=body.context)
        verified_issuer = actor.claims.get("iss")
        is_entra = bool(verified_issuer and "login.microsoftonline.com" in verified_issuer.lower())
        verified_oid = str(actor.claims.get("oid") or "").strip() or None if is_entra else None
        verified_tid = (str(actor.claims.get("tid") or "").strip() or extract_entra_tenant_id(verified_issuer)) if is_entra else actor.tenant_id
        verified_scopes = extract_verified_oauth_scopes(actor.claims)
        scopes_sig = ",".join(sorted(verified_scopes))
        from app.services.identity_correlation import resolve_entra_provider_alias
        verified_provider_alias = (
            resolve_entra_provider_alias(central, verified_tid, issuer=verified_issuer, app_id=app_id)
            if verified_oid else None
        )
        try:
            ep_version = read_authoritative_revision(db, app)
            ep_ttl = 0 if body.context else compute_decision_ttl(
                db,
                principal_id,
                issuer=verified_issuer,
                external_id=verified_oid,
                provider_alias=verified_provider_alias,
                tenant_id=verified_tid,
            )
        except Exception as exc:
            raise HTTPException(status_code=503, detail="Authorization service unavailable") from exc
        ep_key = cache.key(app_id, principal_id, resource.name, action.name, eff_scope, policy_version=ep_version, extra=f"{verified_issuer or ''}|{scopes_sig}|{verified_provider_alias or ''}|{verified_oid or ''}|{verified_tid or ''}")
        ep_cached = None
        ep_redis_ok = True
        if ep_ttl > 0:
            try:
                ep_cached = cache.get(ep_key, app_id=app_id)
            except RuntimeError:
                ep_redis_ok = False
                ep_cached = None
        if ep_cached:
            result = DecisionResponse.model_validate(ep_cached)
            policy_id = None
            if result.decision == "ALLOW":
                try:
                    u_row = find_correlated_user(
                        db,
                        subject=principal_id,
                        issuer=verified_issuer,
                        external_id=verified_oid,
                        provider_alias=verified_provider_alias,
                        tenant_id=verified_tid,
                    )
                except HTTPException:
                    u_row = None
                    ep_cached = None
                if not u_row or u_row.status != "Active" or getattr(u_row, "access_revoked", False) or getattr(u_row, "deleted_in_source", False):
                    ep_cached = None
                    result, policy_id = evaluate(db, dec_req, return_policy_id=True, verified_issuer=verified_issuer, verified_oauth_scopes=verified_scopes, verified_external_id=verified_oid, verified_provider_alias=verified_provider_alias, verified_tenant_id=verified_tid)
        else:
            result, policy_id = evaluate(db, dec_req, return_policy_id=True, verified_issuer=verified_issuer, verified_oauth_scopes=verified_scopes, verified_external_id=verified_oid, verified_provider_alias=verified_provider_alias, verified_tenant_id=verified_tid)
        duration_ms = int((time.monotonic() - started) * 1000)
        db.add(AuthorizationDecision(
            actor=actor.subject,
            subject=principal_id,
            tenant_key=verified_tid,
            resource=resource.name,
            action=action.name,
            scope=eff_scope,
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
            tenant_key=verified_tid,
            policy_id=policy_id,
            action=f"{resource.name}:{action.name}",
            target=f"{body.method.upper()} {body.path}",
            result="Allowed" if result.decision == "ALLOW" else "Denied",
            source="Endpoint Enforcement",
            category="Authorization",
            duration_ms=duration_ms,
            ip_address=request.client.host if request.client else None,
            metadata_json=redact_sensitive({"matchedPolicy": result.matchedPolicy, "cacheHit": bool(ep_cached), "authzRevision": ep_version}),
        ))
        db.commit()
        if not ep_cached and ep_ttl > 0 and ep_redis_ok:
            cache.set_for_db_revision(app_id, ep_version, ep_key, result.model_dump(), ttl_seconds=ep_ttl)
        return result.model_copy(update={"enforcementMode": app.enforcement_mode})


@router.get("/gateway/apisix/authorize", operation_id="apisix_forward_auth_get")
@router.post("/gateway/apisix/authorize", operation_id="apisix_forward_auth_post")
def apisix_forward_auth(request: Request, response: Response = None, central: Session = Depends(get_central_db), actor: Principal = Depends(current_principal)):
    """Optional Apache APISIX forward-auth endpoint. Returns 200 for ALLOW, 403 for DENY/unmapped/scope failure, 503 if RBAC/resolver/cache/DB is unavailable."""
    verify_gateway_secret(request.headers.get("X-Nexyom-Gateway-Key", ""))
    orig_method = request.headers.get("X-Forwarded-Method") or request.headers.get("X-Original-Method") or request.method
    orig_path = request.headers.get("X-Forwarded-Uri") or request.headers.get("X-Original-URI") or request.url.path
    untrusted_scope_header = request.headers.get("X-RBAC-Scope", "")
    qs_app_id = request.query_params.get("appId") if getattr(request, "scope", None) and "query_string" in request.scope else None
    req_app_id = request.headers.get("X-Nexyom-App-Id") or qs_app_id
    try:
        if central is None:
            app = ensure_primary_application(central)
        else:
            app_id = resolve_request_app_id(
                request,
                central,
                explicit_app_id=req_app_id or qs_app_id,
                actor_subject=actor.subject,
                allow_primary_fallback=get_settings().single_application_mode,
            )
            app = central.get(Application, app_id)
            if not app:
                raise HTTPException(status_code=404, detail="Application not found or inactive")
    except HTTPException:
        raise
    except Exception as exc:
        raise HTTPException(status_code=503, detail="Authorization service unavailable") from exc
    require_tenant_access(app.id, actor, central=central)
    if app.enforcement_mode == "Disabled":
        reason = "Enforcement is disabled; request observed only."
        with tenant_db(app.id, central) as db:
            db.add(AuthorizationDecision(
                actor=actor.subject,
                subject=actor.subject,
                tenant_key=actor.tenant_id,
                resource="enforcement_disabled",
                action=orig_method.upper(),
                scope="",
                method=orig_method.upper(),
                path=orig_path,
                decision="ALLOW",
                reason=reason,
                enforcement_mode="Disabled",
            ))
            db.add(AuditEvent(
                actor=actor.subject,
                subject=actor.subject,
                tenant_key=actor.tenant_id,
                action=f"{orig_method.upper()} {orig_path}",
                target=orig_path,
                result="Allowed",
                source="APISIX Gateway",
                category="Authorization",
                ip_address=request.client.host if request.client else None,
                metadata_json={"enforcementMode": "Disabled", "observedOnly": True},
            ))
            db.commit()
        return {"decision": "ALLOW", "mode": "Disabled", "note": reason}
    try:
        with tenant_db(app.id, central) as db:
            resource, action, endpoint = resolve_endpoint_action(db, orig_method, orig_path)
            if not resource or not action:
                db.add(AuthorizationDecision(
                    actor=actor.subject,
                    subject=actor.subject,
                    tenant_key=actor.tenant_id,
                    resource="unmapped",
                    action=orig_method.upper(),
                    scope="",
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
                    target="",
                    result="Denied",
                    source="APISIX Gateway",
                    category="Authorization",
                ))
                db.commit()
                if app.enforcement_mode == "Shadow":
                    return {"decision": "DENY", "mode": "Shadow", "reason": "Unmapped endpoint (shadow allow)"}
                raise HTTPException(status_code=403, detail=f"Access denied: endpoint {orig_method} {orig_path} is not mapped or granted")

            try:
                resolved_scope = resolve_authoritative_scope(
                    db,
                    app,
                    resource,
                    endpoint,
                    method=orig_method,
                    path=orig_path,
                    actor_subject=actor.subject,
                    requested_scope=untrusted_scope_header,
                    from_gateway=True,
                )
            except HTTPException as exc:
                if app.enforcement_mode == "Shadow":
                    return {"decision": "DENY", "mode": "Shadow", "reason": str(exc.detail)}
                raise

            scope = resolved_scope.scope
            dec_req = DecisionRequest(appId=app.id, principal=actor.subject, resource=resource.name, action=action.name, scope=scope)
            verified_issuer = actor.claims.get("iss")
            is_entra = bool(verified_issuer and "login.microsoftonline.com" in verified_issuer.lower())
            verified_oid = str(actor.claims.get("oid") or "").strip() or None if is_entra else None
            verified_tid = (str(actor.claims.get("tid") or "").strip() or extract_entra_tenant_id(verified_issuer)) if is_entra else actor.tenant_id
            verified_scopes = extract_verified_oauth_scopes(actor.claims)
            scopes_sig = ",".join(sorted(verified_scopes))
            from app.services.identity_correlation import resolve_entra_provider_alias
            verified_provider_alias = (
                resolve_entra_provider_alias(central, verified_tid, issuer=verified_issuer, app_id=app.id)
                if verified_oid else None
            )
            gw_version = read_authoritative_revision(db, app)
            gw_ttl = compute_decision_ttl(
                db,
                actor.subject,
                issuer=verified_issuer,
                external_id=verified_oid,
                provider_alias=verified_provider_alias,
                tenant_id=verified_tid,
            )
            cache_key = cache.key(app.id, actor.subject, resource.name, action.name, scope, policy_version=gw_version, extra=f"{verified_issuer or ''}|{scopes_sig}|{verified_provider_alias or ''}|{verified_oid or ''}|{verified_tid or ''}")
            cached = None
            gw_redis_ok = True
            if gw_ttl > 0:
                try:
                    cached = cache.get(cache_key, app_id=app.id)
                except RuntimeError:
                    gw_redis_ok = False
                    cached = None
            if cached:
                result = DecisionResponse.model_validate(cached)
                policy_id = None
                if result.decision == "ALLOW":
                    try:
                        u_row = find_correlated_user(
                            db,
                            subject=actor.subject,
                            issuer=verified_issuer,
                            external_id=verified_oid,
                            provider_alias=verified_provider_alias,
                            tenant_id=verified_tid,
                        )
                    except HTTPException:
                        u_row = None
                    if not u_row or u_row.status != "Active" or getattr(u_row, "access_revoked", False) or getattr(u_row, "deleted_in_source", False):
                        cached = None
                        result, policy_id = evaluate(db, dec_req, return_policy_id=True, verified_issuer=verified_issuer, verified_oauth_scopes=verified_scopes, verified_external_id=verified_oid, verified_provider_alias=verified_provider_alias, verified_tenant_id=verified_tid)
                        if gw_ttl > 0 and gw_redis_ok:
                            cache.set_for_db_revision(app.id, gw_version, cache_key, result.model_dump(), ttl_seconds=gw_ttl)
            else:
                result, policy_id = evaluate(db, dec_req, return_policy_id=True, verified_issuer=verified_issuer, verified_oauth_scopes=verified_scopes, verified_external_id=verified_oid, verified_provider_alias=verified_provider_alias, verified_tenant_id=verified_tid)
                if gw_ttl > 0 and gw_redis_ok:
                    cache.set_for_db_revision(app.id, gw_version, cache_key, result.model_dump(), ttl_seconds=gw_ttl)
            db.add(AuthorizationDecision(
                actor=actor.subject,
                subject=actor.subject,
                tenant_key=verified_tid,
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
                tenant_key=verified_tid,
                policy_id=policy_id,
                action=f"{resource.name}:{action.name}",
                target=f"{orig_method.upper()} {orig_path}",
                result="Allowed" if result.decision == "ALLOW" else "Denied",
                source="APISIX Gateway",
                category="Authorization",
                metadata_json={"resolvedScope": scope, "scopeSource": resolved_scope.source},
            ))
            db.commit()
            if result.decision != "ALLOW" and app.enforcement_mode == "Enforced":
                raise HTTPException(status_code=403, detail=result.reason)
            if response is not None and result.decision == "ALLOW":
                sig, ts = sign_gateway_attestation(
                    method=orig_method,
                    path=orig_path,
                    subject=actor.subject,
                    app_id=app.id,
                    resolved_scope=scope,
                    decision=result.decision,
                )
                response.headers["X-RBAC-Decision"] = result.decision
                response.headers["X-RBAC-Principal"] = actor.subject
                response.headers["X-User-Id"] = actor.subject
                response.headers["X-RBAC-App-Id"] = app.id
                response.headers["X-RBAC-Resolved-Scope"] = scope
                response.headers["X-RBAC-Timestamp"] = ts
                if sig:
                    response.headers["X-RBAC-Gateway-Signature"] = sig
            return {"decision": result.decision, "mode": app.enforcement_mode, "resource": resource.name, "action": action.name, "scope": scope, "reason": result.reason}
    except HTTPException:
        raise
    except Exception as exc:
        raise HTTPException(status_code=503, detail="Authorization service unavailable") from exc


@router.post("/simulate", response_model=DecisionResponse)
def simulate(body: DecisionRequest, central: Session = Depends(get_central_db), actor: Principal = Depends(require_admin)):
    app_id = resolve_app_id(body.appId, central)
    with tenant_db(app_id, central) as db:
        return evaluate(db, body)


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
        return result


@router.post("/apps/{app_id}/assignments", status_code=201)
def assign_role(app_id: str, body: AssignmentWrite, central: Session = Depends(get_central_db), actor: Principal = Depends(require_admin)):
    resolved = resolve_app_id(app_id, central)
    with tenant_db(resolved, central) as db:
        user, role = db.get(User, body.user_id), db.get(Role, body.role_id)
        if not user or not role or role.status != "Active" or role.type in {"System", "Built-in"}:
            raise HTTPException(status_code=422, detail="Invalid user or assignable role")
        is_self = user.subject == actor.subject
        if is_self and get_settings().environment != "development":
            raise HTTPException(status_code=403, detail="Self-assignment is not allowed")
        if body.scope_instance_id:
            if not db.get(ScopeInstance, body.scope_instance_id):
                raise HTTPException(status_code=422, detail="Unknown scope instance")
            db.add(RoleScopeAssignment(user_id=user.id, role_id=role.id, scope_instance_id=body.scope_instance_id))
        else:
            db.add(UserRole(user_id=user.id, role_id=role.id, assigned_by=actor.subject))
        db.add(AuditEvent(actor=actor.subject, action="role:assign", target=f"{user.id}:{role.id}", result="Changed", source="Admin API", category="RBAC", metadata_json={"selfAssignment": is_self}))
        db.commit()
        cache.invalidate_app(resolved)
        return {"assigned": True}


@router.post("/apps/{app_id}/group-role-mappings", status_code=201)
def map_group_role(app_id: str, body: GroupRoleWrite, central: Session = Depends(get_central_db), actor: Principal = Depends(require_admin)):
    resolved = resolve_app_id(app_id, central)
    with tenant_db(resolved, central) as db:
        role = db.get(Role, body.role_id)
        if not db.get(Group, body.group_id) or not role or role.type in {"System", "Built-in"} or role.status != "Active":
            raise HTTPException(status_code=422, detail="Unknown group or role")
        db.add(GroupRoleMapping(group_id=body.group_id, role_id=body.role_id))
        db.add(AuditEvent(actor=actor.subject, action="role:assign-group", target=f"{body.group_id}:{body.role_id}", result="Changed", source="Admin API", category="RBAC"))
        db.commit()
        cache.invalidate_app(resolved)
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
        db.commit()
        cache.invalidate_app(resolved)
        return {"granted": True}
