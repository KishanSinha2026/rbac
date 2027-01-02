"""App-scoped SSO contract, authorization settings, integration kit and evidence."""
import hashlib
import io
import json
import zipfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Literal
from urllib.parse import urlsplit

import httpx
from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.responses import Response
from pydantic import BaseModel, Field, field_validator
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.core.db import get_central_db
from app.core.security import Principal, current_principal, decode_token, encrypt, require_admin, require_tenant_access
from app.core.config import get_settings
from app.models.central import IdentityProvider, PlatformAuditLog
from app.models.tenant import AuthorizationDecision, RoleScopeAssignment, UserIdentity, UserRole
from app.services.catalog import check_application_connection
from app.services.identity_correlation import find_correlated_user, normalize_ad_guid
from app.services.keycloak import KeycloakAdminClient
from app.services.tenants import resolve_target_application, tenant_db


router = APIRouter(prefix="/application", tags=["Application integration"])


class AuthenticationWrite(BaseModel):
    providerId: str = "local-keycloak"
    issuerUrl: str = ""
    realm: str = ""
    clientId: str = Field(default="", max_length=180, pattern=r"^[A-Za-z0-9._:-]*$")
    clientType: Literal["public", "confidential"] = "public"
    clientSecret: str = ""
    redirectUri: str = ""
    postLogoutUri: str = ""
    pkceEnabled: bool = True
    jwtIssuer: str = ""
    jwtAudience: str = ""
    jwksUrl: str = ""

    @field_validator("issuerUrl", "redirectUri", "postLogoutUri", "jwtIssuer", "jwksUrl")
    @classmethod
    def valid_url(cls, value: str) -> str:
        value = value.strip().rstrip("/")
        if value:
            parsed = urlsplit(value)
            if (any(char.isspace() for char in value) or parsed.scheme not in {"http", "https"}
                    or not parsed.hostname or parsed.username or parsed.password or parsed.fragment):
                raise ValueError("Use an absolute HTTP(S) URL without credentials or fragments")
        return value


class AuthorizationWrite(BaseModel):
    integrationMethod: Literal["Middleware", "Gateway"] = "Middleware"
    rbacApiUrl: str = ""
    trustedScopeSource: Literal["server-context", "verified-token-claim", "resource-resolver"] = "server-context"
    scopeClaim: str = ""
    resolverUrl: str = ""
    resolverAuthToken: str = ""
    allowPrivateResolver: bool = False
    requireGatewaySignature: bool = False
    failClosed: bool = True

    @field_validator("rbacApiUrl")
    @classmethod
    def valid_rbac_url(cls, value: str) -> str:
        value = value.strip().rstrip("/")
        if value:
            parsed = urlsplit(value)
            if (any(char.isspace() for char in value) or parsed.scheme not in {"http", "https"}
                    or not parsed.hostname or parsed.username or parsed.password or parsed.query or parsed.fragment):
                raise ValueError("Use an absolute HTTP(S) URL")
        return value


class RuntimeProbe(BaseModel):
    checkId: Literal["authorized", "unauthorized", "cross_scope", "revocation"]
    bearerToken: str = Field(min_length=20, repr=False)
    path: str = Field(default="", max_length=500)
    deniedPath: str = Field(default="", max_length=500)

    @field_validator("path", "deniedPath")
    @classmethod
    def relative_path(cls, value: str) -> str:
        if value and (not value.startswith("/") or value.startswith("//") or ".." in value.split("/") or "?" in value or "#" in value):
            raise ValueError("Use a relative application path beginning with /")
        return value


def _fingerprint(app) -> str:
    material = [getattr(app, "config", None) or {}, getattr(app, "auth_config", None) or {},
                getattr(app, "authorization_config", None) or {}, getattr(app, "encrypted_auth_client_secret", None) or ""]
    return hashlib.sha256(json.dumps(material, sort_keys=True).encode()).hexdigest()


def _record(app, check_id: str, passed: bool, reason: str, central: Session, actor: str) -> dict:
    result = {"status": "Passed" if passed else "Failed", "checkedAt": datetime.now(timezone.utc).isoformat(),
              "reason": reason, "fingerprint": _fingerprint(app)}
    app.validation_results = {**(app.validation_results or {}), check_id: result}
    central.add(PlatformAuditLog(actor_subject=actor, action=f"application:validation:{check_id}", target=app.id,
                                 result="Allowed" if passed else "Denied", metadata_json={"reason": reason}))
    central.commit()
    return result


CHECKS = (
    ("backend", "Application backend connectivity", "Check the backend URL and health path from the RBAC network."),
    ("idp", "Identity provider connectivity", "Test the selected identity provider connection."),
    ("oidc_metadata", "OIDC discovery and JWKS", "Check issuer, discovery URL, and JWKS reachability."),
    ("oidc_client", "OIDC client configuration", "Configure the client, redirect URI, audience, and application_id mapper in Keycloak."),
    ("kit", "Integration kit generated", "Generate and download the current application-specific integration kit."),
    ("sso", "Connected-application SSO login", "Deploy the connected app's SSO callback and test a real user login."),
    ("jwt", "Application JWT validation", "Present a real application-user token to the validation endpoint."),
    ("ad_groups", "AD identity and group resolution", "Map AD objectGUID and groups into verified Keycloak token claims."),
    ("provisioning", "First-time provisioning", "Call /identity/provision after SSO with a matching active rule."),
    ("immutable", "Immutable role and scope assignment", "Verify a provisioned user's system-managed assignment."),
    ("authorized", "Authorized API request", "Send a permitted request through the deployed connected app."),
    ("unauthorized", "Unauthorized API request", "Verify a denied request is rejected by the deployed app."),
    ("cross_scope", "Cross-scope restriction", "Verify a user cannot access a different scope through the deployed app."),
    ("revocation", "Access revocation", "Verify a revoked user is denied through the deployed app."),
)


def validation_summary(app) -> dict:
    current = _fingerprint(app)
    results = app.validation_results or {}
    checks = []
    for check_id, label, action in CHECKS:
        evidence = results.get(check_id) or {}
        current_evidence = evidence.get("fingerprint") == current
        checks.append({"id": check_id, "label": label,
                       "status": evidence.get("status") if current_evidence else "Pending",
                       "checkedAt": evidence.get("checkedAt") if current_evidence else None,
                       "reason": evidence.get("reason") if current_evidence else "No current runtime evidence",
                       "correctiveAction": action})
    return {"ready": all(item["status"] == "Passed" for item in checks), "checks": checks,
            "configurationComplete": bool((app.auth_config or {}).get("clientId") and (app.authorization_config or {}).get("rbacApiUrl")),
            "deployed": any(item["id"] == "sso" and item["status"] == "Passed" for item in checks)}


@router.get("/authentication/providers")
def authentication_providers(central: Session = Depends(get_central_db), actor: Principal = Depends(require_admin)):
    settings = get_settings()
    rows = central.scalars(select(IdentityProvider).where(IdentityProvider.status == "Active")).all()
    return [{"id": "local-keycloak", "name": "Local Keycloak", "protocol": "OIDC", "issuerUrl": settings.issuer}] + [
        {"id": row.id, "name": row.name, "protocol": row.protocol,
         "issuerUrl": settings.issuer if row.protocol in {"LDAP", "SAML"} else str((row.config or {}).get("url") or "")}
        for row in rows
    ]


@router.get("/authentication")
def get_authentication(request: Request = None, appId: str | None = None, central: Session = Depends(get_central_db), actor: Principal = Depends(require_admin)):
    app = resolve_target_application(request, central, actor, explicit_app_id=appId)
    settings = get_settings()
    frontend = str((app.config or {}).get("url") or "").rstrip("/")
    defaults = {"providerId": "local-keycloak", "issuerUrl": settings.issuer,
                "realm": settings.keycloak_realm, "clientId": (app.config or {}).get("clientId") or "",
                "clientType": "public", "redirectUri": f"{frontend}/login" if frontend else "",
                "postLogoutUri": frontend, "pkceEnabled": True, "jwtIssuer": settings.issuer,
                "jwtAudience": settings.keycloak_audience, "jwksUrl": settings.jwks_url}
    return {**defaults, **(app.auth_config or {}), "hasClientSecret": bool(app.encrypted_auth_client_secret),
            "configured": bool((app.auth_config or {}).get("clientId"))}


@router.put("/authentication")
def save_authentication(body: AuthenticationWrite, request: Request = None, appId: str | None = None, central: Session = Depends(get_central_db), actor: Principal = Depends(require_admin)):
    app = resolve_target_application(request, central, actor, explicit_app_id=appId)
    if body.providerId != "local-keycloak":
        provider = central.get(IdentityProvider, body.providerId)
        if not provider or provider.status != "Active":
            raise HTTPException(status_code=422, detail="Choose a configured active identity provider")
    if not body.clientId or not body.jwtIssuer or not body.jwtAudience or not body.jwksUrl or not body.redirectUri:
        raise HTTPException(status_code=422, detail="Client ID, redirect URI, JWT issuer, audience and JWKS URL are required")
    if body.clientType == "confidential" and not (body.clientSecret or app.encrypted_auth_client_secret):
        raise HTTPException(status_code=422, detail="Confidential clients require a client secret")
    if body.clientType == "public" and not body.pkceEnabled:
        raise HTTPException(status_code=422, detail="Public OIDC clients must use PKCE")
    if body.clientType == "public" and body.clientSecret:
        raise HTTPException(status_code=422, detail="Public clients cannot store a client secret")
    if (app.config or {}).get("environment") == "Production" and any(
        not value.startswith("https://") for value in (body.jwtIssuer, body.redirectUri, body.issuerUrl, body.jwksUrl)
    ):
        raise HTTPException(status_code=422, detail="Production SSO issuer, redirect and JWKS URLs must use HTTPS")
    app.auth_config = body.model_dump(exclude={"clientSecret"})
    if body.clientSecret:
        app.encrypted_auth_client_secret = encrypt(body.clientSecret)
    elif body.clientType == "public":
        app.encrypted_auth_client_secret = None
    central.add(PlatformAuditLog(actor_subject=actor.subject, action="application:authentication-update", target=app.id,
                                 result="Changed", metadata_json={"providerId": body.providerId, "clientType": body.clientType}))
    central.commit()
    return {**app.auth_config, "hasClientSecret": bool(app.encrypted_auth_client_secret), "configured": True}


def _serialize_authorization(app) -> dict:
    raw = dict(app.authorization_config or {})
    has_resolver_token = bool(raw.pop("encryptedResolverToken", None))
    raw.pop("resolverAuthToken", None)
    return {"integrationMethod": (app.config or {}).get("integrationMethod", "Middleware"),
            **raw, "hasResolverToken": has_resolver_token, "failClosed": True, "appId": app.id,
            "configured": bool(raw.get("rbacApiUrl")),
            "decisionEndpoint": f"{raw.get('rbacApiUrl', '').rstrip('/')}/decisions" if raw.get("rbacApiUrl") else ""}


@router.get("/authorization")
def get_authorization(request: Request = None, appId: str | None = None, central: Session = Depends(get_central_db), actor: Principal = Depends(require_admin)):
    app = resolve_target_application(request, central, actor, explicit_app_id=appId)
    return _serialize_authorization(app)


@router.put("/authorization")
def save_authorization(body: AuthorizationWrite, request: Request = None, appId: str | None = None, central: Session = Depends(get_central_db), actor: Principal = Depends(require_admin)):
    from app.services.scope_resolution import validate_resolver_url

    app = resolve_target_application(request, central, actor, explicit_app_id=appId)
    if not body.failClosed:
        raise HTTPException(status_code=422, detail="Application authorization must fail closed")
    if body.trustedScopeSource == "verified-token-claim" and not body.scopeClaim:
        raise HTTPException(status_code=422, detail="A verified token claim is required for scope resolution")
    if body.resolverUrl:
        try:
            validate_resolver_url(body.resolverUrl, allow_private=body.allowPrivateResolver)
        except ValueError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc
    if body.trustedScopeSource == "resource-resolver" and not body.resolverUrl:
        raise HTTPException(status_code=422, detail="resolverUrl is required when trustedScopeSource is resource-resolver")
    existing = dict(app.authorization_config or {})
    updated = body.model_dump(exclude={"integrationMethod", "resolverAuthToken"})
    if body.resolverAuthToken.strip():
        updated["encryptedResolverToken"] = encrypt(body.resolverAuthToken.strip())
    elif existing.get("encryptedResolverToken"):
        updated["encryptedResolverToken"] = existing["encryptedResolverToken"]
    app.authorization_config = updated
    app.config = {**(app.config or {}), "integrationMethod": body.integrationMethod}
    central.add(PlatformAuditLog(actor_subject=actor.subject, action="application:authorization-update", target=app.id,
                                 result="Changed", metadata_json={"integrationMethod": body.integrationMethod, "scopeSource": body.trustedScopeSource, "hasResolverUrl": bool(body.resolverUrl), "requireGatewaySignature": body.requireGatewaySignature}))
    central.commit()
    return _serialize_authorization(app)


@router.get("/validation")
def get_validation(request: Request = None, appId: str | None = None, central: Session = Depends(get_central_db), actor: Principal = Depends(require_admin)):
    return validation_summary(resolve_target_application(request, central, actor, explicit_app_id=appId))


@router.post("/validation/run/{check_id}")
def run_validation(check_id: Literal["backend", "idp", "oidc_metadata", "oidc_client"], request: Request = None, appId: str | None = None, central: Session = Depends(get_central_db), actor: Principal = Depends(require_admin)):
    app = resolve_target_application(request, central, actor, explicit_app_id=appId)
    auth = app.auth_config or {}
    if check_id == "backend":
        result = check_application_connection(app.id, central)
        return _record(app, check_id, result["success"], result["message"], central, actor.subject)
    if check_id == "idp":
        provider_id = auth.get("providerId")
        if provider_id == "local-keycloak":
            try:
                result = KeycloakAdminClient().test_connection()
                passed, reason = bool(result.get("success")), str(result.get("message") or "Keycloak test failed")
            except HTTPException as exc:
                passed, reason = False, str(exc.detail)
        else:
            row = central.get(IdentityProvider, provider_id) if provider_id else None
            if row:
                from app.api.identity import test_provider
                try:
                    result = test_provider(row.id, central, actor)
                    passed, reason = bool(result.get("success")), str(result.get("message") or "Provider test failed")
                except HTTPException as exc:
                    passed, reason = False, str(exc.detail)
            else:
                passed, reason = False, "Select an existing identity provider"
        return _record(app, check_id, passed, reason, central, actor.subject)
    if check_id == "oidc_client":
        try:
            clients = KeycloakAdminClient().list_clients()
            client = next((item for item in clients if item.get("clientId") == auth.get("clientId")), None)
            redirect = auth.get("redirectUri") or ""
            uri_matches = any(uri == redirect or (uri.endswith("/*") and redirect.startswith(uri[:-1])) for uri in (client or {}).get("redirectUris") or [])
            client_type_matches = bool(client and bool(client.get("publicClient")) == (auth.get("clientType") == "public"))
            passed = bool(client and client.get("enabled") and client.get("standardFlowEnabled") and uri_matches and client_type_matches)
            reason = "Client and redirect URI verified in Keycloak" if passed else "Client, standard flow or redirect URI missing in Keycloak"
        except HTTPException as exc:
            passed, reason = False, str(exc.detail)
        return _record(app, check_id, passed, reason, central, actor.subject)
    issuer = str(auth.get("jwtIssuer") or "").rstrip("/")
    if not issuer:
        return _record(app, check_id, False, "Configure JWT issuer first", central, actor.subject)
    try:
        with httpx.Client(timeout=5, follow_redirects=False, trust_env=False) as client:
            response = client.get(f"{issuer}/.well-known/openid-configuration")
            response.raise_for_status()
            metadata = response.json()
            keys_response = client.get(str(auth.get("jwksUrl") or ""))
            keys_response.raise_for_status()
            keys = keys_response.json().get("keys") or []
        passed = metadata.get("issuer", "").rstrip("/") == issuer and bool(metadata.get("jwks_uri")) and bool(keys)
        reason = "OIDC issuer and JWKS metadata verified" if passed else "Issuer or JWKS metadata does not match configuration"
    except (httpx.HTTPError, ValueError):
        passed, reason = False, "OIDC discovery is unreachable or invalid from the RBAC server"
    return _record(app, check_id, passed, reason, central, actor.subject)


@router.post("/validation/token")
def validate_app_token(request: Request = None, appId: str | None = None, central: Session = Depends(get_central_db), actor: Principal = Depends(current_principal)):
    app = resolve_target_application(request, central, actor, explicit_app_id=appId)
    require_tenant_access(app.id, actor, central=central)
    auth = app.auth_config or {}
    audiences = actor.claims.get("aud") or []
    audiences = [audiences] if isinstance(audiences, str) else audiences
    if (actor.claims.get("application_id") != app.id or actor.client_id != auth.get("clientId")
            or actor.claims.get("iss", "").rstrip("/") != auth.get("jwtIssuer", "").rstrip("/")
            or auth.get("jwtAudience") not in audiences):
        raise HTTPException(status_code=403, detail="Token is not for the configured application client")
    ad_guid = normalize_ad_guid(actor.claims.get("ad_object_guid"))
    with tenant_db(app.id, central) as db:
        user = find_correlated_user(db, actor.subject, actor.claims.get("iss"), ad_guid)
        ad_link = db.scalar(select(UserIdentity).where(UserIdentity.ad_object_guid == ad_guid)) if ad_guid else None
        ad_correlated = bool(user and ad_link and ad_link.user_id == user.id and isinstance(actor.claims.get("groups"), list) and actor.claims["groups"])
        provisioned = bool(user and user.provisioned_at and not user.access_revoked and user.status == "Active")
        immutable = bool(user and (
            db.scalar(select(UserRole.id).where(UserRole.user_id == user.id, UserRole.is_immutable.is_(True))) or
            db.scalar(select(RoleScopeAssignment.id).where(RoleScopeAssignment.user_id == user.id, RoleScopeAssignment.is_immutable.is_(True)))
        ))
    _record(app, "jwt", True, "Verified application token issuer, client and application claim", central, actor.subject)
    _record(app, "ad_groups", ad_correlated, "Verified AD GUID correlation and signed group claim" if ad_correlated else "AD GUID or signed group claim is missing or uncorrelated", central, actor.subject)
    _record(app, "provisioning", provisioned, "User has a valid first-time provisioning record" if provisioned else "User is not provisioned or active", central, actor.subject)
    _record(app, "immutable", immutable, "System-managed role or scope assignment found" if immutable else "No immutable assignment found", central, actor.subject)
    return validation_summary(app)


@router.post("/validation/runtime")
def validate_runtime_request(body: RuntimeProbe, request: Request = None, appId: str | None = None, central: Session = Depends(get_central_db), actor: Principal = Depends(require_admin)):
    app = resolve_target_application(request, central, actor, explicit_app_id=appId)
    base = str((app.config or {}).get("backendBaseUrl") or "").rstrip("/")
    if not base or not body.path:
        raise HTTPException(status_code=422, detail="Saved backend URL and protected test path are required")
    if body.checkId == "cross_scope" and not body.deniedPath:
        raise HTTPException(status_code=422, detail="Cross-scope test needs a second, forbidden path")
    principal = decode_token(body.bearerToken)
    auth = app.auth_config or {}
    if principal.claims.get("application_id") != app.id or principal.client_id != auth.get("clientId"):
        raise HTTPException(status_code=403, detail="Test token is not for this application")
    if body.checkId == "revocation":
        with tenant_db(app.id, central) as db:
            user = find_correlated_user(db, principal.subject, principal.claims.get("iss"), normalize_ad_guid(principal.claims.get("ad_object_guid")))
            if not user or not user.access_revoked:
                raise HTTPException(status_code=422, detail="Test user must be revoked in Nexyom before probing revocation")
    def decision_counts() -> tuple[int, int]:
        with tenant_db(app.id, central) as db:
            return tuple(db.scalar(select(func.count()).select_from(AuthorizationDecision).where(
                AuthorizationDecision.subject == principal.subject, AuthorizationDecision.decision == outcome
            )) or 0 for outcome in ("ALLOW", "DENY"))

    before_allow, before_deny = decision_counts()
    headers = {"Authorization": f"Bearer {body.bearerToken}"}
    try:
        with httpx.Client(timeout=6, follow_redirects=False, trust_env=False) as client:
            first = client.get(base + body.path, headers=headers)
            second = client.get(base + body.deniedPath, headers=headers) if body.checkId == "cross_scope" else None
    except httpx.RequestError:
        return _record(app, body.checkId, False, "Connected application endpoint is unreachable", central, actor.subject)
    after_allow, after_deny = decision_counts()
    if body.checkId == "authorized":
        passed = 200 <= first.status_code < 300 and after_allow > before_allow
    elif body.checkId == "cross_scope":
        passed = (200 <= first.status_code < 300 and second is not None and second.status_code == 403
                  and after_allow > before_allow and after_deny > before_deny)
    else:
        passed = first.status_code == 403 and after_deny > before_deny
    reason = f"Connected app returned HTTP {first.status_code}" + (f" then HTTP {second.status_code}" if second else "")
    if not passed and after_allow == before_allow and after_deny == before_deny:
        reason += "; no new RBAC decision was observed"
    return _record(app, body.checkId, passed, reason, central, actor.subject)


@router.get("/integration-kit")
def integration_kit(request: Request = None, appId: str | None = None, central: Session = Depends(get_central_db), actor: Principal = Depends(require_admin)):
    app = resolve_target_application(request, central, actor, explicit_app_id=appId)
    auth = app.auth_config or {}
    authorization = app.authorization_config or {}
    framework = str((app.config or {}).get("backendFramework") or "").strip()
    rbac_url = str(authorization.get("rbacApiUrl") or "").rstrip("/")
    frontend = str((app.config or {}).get("url") or "").rstrip("/")
    if not auth.get("clientId") or not rbac_url:
        raise HTTPException(status_code=422, detail="Save Authentication and Authorization settings before generating the kit")
    variables = {
        "RBAC_APP_ID": app.id,
        "RBAC_API_URL": rbac_url,
        "KEYCLOAK_ISSUER_URL": str(auth.get("jwtIssuer") or ""),
        "KEYCLOAK_JWKS_URL": str(auth.get("jwksUrl") or ""),
        "KEYCLOAK_AUDIENCE": str(auth.get("jwtAudience") or ""),
        "KEYCLOAK_CLIENT_ID": str(auth.get("clientId") or ""),
        "SSO_REDIRECT_URI": str(auth.get("redirectUri") or ""),
        "SSO_POST_LOGOUT_URI": str(auth.get("postLogoutUri") or ""),
    }
    if auth.get("clientType") == "confidential":
        variables["KEYCLOAK_CLIENT_SECRET"] = ""  # Fill in the connected app's secret store; never return the stored value.
    env_file = "\n".join(f"{key}={value}" for key, value in variables.items()) + "\n"
    compose = "services:\n  connected-app:\n    environment:\n" + "\n".join(
        f"      {key}: ${{{key}}}" for key in variables
    ) + "\n# Attach the connected app to a network where RBAC_API_URL resolves.\n"
    doc = (
        f"# {app.name} — Integration Guide (2 Options)\n\n"
        f"Framework: {framework or 'Any'} | App ID: `{app.id}`\n\n"
        f"---\n\n"
        f"## Option 1 — With API Gateway (Zero Code Changes in External App)\n"
        f"Use `apisix.gateway.example.yaml` to place Apache APISIX in front of your backend.\n"
        f"- **Code changes in external app:** **None (0 lines)**.\n"
        f"- **How it works:** Public routes (`/health`, `/auth/login`, `/auth/signup`) pass through; "
        f"all other routes run fail-closed `forward-auth` against `{rbac_url}/gateway/apisix/authorize`.\n"
        f"- **API import:** Sync routes from APISIX Admin API in the RBAC console.\n\n"
        f"---\n\n"
        f"## Option 2 — Without Gateway (Minimal Code Change + RBAC Schema in Your App DB)\n"
        f"Works with **any backend language** (Python, Node.js, Java, Go, .NET, PHP):\n\n"
        f"1. **Load the RBAC schema into your existing PostgreSQL DB:**\n"
        f"   Run `rbac_schema.sql` against your application database. It creates 24 isolated tables inside\n"
        f"   the `rbac.*` schema (never collides with your `public.*` tables) and seeds the 2 canonical actions:\n"
        f"   `read` (`GET`) and `write` (`POST`, `PUT`, `PATCH`, `DELETE`).\n"
        f"2. **Add minimal auth + RBAC middleware:**\n"
        f"   Use `fastapi_rbac.py` (or Express middleware / equivalent in your language) to validate the\n"
        f"   Bearer JWT (`issuer`, `audience`, `exp`, `sub`, `application_id`) and enforce role & permission checks\n"
        f"   (`401` invalid token, `403` denied/unmapped, `503` lookup error — fail closed).\n"
        f"3. **Configure env vars:**\n"
        f"   Copy `nexyom.env.example` (set `DATABASE_URL`, `RBAC_DB_SCHEMA=rbac`, IdP URLs, `RBAC_APP_ID`, `RBAC_API_URL`).\n"
        f"4. **Import APIs:**\n"
        f"   Fetch `{str((app.config or {}).get('backendBaseUrl') or 'https://api.example.com').rstrip('/')}/openapi.json` via `POST {rbac_url}/endpoints/import-url`.\n\n"
        f"---\n\n"
        f"## Shared Identity & Security Checklist\n"
        f"1. Federate AD with Keycloak or configure your OIDC IdP; map `sub`, `application_id={app.id}`, `aud={auth.get('jwtAudience')}`, and `groups`.\n"
        f"2. Register OIDC client `{auth.get('clientId')}` with redirect `{auth.get('redirectUri')}`, post-logout `{auth.get('postLogoutUri')}`, authorization-code + PKCE.\n"
        f"3. Keep `KEYCLOAK_ISSUER_URL` identical to the token's `iss` claim; `KEYCLOAK_JWKS_URL` must be reachable from your backend container.\n"
        f"4. Fail closed: deny on timeout, `401`, `403`, `5xx`, or `DENY`. Resolve scope from `{authorization.get('trustedScopeSource', 'server-context')}` (never browser headers).\n"
        f"5. Test real allow, deny, cross-scope, and revocation requests before activating `Enforced` mode.\n"
    )
    backend_base = str((app.config or {}).get("backendBaseUrl") or "http://your-backend:8000").rstrip("/")
    parsed_backend = urlsplit(backend_base)
    upstream_node = parsed_backend.netloc or "your-backend:8000"
    upstream_scheme = parsed_backend.scheme or "http"
    apisix_yaml = (
        "# Option 1: Zero-Code Edge Gateway (Apache APISIX standalone config)\n"
        "# No code changes required inside your external application backend.\n"
        "routes:\n"
        "  - id: public-health-and-auth\n"
        "    uris:\n"
        "      - /api/health\n"
        "      - /api/auth/login\n"
        "      - /api/auth/signup\n"
        "    upstream:\n"
        f"      scheme: {upstream_scheme}\n"
        "      nodes:\n"
        f'        "{upstream_node}": 1\n\n'
        "  - id: rbac-protected-api\n"
        "    uri: /api/*\n"
        "    plugins:\n"
        "      proxy-rewrite:\n"
        "        headers:\n"
        "          remove:\n"
        "            - X-RBAC-Scope\n"
        "            - X-RBAC-Decision\n"
        "            - X-RBAC-Principal\n"
        "            - X-RBAC-App-Id\n"
        "            - X-RBAC-Resolved-Scope\n"
        "            - X-RBAC-Gateway-Signature\n"
        "            - X-RBAC-Timestamp\n"
        "            - X-User-Id\n"
        "      forward-auth:\n"
        f"        uri: {rbac_url}/gateway/apisix/authorize\n"
        "        request_headers:\n"
        "          - Authorization\n"
        "          - X-Forwarded-Method\n"
        "          - X-Forwarded-Uri\n"
        "          - X-Nexyom-App-Id\n"
        "        # IMPORTANT: Untrusted X-RBAC-Scope headers are stripped and rejected.\n"
        "        # Configure an authenticated resolverUrl in Nexyom Access for scoped resources.\n"
        "        upstream_headers:\n"
        "          - X-RBAC-Decision\n"
        "          - X-RBAC-Principal\n"
        "          - X-RBAC-App-Id\n"
        "          - X-RBAC-Resolved-Scope\n"
        "          - X-RBAC-Gateway-Signature\n"
        "          - X-RBAC-Timestamp\n"
        "          - X-User-Id\n"
        "        client_headers:\n"
        "          - Content-Type\n"
        "        allow_degradation: false\n"
        "        status_on_error: 503\n"
        "    upstream:\n"
        f"      scheme: {upstream_scheme}\n"
        "      nodes:\n"
        f'        "{upstream_node}": 1\n'
        "#END\n"
    )
    schema_path = Path(__file__).resolve().parents[1] / "templates" / "rbac_schema.sql"
    schema_sql = schema_path.read_text(encoding="utf-8") if schema_path.is_file() else "-- rbac_schema.sql template missing\n"
    files = {
        "rbac_schema.sql": schema_sql,
        "nexyom.env.example": env_file + (
            "\n# --- Option 2 (RBAC schema inside your existing PostgreSQL DB) ---\n"
            "# DATABASE_URL=postgresql+psycopg://user:pass@db-host:5432/your_app_db\n"
            "# RBAC_DB_SCHEMA=rbac\n"
        ),
        "docker-compose.override.example.yml": compose,
        "apisix.gateway.example.yaml": apisix_yaml,
        "INTEGRATION.md": doc,
    }
    supported = framework.lower() in {"fastapi", "express", "express.js", "node.js", "django", "flask", "spring boot", "spring", "asp.net", "asp.net core"}
    if framework.lower() == "fastapi":
        files["fastapi_rbac.py"] = """# Install fastapi, pyjwt[crypto], httpx. Bind this dependency to protected routes.
import os
import httpx
import jwt
from fastapi import Header, HTTPException, Request
from jwt import PyJWKClient

JWKS = PyJWKClient(os.environ['KEYCLOAK_JWKS_URL'])

def require_permission(resource: str, action: str, scope_from_server=lambda request: ''):
    def authorize(request: Request, authorization: str = Header(...)):
        import hashlib, hmac
        gw_secret = os.environ.get('GATEWAY_SHARED_SECRET', '').strip()
        if gw_secret:
            import time as _time
            sig = request.headers.get('X-RBAC-Gateway-Signature', '')
            ts = request.headers.get('X-RBAC-Timestamp', '')
            subj = request.headers.get('X-RBAC-Principal', '')
            app_hdr = request.headers.get('X-RBAC-App-Id', '')
            res_scope = request.headers.get('X-RBAC-Resolved-Scope', '')
            dec = request.headers.get('X-RBAC-Decision', '')
            try:
                ts_int = int(ts)
            except ValueError as exc:
                raise HTTPException(403, 'Direct backend bypass rejected: invalid gateway attestation timestamp') from exc
            if abs(int(_time.time()) - ts_int) > 60:
                raise HTTPException(403, 'Direct backend bypass rejected: expired gateway attestation')
            msg = f"{request.method.upper()}|{request.url.path}|{subj}|{app_hdr}|{res_scope}|{dec}|{ts_int}".encode()
            expected = hmac.new(gw_secret.encode(), msg, hashlib.sha256).hexdigest()
            if not sig or dec != 'ALLOW' or app_hdr != os.environ['RBAC_APP_ID'] or not hmac.compare_digest(sig, expected):
                raise HTTPException(403, 'Direct backend bypass rejected: invalid gateway attestation')
        if not authorization.startswith('Bearer '):
            raise HTTPException(401, 'Bearer token required')
        token = authorization[7:]
        try:
            claims = jwt.decode(
                token, JWKS.get_signing_key_from_jwt(token).key, algorithms=['RS256'],
                issuer=os.environ['KEYCLOAK_ISSUER_URL'], audience=os.environ['KEYCLOAK_AUDIENCE'],
                options={'require': ['exp', 'iat', 'sub', 'iss', 'aud']},
            )
        except Exception as exc:
            raise HTTPException(401, 'Invalid user token') from exc
        if claims.get('application_id') != os.environ['RBAC_APP_ID'] or claims.get('azp') != os.environ['KEYCLOAK_CLIENT_ID']:
            raise HTTPException(403, 'Wrong application client')
        try:
            response = httpx.post(
                os.environ['RBAC_API_URL'].rstrip('/') + '/decisions',
                headers={'Authorization': authorization},
                json={'appId': os.environ['RBAC_APP_ID'], 'principal': claims['sub'],
                      'resource': resource, 'action': action, 'scope': scope_from_server(request)},
                timeout=4,
            )
        except httpx.HTTPError as exc:
            raise HTTPException(503, 'Authorization unavailable') from exc
        if response.status_code in (401, 403):
            raise HTTPException(403, 'Authorization rejected')
        if response.status_code != 200:
            raise HTTPException(503, 'Authorization unavailable')
        if response.json().get('decision') != 'ALLOW':
            raise HTTPException(403, 'Access denied')
        return claims
    return authorize
"""
    elif framework.lower() in {"express", "express.js", "node.js"}:
        files["express_rbac.mjs"] = (
            "// Install jose. Bind resource/action/scope from trusted server routes, not request headers.\n"
            "import { createRemoteJWKSet, jwtVerify } from 'jose';\n"
            "const jwks = createRemoteJWKSet(new URL(process.env.KEYCLOAK_JWKS_URL));\n"
            "export function authorize(resource, action, scopeFromServer = () => '') {\n"
            "  return async (req, res, next) => {\n"
            "    const bearer = req.headers.authorization || '';\n"
            "    if (!bearer.startsWith('Bearer ')) return res.sendStatus(401);\n"
            "    let payload;\n"
            "    try { ({ payload } = await jwtVerify(bearer.slice(7), jwks, { issuer: process.env.KEYCLOAK_ISSUER_URL, audience: process.env.KEYCLOAK_AUDIENCE })); }\n"
            "    catch { return res.sendStatus(401); }\n"
            "    if (payload.application_id !== process.env.RBAC_APP_ID || payload.azp !== process.env.KEYCLOAK_CLIENT_ID) return res.sendStatus(403);\n"
            "    try {\n"
            "      const response = await fetch(process.env.RBAC_API_URL.replace(/\\/$/, '') + '/decisions', { method: 'POST',\n"
            "        headers: { Authorization: bearer, 'Content-Type': 'application/json' }, signal: AbortSignal.timeout(4000),\n"
            "        body: JSON.stringify({ appId: process.env.RBAC_APP_ID, principal: payload.sub, resource, action, scope: scopeFromServer(req) }) });\n"
            "      if (response.status === 401 || response.status === 403) return res.sendStatus(403);\n"
            "      if (!response.ok) return res.sendStatus(503);\n"
            "      if ((await response.json()).decision !== 'ALLOW') return res.sendStatus(403);\n"
            "      req.identity = payload; next();\n"
            "    } catch { res.sendStatus(503); }\n"
            "  };\n};\n"
        )
    elif framework.lower() in {"django", "flask"}:
        files["python_wsgi_rbac.py"] = (
            "# Generic Django / Flask decorator delegating authorization to Nexyom Access.\n"
            "# Install pyjwt[crypto] httpx.\n"
            "import os, httpx, jwt\n"
            "from functools import wraps\n"
            "from jwt import PyJWKClient\n\n"
            "_JWKS = PyJWKClient(os.environ['KEYCLOAK_JWKS_URL'])\n\n"
            "def authorize_request(authorization_header: str, resource: str, action: str, scope: str = '') -> dict:\n"
            "    if not authorization_header.startswith('Bearer '):\n"
            "        raise PermissionError('Bearer token required')\n"
            "    token = authorization_header[7:].strip()\n"
            "    claims = jwt.decode(token, _JWKS.get_signing_key_from_jwt(token).key,\n"
            "        algorithms=['RS256', 'RS384', 'RS512', 'ES256', 'ES384'],\n"
            "        issuer=os.environ['KEYCLOAK_ISSUER_URL'], audience=os.environ['KEYCLOAK_AUDIENCE'],\n"
            "        options={'require': ['exp', 'iat', 'sub', 'iss', 'aud']})\n"
            "    if claims.get('application_id') != os.environ['RBAC_APP_ID'] or claims.get('azp') != os.environ['KEYCLOAK_CLIENT_ID']:\n"
            "        raise PermissionError('Application boundary violation')\n"
            "    try:\n"
            "        resp = httpx.post(os.environ['RBAC_API_URL'].rstrip('/') + '/decisions',\n"
            "            headers={'Authorization': authorization_header},\n"
            "            json={'appId': os.environ['RBAC_APP_ID'], 'principal': claims['sub'],\n"
            "                  'resource': resource, 'action': action, 'scope': scope}, timeout=4.0)\n"
            "    except httpx.HTTPError as exc:\n"
            "        raise RuntimeError('Authorization service unavailable') from exc\n"
            "    if resp.status_code in (401, 403):\n"
            "        raise PermissionError('Access denied')\n"
            "    if resp.status_code != 200:\n"
            "        raise RuntimeError('Authorization service unavailable')\n"
            "    if resp.json().get('decision') != 'ALLOW':\n"
            "        raise PermissionError('Access denied')\n"
            "    return claims\n"
        )
    elif framework.lower() in {"spring boot", "spring"}:
        files["NexyomRbacFilter.java"] = (
            "// Spring Boot 3+ OncePerRequestFilter delegating decisions to Nexyom Access (fail closed).\n"
            "// Pair with Spring Security OAuth2 Resource Server for JWT signature, issuer, and audience validation.\n"
            "// Resolve scope from server-side entity ownership — NEVER from caller X-RBAC-Scope headers.\n"
            "/*\n"
            "POST {RBAC_API_URL}/decisions/check-endpoint\n"
            "Authorization: Bearer <verified-jwt>\n"
            "Content-Type: application/json\n"
            "{\"appId\": \"<RBAC_APP_ID>\", \"method\": request.getMethod(), \"path\": request.getRequestURI(), \"scope\": resolvedScope}\n"
            "// Allow ONLY when HTTP 200 AND response.decision == \"ALLOW\". Otherwise return 403 (or 503 on error).\n"
            "*/\n"
        )
    elif framework.lower() in {"asp.net", "asp.net core"}:
        files["NexyomRbacMiddleware.cs"] = (
            "// ASP.NET Core middleware contract delegating decisions to Nexyom Access (fail closed).\n"
            "// Validate JWT via AddJwtBearer (Authority=KEYCLOAK_ISSUER_URL, Audience=KEYCLOAK_AUDIENCE) first.\n"
            "// Check claims[\"application_id\"] == RBAC_APP_ID, then POST to {RBAC_API_URL}/decisions/check-endpoint\n"
            "// using a server-resolved resource scope (never trust inbound X-RBAC-Scope headers).\n"
            "// Return 403 unless HTTP 200 and JSON decision == \"ALLOW\"; return 503 on authorization outage.\n"
        )
    files["generic_rest_contract.json"] = json.dumps({
        "decisionEndpoint": f"{rbac_url}/decisions",
        "endpointCheckEndpoint": f"{rbac_url}/decisions/check-endpoint",
        "gatewayForwardAuthEndpoint": f"{rbac_url}/gateway/apisix/authorize",
        "resolverContract": {
            "method": "POST",
            "authHeaders": ["Authorization: Bearer <resolver-token>", "X-Nexyom-Resolver-Key: <resolver-token>"],
            "requestBody": {"appId": app.id, "method": "GET", "path": "/api/resources/{id}", "resource": "Resource", "resourceId": "<id>", "pathParams": {}, "principal": "<sub>", "requestedScope": ""},
            "responseBody": {"appId": app.id, "found": True, "scope": "<org-or-project-scope>", "parentScopes": [], "isGlobal": False},
            "ssrfProtection": "Rejects metadata/private IPs and disables HTTP redirects (follow_redirects=false)",
        },
        "gatewayAttestationHeaders": ["X-RBAC-Decision", "X-RBAC-Principal", "X-RBAC-App-Id", "X-RBAC-Resolved-Scope", "X-RBAC-Gateway-Signature", "X-RBAC-Timestamp", "X-User-Id"],
        "appId": app.id,
        "failClosed": True,
        "requiredHeaders": ["Authorization: Bearer <jwt>"],
        "forbiddenUntrustedHeaders": ["X-RBAC-Scope", "X-RBAC-Decision", "X-RBAC-Principal", "X-RBAC-App-Id", "X-RBAC-Resolved-Scope", "X-RBAC-Gateway-Signature", "X-RBAC-Timestamp", "X-User-Id"],
        "expectedAllow": {"httpStatus": 200, "decision": "ALLOW"},
        "onError": "Return HTTP 503 (never allow on timeout, invalid JWT, resolver error, or missing decision)",
    }, indent=2)
    return {"framework": framework, "supportedMiddleware": supported, "files": files,
            "warnings": [] if supported else ["No executable middleware template for this framework; implement the documented HTTP contract."],
            "deploymentState": "Not verified", "applicationId": app.id}


@router.post("/integration-kit/generate")
def generate_integration_kit(request: Request = None, appId: str | None = None, central: Session = Depends(get_central_db), actor: Principal = Depends(require_admin)):
    app = resolve_target_application(request, central, actor, explicit_app_id=appId)
    kit = integration_kit(request=request, appId=app.id, central=central, actor=actor)
    _record(app, "kit", True, f"Generated {len(kit['files'])} integration files for {kit['framework']}", central, actor.subject)
    return kit


_SKIP_DIRS = {"__pycache__", "node_modules", "dist", "build", ".git", ".venv", ".pytest_cache", "mocks"}
_BACKEND_EXTS = {".py", ".ini", ".toml", ".sql", ".md", ".mako"}
_UI_ROOT_FILES = {
    "package.json", "package-lock.json", "index.html", "vite.config.ts",
    "tsconfig.json", "tailwind.config.js", "postcss.config.js", "Dockerfile", "nginx.conf",
}
_UI_EXTS = {".ts", ".tsx", ".js", ".jsx", ".css", ".html", ".svg", ".png", ".json"}


def _add_tree_to_zip(zf: zipfile.ZipFile, base_dir: Path, arc_prefix: str, allowed_exts: set[str]) -> int:
    count = 0
    if not base_dir.is_dir():
        return 0
    for item in sorted(base_dir.rglob("*")):
        if not item.is_file():
            continue
        rel = item.relative_to(base_dir)
        if any(part in _SKIP_DIRS for part in rel.parts):
            continue
        if item.name.startswith(".env") or item.suffix.lower() not in allowed_exts:
            continue
        zf.writestr(f"{arc_prefix}/{rel.as_posix()}", item.read_bytes())
        count += 1
    return count


@router.get("/integration-kit/download")
def download_integration_kit_zip(
    mode: Literal["all", "gateway", "direct"] = "all",
    ui: bool = False,
    request: Request = None, appId: str | None = None, central: Session = Depends(get_central_db),
    actor: Principal = Depends(require_admin),
):
    """Bundle integration kit files + RBAC backend API (and optional Console UI) into a clean secret-free ZIP."""
    app = resolve_target_application(request, central, actor, explicit_app_id=appId)
    kit = integration_kit(request=request, appId=app.id, central=central, actor=actor)
    gateway_files = {"apisix.gateway.example.yaml", "nexyom.env.example", "INTEGRATION.md"}
    direct_files = {k for k in kit["files"].keys() if k != "apisix.gateway.example.yaml"}
    selected = (
        {k: v for k, v in kit["files"].items() if k in gateway_files}
        if mode == "gateway"
        else {k: v for k, v in kit["files"].items() if k in direct_files}
        if mode == "direct"
        else kit["files"]
    )

    backend_root = Path(__file__).resolve().parents[2]  # /app in container, backend/ locally
    ui_candidates = [backend_root / "ui_bundle", backend_root.parent / "frontend"]
    ui_root = next((p for p in ui_candidates if p.is_dir()), None)

    variant_label = f"{'with-ui' if ui else 'backend-only'}"
    mode_label = "With Gateway (zero external app code changes)" if mode == "gateway" else "Without Gateway (rbac_schema.sql + minimal middleware)" if mode == "direct" else "Both Gateway and Direct Backend"
    run_readme = (
        f"# {app.name} — RBAC Package ({mode_label} · {'With UI' if ui else 'Backend API Only'})\n\n"
        f"No secrets, `.env` files, or `node_modules` are included.\n\n"
        f"## Included Contents\n"
        f"- Integration config files: {', '.join(f'`{k}`' for k in selected.keys())}\n"
        f"- `rbac-backend/` — full RBAC FastAPI backend + Alembic migrations (OpenAPI docs at `/docs`)\n"
        + (f"- `rbac-ui/` — React Admin Console source (build with `npm ci && npm run build` or Docker)\n" if ui else "- Headless mode (no UI included — connect your own frontend to `/api/v1/*` and `/docs`).\n")
        + "\n## Quick Start\n"
        "1. Configure environment variables from `nexyom.env.example` (never commit secrets).\n"
        + ("2. Place `apisix.gateway.example.yaml` in Apache APISIX in front of your external backend (0 app code changes).\n" if mode == "gateway" else "")
        + ("2. Run `psql \"$DATABASE_URL\" -f rbac_schema.sql` against your app DB to create the isolated `rbac.*` schema, then attach the middleware.\n" if mode == "direct" else "")
        + "3. Run the RBAC backend from `rbac-backend/` (see `/docs` for all API endpoints).\n"
        + ("4. Build & serve `rbac-ui/` pointing `VITE_API_BASE_URL` at your RBAC backend `/api/v1`.\n" if ui else "")
    )

    buf = io.BytesIO()
    file_count = 0
    with zipfile.ZipFile(buf, mode="w", compression=zipfile.ZIP_DEFLATED) as zf:
        for name, content in selected.items():
            zf.writestr(name, content)
            file_count += 1
        zf.writestr("README_RUN.md", run_readme)
        file_count += 1

        # Include clean RBAC Backend API source (no .env, __pycache__, or secrets)
        file_count += _add_tree_to_zip(zf, backend_root / "app", "rbac-backend/app", _BACKEND_EXTS)
        file_count += _add_tree_to_zip(zf, backend_root / "alembic", "rbac-backend/alembic", _BACKEND_EXTS)
        for root_file in ("alembic.ini", "pyproject.toml", "Dockerfile", "requirements.txt"):
            fpath = backend_root / root_file
            if fpath.is_file():
                zf.writestr(f"rbac-backend/{root_file}", fpath.read_bytes())
                file_count += 1

        # Include clean RBAC Console UI source when requested (no node_modules, dist, or .env)
        if ui and ui_root is not None:
            file_count += _add_tree_to_zip(zf, ui_root / "src", "rbac-ui/src", _UI_EXTS)
            file_count += _add_tree_to_zip(zf, ui_root / "public", "rbac-ui/public", _UI_EXTS)
            for uf in sorted(_UI_ROOT_FILES):
                fpath = ui_root / uf
                if fpath.is_file():
                    zf.writestr(f"rbac-ui/{uf}", fpath.read_bytes())
                    file_count += 1

    _record(app, "kit", True, f"Downloaded integration kit ZIP ({mode}, {variant_label}, {file_count} files) for {kit['framework']}", central, actor.subject)
    safe_name = "".join(c if c.isalnum() or c in "-_" else "-" for c in (app.name or "app").lower()).strip("-") or "app"
    filename = f"nexyom-rbac-{safe_name}-{mode}-{variant_label}.zip"
    return Response(
        content=buf.getvalue(),
        media_type="application/zip",
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )
