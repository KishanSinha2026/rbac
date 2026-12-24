"""App-scoped SSO contract, authorization settings, integration kit and evidence."""
import hashlib
import json
from datetime import datetime, timezone
from typing import Literal
from urllib.parse import urlsplit

import httpx
from fastapi import APIRouter, Depends, HTTPException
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
from app.services.tenants import ensure_primary_application, tenant_db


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
    integrationMethod: Literal["Middleware", "SDK", "Gateway"] = "Middleware"
    rbacApiUrl: str = ""
    trustedScopeSource: Literal["server-context", "verified-token-claim"] = "server-context"
    scopeClaim: str = ""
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
def get_authentication(central: Session = Depends(get_central_db), actor: Principal = Depends(require_admin)):
    app = ensure_primary_application(central, actor.subject)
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
def save_authentication(body: AuthenticationWrite, central: Session = Depends(get_central_db), actor: Principal = Depends(require_admin)):
    app = ensure_primary_application(central, actor.subject)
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


@router.get("/authorization")
def get_authorization(central: Session = Depends(get_central_db), actor: Principal = Depends(require_admin)):
    app = ensure_primary_application(central, actor.subject)
    return {"integrationMethod": (app.config or {}).get("integrationMethod", "Middleware"),
            **(app.authorization_config or {}), "failClosed": True, "appId": app.id,
            "configured": bool((app.authorization_config or {}).get("rbacApiUrl")),
            "decisionEndpoint": f"{(app.authorization_config or {}).get('rbacApiUrl', '').rstrip('/')}/decisions" if (app.authorization_config or {}).get("rbacApiUrl") else ""}


@router.put("/authorization")
def save_authorization(body: AuthorizationWrite, central: Session = Depends(get_central_db), actor: Principal = Depends(require_admin)):
    app = ensure_primary_application(central, actor.subject)
    if not body.failClosed:
        raise HTTPException(status_code=422, detail="Application authorization must fail closed")
    if body.trustedScopeSource == "verified-token-claim" and not body.scopeClaim:
        raise HTTPException(status_code=422, detail="A verified token claim is required for scope resolution")
    app.authorization_config = body.model_dump(exclude={"integrationMethod"})
    app.config = {**(app.config or {}), "integrationMethod": body.integrationMethod}
    central.add(PlatformAuditLog(actor_subject=actor.subject, action="application:authorization-update", target=app.id,
                                 result="Changed", metadata_json={"integrationMethod": body.integrationMethod, "scopeSource": body.trustedScopeSource}))
    central.commit()
    return get_authorization(central, actor)


@router.get("/validation")
def get_validation(central: Session = Depends(get_central_db), actor: Principal = Depends(require_admin)):
    return validation_summary(ensure_primary_application(central, actor.subject))


@router.post("/validation/run/{check_id}")
def run_validation(check_id: Literal["backend", "idp", "oidc_metadata", "oidc_client"], central: Session = Depends(get_central_db), actor: Principal = Depends(require_admin)):
    app = ensure_primary_application(central, actor.subject)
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
def validate_app_token(central: Session = Depends(get_central_db), actor: Principal = Depends(current_principal)):
    app = ensure_primary_application(central)
    require_tenant_access(app.id, actor)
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
def validate_runtime_request(body: RuntimeProbe, central: Session = Depends(get_central_db), actor: Principal = Depends(require_admin)):
    app = ensure_primary_application(central, actor.subject)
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
def integration_kit(central: Session = Depends(get_central_db), actor: Principal = Depends(require_admin)):
    app = ensure_primary_application(central, actor.subject)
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
        f"# {app.name} integration\n\n"
        f"Framework: {framework}; method: {(app.config or {}).get('integrationMethod', 'Middleware')}\n\n"
        f"1. Federate AD with Keycloak or configure the selected IdP; map AD objectGUID and group membership into verified token claims.\n"
        f"2. Register OIDC client {auth.get('clientId')} with redirect {auth.get('redirectUri')}, post-logout {auth.get('postLogoutUri')}, authorization-code flow and PKCE where applicable.\n"
        f"3. Configure the audience {auth.get('jwtAudience')} and application_id claim {app.id}. The issuer and JWKS must match the token exactly.\n"
        f"4. In the frontend, redirect to the provider authorization endpoint and exchange the callback code using PKCE. Do not collect AD passwords.\n"
        f"5. In the backend, validate signature, issuer, audience, expiry and application_id before calling {rbac_url}/identity/provision and {rbac_url}/decisions.\n"
        f"6. Resolve scope from {authorization.get('trustedScopeSource', 'server-context')}; never trust a browser-supplied scope header. Deny on timeout, 401, 403, 5xx or DENY.\n"
        f"7. Deploy and test real allow, deny, cross-scope and revocation requests before activating Enforced mode.\n\n"
        f"The health check proves reachability only; configuration is not proof that {frontend or 'the connected application'} has deployed SSO or authorization middleware.\n"
    )
    files = {
        "nexyom.env.example": env_file,
        "docker-compose.override.example.yml": compose,
        "INTEGRATION.md": doc,
        "embedded_rbac_example.py": (
            "# Zero-extra-port embedded mode: copy backend/nexyom_rbac_sdk into your FastAPI project.\n"
            "import os\n"
            "from fastapi import FastAPI\n"
            "from nexyom_rbac_sdk import EmbeddedRBAC, RBACConfig\n\n"
            "app = FastAPI()\n"
            "rbac = EmbeddedRBAC(RBACConfig(\n"
            "    database_url=os.environ['DATABASE_URL'],  # uses dedicated `rbac.*` schema inside your own DB\n"
            "    schema=os.environ.get('RBAC_DB_SCHEMA', 'rbac'),\n"
            f"    jwt_issuer={str(auth.get('jwtIssuer') or '')!r},\n"
            f"    jwt_audience={str(auth.get('jwtAudience') or '')!r},\n"
            f"    jwks_url={str(auth.get('jwksUrl') or '')!r},\n"
            "    admin_role='rbac-admin',\n"
            "))\n"
            "# Mounts headless Admin API at /rbac/api/v1 (build your own UI) + fail-closed middleware (no :8000 needed!)\n"
            "rbac.attach(app, include_admin_api=True, enable_middleware=True)\n"
        ),
    }
    supported = framework.lower() in {"fastapi", "express", "express.js", "node.js"}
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
            "      if (!response.ok) return res.sendStatus(503);\n"
            "      if ((await response.json()).decision !== 'ALLOW') return res.sendStatus(403);\n"
            "      req.identity = payload; next();\n"
            "    } catch { res.sendStatus(503); }\n"
            "  };\n};\n"
        )
    return {"framework": framework, "supportedMiddleware": supported, "files": files,
            "warnings": [] if supported else ["No executable middleware template for this framework; implement the documented HTTP contract."],
            "deploymentState": "Not verified", "applicationId": app.id}


@router.post("/integration-kit/generate")
def generate_integration_kit(central: Session = Depends(get_central_db), actor: Principal = Depends(require_admin)):
    kit = integration_kit(central, actor)
    app = ensure_primary_application(central, actor.subject)
    _record(app, "kit", True, f"Generated {len(kit['files'])} integration files for {kit['framework']}", central, actor.subject)
    return kit
