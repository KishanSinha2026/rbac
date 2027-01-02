"""Focused application integration, identity correlation, and enforcement tests."""
from contextlib import contextmanager
from datetime import datetime, timezone
from types import SimpleNamespace
from uuid import uuid4

import pytest
import httpx
from fastapi import HTTPException
from sqlalchemy import create_engine, select
from sqlalchemy.orm import Session
from sqlalchemy.pool import StaticPool

from app.api import application, application_integration, directory, provisioning as provisioning_api
from app.api.schemas import DecisionRequest
from app.core.db import TenantBase
from app.core.security import Principal
from app.models import tenant as t
from app.services import provisioning
from app.services.identity_correlation import find_correlated_user
from app.services.decisions import evaluate


def _db():
    engine = create_engine("sqlite+pysqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool)
    TenantBase.metadata.create_all(engine)
    return Session(engine, expire_on_commit=False)


def _app():
    return SimpleNamespace(
        id="app-1", name="Example", config={"url": "https://app.example.test", "backendFramework": "FastAPI", "integrationMethod": "Middleware"},
        auth_config={}, authorization_config={}, validation_results={}, encrypted_auth_client_secret=None,
        enforcement_mode="Disabled", status="Active",
    )


def _admin():
    return Principal(subject="admin", email=None, client_id=None, platform_admin=True, claims={})


def test_verified_guid_correlates_ad_user_and_keycloak_subject_without_email_merge(monkeypatch):
    monkeypatch.setattr(provisioning.cache, "invalidate_app", lambda *_: None)
    db = _db()
    guid = str(uuid4())
    ad_user = t.User(subject=guid, name="AD user", email="same@example.test", status="Active")
    role = t.Role(name="Reader", status="Active", type="Custom")
    resource = t.Resource(name="Projects", status="Active", type="API resource")
    action = t.Action(name="read", status="Active", type="Action")
    scope = t.Scope(name="Department", status="Active", type="Custom")
    db.add_all([ad_user, role, resource, action, scope]); db.flush()
    instance = t.ScopeInstance(scope_id=scope.id, value="engineering")
    other_scope = t.ScopeInstance(scope_id=scope.id, value="finance")
    link = t.ResourceAction(resource_id=resource.id, action_id=action.id)
    db.add_all([instance, other_scope, link]); db.flush()
    permission = t.Permission(name="projects:read", status="Active", type="Resource action", resource_action_id=link.id)
    db.add(permission); db.flush()
    db.add_all([t.RolePermission(role_id=role.id, permission_id=permission.id),
                t.ProvisioningRule(name="Engineering", status="Active", role_id=role.id, scope_instance_id=instance.id),
                t.UserIdentity(user_id=ad_user.id, provider_alias="ldap", external_id=guid, ad_object_guid=guid)])
    db.commit()

    result = provisioning.provision_user_on_login(
        db, "app-1", subject="keycloak-sub", issuer="https://sso.example.test/realms/team",
        ad_object_guid=guid, provider_alias="ldap", email="same@example.test",
    )
    assert result["userId"] == ad_user.id
    assert db.scalar(select(t.UserIdentity).where(t.UserIdentity.subject == "keycloak-sub")).user_id == ad_user.id
    assert evaluate(db, DecisionRequest(appId="app-1", principal="keycloak-sub", resource="Projects", action="read", scope="engineering"), verified_issuer="https://sso.example.test/realms/team").decision == "ALLOW"
    assert evaluate(db, DecisionRequest(appId="app-1", principal="keycloak-sub", resource="Projects", action="read", scope="finance"), verified_issuer="https://sso.example.test/realms/team").decision == "DENY"
    assert db.scalar(select(t.RoleScopeAssignment).where(t.RoleScopeAssignment.user_id == ad_user.id)).is_immutable is True


def test_same_email_does_not_merge_unverified_users(monkeypatch):
    monkeypatch.setattr(provisioning.cache, "invalidate_app", lambda *_: None)
    db = _db()
    old = t.User(subject="old-sub", name="Old", email="shared@example.test", status="Active")
    role = t.Role(name="Reader", status="Active", type="Custom")
    db.add_all([old, role]); db.flush()
    db.add(t.ProvisioningRule(name="Default", status="Active", is_default=True, role_id=role.id)); db.commit()
    result = provisioning.provision_user_on_login(db, "app-1", subject="new-sub", email="shared@example.test", issuer="https://issuer.example.test")
    assert result["userId"] != old.id
    assert db.scalar(select(t.User).where(t.User.subject == "old-sub")).id == old.id


def test_same_subject_from_different_issuer_cannot_inherit_access():
    db = _db()
    user = t.User(subject="same-sub", name="User", status="Active")
    db.add(user); db.flush()
    db.add(t.UserIdentity(user_id=user.id, issuer="https://issuer-one.example", subject="same-sub")); db.commit()
    with pytest.raises(HTTPException):
        find_correlated_user(db, "same-sub", issuer="https://issuer-two.example")
    result = evaluate(db, DecisionRequest(appId="app-1", principal="same-sub", resource="Projects", action="read"),
                      verified_issuer="https://issuer-two.example")
    assert result.decision == "DENY"


def test_directory_sync_cannot_reactivate_deactivated_provisioned_user():
    from app.core.config import get_settings
    db = _db()
    user = t.User(subject="user-sub", name="User", status="Paused", provisioned_at=datetime.now(timezone.utc))
    db.add(user); db.flush()
    db.add(t.UserIdentity(user_id=user.id, issuer=get_settings().issuer, subject="user-sub", provider_alias="keycloak", external_id="user-sub"))
    db.commit()
    directory.sync_selected_groups(
        db, [{"id": "group-id", "name": "Group"}],
        {"group-id": [{"id": "user-sub", "email": "user@example.test", "enabled": True}]},
        source_name="keycloak",
    )
    assert user.status == "Paused"


def test_self_provisioning_ignores_unverified_request_groups(monkeypatch):
    app = _app()
    monkeypatch.setattr(provisioning_api, "resolve_target_application", lambda *args, **kwargs: app)
    @contextmanager
    def session(*_):
        yield object()
    monkeypatch.setattr(provisioning_api, "tenant_db", session)
    captured = {}
    monkeypatch.setattr(provisioning_api, "provision_user_on_login", lambda **kwargs: captured.update(kwargs) or {"provisioned": False})
    actor = Principal(subject="verified-sub", email="verified@example.test", client_id="app-client", platform_admin=True,
                      claims={"iss": "https://issuer.example.test", "application_id": "app-1"})
    provisioning_api.provision_on_login(provisioning_api.LoginProvisionRequest(
        email="forged@example.test", groups=["Admins"], identityProviderAlias="forged", attributes={"role": "admin"},
    ), central=object(), actor=actor)
    assert captured["subject"] == "verified-sub"
    assert captured["email"] == "verified@example.test"
    assert captured["groups"] == []
    assert captured["idp_alias"] is None


def test_authentication_secret_not_returned_and_kit_contains_no_secret(monkeypatch):
    app = _app()
    audit = []
    central = SimpleNamespace(add=audit.append, commit=lambda: None)
    monkeypatch.setattr(application_integration, "resolve_target_application", lambda *args, **kwargs: app)
    monkeypatch.setattr(application_integration, "encrypt", lambda secret: "encrypted:" + secret)
    body = application_integration.AuthenticationWrite(
        clientId="app-client", clientType="confidential", clientSecret="unique-secret-value",
        redirectUri="https://app.example.test/login", jwtIssuer="https://sso.example.test/realms/team",
        jwtAudience="nexyom-access-api", jwksUrl="https://sso.example.test/certs",
    )
    result = application_integration.save_authentication(body, central=central, actor=_admin())
    assert result["hasClientSecret"] is True
    assert "unique-secret-value" not in str(result)
    app.authorization_config = {"rbacApiUrl": "https://rbac.example.test/api/v1"}
    kit = application_integration.integration_kit(central=central, actor=_admin())
    assert "unique-secret-value" not in str(kit)
    assert "localhost" not in str(kit)
    compile(kit["files"]["fastapi_rbac.py"], "fastapi_rbac.py", "exec")


def test_new_enforcement_cannot_bypass_missing_runtime_checks(monkeypatch):
    app = _app()
    central = SimpleNamespace(add=lambda *_: None, commit=lambda: None)
    monkeypatch.setattr(application, "resolve_target_application", lambda *args, **kwargs: app)
    @contextmanager
    def session(*_):
        yield object()
    monkeypatch.setattr(application, "tenant_db", session)
    monkeypatch.setattr(application, "_readiness", lambda *_: {"ready": False, "checks": [{"label": "SSO runtime validation", "passed": False}]})
    with pytest.raises(HTTPException) as error:
        application.set_enforcement(application.EnforcementUpdate(mode="Enforced", confirm=True), central=central, actor=_admin())
    assert error.value.status_code == 422
    assert app.enforcement_mode == "Disabled"


def test_configuration_is_not_runtime_validation():
    app = _app()
    app.auth_config = {"clientId": "app-client"}
    app.authorization_config = {"rbacApiUrl": "https://rbac.example.test/api/v1"}
    app.validation_results = {"backend": {"status": "Passed", "checkedAt": "2026-01-01T00:00:00Z", "reason": "Healthy", "fingerprint": application_integration._fingerprint(app)}}
    summary = application_integration.validation_summary(app)
    assert summary["configurationComplete"] is True
    assert summary["ready"] is False
    assert next(item for item in summary["checks"] if item["id"] == "sso")["status"] == "Pending"


def test_runtime_probe_checks_real_allow_deny_and_cross_scope(monkeypatch):
    app = _app()
    app.config["backendBaseUrl"] = "https://app.example.test"
    app.auth_config = {"clientId": "app-client"}
    central = SimpleNamespace(add=lambda *_: None, commit=lambda: None)
    monkeypatch.setattr(application_integration, "resolve_target_application", lambda *args, **kwargs: app)
    db = _db()
    @contextmanager
    def tenant_session(*_):
        yield db
    monkeypatch.setattr(application_integration, "tenant_db", tenant_session)
    monkeypatch.setattr(application_integration, "decode_token", lambda *_: Principal(
        subject="verified-user", email=None, client_id="app-client", platform_admin=False,
        claims={"application_id": "app-1", "iss": "https://issuer.example.test"},
    ))
    real_client = httpx.Client
    seen = []
    def respond(request):
        seen.append(str(request.url))
        outcome = "ALLOW" if request.url.path == "/allowed" else "DENY"
        db.add(t.AuthorizationDecision(subject="verified-user", resource="Projects", action="read", decision=outcome, reason="Observed"))
        db.commit()
        return httpx.Response(200 if outcome == "ALLOW" else 403)
    transport = httpx.MockTransport(respond)
    monkeypatch.setattr(application_integration.httpx, "Client", lambda **kwargs: real_client(transport=transport, **kwargs))

    result = application_integration.validate_runtime_request(
        application_integration.RuntimeProbe(checkId="cross_scope", bearerToken="short-lived-user-token", path="/allowed", deniedPath="/forbidden"),
        central=central, actor=_admin(),
    )
    assert result["status"] == "Passed"
    assert seen == ["https://app.example.test/allowed", "https://app.example.test/forbidden"]
    assert "short-lived-user-token" not in str(app.validation_results)
    assert application_integration.validation_summary(app)["ready"] is False
    no_rbac_transport = httpx.MockTransport(lambda request: httpx.Response(403))
    monkeypatch.setattr(application_integration.httpx, "Client", lambda **kwargs: real_client(transport=no_rbac_transport, **kwargs))
    denied = application_integration.validate_runtime_request(
        application_integration.RuntimeProbe(checkId="unauthorized", bearerToken="short-lived-user-token", path="/forbidden"),
        central=central, actor=_admin(),
    )
    assert denied["status"] == "Failed"
    assert "no new RBAC decision" in denied["reason"]


def test_save_authorization_generate_and_zip_download_no_secrets(monkeypatch):
    import io, zipfile
    app = _app()
    app.auth_config = {"clientId": "app-client-a", "jwtIssuer": "https://sso.example.test/realms/a", "jwtAudience": "app-api-a"}
    central = SimpleNamespace(add=lambda *_: None, commit=lambda: None)
    monkeypatch.setattr(application_integration, "resolve_target_application", lambda *args, **kwargs: app)
    monkeypatch.setattr(application_integration, "encrypt", lambda secret: "enc:" + secret)

    saved = application_integration.save_authorization(
        application_integration.AuthorizationWrite(
            integrationMethod="Middleware",
            rbacApiUrl="https://rbac.example.test/api/v1",
            trustedScopeSource="resource-resolver",
            resolverUrl="https://app.example.test/internal/resolve-scope",
            resolverAuthToken="super-secret-resolver-tok",
            failClosed=True,
        ),
        central=central,
        actor=_admin(),
    )
    assert saved["appId"] == app.id
    assert saved["hasResolverToken"] is True
    assert "super-secret-resolver-tok" not in str(saved)
    assert saved["decisionEndpoint"] == "https://rbac.example.test/api/v1/decisions"

    kit = application_integration.generate_integration_kit(central=central, actor=_admin())
    assert kit["applicationId"] == app.id
    assert "super-secret-resolver-tok" not in str(kit)

    resp = application_integration.download_integration_kit_zip(mode="all", ui=False, central=central, actor=_admin())
    assert resp.status_code == 200
    zf = zipfile.ZipFile(io.BytesIO(resp.body))
    names = zf.namelist()
    assert not any(n.endswith(".env") or "/.env" in n for n in names)
    combined = "".join(zf.read(n).decode("utf-8", errors="ignore") for n in names if n.endswith((".md", ".example", ".py")))
    assert "super-secret-resolver-tok" not in combined
    assert app.id in combined


def test_alembic_ini_has_no_hardcoded_dev_url_and_precedence():
    from pathlib import Path
    from alembic.config import Config
    import importlib.util

    backend_dir = Path(__file__).resolve().parents[1]
    ini_text = (backend_dir / "alembic.ini").read_text(encoding="utf-8")
    assert "nexyom_dev_only" not in ini_text
    assert "localhost:5432" not in ini_text
    spec = importlib.util.spec_from_file_location("central_env_check", backend_dir / "alembic" / "central" / "env.py")
    src = (backend_dir / "alembic" / "central" / "env.py").read_text(encoding="utf-8")
    assert "def _resolve_central_migration_url" in src
    assert 'cfg.attributes.get("sqlalchemy_url")' in src


def test_admin_provisioning_another_user_no_unbound_local_error(monkeypatch):
    app = _app()
    monkeypatch.setattr(provisioning_api, "resolve_target_application", lambda *args, **kwargs: app)
    @contextmanager
    def session(*_):
        yield object()
    monkeypatch.setattr(provisioning_api, "tenant_db", session)
    captured = {}
    monkeypatch.setattr(provisioning_api, "provision_user_on_login", lambda **kwargs: captured.update(kwargs) or {"provisioned": True})

    admin_actor = Principal(subject="admin-1", email="admin@example.test", client_id="ui", platform_admin=True, claims={"iss": "https://idp.example.test"})
    res = provisioning_api.provision_on_login(
        provisioning_api.LoginProvisionRequest(subject="new-user-1", email="new@example.test", displayName="New User"),
        central=object(),
        actor=admin_actor,
    )
    assert res["provisioned"] is True
    assert captured["subject"] == "new-user-1"
    assert captured["external_id"] is None
    assert captured["provider_alias"] is None
    assert captured["tenant_id"] is None

    # Non-admin trying to provision another user is rejected with 403
    regular_actor = Principal(subject="user-1", email="u@example.test", client_id="ui", platform_admin=False, claims={"iss": "https://idp.example.test"})
    with pytest.raises(HTTPException) as exc:
        provisioning_api.provision_on_login(
            provisioning_api.LoginProvisionRequest(subject="other-user", email="other@example.test"),
            central=object(),
            actor=regular_actor,
        )
    assert exc.value.status_code == 403


def test_resolve_entra_provider_alias_fails_closed_on_db_error_and_disabled():
    from app.services.identity_correlation import resolve_entra_provider_alias

    class _BrokenCentral:
        def scalars(self, *a, **kw):
            raise RuntimeError("DB connection dropped")

    with pytest.raises(HTTPException) as db_exc:
        resolve_entra_provider_alias(_BrokenCentral(), "tenant-abc", issuer="https://login.microsoftonline.com/tenant-abc/v2.0")
    assert db_exc.value.status_code == 503

    disabled_idp = SimpleNamespace(id="idp-1", status="Paused", type="Microsoft Entra ID", config={"tenantId": "tenant-abc"})
    class _DisabledCentral:
        def __init__(self): self.calls = 0
        def scalars(self, *a, **kw):
            self.calls += 1
            return SimpleNamespace(all=lambda: [disabled_idp] if self.calls == 1 else [])

    with pytest.raises(HTTPException) as dis_exc:
        resolve_entra_provider_alias(_DisabledCentral(), "tenant-abc", issuer="https://login.microsoftonline.com/tenant-abc/v2.0", app_id="app-1")
    assert dis_exc.value.status_code == 403


def test_ad_object_guid_isolated_across_independent_authorities():
    from sqlalchemy.exc import IntegrityError
    from app.services.identity_correlation import find_correlated_user, link_verified_identity
    db = _db()
    u1 = t.User(subject="ldap:dir-a:u1", name="Dir A User", email="a@corp.test", status="Active", type="Human", external_source="ldap")
    u2 = t.User(subject="ldap:dir-b:u1", name="Dir B User", email="b@corp.test", status="Active", type="Human", external_source="ldap")
    db.add_all([u1, u2])
    db.flush()
    shared_guid = "11111111-2222-3333-4444-555555555555"
    link_verified_identity(db, u1, provider_alias="ldap:dir-a", external_id="u1", ad_guid=shared_guid, allow_initial_link=True)
    link_verified_identity(db, u2, provider_alias="ldap:dir-b", external_id="u1", ad_guid=shared_guid, allow_initial_link=True)
    db.commit()
    assert find_correlated_user(db, subject="ldap:dir-a:u1", ad_guid=shared_guid, provider_alias="ldap:dir-a", external_id="u1").id == u1.id
    assert find_correlated_user(db, subject="ldap:dir-b:u1", ad_guid=shared_guid, provider_alias="ldap:dir-b", external_id="u1").id == u2.id
    assert u1.id != u2.id

    # Lookup without any authority must fail closed (409).
    with pytest.raises(HTTPException) as no_auth_exc:
        find_correlated_user(db, subject="anon", ad_guid=shared_guid)
    assert no_auth_exc.value.status_code == 409

    # Legacy row with NULL authority columns must NOT correlate to an authority-scoped lookup (fails closed 409).
    legacy_guid = "99999999-2222-3333-4444-555555555555"
    u_leg = t.User(subject="legacy-u", name="Legacy User", email="leg@corp.test", status="Active", type="Human")
    db.add(u_leg)
    db.flush()
    db.add(t.UserIdentity(user_id=u_leg.id, ad_object_guid=legacy_guid, provider_alias=None, tenant_id=None, issuer=None))
    db.commit()
    with pytest.raises(HTTPException) as leg_exc:
        find_correlated_user(db, subject="ldap:dir-a:leg", ad_guid=legacy_guid, provider_alias="ldap:dir-a")
    assert leg_exc.value.status_code == 409

    # Partial unique index rejects duplicate (provider_alias=NULL, tenant_id='t-1', ad_object_guid) rows.
    t_guid = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"
    db.add(t.UserIdentity(user_id=u1.id, ad_object_guid=t_guid, provider_alias=None, tenant_id="t-1", issuer=None))
    db.commit()
    db.add(t.UserIdentity(user_id=u2.id, ad_object_guid=t_guid, provider_alias=None, tenant_id="t-1", issuer=None))
    with pytest.raises(IntegrityError):
        db.commit()
    db.rollback()

    # Partial unique index rejects duplicate (provider_alias=NULL, tenant_id=NULL, issuer='iss-1', ad_object_guid) rows.
    i_guid = "bbbbbbbb-bbbb-cccc-dddd-eeeeeeeeeeee"
    db.add(t.UserIdentity(user_id=u1.id, ad_object_guid=i_guid, provider_alias=None, tenant_id=None, issuer="https://iss-1.example"))
    db.commit()
    db.add(t.UserIdentity(user_id=u2.id, ad_object_guid=i_guid, provider_alias=None, tenant_id=None, issuer="https://iss-2.example"))
    db.commit()  # Distinct issuers are allowed.
    db.add(t.UserIdentity(user_id=u2.id, ad_object_guid=i_guid, provider_alias=None, tenant_id=None, issuer="https://iss-1.example"))
    with pytest.raises(IntegrityError):
        db.commit()
    db.rollback()


def test_resolve_entra_provider_alias_denies_missing_app_provider_association():
    from app.services.identity_correlation import resolve_entra_provider_alias

    active_idp = SimpleNamespace(id="idp-active-1", status="Active", type="Microsoft Entra ID", config={"tenantId": "tenant-xyz"})

    class _UnlinkedAppCentral:
        def __init__(self):
            self.calls = 0

        def scalars(self, *a, **kw):
            self.calls += 1
            # 1st query: IdentityProvider rows; 2nd query: ApplicationIdentityProvider linked IDs (empty = unlinked!).
            return SimpleNamespace(all=lambda: [active_idp] if self.calls == 1 else [])

    with pytest.raises(HTTPException) as exc:
        resolve_entra_provider_alias(
            _UnlinkedAppCentral(),
            "tenant-xyz",
            issuer="https://login.microsoftonline.com/tenant-xyz/v2.0",
            app_id="app-unlinked",
        )
    assert exc.value.status_code == 403


def test_keycloak_ldap_login_passes_resolved_ldap_provider_alias(monkeypatch):
    from app.services.identity_correlation import resolve_ldap_provider_alias

    app = _app()
    monkeypatch.setattr(provisioning_api, "resolve_target_application", lambda *args, **kwargs: app)
    @contextmanager
    def session(*_):
        yield object()
    monkeypatch.setattr(provisioning_api, "tenant_db", session)

    ldap_idp = SimpleNamespace(id="ldap-conn-1", alias="corp-ad", protocol="LDAP", status="Active")
    ldap_idp_2 = SimpleNamespace(id="ldap-conn-2", alias="other-ad", protocol="LDAP", status="Active")

    class _LinkedCentral:
        def __init__(self, providers, links):
            self._providers = providers
            self._links = links
            self.calls = 0

        def scalars(self, *a, **kw):
            self.calls += 1
            return SimpleNamespace(all=lambda: self._providers if self.calls == 1 else self._links)

    # Unlinked app in multi-app mode fails closed (403).
    with pytest.raises(HTTPException) as unlinked_exc:
        resolve_ldap_provider_alias(_LinkedCentral([ldap_idp], []), app_id=app.id)
    assert unlinked_exc.value.status_code == 403

    # Two linked active LDAP providers without matching alias fails closed (409).
    with pytest.raises(HTTPException) as ambig_exc:
        resolve_ldap_provider_alias(_LinkedCentral([ldap_idp, ldap_idp_2], [ldap_idp.id, ldap_idp_2.id]), app_id=app.id)
    assert ambig_exc.value.status_code == 409

    # Sole active linked LDAP provider with a mismatched supplied alias MUST fail closed (403).
    with pytest.raises(HTTPException) as mismatch_exc:
        resolve_ldap_provider_alias(_LinkedCentral([ldap_idp], [ldap_idp.id]), app_id=app.id, idp_alias="wrong-broker")
    assert mismatch_exc.value.status_code == 403

    # Self-provisioning Keycloak login carrying ad_object_guid forwards resolved `ldap:<idp_id>`.
    guid = "12345678-1234-5678-1234-567812345678"
    captured = {}
    monkeypatch.setattr(provisioning_api, "provision_user_on_login", lambda **kwargs: captured.update(kwargs) or {"provisioned": True})
    actor = Principal(
        subject="kc-ldap-user",
        email="ldap@corp.test",
        client_id="ui",
        platform_admin=False,
        claims={"iss": "https://sso.example.test/realms/team", "ad_object_guid": guid, "identity_provider": "corp-ad"},
    )
    res = provisioning_api.provision_on_login(
        provisioning_api.LoginProvisionRequest(),
        central=_LinkedCentral([ldap_idp, ldap_idp_2], [ldap_idp.id, ldap_idp_2.id]),
        actor=actor,
    )
    assert res["provisioned"] is True
    assert captured["provider_alias"] == "ldap:ldap-conn-1"
    assert captured["ad_object_guid"] == guid


def test_apisix_discovery_rejects_disable_tls_in_production(monkeypatch):
    from app.api import apisix_discovery

    monkeypatch.setattr(apisix_discovery, "get_settings", lambda: SimpleNamespace(environment="production"))
    with pytest.raises(HTTPException) as exc:
        apisix_discovery.save_apisix_config(
            apisix_discovery.APISIXConfigWrite(enabled=True, baseUrl="https://apisix-admin.corp.test", verifyTls=False),
            central=object(),
            actor=_admin(),
        )
    assert exc.value.status_code == 422

    # Defense-in-depth: pre-existing DB row with verify_tls=False still enforces verify_tls=True in production.
    seen_verify = []
    class _FakeApisix:
        def __init__(self, base_url, api_key, verify_tls):
            seen_verify.append(verify_tls)
        def test_connection(self):
            return {"success": True, "message": "ok"}

    monkeypatch.setattr(apisix_discovery, "_load_apisix", lambda _c: (True, "https://apisix-admin.corp.test", "k", False, None))
    monkeypatch.setattr(apisix_discovery, "APISIXClient", _FakeApisix)
    apisix_discovery.test_apisix(central=object(), actor=_admin())
    assert seen_verify == [True]


def test_production_enforces_tls_and_fail_closed_idp_status(monkeypatch):
    from app.services import apisix, directory_connectors, vault_client
    from app.core import security

    monkeypatch.setattr("app.core.config.get_settings", lambda: SimpleNamespace(environment="production"))
    assert vault_client.VaultClient({"url": "https://vault.corp.test", "verifyTls": False}, {}).verify_tls is True
    assert apisix.APISIXClient("https://apisix.corp.test", "k", verify_tls=False).verify_tls is True

    seen_verify = []
    class _FakeHttpxClient:
        def __init__(self, **kw):
            seen_verify.append((kw.get("verify"), kw.get("trust_env"), kw.get("follow_redirects")))
    monkeypatch.setattr(directory_connectors.httpx, "Client", _FakeHttpxClient)
    directory_connectors._client(verify_tls=False)
    assert seen_verify == [(True, False, False)]

    # Vault credential save rejects verifyTls=False in production.
    fake_app = _app()
    fake_app.encrypted_credentials = None
    fake_app.encrypted_vault_secret = None
    monkeypatch.setattr(application, "resolve_target_application", lambda *a, **kw: fake_app)
    monkeypatch.setattr(application, "get_settings", lambda: SimpleNamespace(environment="production"))
    with pytest.raises(HTTPException) as v_exc:
        application.update_application_credentials(
            application.ApplicationCredentialsUpdate(authMethod="Vault", vaultEnabled=True, vaultUrl="https://vault.corp.test", vaultVerifyTls=False),
            central=SimpleNamespace(add=lambda *_: None, commit=lambda: None),
            actor=_admin(),
        )
    assert v_exc.value.status_code == 422

    # _assert_idp_enabled fails closed (503) on DB outage in production.
    class _BrokenSession:
        def __enter__(self): return self
        def __exit__(self, *a): return False
        def scalars(self, *a, **kw): raise RuntimeError("DB down")
    monkeypatch.setattr("app.core.db.CentralSession", _BrokenSession)
    with pytest.raises(HTTPException) as idp_exc:
        security._assert_idp_enabled("https://idp.corp.test/realms/main")
    assert idp_exc.value.status_code == 503
