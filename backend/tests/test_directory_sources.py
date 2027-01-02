from contextlib import contextmanager
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, select
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app.api import directory as directory_api
from app.api import scim as scim_api
from app.api.identity import PROVIDER_TEMPLATES
from app.core.db import CentralBase, TenantBase, get_central_db
from app.core.security import Principal, encrypt, require_admin
from app.main import app
from app.models.central import Application, IdentityProvider
from app.models.tenant import Group, Role, User, UserGroup, UserRole
from app.services.directory_connectors import (
    EntraIDConnector,
    GenericDirectoryAPIConnector,
    GoogleWorkspaceConnector,
    JumpCloudConnector,
    OktaConnector,
    OneLoginConnector,
    PingIdentityConnector,
    build_directory_connector,
    validate_kerberos_config,
)


def _make_dbs(monkeypatch, module):
    c_engine = create_engine("sqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool)
    t_engine = create_engine("sqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool)
    CentralBase.metadata.create_all(c_engine)
    TenantBase.metadata.create_all(t_engine)
    CSess = sessionmaker(bind=c_engine, expire_on_commit=False)
    TSess = sessionmaker(bind=t_engine, expire_on_commit=False)

    primary = Application(id="app-1", slug="primary", name="Primary", status="Active", owner_subject="admin")
    with CSess() as cs:
        cs.add(primary)
        cs.commit()

    @contextmanager
    def fake_tenant_db(app_id, central):
        with TSess() as ts:
            yield ts

    monkeypatch.setattr(module, "tenant_db", fake_tenant_db)
    monkeypatch.setattr(module, "ensure_primary_application", lambda central, actor="system": primary)
    if hasattr(module, "cache"):
        from types import SimpleNamespace
        monkeypatch.setattr(module, "cache", SimpleNamespace(invalidate_app=lambda app_id: None))
    if hasattr(module, "resolve_app_id"):
        monkeypatch.setattr(module, "resolve_app_id", lambda app_id, central: "app-1")
    return CSess, TSess


def test_all_13_sources_registered_and_connectors_built():
    expected = {
        "Keycloak",
        "Active Directory",
        "LDAP / LDAPS",
        "Microsoft Entra ID",
        "Okta",
        "Google Workspace",
        "JumpCloud",
        "OneLogin",
        "Ping Identity",
        "Other OIDC",
        "SAML 2.0",
        "CSV",
        "SCIM 2.0",
        "Kerberos",
    }
    assert expected.issubset(set(PROVIDER_TEMPLATES.keys()))
    ad = PROVIDER_TEMPLATES["Active Directory"]["defaults"]
    ldap = PROVIDER_TEMPLATES["LDAP / LDAPS"]["defaults"]
    assert ad["userFilter"] == "(objectClass=user)" and ad["groupFilter"] == "(objectClass=group)"
    assert ad["userIdAttr"] == "objectGUID" and ad["usernameAttr"] == "sAMAccountName" and ad["groupIdAttr"] == "objectGUID"
    assert ldap["userFilter"] == "(objectClass=inetOrgPerson)" and ldap["groupFilter"] == "(objectClass=groupOfNames)"
    assert ldap["userIdAttr"] == "entryUUID" and ldap["usernameAttr"] == "uid" and ldap["groupIdAttr"] == "entryUUID"
    assert isinstance(build_directory_connector("Microsoft Entra ID"), EntraIDConnector)
    assert isinstance(build_directory_connector("Okta"), OktaConnector)
    assert isinstance(build_directory_connector("Google Workspace"), GoogleWorkspaceConnector)
    assert isinstance(build_directory_connector("JumpCloud"), JumpCloudConnector)
    assert isinstance(build_directory_connector("OneLogin"), OneLoginConnector)
    assert isinstance(build_directory_connector("Ping Identity"), PingIdentityConnector)
    assert isinstance(build_directory_connector("Other OIDC"), GenericDirectoryAPIConnector)
    assert isinstance(build_directory_connector("SAML 2.0"), GenericDirectoryAPIConnector)
    assert validate_kerberos_config({})["success"] is False
    assert validate_kerberos_config({"kerberosRealm": "CORP.LOCAL", "kdcHost": "kdc.corp.local", "servicePrincipal": "HTTP/app@CORP.LOCAL"})["success"] is True


def test_csv_import_dry_run_commit_and_blocks_system_role(monkeypatch):
    CSess, TSess = _make_dbs(monkeypatch, directory_api)
    with TSess() as ts:
        ts.add_all([
            Role(name="viewer", status="Active", type="Custom"),
            Role(name="Admin", status="Active", type="System"),
        ])
        ts.commit()

    def override_central():
        with CSess() as cs:
            yield cs

    app.dependency_overrides[get_central_db] = override_central
    app.dependency_overrides[require_admin] = lambda: Principal(subject="admin", email="admin@corp.local", client_id="test", platform_admin=True, claims={})
    try:
        client = TestClient(app)
        tpl = client.get("/api/v1/directory/csv-template")
        assert tpl.status_code == 200
        assert "external_id,username,email,full_name,status,groups,role,ad_object_guid" in tpl.text

        csv_data = (
            "external_id,username,email,full_name,status,groups,role,ad_object_guid\n"
            "u-1,alice,alice@corp.local,Alice A,Active,engineering;finance,viewer,\n"
            "u-2,bob,bob@corp.local,Bob B,Paused,engineering,Admin,\n"
        )
        # Missing explicit app context MUST fail closed in multi-application mode.
        assert client.post("/api/v1/directory/import-csv", json={"csvText": csv_data, "dryRun": True}).status_code == 400
        hdr = {"X-Nexyom-App-Id": "app-1"}
        dry = client.post("/api/v1/directory/import-csv", headers=hdr, json={"csvText": csv_data, "dryRun": True})
        assert dry.status_code == 200
        assert dry.json()["validRows"] == 2
        assert dry.json()["usersToCreate"] == 2
        assert set(dry.json()["groupsToCreate"]) == {"engineering", "finance"}

        res = client.post("/api/v1/directory/import-csv", headers=hdr, json={"csvText": csv_data, "dryRun": False})
        assert res.status_code == 200
        assert res.json()["createdUsers"] == 2
        assert res.json()["createdGroups"] == 2

        with TSess() as ts:
            alice = ts.scalar(select(User).where(User.subject == "u-1"))
            bob = ts.scalar(select(User).where(User.subject == "u-2"))
            assert alice is not None and alice.status == "Active"
            assert bob is not None and bob.status == "Paused"
            # viewer assigned to Alice; System role Admin MUST NOT be assigned to Bob
            assert len(ts.scalars(select(UserRole).where(UserRole.user_id == alice.id)).all()) == 1
            assert len(ts.scalars(select(UserRole).where(UserRole.user_id == bob.id)).all()) == 0
            assert len(ts.scalars(select(UserGroup).where(UserGroup.user_id == alice.id)).all()) == 2
            assert len(ts.scalars(select(Group)).all()) == 2
    finally:
        app.dependency_overrides.clear()


def test_scim_server_auth_and_user_group_lifecycle(monkeypatch):
    monkeypatch.setenv("FERNET_KEY", "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=")
    from app.core.config import get_settings
    get_settings.cache_clear()
    CSess, TSess = _make_dbs(monkeypatch, scim_api)
    token = "scim-secret-token-12345"
    with CSess() as cs:
        cs.add(IdentityProvider(
            name="SCIM Server",
            alias="scim-server",
            type="SCIM 2.0",
            protocol="SCIM",
            deployment_mode="local",
            status="Active",
            application_id="primary",
            encrypted_api_token=encrypt(token),
        ))
        cs.commit()

    def override_central():
        with CSess() as cs:
            yield cs

    app.dependency_overrides[get_central_db] = override_central
    try:
        client = TestClient(app)
        # Unauthenticated MUST fail closed with 401
        assert client.get("/api/v1/scim/v2/Users").status_code == 401
        assert client.get("/api/v1/scim/v2/Users", headers={"Authorization": "Bearer wrong"}).status_code == 401

        hdr = {"Authorization": f"Bearer {token}"}
        assert client.get("/api/v1/scim/v2/ServiceProviderConfig", headers=hdr).status_code == 200
        created = client.post(
            "/api/v1/scim/v2/Users",
            headers=hdr,
            json={"userName": "jane@corp.local", "externalId": "scim-1", "name": {"formatted": "Jane Doe"}, "active": True},
        )
        assert created.status_code == 201
        uid = created.json()["id"]

        listed = client.get('/api/v1/scim/v2/Users?filter=userName eq "jane@corp.local"', headers=hdr)
        assert listed.status_code == 200 and listed.json()["totalResults"] == 1

        # Deactivate via PATCH immediately revokes access
        patched = client.patch(
            f"/api/v1/scim/v2/Users/{uid}",
            headers=hdr,
            json={"Operations": [{"op": "replace", "path": "active", "value": False}]},
        )
        assert patched.status_code == 200 and patched.json()["active"] is False

        grp = client.post("/api/v1/scim/v2/Groups", headers=hdr, json={"displayName": "SCIM Eng", "members": [{"value": uid}]})
        assert grp.status_code == 201 and len(grp.json()["members"]) == 1
    finally:
        app.dependency_overrides.clear()


def test_scim_entra_filters_patch_attrs_bad_token_resilience_and_isolation(monkeypatch):
    monkeypatch.setenv("FERNET_KEY", "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=")
    from app.core.config import get_settings
    get_settings.cache_clear()
    CSess, TSess = _make_dbs(monkeypatch, scim_api)
    token_a = "scim-token-conn-a"
    token_b = "scim-token-conn-b"
    with CSess() as cs:
        cs.add_all([
            # Corrupted token row must NOT break auth for valid SCIM providers
            IdentityProvider(
                name="Broken SCIM",
                alias="broken-scim",
                type="SCIM 2.0",
                protocol="SCIM",
                deployment_mode="on-premises",
                status="Active",
                application_id="primary",
                encrypted_api_token="not-valid-fernet-ciphertext",
            ),
            # Entra ID row using supports_provisioning=True + protocol='OIDC'
            IdentityProvider(
                name="Entra Prov",
                alias="entra-a",
                type="Microsoft Entra ID",
                protocol="OIDC",
                supports_provisioning=True,
                deployment_mode="on-premises",
                status="Active",
                application_id="primary",
                encrypted_api_token=encrypt(token_a),
            ),
            IdentityProvider(
                name="SCIM B",
                alias="scim-b",
                type="SCIM 2.0",
                protocol="SCIM",
                deployment_mode="on-premises",
                status="Active",
                application_id="primary",
                encrypted_api_token=encrypt(token_b),
            ),
        ])
        cs.commit()

    def override_central():
        with CSess() as cs:
            yield cs

    app.dependency_overrides[get_central_db] = override_central
    try:
        client = TestClient(app)
        hdr_a = {"Authorization": f"Bearer {token_a}"}
        hdr_b = {"Authorization": f"Bearer {token_b}"}

        created = client.post(
            "/api/v1/scim/v2/Users",
            headers=hdr_a,
            json={"userName": "alice@corp.local", "externalId": "entra-oid-1", "name": {"givenName": "Alice", "familyName": "Old"}, "active": True},
        )
        assert created.status_code == 201
        uid = created.json()["id"]

        # Complex RFC 7644 emails filter (previously broke split('"'))
        by_email = client.get('/api/v1/scim/v2/Users?filter=emails[type eq "work"].value eq "alice@corp.local"', headers=hdr_a)
        assert by_email.status_code == 200 and by_email.json()["totalResults"] == 1
        assert by_email.json()["Resources"][0]["id"] == uid

        # Unsupported filter must fail closed (0 results), not return every user
        unknown = client.get('/api/v1/scim/v2/Users?filter=department eq "Sales"', headers=hdr_a)
        assert unknown.status_code == 200 and unknown.json()["totalResults"] == 0

        # Entra-style PATCH attributes (familyName, email, dict-without-path)
        patched = client.patch(
            f"/api/v1/scim/v2/Users/{uid}",
            headers=hdr_a,
            json={
                "Operations": [
                    {"op": "replace", "path": "name.familyName", "value": "New"},
                    {"op": "replace", "path": 'emails[type eq "work"].value', "value": "alice.new@corp.local"},
                    {"op": "replace", "value": {"externalId": "entra-oid-1-updated"}},
                ]
            },
        )
        assert patched.status_code == 200
        assert patched.json()["name"]["formatted"] == "Alice New"
        assert patched.json()["emails"][0]["value"] == "alice.new@corp.local"
        assert patched.json()["externalId"] == "entra-oid-1-updated"

        # Group filter & GET /Groups/{id}
        grp = client.post("/api/v1/scim/v2/Groups", headers=hdr_a, json={"displayName": "Entra Eng", "externalId": "grp-oid-1", "members": [{"value": uid}]})
        assert grp.status_code == 201
        gid = grp.json()["id"]
        assert client.get(f"/api/v1/scim/v2/Groups/{gid}", headers=hdr_a).status_code == 200
        grp_filtered = client.get('/api/v1/scim/v2/Groups?filter=displayName eq "Entra Eng"', headers=hdr_a)
        assert grp_filtered.status_code == 200 and grp_filtered.json()["totalResults"] == 1
        grp_miss = client.get('/api/v1/scim/v2/Groups?filter=displayName eq "Other"', headers=hdr_a)
        assert grp_miss.status_code == 200 and grp_miss.json()["totalResults"] == 0

        # Cross-connection isolation: SCIM B MUST NOT see, patch, or delete A's users or groups
        assert client.get(f"/api/v1/scim/v2/Users/{uid}", headers=hdr_b).status_code == 404
        assert client.patch(f"/api/v1/scim/v2/Users/{uid}", headers=hdr_b, json={"Operations": [{"op": "replace", "path": "active", "value": False}]}).status_code == 404
        assert client.delete(f"/api/v1/scim/v2/Users/{uid}", headers=hdr_b).status_code == 404
        assert client.get("/api/v1/scim/v2/Groups", headers=hdr_b).json()["totalResults"] == 0
        assert client.get(f"/api/v1/scim/v2/Groups/{gid}", headers=hdr_b).status_code == 404
        assert client.delete(f"/api/v1/scim/v2/Groups/{gid}", headers=hdr_b).status_code == 404
    finally:
        app.dependency_overrides.clear()


def test_keycloak_separate_admin_secret_and_never_serialized(monkeypatch):
    monkeypatch.setenv("FERNET_KEY", "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=")
    from app.core.config import get_settings
    from app.api.identity import _extract_secrets, _serialize_idp
    from app.core.security import decrypt
    get_settings.cache_clear()

    clean, secrets = _extract_secrets({"clientId": "ui", "clientSecret": "ui-sec", "adminClientId": "adm", "adminClientSecret": "adm-sec"})
    assert secrets["client_secret"] == "ui-sec"
    assert secrets["admin_client_secret"] == "adm-sec"
    assert "clientSecret" not in clean and "adminClientSecret" not in clean

    row = IdentityProvider(
        name="KC", alias="kc", type="Keycloak", protocol="OIDC", deployment_mode="local", status="Active",
        config={**clean, "_encryptedAdminClientSecret": encrypt(secrets["admin_client_secret"])},
        encrypted_secret=encrypt(secrets["client_secret"]),
    )
    ser = _serialize_idp(row)
    assert ser["hasSecret"] is True
    assert ser["hasAdminSecret"] is True
    assert "_encryptedAdminClientSecret" not in ser["config"]
    assert decrypt(row.encrypted_secret) == "ui-sec"
    assert decrypt(row.config["_encryptedAdminClientSecret"]) == "adm-sec"


def test_ldap_nested_group_resolution_with_cycle_protection():
    from types import SimpleNamespace
    from app.services.ldap_connector import LDAPConnector

    users = [
        {"_dn": "CN=Alice,DC=co,DC=local", "objectGUID": ["u-1"], "sAMAccountName": ["alice"], "mail": ["alice@co.local"], "displayName": ["Alice"]},
    ]
    groups = [
        {"_dn": "CN=Parent,DC=co,DC=local", "objectGUID": ["g-parent"], "cn": ["Parent"], "member": ["CN=Child,DC=co,DC=local"]},
        {"_dn": "CN=Child,DC=co,DC=local", "objectGUID": ["g-child"], "cn": ["Child"], "member": ["CN=Alice,DC=co,DC=local", "CN=Parent,DC=co,DC=local"]},
    ]

    def make_connector(nested: bool):
        c = LDAPConnector(config={"url": "ldaps://dc.co.local:636", "baseDn": "DC=co,DC=local", "bindDn": "CN=svc", "nestedGroups": nested}, bind_password="pw")
        c._connect = lambda: SimpleNamespace(unbind=lambda: None)
        calls = [users, groups]
        c._paged_search = lambda *a, **kw: calls.pop(0)
        return c

    nested_result = make_connector(True).fetch_directory()
    parent_members = nested_result["memberships"]["g-parent"]
    assert [m["id"] for m in parent_members] == ["u-1"]

    flat_result = make_connector(False).fetch_directory()
    assert flat_result["memberships"]["g-parent"] == []


def test_oidc_manual_endpoints_and_saml_cert_validation():
    import datetime
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.x509.oid import NameOID
    from app.services.identity_brokering import _resolve_oidc_endpoints, _validate_x509_cert, test_saml_provider

    eps = _resolve_oidc_endpoints(
        {
            "authorizationEndpoint": "https://idp.example.com/auth",
            "tokenEndpoint": "https://idp.example.com/token",
            "userinfoEndpoint": "https://idp.example.com/me",
            "jwksUri": "https://idp.example.com/jwks",
        },
        metadata=None,
    )
    assert eps["authorization_endpoint"] == "https://idp.example.com/auth"
    assert eps["token_endpoint"] == "https://idp.example.com/token"
    assert eps["userinfo_endpoint"] == "https://idp.example.com/me"
    assert eps["jwks_uri"] == "https://idp.example.com/jwks"

    # Build a valid self-signed test X.509 cert
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    now = datetime.datetime.now(datetime.timezone.utc)
    subject = issuer = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "idp.example.com")])
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(days=1))
        .not_valid_after(now + datetime.timedelta(days=30))
        .sign(key, hashes.SHA256())
    )
    pem = cert.public_bytes(serialization.Encoding.PEM).decode()
    assert "idp.example.com" in _validate_x509_cert(pem)["subject"]

    bad_saml = test_saml_provider({"entityId": "urn:idp", "ssoUrl": "https://idp.example.com/sso", "idpCert": "NOT-A-CERT"})
    assert bad_saml["success"] is False

    ok_saml = test_saml_provider({
        "entityId": "urn:idp",
        "ssoUrl": "https://idp.example.com/sso",
        "acsUrl": "https://rbac.example.com/broker/corp/endpoint",
        "idpCert": pem,
        "signRequests": True,
        "wantAssertionsSigned": True,
    })
    assert ok_saml["success"] is True
    assert ok_saml["acsUrl"] == "https://rbac.example.com/broker/corp/endpoint"

# --- Merged from test_review_fixes.py ---

"""Regression tests for the pre-onboarding RBAC review fixes (commit 75cc527)."""

from contextlib import contextmanager
from types import SimpleNamespace
import pytest
from fastapi import HTTPException
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, select
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app.api import access, directory, identity, operations, provisioning, rbac, scim
from app.api.schemas import DecisionRequest, RecordPatch, RecordWrite
from app.core.config import get_settings
from app.core.db import CentralBase, TenantBase
from app.core.security import (
    Principal,
    assert_actor_authority,
    assert_actor_can_manage_user,
    decode_token,
    get_actor_authority_for_scope,
)
from app.models.central import Application, PlatformAuditLog
from app.models.tenant import (
    Action,
    AuditEvent,
    Group,
    GroupRoleMapping,
    Permission,
    Policy,
    Resource,
    ResourceAction,
    Role,
    RolePermission,
    RolePolicy,
    RoleScope,
    RoleScopeAssignment,
    Scope,
    ScopeInstance,
    ScopeType,
    ServiceAccount,
    User,
    UserGroup,
    UserRole,
)
from app.services import catalog, decisions
from app.services.apisix import infer_resource_from_path
from app.services.delegated_tokens import mint_delegated_token
from app.services.identity_brokering import IdentityBroker


@pytest.fixture()
def _rf_tenant_db():
    engine = create_engine("sqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool)
    TenantBase.metadata.create_all(engine)
    SessionLocal = sessionmaker(bind=engine, expire_on_commit=False)
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()
        engine.dispose()


@pytest.fixture()
def _rf_central_db():
    engine = create_engine("sqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool)
    CentralBase.metadata.create_all(engine)
    SessionLocal = sessionmaker(bind=engine, expire_on_commit=False)
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()
        engine.dispose()


def _rf_seed_two_orgs(db):
    res = Resource(name="projects", description="Projects", status="Active", type="API")
    act_r = Action(name="read", description="Read", status="Active", type="Action")
    act_w = Action(name="write", description="Write", status="Active", type="Action")
    st_org = ScopeType(name="Organization", resolver_key="org_id", hierarchy_order=1, inherit_permissions=True, type="Custom")
    db.add_all([res, act_r, act_w, st_org])
    db.flush()

    ra_r = ResourceAction(resource_id=res.id, action_id=act_r.id)
    ra_w = ResourceAction(resource_id=res.id, action_id=act_w.id)
    scope_org = Scope(name="Organization", scope_type_id=st_org.id, inherit_permissions=True, type="Custom")
    db.add_all([ra_r, ra_w, scope_org])
    db.flush()

    perm_r = Permission(name="projects:read", resource_action_id=ra_r.id, status="Active", type="Action")
    perm_w = Permission(name="projects:write", resource_action_id=ra_w.id, status="Active", type="Action")
    inst_a = ScopeInstance(scope_id=scope_org.id, value="org-a", display_name="Org A", inherit_from_parent=True)
    inst_b = ScopeInstance(scope_id=scope_org.id, value="org-b", display_name="Org B", inherit_from_parent=True)

    admin_role = Role(name="org-admin", status="Active", type="Custom", scope_access_mode="scoped")
    member_role = Role(name="org-member", status="Active", type="Custom", scope_access_mode="scoped")
    global_member_role = Role(name="global-member", status="Active", type="Custom", scope_access_mode="global")
    pol_admin = Policy(
        name="org_admin_caps",
        effect="Allow",
        type="Delegated",
        status="Active",
        priority=50,
        unconditional=True,
        oauth_scopes=["roles:assign", "policies:manage", "users:revoke", "users:add", "groups:manage", "roles:create"],
    )
    db.add_all([perm_r, perm_w, inst_a, inst_b, admin_role, member_role, global_member_role, pol_admin])
    db.flush()

    db.add_all([
        RoleScope(role_id=admin_role.id, scope_id=scope_org.id),
        RoleScope(role_id=member_role.id, scope_id=scope_org.id),
        RolePermission(role_id=admin_role.id, permission_id=perm_r.id),
        RolePermission(role_id=admin_role.id, permission_id=perm_w.id),
        RolePermission(role_id=member_role.id, permission_id=perm_r.id),
        RolePermission(role_id=global_member_role.id, permission_id=perm_r.id),
        RolePolicy(role_id=admin_role.id, policy_id=pol_admin.id),
    ])
    actor_user = User(subject="actor-ab", name="Admin A Member B", email="ab@test", status="Active", type="Human")
    target_b = User(subject="target-b", name="Target B", email="tb@test", status="Active", type="Human")
    target_a = User(subject="target-a", name="Target A", email="ta@test", status="Active", type="Human")
    db.add_all([actor_user, target_b, target_a])
    db.flush()

    # Admin in org A, plain member in org B.
    db.add_all([
        RoleScopeAssignment(user_id=actor_user.id, role_id=admin_role.id, scope_instance_id=inst_a.id, status="Active"),
        RoleScopeAssignment(user_id=actor_user.id, role_id=member_role.id, scope_instance_id=inst_b.id, status="Active"),
        RoleScopeAssignment(user_id=target_a.id, role_id=member_role.id, scope_instance_id=inst_a.id, status="Active"),
        RoleScopeAssignment(user_id=target_b.id, role_id=member_role.id, scope_instance_id=inst_b.id, status="Active"),
    ])
    db.commit()
    return {
        "actor": Principal(subject="actor-ab", email="ab@test", client_id=None, platform_admin=False, claims={}),
        "actor_user": actor_user,
        "target_a": target_a,
        "target_b": target_b,
        "inst_a": inst_a,
        "inst_b": inst_b,
        "scope_org": scope_org,
        "admin_role": admin_role,
        "member_role": member_role,
        "global_member_role": global_member_role,
        "res": res,
        "act_r": act_r,
    }


def test_scim_bool_string_reenable_no_email_merge_and_group_filter_remove_replace(_rf_tenant_db, monkeypatch):
    @contextmanager
    def fake_tenant_db(app_id, central):
        yield _rf_tenant_db

    monkeypatch.setattr(scim, "ensure_primary_application", lambda central, subject=None: SimpleNamespace(id="app-1"))
    monkeypatch.setattr(scim, "tenant_db", fake_tenant_db)
    monkeypatch.setattr(scim.cache, "invalidate_app", lambda app_id: None)
    actor = Principal(subject="scim:idp", email=None, client_id="idp", platform_admin=True, claims={"application_id": "app-1"})

    # Existing user with same email MUST NOT be merged by email.
    existing = User(subject="orig-sub", name="Orig", email="shared@test", status="Active", type="Human")
    _rf_tenant_db.add(existing)
    _rf_tenant_db.commit()

    created = scim.create_scim_user(
        {"externalId": "new-sub", "userName": "new-sub", "emails": [{"value": "shared@test"}], "active": "False"},
        central=None,
        actor=actor,
    )
    assert created["id"] != existing.id
    assert created["active"] is False

    # Re-enabling a SCIM-deactivated user restores active status!
    reenabled = scim.patch_scim_user(
        created["id"],
        scim.SCIMPatchOp(Operations=[{"op": "replace", "path": "active", "value": "true"}]),
        central=None,
        actor=actor,
    )
    assert reenabled["active"] is True

    # Group filter remove & replace
    u2 = scim.create_scim_user({"externalId": "u2-sub", "userName": "u2", "active": True}, central=None, actor=actor)
    grp = scim.create_scim_group({"displayName": "SCIM Team", "members": [{"value": created["id"]}, {"value": u2["id"]}]}, central=None, actor=actor)
    assert len(grp["members"]) == 2

    # Remove via RFC 7644 filter path
    after_remove = scim.patch_scim_group(
        grp["id"],
        scim.SCIMPatchOp(Operations=[{"op": "remove", "path": f'members[value eq "{created["id"]}"]'}]),
        central=None,
        actor=actor,
    )
    assert [m["value"] for m in after_remove["members"]] == [u2["id"]]

    # Replace members removes old members not listed
    after_replace = scim.patch_scim_group(
        grp["id"],
        scim.SCIMPatchOp(Operations=[{"op": "replace", "path": "members", "value": [{"value": created["id"]}]}]),
        central=None,
        actor=actor,
    )
    assert [m["value"] for m in after_replace["members"]] == [created["id"]]


def test_saml_metadata_only_keeps_signature_validation_enabled():
    rep, _, _ = IdentityBroker(admin=SimpleNamespace()).prepare_saml(
        alias="corp-saml",
        name="Corp SAML",
        config={"metadataUrl": "https://idp.example.com/metadata.xml"},
        status="Active",
    )
    assert rep["config"]["validateSignature"] == "true"


def test_incremental_sync_preserves_unchanged_group_members(_rf_tenant_db):
    u1 = User(subject="u-1", name="Alice", email="a@test", status="Active", type="Human", external_source="ldap")
    u2 = User(subject="u-2", name="Bob", email="b@test", status="Active", type="Human", external_source="ldap")
    g = Group(external_id="g-1", name="Eng", status="Active", type="Synced", external_source="ldap")
    _rf_tenant_db.add_all([u1, u2, g])
    _rf_tenant_db.flush()
    from app.models.tenant import UserIdentity
    _rf_tenant_db.add_all([
        UserIdentity(user_id=u1.id, provider_alias="ldap", external_id="u-1"),
        UserIdentity(user_id=u2.id, provider_alias="ldap", external_id="u-2"),
        UserGroup(user_id=u1.id, group_id=g.id),
        UserGroup(user_id=u2.id, group_id=g.id),
    ])
    _rf_tenant_db.commit()

    directory.sync_selected_groups(
        _rf_tenant_db,
        [{"id": "g-1", "name": "Eng"}],
        {"g-1": [{"id": "u-1", "name": "Alice", "email": "a@test", "enabled": True}]},
        source_name="ldap",
        preserve_missing_members=True,
    )
    _rf_tenant_db.commit()
    remaining = _rf_tenant_db.scalars(select(UserGroup.user_id).where(UserGroup.group_id == g.id)).all()
    assert set(remaining) == {u1.id, u2.id}


def test_entra_test_connection_succeeds_without_organization_permission(monkeypatch):
    from app.services.directory_connectors import EntraIDConnector

    connector = EntraIDConnector(config={"tenantId": "test-tenant-id", "clientId": "client-123"}, client_secret="secret")
    monkeypatch.setattr(connector, "_get_token", lambda client: "fake-token")

    class FakeResp:
        def __init__(self, status_code, payload=None):
            self.status_code = status_code
            self._payload = payload or {}

        def json(self):
            return self._payload

    class FakeClient:
        def __enter__(self):
            return self

        def __exit__(self, *args):
            pass

        def get(self, url, headers=None):
            if "/users" in url:
                return FakeResp(200, {"value": [{"id": "u-1"}]})
            if "/groups" in url:
                return FakeResp(200, {"value": [{"id": "g-1"}]})
            if "/organization" in url:
                return FakeResp(403)
            return FakeResp(404)

    monkeypatch.setattr("app.services.directory_connectors._client", lambda verify_tls=True: FakeClient())
    result = connector.test_connection()
    assert result["success"] is True
    assert "skipped" in result["message"].lower()


def test_entra_synced_user_correlates_by_oid_not_pairwise_sub(_rf_tenant_db):
    from app.services.identity_correlation import find_correlated_user, link_verified_identity

    ctx = _rf_seed_two_orgs(_rf_tenant_db)
    entra_oid = "11111111-2222-3333-4444-555555555555"
    pairwise_sub = "pairwise-sub-for-separate-sso-app"
    entra_iss = "https://login.microsoftonline.com/test-tenant/v2.0"

    synced_user = User(subject=entra_oid, name="Entra Test User", email="entra@test", status="Active", type="Human", external_source="entra_id")
    _rf_tenant_db.add(synced_user)
    _rf_tenant_db.flush()
    link_verified_identity(_rf_tenant_db, synced_user, provider_alias="entra_id", tenant_id="test-tenant", external_id=entra_oid)
    _rf_tenant_db.add(UserRole(user_id=synced_user.id, role_id=ctx["global_member_role"].id, assigned_by="admin", status="Active"))
    _rf_tenant_db.commit()

    # Login correlation finds the SAME synced user via oid even though sub differs!
    found = find_correlated_user(
        _rf_tenant_db,
        subject=pairwise_sub,
        issuer=entra_iss,
        external_id=entra_oid,
        provider_alias="entra_id",
    )
    assert found is not None and found.id == synced_user.id

    # Decision evaluation resolves the synced user via verified_external_id (oid) and allows access!
    res = decisions.evaluate(
        _rf_tenant_db,
        DecisionRequest(appId="primary", principal=pairwise_sub, resource="projects", action="read"),
        verified_issuer=entra_iss,
        verified_external_id=entra_oid,
    )
    assert res.decision == "ALLOW"

# --- Merged from test_remaining_gaps.py ---

"""Regression tests for remaining RBAC hardening gaps:
- Valid-but-unauthorized scope spoofing
- Cross-scope delegation & group membership escalation
- Dynamic middleware Disabled / Shadow / Enforced / 503 outage behavior
- Synthetic 10,000-user & 100-group directory sync (zero truncation, zero duplicates)
- Server-side GET /assignments search, filtering, and pagination
- Effective access explanation & user offboarding reviewSummary
"""
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
import importlib.util
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

from fastapi import FastAPI, HTTPException
from fastapi.testclient import TestClient
import httpx
import pytest
from sqlalchemy import create_engine, func, select
from sqlalchemy.orm import sessionmaker

from app.api import access, directory, rbac
from app.api.schemas import DecisionRequest
from app.core.db import TenantBase
from app.core.security import Principal
from app.models.tenant import (
    Action,
    Group,
    GroupRoleMapping,
    GroupRoleScopeAssignment,
    Permission,
    Policy,
    Resource,
    ResourceAction,
    Role,
    RolePermission,
    RolePolicy,
    RoleScope,
    RoleScopeAssignment,
    Scope,
    ScopeInstance,
    User,
    UserGroup,
    UserRole,
)
from app.services import decisions


@pytest.fixture
def _rg_tenant_session():
    engine = create_engine("sqlite:///:memory:")
    TenantBase.metadata.create_all(engine)
    SessionLocal = sessionmaker(bind=engine)
    with SessionLocal() as session:
        yield session
    engine.dispose()


def _rg_seed_orgs(db):
    res = Resource(name="projects", status="Active", type="Domain")
    act_read = Action(name="read", status="Active", type="Standard")
    act_del = Action(name="delete", status="Active", type="Standard")
    scope_org = Scope(name="Organization", status="Active", type="Custom", inherit_permissions=True)
    scope_prj = Scope(name="Project", status="Active", type="Custom", inherit_permissions=True)
    db.add_all([res, act_read, act_del, scope_org, scope_prj])
    db.flush()
    link_read = ResourceAction(resource_id=res.id, action_id=act_read.id)
    link_del = ResourceAction(resource_id=res.id, action_id=act_del.id)
    db.add_all([link_read, link_del])
    db.flush()
    perm_read = Permission(name="projects:read", resource_action_id=link_read.id, status="Active", type="Action")
    perm_del = Permission(name="projects:delete", resource_action_id=link_del.id, status="Active", type="Action")
    db.add_all([perm_read, perm_del])
    db.flush()

    role_reader = Role(name="org-reader", status="Active", type="Custom", scope_access_mode="scoped")
    role_admin = Role(name="org-power", status="Active", type="Custom", scope_access_mode="scoped")
    db.add_all([role_reader, role_admin])
    db.flush()
    db.add(RolePermission(role_id=role_reader.id, permission_id=perm_read.id))
    db.add(RolePermission(role_id=role_admin.id, permission_id=perm_read.id))
    db.add(RolePermission(role_id=role_admin.id, permission_id=perm_del.id))
    db.add_all([
        RoleScope(role_id=role_reader.id, scope_id=scope_org.id),
        RoleScope(role_id=role_reader.id, scope_id=scope_prj.id),
        RoleScope(role_id=role_admin.id, scope_id=scope_org.id),
        RoleScope(role_id=role_admin.id, scope_id=scope_prj.id),
    ])

    inst_a = ScopeInstance(scope_id=scope_org.id, value="org-a", display_name="Org A", inherit_from_parent=True)
    inst_b = ScopeInstance(scope_id=scope_org.id, value="org-b", display_name="Org B", inherit_from_parent=True)
    db.add_all([inst_a, inst_b])
    db.flush()
    inst_a1 = ScopeInstance(scope_id=scope_prj.id, value="prj-a1", display_name="Prj A1", parent_id=inst_a.id, inherit_from_parent=True)
    db.add(inst_a1)
    db.flush()
    return role_reader, role_admin, inst_a, inst_a1, inst_b


def test_directory_sync_10000_users_and_100_groups_no_duplicates(_rg_tenant_session):
    num_groups = 100
    num_users = 10000
    groups = [{"id": f"grp-{g}", "name": f"Group {g}"} for g in range(num_groups)]
    members_by_group = {
        f"grp-{g}": [
            {
                "id": f"usr-{g * 100 + i}",
                "username": f"user_{g * 100 + i}",
                "email": f"user_{g * 100 + i}@corp.test",
                "firstName": "User",
                "lastName": str(g * 100 + i),
                "enabled": True,
            }
            for i in range(100)
        ]
        for g in range(num_groups)
    }

    summary1 = directory.sync_selected_groups(_rg_tenant_session, groups, members_by_group, source_name="keycloak")
    _rg_tenant_session.commit()
    assert summary1 == (num_groups, num_users)
    assert _rg_tenant_session.scalar(select(func.count(Group.id))) == num_groups
    assert _rg_tenant_session.scalar(select(func.count(User.id))) == num_users
    assert _rg_tenant_session.scalar(select(func.count(UserGroup.id))) == num_users

    # Repeating sync must produce zero duplicates
    directory.sync_selected_groups(_rg_tenant_session, groups, members_by_group, source_name="keycloak")
    _rg_tenant_session.commit()
    assert _rg_tenant_session.scalar(select(func.count(Group.id))) == num_groups
    assert _rg_tenant_session.scalar(select(func.count(User.id))) == num_users
    assert _rg_tenant_session.scalar(select(func.count(UserGroup.id))) == num_users


def test_directory_sync_scope_groups_only_and_users_only(monkeypatch):
    monkeypatch.setenv("FERNET_KEY", "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=")
    from app.core.config import get_settings
    get_settings.cache_clear()
    CSess, TSess = _make_dbs(monkeypatch, directory_api)
    with CSess() as cs:
        cs.add(IdentityProvider(
            name="Test Entra",
            alias="test-entra",
            type="Microsoft Entra ID",
            protocol="OIDC",
            deployment_mode="on-premises",
            status="Active",
            application_id="app-1",
            config={"tenantId": "tid-1", "clientId": "cid-1"},
            encrypted_secret=encrypt("secret"),
        ))
        cs.commit()

    monkeypatch.setattr(directory_api, "get_settings", lambda: SimpleNamespace(is_on_premises=True, issuer="https://issuer.test"))
    fake_payload = {
        "groups": [{"id": "g-1", "name": "Data-Eng"}],
        "users": [{"id": "u-1", "name": "Alice", "email": "alice@test", "enabled": True}],
        "memberships": {"g-1": [{"id": "u-1", "name": "Alice", "email": "alice@test", "enabled": True}]},
        "complete": True,
        "errors": [],
    }
    monkeypatch.setattr(
        directory_api,
        "build_directory_connector",
        lambda *args, **kwargs: SimpleNamespace(cfg={"tenantId": "tid-1"}, fetch_directory=lambda: fake_payload),
    )

    actor = Principal(subject="admin", email="admin@test", client_id="t", platform_admin=True, claims={})
    with CSess() as cs:
        # 1. Groups-only sync MUST NOT create users or memberships
        r_groups = directory_api.sync_directory("app-1", directory_api.DirectorySyncRequest(source="auto", scope="groups"), cs, actor)
        assert r_groups["scope"] == "groups"
        assert r_groups["groups"] == 1
        assert r_groups["users"] == 0
        with TSess() as ts:
            assert ts.scalar(select(func.count(Group.id))) == 1
            assert ts.scalar(select(func.count(User.id))) == 0
            assert ts.scalar(select(func.count(UserGroup.id))) == 0

        # 2. Users-only sync MUST NOT create/modify groups (or memberships)
        fake_payload["groups"].append({"id": "g-2", "name": "Should-Not-Sync"})
        r_users = directory_api.sync_directory("app-1", directory_api.DirectorySyncRequest(source="auto", scope="users"), cs, actor)
        assert r_users["scope"] == "users"
        assert r_users["groups"] == 0
        assert r_users["users"] == 1
        with TSess() as ts:
            assert ts.scalar(select(func.count(Group.id))) == 1
            assert ts.scalar(select(func.count(User.id))) == 1
            assert ts.scalar(select(func.count(UserGroup.id))) == 0


def test_directory_group_isolation_revoked_membership_and_empty_reconcile(monkeypatch):
    monkeypatch.setenv("FERNET_KEY", "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=")
    from app.core.config import get_settings
    get_settings.cache_clear()
    _, TSess = _make_dbs(monkeypatch, directory_api)
    with TSess() as ts:
        # 1. Colliding external_id across different providers stays isolated (no overwrite).
        directory_api.sync_selected_groups(ts, [{"id": "shared-grp", "name": "Entra Eng"}], {}, source_name="entra_id", tenant_id="tenant-a")
        directory_api.sync_selected_groups(ts, [{"id": "shared-grp", "name": "LDAP Eng"}], {}, source_name="ldap")
        directory_api.sync_selected_groups(ts, [{"id": "shared-grp", "name": "TenantB Eng"}], {}, source_name="entra_id", tenant_id="tenant-b")
        ts.commit()
        groups = ts.scalars(select(Group)).all()
        assert {g.name for g in groups} == {"Entra Eng", "LDAP Eng", "TenantB Eng"}

        # 2. Administratively revoked user MUST NOT get stale group membership re-added on sync.
        from app.models.tenant import UserIdentity
        rev = User(subject="rev-u", name="Revoked", email="r@test", status="Paused", type="Human", external_source="ldap", access_revoked=True, revoked_reason="compromised")
        ts.add(rev)
        ts.flush()
        ts.add(UserIdentity(user_id=rev.id, provider_alias="ldap", external_id="rev-u"))
        ts.commit()
        directory_api.sync_selected_groups(
            ts,
            [{"id": "shared-grp", "name": "LDAP Eng"}],
            {"shared-grp": [{"id": "rev-u", "name": "Revoked", "email": "r@test", "enabled": True}]},
            source_name="ldap",
        )
        ts.commit()
        assert ts.scalar(select(UserGroup).where(UserGroup.user_id == rev.id)) is None
        assert ts.get(User, rev.id).status == "Paused"

        # 3. Locally paused group (not deleted_in_source) MUST NOT be reactivated by sync.
        ldap_g = ts.scalar(select(Group).where(Group.name == "LDAP Eng"))
        ldap_g.status = "Paused"
        ldap_g.deleted_in_source = False
        ts.commit()
        directory_api._sync_groups_only(ts, [{"id": "shared-grp", "name": "LDAP Eng"}], source_name="ldap")
        ts.commit()
        assert ts.get(Group, ldap_g.id).status == "Paused"

        # 4. Empty reconciliation disabled by default, enabled with allow_empty=True.
        active_u = User(subject="emp-1", name="Active", email="a@test", status="Active", type="Human", external_source="csv")
        ts.add(active_u)
        ts.commit()
        assert directory_api._reconcile_deleted_users(ts, "csv", set(), complete=True, allow_empty=False) == 0
        assert directory_api._reconcile_deleted_users(ts, "csv", set(), complete=True, allow_empty=True) == 1
        assert ts.get(User, active_u.id).status == "Paused"

        # 5. Groups-only sync prunes stale memberships when a previously deleted group reappears.
        stale_g = Group(external_id="del-g", name="Deleted Grp", status="Paused", type="Synced", external_source="ldap", deleted_in_source=True)
        member_u = User(subject="m-1", name="Member", email="m@test", status="Active", type="Human", external_source="ldap")
        ts.add_all([stale_g, member_u])
        ts.flush()
        ts.add(UserGroup(user_id=member_u.id, group_id=stale_g.id))
        ts.commit()
        directory_api._sync_groups_only(ts, [{"id": "del-g", "name": "Deleted Grp"}], source_name="ldap")
        ts.commit()
        assert ts.scalar(select(UserGroup).where(UserGroup.group_id == stale_g.id)) is None

        # 6. Cross-tenant user reconciliation MUST NOT disable users from another Entra tenant.
        ta_u = User(subject="entra:ta:u1", name="TA", email="ta@test", status="Active", type="Human", external_source="entra_id")
        tb_u = User(subject="entra:tb:u1", name="TB", email="tb@test", status="Active", type="Human", external_source="entra_id")
        ts.add_all([ta_u, tb_u])
        ts.flush()
        ts.add_all([
            UserIdentity(user_id=ta_u.id, provider_alias="entra_id", tenant_id="tenant-a", external_id="u1"),
            UserIdentity(user_id=tb_u.id, provider_alias="entra_id", tenant_id="tenant-b", external_id="u1"),
        ])
        ts.commit()
        assert directory_api._reconcile_deleted_users(ts, "entra_id", set(), complete=True, allow_empty=True, tenant_id="tenant-a") == 1
        assert ts.get(User, ta_u.id).status == "Paused"
        assert ts.get(User, tb_u.id).status == "Active"

        # 7. Two connections of the SAME provider type with identical external IDs remain isolated.
        pid_1 = "11111111-1111-1111-1111-111111111111"
        pid_2 = "22222222-2222-2222-2222-222222222222"
        directory_api.sync_selected_groups(
            ts,
            [{"id": "dup-g", "name": "Same Name"}],
            {"dup-g": [{"id": "dup-u", "name": "User One", "email": "u1@conn1.test", "enabled": True}]},
            source_name="ldap",
            provider_id=pid_1,
        )
        directory_api.sync_selected_groups(
            ts,
            [{"id": "dup-g", "name": "Same Name"}],
            {"dup-g": [{"id": "dup-u", "name": "User Two", "email": "u2@conn2.test", "enabled": True}]},
            source_name="ldap",
            provider_id=pid_2,
        )
        ts.commit()
        u1 = ts.scalar(select(User).where(User.subject == f"ldap:{pid_1}:dup-u"))
        u2 = ts.scalar(select(User).where(User.subject == f"ldap:{pid_2}:dup-u"))
        assert u1 is not None and u2 is not None and u1.id != u2.id
        # Empty authoritative reconciliation for connection 1 MUST NOT affect connection 2!
        assert directory_api._reconcile_deleted_users(ts, "ldap", set(), complete=True, allow_empty=True, provider_id=pid_1) == 1
        assert directory_api._pause_unselected_ldap_groups(ts, set(), complete=True, provider_id=pid_1, allow_empty=True) == 1
        ts.commit()
        assert ts.get(User, u1.id).status == "Paused"
        assert ts.get(User, u2.id).status == "Active"
        g1 = ts.scalar(select(Group).where(Group.external_id == "dup-g", Group.name == "Same Name"))
        g2 = ts.scalar(select(Group).where(Group.external_id == "dup-g", Group.name != "Same Name"))
        assert g1 is not None and g2 is not None
        assert g1.status == "Paused" and g2.status == "Active"
        # Incomplete sync (complete=False) MUST NEVER reconcile deletions or remove memberships.
        assert directory_api._reconcile_deleted_users(ts, "ldap", set(), complete=False, allow_empty=True, provider_id=pid_2) == 0
        assert directory_api._pause_unselected_ldap_groups(ts, set(), complete=False, provider_id=pid_2, allow_empty=True) == 0
        assert ts.get(User, u2.id).status == "Active"
        assert ts.get(Group, g2.id).status == "Active"


def test_legacy_directory_identities_survive_tenant_migration_isolated():
    """Real PG migration verification: legacy User/Group/UserGroup/UserRole/UserIdentity survive tenant upgrade to head."""
    import os
    from pathlib import Path
    from uuid import uuid4
    from alembic import command
    from alembic.config import Config
    from sqlalchemy import create_engine, text
    from sqlalchemy.engine import make_url
    from app.core.config import get_settings

    settings = get_settings()
    if os.environ.get("NEXYOM_INTEGRATION") != "1" or not settings.postgres_admin_url or "sqlite" in settings.postgres_admin_url:
        import pytest
        pytest.skip("Set NEXYOM_INTEGRATION=1 with PostgreSQL for migration test")

    base_dir = Path(__file__).resolve().parents[1]
    base_url = make_url(settings.postgres_admin_url)
    t_name = f"nexyom_dirmig_{uuid4().hex[:8]}"
    t_url = base_url.set(database=t_name).render_as_string(hide_password=False)
    admin_eng = create_engine(settings.postgres_admin_url, isolation_level="AUTOCOMMIT")
    t_eng = create_engine(t_url)
    try:
        with admin_eng.connect() as conn:
            conn.execute(text(f'CREATE DATABASE "{t_name}"'))
        t_cfg = Config(str(base_dir / "alembic" / "tenant.ini"))
        t_cfg.set_main_option("sqlalchemy.url", t_url.replace("%", "%%"))
        # Upgrade to tenant_0016 (pre-nomenclature), insert legacy synced user/group/role/assignment, then upgrade to head.
        command.upgrade(t_cfg, "tenant_0016")
        with t_eng.begin() as conn:
            conn.execute(text("INSERT INTO users (id, created_at, updated_at, name, description, status, type, config, tags, subject, email, external_source, deleted_in_source, access_revoked) VALUES ('u-leg-1', now(), now(), 'Legacy User', '', 'Active', 'Human', '{}', '[]', 'leg-sub-1', 'leg@corp.test', 'ldap', false, false)"))
            conn.execute(text("INSERT INTO user_identities (id, created_at, updated_at, user_id, provider_alias, tenant_id, external_id, verified_at) VALUES ('ui-leg-1', now(), now(), 'u-leg-1', 'ldap', 'legacy-t', 'leg-sub-1', now())"))
            conn.execute(text("INSERT INTO groups (id, created_at, updated_at, name, description, status, type, config, tags, external_id, external_source, is_default, deleted_in_source) VALUES ('g-leg-1', now(), now(), 'Legacy Eng', '', 'Active', 'Synced', '{}', '[]', 'g-ext-1', 'ldap', false, false)"))
            conn.execute(text("INSERT INTO user_groups (id, created_at, updated_at, user_id, group_id) VALUES ('ug-leg-1', now(), now(), 'u-leg-1', 'g-leg-1')"))
            conn.execute(text("INSERT INTO roles (id, created_at, updated_at, name, description, status, type, config, tags, scope_access_mode) VALUES ('r-leg-1', now(), now(), 'LegacyViewer', '', 'Active', 'Custom', '{}', '[]', 'global')"))
            conn.execute(text("INSERT INTO user_roles (id, created_at, updated_at, user_id, role_id, assigned_by, status) VALUES ('ur-leg-1', now(), now(), 'u-leg-1', 'r-leg-1', 'admin', 'Active')"))
        command.upgrade(t_cfg, "head")
        with t_eng.connect() as conn:
            assert conn.execute(text("SELECT count(*) FROM users WHERE id = 'u-leg-1'")).scalar() == 1
            assert conn.execute(text("SELECT count(*) FROM user_identities WHERE user_id = 'u-leg-1' AND provider_alias = 'ldap' AND external_id = 'leg-sub-1'")).scalar() == 1
            assert conn.execute(text("SELECT count(*) FROM groups WHERE id = 'g-leg-1' AND external_id = 'g-ext-1'")).scalar() == 1
            assert conn.execute(text("SELECT count(*) FROM user_groups WHERE user_id = 'u-leg-1' AND group_id = 'g-leg-1'")).scalar() == 1
            assert conn.execute(text("SELECT count(*) FROM application_access_roles WHERE id = 'r-leg-1'")).scalar() == 1
            assert conn.execute(text("SELECT count(*) FROM user_roles WHERE user_id = 'u-leg-1' AND role_id = 'r-leg-1'")).scalar() == 1

        # Verify real provider-scoped resynchronization, Entra login correlation, idempotency, and cross-provider isolation.
        from datetime import datetime, timezone
        from sqlalchemy.orm import sessionmaker
        from app.api.directory import _conn_key, _find_or_create_external_group, sync_selected_groups
        from app.services.identity_correlation import find_correlated_user, link_verified_identity
        from app.models.tenant import User
        TSess = sessionmaker(bind=t_eng, expire_on_commit=False)
        with TSess() as ts:
            # 1. Legacy migrated group reused & upgraded safely with provider_id
            matched_group = _find_or_create_external_group(
                ts,
                external_id="g-ext-1",
                name="Legacy Eng",
                description="Resynced legacy group",
                source_name="ldap",
                now=datetime.now(timezone.utc),
            )
            assert matched_group.id == "g-leg-1"
            # 2. Second independent provider with identical external_id stays strictly isolated
            other_group = _find_or_create_external_group(
                ts,
                external_id="g-ext-1",
                name="Legacy Eng",
                description="Independent provider group",
                source_name="ldap",
                provider_id="idp-second-222",
                now=datetime.now(timezone.utc),
            )
            assert other_group.id != "g-leg-1"
            # 3. Repeated sync is idempotent (no duplicate groups)
            other_group_again = _find_or_create_external_group(
                ts,
                external_id="g-ext-1",
                name="Legacy Eng",
                description="Independent provider group",
                source_name="ldap",
                provider_id="idp-second-222",
                now=datetime.now(timezone.utc),
            )
            assert other_group_again.id == other_group.id
            # 4. Legacy Entra user synced as entra_id:<idp_id> correlates cleanly on login using generic entra_id + verified tid
            entra_user = User(subject="entra_id:idp-entra-1:t-111:oid-999", name="Entra User", email="entra@corp.test", status="Active", type="Human", external_source="entra_id")
            ts.add(entra_user)
            ts.flush()
            link_verified_identity(
                ts,
                entra_user,
                issuer="https://login.microsoftonline.com/t-111/v2.0",
                subject="entra_id:idp-entra-1:t-111:oid-999",
                provider_alias=_conn_key("entra_id", "idp-entra-1"),
                external_id="oid-999",
                tenant_id="t-111",
                allow_initial_link=True,
            )
            ts.commit()
            via_generic = find_correlated_user(
                ts,
                subject="pairwise-different-sub",
                issuer="https://login.microsoftonline.com/t-111/v2.0",
                external_id="oid-999",
                provider_alias="entra_id",
                tenant_id="t-111",
            )
            assert via_generic is not None and via_generic.id == entra_user.id
            # Different tenant with identical oid MUST stay isolated
            wrong_tenant = find_correlated_user(
                ts,
                subject="pairwise-different-sub",
                issuer="https://login.microsoftonline.com/t-222/v2.0",
                external_id="oid-999",
                provider_alias="entra_id",
                tenant_id="t-222",
            )
            assert wrong_tenant is None
            # 5. Legacy LDAP user login correlation preserved & isolated across tenants
            correlated = find_correlated_user(
                ts,
                subject=None,
                provider_alias="ldap",
                tenant_id="legacy-t",
                external_id="leg-sub-1",
            )
            assert correlated is not None and correlated.id == "u-leg-1"
            other_tenant = find_correlated_user(
                ts,
                subject=None,
                provider_alias="ldap",
                tenant_id="other-t",
                external_id="leg-sub-1",
            )
            assert other_tenant is None
    finally:
        t_eng.dispose()
        with admin_eng.connect() as conn:
            conn.execute(text(f'DROP DATABASE IF EXISTS "{t_name}" WITH (FORCE)'))
        admin_eng.dispose()
