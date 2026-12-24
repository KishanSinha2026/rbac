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
        dry = client.post("/api/v1/directory/import-csv", json={"csvText": csv_data, "dryRun": True})
        assert dry.status_code == 200
        assert dry.json()["validRows"] == 2
        assert dry.json()["usersToCreate"] == 2
        assert set(dry.json()["groupsToCreate"]) == {"engineering", "finance"}

        res = client.post("/api/v1/directory/import-csv", json={"csvText": csv_data, "dryRun": False})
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
