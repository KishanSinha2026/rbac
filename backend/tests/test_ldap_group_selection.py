"""AD connection choices and selected-group sync boundaries."""
import sys
from contextlib import contextmanager
from types import SimpleNamespace

import pytest
from fastapi import HTTPException
from fastapi.testclient import TestClient

from app.api import directory, identity
from app.api.directory import _pause_unselected_ldap_groups
from app.main import app
from app.services.ldap_connector import LDAPConnector


def config(**overrides):
    return {
        "url": "ldap://dc.example.test:389", "useSsl": "false", "startTls": "false",
        "bindDn": "CN=svc,DC=example,DC=test", "baseDn": "DC=example,DC=test",
        **overrides,
    }


@pytest.mark.parametrize("auth_method,transport,expected_auth,expected_ssl,expected_starttls", [
    ("Simple", "ldap", "SIMPLE", False, False),
    ("NTLM", "starttls", "NTLM", False, True),
    ("Anonymous", "ldaps", "ANONYMOUS", True, False),
])
def test_bind_and_transport_choices(monkeypatch, auth_method, transport, expected_auth, expected_ssl, expected_starttls):
    calls = {}

    class Connection:
        result = {}

        def __init__(self, server, **kwargs):
            calls.update(kwargs)
            calls["use_ssl"] = server.use_ssl

        def open(self):
            return True

        def start_tls(self):
            calls["start_tls"] = True
            return True

        def bind(self):
            return True

    fake_ldap3 = SimpleNamespace(
        SIMPLE="SIMPLE", NTLM="NTLM", ANONYMOUS="ANONYMOUS", BASE="BASE",
        Tls=lambda **_: object(),
        Server=lambda host, **kwargs: SimpleNamespace(use_ssl=kwargs["use_ssl"]),
        Connection=Connection,
    )
    monkeypatch.setitem(sys.modules, "ldap3", fake_ldap3)
    connector = LDAPConnector(
        config(**{
            "url": "ldaps://dc.example.test:636" if transport == "ldaps" else "ldap://dc.example.test:389",
            "useSsl": str(transport == "ldaps").lower(),
            "startTls": str(transport == "starttls").lower(),
            "authMethod": auth_method,
        }),
        bind_password="test-password",
    )
    connector._connect()
    assert calls["authentication"] == expected_auth
    assert calls["use_ssl"] is expected_ssl
    assert calls.get("start_tls", False) is expected_starttls
    assert (calls["user"] is None) is (auth_method == "Anonymous")


def test_invalid_group_scope_and_mixed_tls_are_rejected():
    with pytest.raises(HTTPException, match="Choose at least one"):
        LDAPConnector(config(groupScope="selected"), bind_password="test-password")._validate_config()
    with pytest.raises(HTTPException, match="either LDAPS or StartTLS"):
        LDAPConnector(config(url="ldaps://dc.example.test", useSsl="true", startTls="true"), bind_password="test-password")._validate_config()


def test_discovery_and_sync_only_include_selected_group(monkeypatch):
    connector = LDAPConnector(config(
        groupScope="selected", selectedGroupDns=["CN=Finance,OU=Groups,DC=example,DC=test"],
    ), bind_password="test-password")
    connection = SimpleNamespace(unbind=lambda: None)
    monkeypatch.setattr(connector, "_connect", lambda: connection)
    users = [
        {"_dn": "CN=Ana,DC=example,DC=test", "objectGUID": ["ana"], "mail": ["ana@example.test"], "displayName": ["Ana"]},
        {"_dn": "CN=Ben,DC=example,DC=test", "objectGUID": ["ben"], "mail": ["ben@example.test"], "displayName": ["Ben"]},
    ]
    groups = [
        {"_dn": "CN=Finance,OU=Groups,DC=example,DC=test", "objectGUID": ["finance"], "cn": ["Finance"], "member": [users[0]["_dn"]]},
        {"_dn": "CN=HR,OU=Groups,DC=example,DC=test", "objectGUID": ["hr"], "cn": ["HR"], "member": [users[1]["_dn"]]},
    ]
    # Use separate bases so user and group searches remain distinct.
    connector.user_base_dn = "OU=Users,DC=example,DC=test"
    connector.group_base_dn = "OU=Groups,DC=example,DC=test"
    monkeypatch.setattr(connector, "_paged_search", lambda _conn, base, *_: groups if base == connector.group_base_dn else users)

    assert {group["name"] for group in connector.list_groups()} == {"Finance", "HR"}
    result = connector.fetch_directory()
    assert [group["id"] for group in result["groups"]] == ["finance"]
    assert [member["id"] for member in result["memberships"]["finance"]] == ["ana"]


def test_unselected_existing_ldap_groups_are_paused():
    finance = SimpleNamespace(external_id="finance", status="Active", deleted_in_source=False)
    hr = SimpleNamespace(external_id="hr", status="Active", deleted_in_source=False)
    db = SimpleNamespace(scalars=lambda *_: SimpleNamespace(all=lambda: [finance, hr]))
    assert _pause_unselected_ldap_groups(db, {"finance"}) == 1
    assert finance.status == "Active"
    assert hr.status == "Paused" and hr.deleted_in_source is True


def test_selected_group_sync_reconciles_only_selected_members(monkeypatch):
    provider = SimpleNamespace(
        id="ldap-1",
        alias="corp-ldap",
        protocol="LDAP",
        type="AD / LDAP / LDAPS",
        status="Active",
        application_id="primary",
        is_primary=True,
        config={"groupScope": "selected"},
        encrypted_bind_password=None,
    )
    central = SimpleNamespace(
        scalar=lambda *_: provider,
        scalars=lambda stmt, *_: SimpleNamespace(all=lambda: [] if "identity_provider_id" in str(stmt) else [provider]),
    )
    db = SimpleNamespace()
    seen = []

    @contextmanager
    def tenant_session(*_):
        yield db

    monkeypatch.setattr(directory, "get_settings", lambda: SimpleNamespace(is_on_premises=True, single_application_mode=True))
    monkeypatch.setattr(directory, "resolve_app_id", lambda *_: "primary")
    monkeypatch.setattr(directory, "tenant_db", tenant_session)
    monkeypatch.setattr(directory, "LDAPConnector", lambda **_: SimpleNamespace(fetch_directory=lambda since_cursor: {
        "users": [{"id": "ana"}, {"id": "ben"}],
        "groups": [{"id": "finance"}],
        "memberships": {"finance": [{"id": "ana"}]},
        "cursor": "20260101000000.0Z",
    }))
    monkeypatch.setattr(directory, "sync_selected_groups", lambda *_args, **_kwargs: (1, 1))
    monkeypatch.setattr(directory, "_reconcile_deleted_users", lambda _db, _source, subjects, allow_empty=False, provider_id=None: seen.append(subjects) or 1)
    monkeypatch.setattr(directory, "_pause_unselected_ldap_groups", lambda _db, ids, provider_id=None, allow_empty=False: seen.append(ids) or 0)
    monkeypatch.setattr(directory, "record_sync", lambda *_args, **kwargs: seen.append(kwargs["sync_mode"]))

    response = directory.sync_directory(
        "primary", directory.DirectorySyncRequest(source="ldap", incremental=True),
        central, SimpleNamespace(subject="admin"),
    )
    assert response["users"] == 1
    assert seen == [{"ldap:ldap-1:ana"}, {"finance"}, "full"]


def test_group_discovery_endpoint_requires_authentication():
    assert TestClient(app).get("/api/v1/identity/providers/ldap-id/groups").status_code == 401


def test_group_discovery_rejects_non_ldap_provider():
    central = SimpleNamespace(get=lambda *_: SimpleNamespace(protocol="OIDC"))
    with pytest.raises(HTTPException) as error:
        identity.list_ldap_provider_groups("idp", central, SimpleNamespace(subject="admin"))
    assert error.value.status_code == 404


def test_group_discovery_uses_saved_ldap_provider(monkeypatch):
    provider = SimpleNamespace(protocol="LDAP", encrypted_bind_password=None, config=config())
    central = SimpleNamespace(get=lambda *_: provider)
    seen = []
    monkeypatch.setattr(identity, "LDAPConnector", lambda config, bind_password: (
        seen.append((config, bind_password)) or SimpleNamespace(list_groups=lambda: [{"dn": "CN=Finance,DC=example,DC=test", "name": "Finance"}])
    ))
    result = identity.list_ldap_provider_groups("idp", central, SimpleNamespace(subject="admin"))
    assert result == [{"dn": "CN=Finance,DC=example,DC=test", "name": "Finance"}]
    assert seen == [(provider.config, None)]
