"""Removed policy controls must not be exposed or pushed to Keycloak."""
from types import SimpleNamespace

from app.api import identity
from app.core.security import Principal


def _actor():
    return Principal(subject="admin", email=None, client_id=None, platform_admin=True, claims={})


def _settings():
    return SimpleNamespace(is_on_premises=False, ldap_ad_managed_policies=False, rbac="local", keycloak_admin_client_secret="")


def test_legacy_pkce_and_password_policy_are_not_returned(monkeypatch):
    row = SimpleNamespace(
        policy_json={"pkceEnabled": False, "pkceMethod": "S256", "passwordPolicy": {"minLength": 6}, "mfaRequired": True},
        last_synced_at=None, last_sync_status=None, last_sync_message=None,
    )
    central = SimpleNamespace(scalar=lambda *_: row)
    monkeypatch.setattr(identity, "get_settings", _settings)

    response = identity.get_security_policies(central, _actor())

    assert response["policy"]["mfaRequired"] is True
    assert "pkceEnabled" not in response["policy"]
    assert "pkceMethod" not in response["policy"]
    assert "passwordPolicy" not in response["policy"]


def test_policy_save_never_pushes_password_settings_to_keycloak(monkeypatch):
    row = SimpleNamespace(
        policy_json={"passwordPolicy": {"minLength": 6}, "pkceEnabled": False},
        last_synced_at=None, last_sync_status=None, last_sync_message=None,
    )
    central = SimpleNamespace(scalar=lambda *_: row, add=lambda *_: None, commit=lambda: None)
    sent = []
    monkeypatch.setattr(identity, "get_settings", _settings)
    monkeypatch.setattr(identity, "KeycloakAdminClient", lambda: SimpleNamespace(update_realm_security_policies=lambda payload: sent.append(payload)))
    body = identity.SecurityPolicyPayload.model_validate({
        "pkceEnabled": False, "passwordPolicy": {"minLength": 6},
        "clientCredentialsEnabled": False, "applyToKeycloak": True,
    })

    response = identity.update_security_policies(body, central, _actor())

    assert sent and "passwordPolicy" not in sent[0] and "bruteForceProtected" not in sent[0]
    assert response["policy"]["clientCredentialsEnabled"] is False
    assert "passwordPolicy" not in response["policy"]
    assert "pkceEnabled" not in response["policy"]
    assert row.policy_json["passwordPolicy"] == {"minLength": 6}


def test_provider_pkce_setting_is_discarded():
    clean, secrets = identity._extract_secrets({"url": "https://example.test", "pkceEnabled": False, "clientSecret": "secret"})
    assert clean == {"url": "https://example.test"}
    assert secrets == {"client_secret": "secret"}
    for template in identity.PROVIDER_TEMPLATES.values():
        assert "pkceEnabled" not in template["fields"]
