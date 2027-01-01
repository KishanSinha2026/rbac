"""Verify AES-256-GCM secret encryption (with Fernet backward compat) and UI-only IDP validation."""
from types import SimpleNamespace
from unittest.mock import patch

import pytest
from cryptography.fernet import Fernet
from fastapi import HTTPException
from sqlalchemy import create_engine, select
from sqlalchemy.orm import sessionmaker

from app.api import identity
from app.core.db import CentralBase
from app.core.security import Principal, decrypt, encrypt
from app.models.central import IdentityProvider


@pytest.fixture
def central_session():
    engine = create_engine("sqlite:///:memory:")
    CentralBase.metadata.create_all(engine)
    SessionLocal = sessionmaker(bind=engine)
    with SessionLocal() as session:
        yield session
    engine.dispose()


def test_encrypt_uses_aes256gcm_and_decrypt_supports_legacy_fernet(monkeypatch):
    key = Fernet.generate_key().decode()
    monkeypatch.setenv("FERNET_KEY", key)
    from app.core.config import get_settings
    get_settings.cache_clear()
    try:
        ct = encrypt("super-secret-value")
        assert ct.startswith("v2:aes256gcm:")
        assert "super-secret-value" not in ct
        assert decrypt(ct) == "super-secret-value"

        legacy = Fernet(key.encode()).encrypt(b"legacy-secret").decode()
        assert decrypt(legacy) == "legacy-secret"
    finally:
        get_settings.cache_clear()


def test_create_provider_validates_before_saving_and_never_uses_env_fallback(central_session, monkeypatch):
    key = Fernet.generate_key().decode()
    monkeypatch.setenv("FERNET_KEY", key)
    monkeypatch.setenv("KEYCLOAK_ADMIN_CLIENT_SECRET", "env-secret-must-not-be-used")
    monkeypatch.setenv("KEYCLOAK_ADMIN_CLIENT_ID", "env-admin-client")
    from app.core.config import get_settings
    get_settings.cache_clear()
    admin = Principal(subject="admin-1", email="admin@test", client_id=None, platform_admin=True, claims={})
    try:
        # 1. Partial admin credentials must fail 422 without saving
        with pytest.raises(HTTPException) as exc:
            identity.create_provider(
                identity.IdentityProviderWrite(
                    name="kc-partial",
                    type="Keycloak",
                    protocol="OIDC",
                    status="Active",
                    config={"url": "http://localhost:8080", "realm": "nexyom", "adminClientId": "kc-admin"},
                ),
                central=central_session,
                actor=admin,
            )
        assert exc.value.status_code == 422
        assert central_session.scalars(select(IdentityProvider)).all() == []

        # 2. Failed live validation must fail 422 without saving (e.g. realm typo 'nexyon')
        with patch("app.api.identity.KeycloakAdminClient.test_connection", return_value={"success": False, "message": "Realm not found"}):
            with pytest.raises(HTTPException) as exc2:
                identity.create_provider(
                    identity.IdentityProviderWrite(
                        name="kc-typo",
                        type="Keycloak",
                        protocol="OIDC",
                        status="Active",
                        config={
                            "url": "http://localhost:8080",
                            "realm": "nexyon",
                            "adminClientId": "kc-admin",
                            "adminClientSecret": "ui-secret",
                        },
                    ),
                    central=central_session,
                    actor=admin,
                )
        assert exc2.value.status_code == 422
        assert "Realm not found" in str(exc2.value.detail)
        assert central_session.scalars(select(IdentityProvider)).all() == []

        # 3. Successful validation saves secret encrypted with AES-256-GCM and never leaks it in response
        with patch("app.api.identity.KeycloakAdminClient.test_connection", return_value={"success": True, "message": "Connected"}):
            saved = identity.create_provider(
                identity.IdentityProviderWrite(
                    name="kc-valid",
                    type="Keycloak",
                    protocol="OIDC",
                    status="Active",
                    config={
                        "url": "http://localhost:8080",
                        "realm": "nexyom",
                        "clientId": "nexyom-access-ui",
                        "clientSecret": "ui-client-secret",
                        "adminClientId": "kc-admin",
                        "adminClientSecret": "ui-admin-secret",
                    },
                ),
                central=central_session,
                actor=admin,
            )
        assert saved["hasSecret"] is True
        assert saved["hasAdminSecret"] is True
        assert saved["lastTestStatus"] == "Success"
        assert "ui-admin-secret" not in str(saved)
        assert "ui-client-secret" not in str(saved)

        db_row = central_session.get(IdentityProvider, saved["id"])
        assert db_row.encrypted_secret.startswith("v2:aes256gcm:")
        assert db_row.config["_encryptedAdminClientSecret"].startswith("v2:aes256gcm:")
        assert decrypt(db_row.encrypted_secret) == "ui-client-secret"
        assert decrypt(db_row.config["_encryptedAdminClientSecret"]) == "ui-admin-secret"

        # 4. _run_provider_validation uses .env secret ONLY when adminClientId matches env client ID
        with patch("app.api.identity.KeycloakAdminClient") as kc_mock:
            kc_mock.return_value.test_connection.return_value = {"success": True, "message": "Connected"}
            res_env = identity._run_provider_validation(
                provider_type="Keycloak",
                protocol="OIDC",
                cfg={"url": "http://localhost:8080", "realm": "nexyom", "adminClientId": "env-admin-client"},
            )
        assert res_env["success"] is True
        assert kc_mock.call_args.kwargs["client_secret"] == "env-secret-must-not-be-used"

        # 5. Different adminClientId without its own secret must still fail
        res_other = identity._run_provider_validation(
            provider_type="Keycloak",
            protocol="OIDC",
            cfg={"url": "http://localhost:8080", "realm": "nexyom", "adminClientId": "other-client"},
        )
        assert res_other["success"] is False
    finally:
        get_settings.cache_clear()
