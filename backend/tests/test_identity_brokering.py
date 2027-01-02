import httpx
import pytest
from fastapi import HTTPException
from sqlalchemy import create_engine, select
from sqlalchemy.orm import Session
from app.api.schemas import RecordWrite
from app.core.db import CentralBase
from app.core.security import Principal
from app.models.central import IdentityProvider
from app.services import catalog
from app.services.identity_brokering import IdentityBroker, _issuer_url


def test_entra_discovery_builds_keycloak_oidc_configuration(monkeypatch):
    import json as _json
    issuer = "https://login.microsoftonline.com/tenant-id/v2.0"
    metadata = {"issuer": issuer, "authorization_endpoint": issuer + "/authorize", "token_endpoint": issuer + "/token", "jwks_uri": issuer + "/keys", "userinfo_endpoint": "https://graph.microsoft.com/oidc/userinfo"}
    body = _json.dumps(metadata).encode("utf-8")

    class _FakeResp:
        status_code = 200
        headers = {}
        def __enter__(self): return self
        def __exit__(self, *a): return False
        def iter_bytes(self): yield body

    class _FakeClient:
        def __init__(self, **kw): pass
        def __enter__(self): return self
        def __exit__(self, *a): return False
        def stream(self, *a, **kw): return _FakeResp()

    monkeypatch.setattr(httpx, "Client", _FakeClient)
    monkeypatch.setattr("app.services.scope_resolution.socket.getaddrinfo", lambda *a, **kw: [(2, 1, 6, "", ("20.190.159.0", 443))])
    broker = IdentityBroker()
    representation, normalized, callback = broker.prepare("entra", "Entra", "Microsoft Entra ID", {"url": issuer.removesuffix("/v2.0"), "clientId": "client-id", "protocol": "OIDC"}, "secret-value", "Active")
    assert normalized == issuer
    assert representation["providerId"] == "oidc"
    assert representation["config"]["clientSecret"] == "secret-value"
    assert callback.endswith("/realms/nexyom/broker/entra/endpoint")


@pytest.mark.parametrize("url", ["http://login.example.com/tenant", "https://localhost/realms/test", "https://127.0.0.1/realm"])
def test_private_or_insecure_issuer_is_rejected(url):
    with pytest.raises(HTTPException) as exc:
        _issuer_url(url, "Other OIDC")
    assert exc.value.status_code == 422


def test_existing_keycloak_provider_is_listed_without_credentials(monkeypatch):
    broker = IdentityBroker()
    monkeypatch.setattr(broker, "_request", lambda *args, **kwargs: [{"alias":"oidc", "displayName":"Workforce Entra", "providerId":"oidc", "enabled":True, "config":{"clientSecret":"must-not-leak"}}])
    inventory = broker.list_existing()
    assert inventory == [{"alias":"oidc", "name":"Workforce Entra", "type":"oidc", "enabled":True}]
    assert "must-not-leak" not in str(inventory)

    engine = create_engine("sqlite+pysqlite:///:memory:")
    CentralBase.metadata.create_all(engine)
    monkeypatch.setattr(catalog, "IdentityBroker", lambda: broker)
    with Session(engine) as db:
        items, total = catalog.list_records("identity-providers", None, db, 1, 100, None, None, "updated")
    assert total == 1
    assert items[0].id == "oidc"
    assert items[0].config["source"] == "Keycloak"
    assert items[0].updatedAt is None


def test_provider_is_committed_only_after_keycloak_accepts_it(monkeypatch):
    engine = create_engine("sqlite+pysqlite:///:memory:")
    CentralBase.metadata.create_all(engine)
    actor = Principal(subject="admin-subject", email=None, client_id=None, platform_admin=True, claims={})
    body = RecordWrite(name="Entra", description="Workforce sign-in", status="Active", type="Microsoft Entra ID", config={"url":"https://login.microsoftonline.com/tenant-id/v2.0", "clientId":"client-id", "clientSecret":"secret-value", "protocol":"OIDC"})
    calls: list[str] = []

    class Broker:
        def prepare(self, *args):
            return {"alias":"entra"}, body.config["url"], "http://localhost:8080/realms/nexyom/broker/entra/endpoint"

        def create(self, representation):
            calls.append("created")

        def delete(self, alias):
            calls.append("deleted")

    monkeypatch.setattr(catalog, "IdentityBroker", Broker)
    monkeypatch.setattr(catalog, "encrypt", lambda value: "encrypted-secret")
    with Session(engine) as db:
        result = catalog.create_record("identity-providers", body, db, actor)
        stored = db.scalar(select(IdentityProvider))
        assert calls == ["created"]
        assert stored.encrypted_secret == "encrypted-secret"
        assert "clientSecret" not in result.config
        assert result.config["brokerCallbackUrl"].endswith("/entra/endpoint")

    class FailingBroker(Broker):
        def create(self, representation):
            raise HTTPException(status_code=403, detail="Keycloak refused provider registration")

    monkeypatch.setattr(catalog, "IdentityBroker", FailingBroker)
    with Session(engine) as db:
        other = body.model_copy(update={"name":"Other Provider"})
        with pytest.raises(HTTPException) as exc:
            catalog.create_record("identity-providers", other, db, actor)
        assert exc.value.status_code == 403
        assert db.scalar(select(IdentityProvider).where(IdentityProvider.name == "Other Provider")) is None
