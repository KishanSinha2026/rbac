"""Regression tests for Fix 10: gateway attestation freshness, replay protection, and production secret enforcement."""
import time
from types import SimpleNamespace

import pytest
from fastapi import HTTPException

from app.services import scope_resolution


def test_verify_gateway_secret_fail_closed_in_production(monkeypatch):
    monkeypatch.setattr(
        scope_resolution,
        "get_settings",
        lambda: SimpleNamespace(environment="production", gateway_shared_secret=""),
    )
    with pytest.raises(HTTPException) as exc:
        scope_resolution.verify_gateway_secret("anything")
    assert exc.value.status_code == 503

    monkeypatch.setattr(
        scope_resolution,
        "get_settings",
        lambda: SimpleNamespace(environment="production", gateway_shared_secret="gw-secret-123"),
    )
    with pytest.raises(HTTPException) as exc:
        scope_resolution.verify_gateway_secret("wrong")
    assert exc.value.status_code == 403
    scope_resolution.verify_gateway_secret("gw-secret-123")


def test_gateway_attestation_freshness_binding_and_replay(monkeypatch):
    monkeypatch.setattr(
        scope_resolution,
        "get_settings",
        lambda: SimpleNamespace(environment="production", gateway_shared_secret="att-secret-xyz"),
    )
    now_ts = int(time.time())
    sig, ts = scope_resolution.sign_gateway_attestation(
        method="GET",
        path="/api/v1/projects/1",
        subject="user-1",
        app_id="app-a",
        resolved_scope="org-a",
        decision="ALLOW",
        timestamp=now_ts,
    )
    seen: set[str] = set()
    # Valid attestation accepted once
    assert scope_resolution.verify_gateway_attestation(
        signature=sig,
        timestamp=ts,
        method="GET",
        path="/api/v1/projects/1",
        subject="user-1",
        app_id="app-a",
        resolved_scope="org-a",
        decision="ALLOW",
        seen_nonces=seen,
    )
    # Replay rejected
    assert not scope_resolution.verify_gateway_attestation(
        signature=sig,
        timestamp=ts,
        method="GET",
        path="/api/v1/projects/1",
        subject="user-1",
        app_id="app-a",
        resolved_scope="org-a",
        decision="ALLOW",
        seen_nonces=seen,
    )
    # Multi-worker Redis replay protection (SET NX EX)
    class FakeRedis:
        def __init__(self):
            self.keys = set()
        def set(self, key, val, nx=False, ex=None):
            if nx and key in self.keys:
                return None
            self.keys.add(key)
            return True

    r = FakeRedis()
    assert scope_resolution.verify_gateway_attestation(
        signature=sig, timestamp=ts, method="GET", path="/api/v1/projects/1",
        subject="user-1", app_id="app-a", resolved_scope="org-a", decision="ALLOW",
        redis_client=r,
    )
    assert not scope_resolution.verify_gateway_attestation(
        signature=sig, timestamp=ts, method="GET", path="/api/v1/projects/1",
        subject="user-1", app_id="app-a", resolved_scope="org-a", decision="ALLOW",
        redis_client=r,
    )
    # Wrong path / method / app / scope rejected
    assert not scope_resolution.verify_gateway_attestation(
        signature=sig, timestamp=ts, method="POST", path="/api/v1/projects/1",
        subject="user-1", app_id="app-a", resolved_scope="org-a", decision="ALLOW",
    )
    assert not scope_resolution.verify_gateway_attestation(
        signature=sig, timestamp=ts, method="GET", path="/api/v1/projects/2",
        subject="user-1", app_id="app-a", resolved_scope="org-a", decision="ALLOW",
    )
    assert not scope_resolution.verify_gateway_attestation(
        signature=sig, timestamp=ts, method="GET", path="/api/v1/projects/1",
        subject="user-1", app_id="app-b", resolved_scope="org-a", decision="ALLOW",
    )
    # Expired timestamp rejected
    old_sig, old_ts = scope_resolution.sign_gateway_attestation(
        method="GET", path="/api/v1/projects/1", subject="user-1",
        app_id="app-a", resolved_scope="org-a", decision="ALLOW",
        timestamp=now_ts - 120,
    )
    assert not scope_resolution.verify_gateway_attestation(
        signature=old_sig, timestamp=old_ts, method="GET", path="/api/v1/projects/1",
        subject="user-1", app_id="app-a", resolved_scope="org-a", decision="ALLOW",
    )


def test_resolver_dns_rebinding_pins_ip_and_blocks_private(monkeypatch):
    monkeypatch.setattr(
        scope_resolution,
        "get_settings",
        lambda: SimpleNamespace(environment="production", gateway_shared_secret="s"),
    )
    # Public IP gets pinned into the URL so httpx cannot re-resolve DNS.
    monkeypatch.setattr(
        scope_resolution.socket,
        "getaddrinfo",
        lambda host, port, type=None: [(2, 1, 6, "", ("93.184.216.34", port))],
    )
    pinned_url, host_hdr = scope_resolution._validate_and_pin_resolver_url("http://resolver.example.com:8080/resolve", allow_private=False)
    assert pinned_url == "http://93.184.216.34:8080/resolve"
    assert host_hdr == "resolver.example.com:8080"

    # DNS resolving to metadata IP MUST be rejected.
    monkeypatch.setattr(
        scope_resolution.socket,
        "getaddrinfo",
        lambda host, port, type=None: [(2, 1, 6, "", ("169.254.169.254", port))],
    )
    with pytest.raises(ValueError):
        scope_resolution._validate_and_pin_resolver_url("http://evil-rebind.example.com/resolve", allow_private=False)
