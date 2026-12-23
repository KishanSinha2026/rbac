"""Focused security and functional tests for GitHub, Jira, Confluence, and AWS connections."""
from types import SimpleNamespace
from urllib.parse import parse_qs

import httpx
import pytest
from fastapi.testclient import TestClient

from app.api import external_connections as conn_api
from app.core.db import get_central_db
from app.core.security import Principal, current_principal, require_admin
from app.main import app
from app.services import external_connections as conn_svc
from app.services import vault_client


class FakeSession:
    def __init__(self):
        self.rows = {}
        self.audits = []

    def add(self, obj):
        if hasattr(obj, "provider"):
            self.rows[obj.provider] = obj
        else:
            self.audits.append(obj)

    def delete(self, obj):
        if hasattr(obj, "provider"):
            self.rows.pop(obj.provider, None)

    def commit(self):
        pass


@pytest.fixture
def conn_client(monkeypatch):
    session = FakeSession()
    monkeypatch.setattr(conn_api, "_get_record", lambda _db, provider: session.rows.get(provider))
    monkeypatch.setattr(
        session,
        "scalars",
        lambda *_args, **_kwargs: SimpleNamespace(all=lambda: list(session.rows.values())),
        raising=False,
    )
    app.dependency_overrides[get_central_db] = lambda: session
    app.dependency_overrides[require_admin] = lambda: Principal(
        subject="admin", email="admin@example.test", client_id=None, platform_admin=True, claims={}
    )
    try:
        yield TestClient(app), session
    finally:
        app.dependency_overrides.pop(get_central_db, None)
        app.dependency_overrides.pop(require_admin, None)


def test_connection_routes_require_authentication():
    client = TestClient(app)
    for method, path in (
        ("get", "/api/v1/settings/connections"),
        ("get", "/api/v1/settings/connections/github"),
        ("put", "/api/v1/settings/connections/github"),
        ("post", "/api/v1/settings/connections/github/test"),
        ("delete", "/api/v1/settings/connections/github"),
    ):
        assert getattr(client, method)(path).status_code == 401


def test_non_admin_cannot_access_connections(monkeypatch):
    class EmptyCentralSession:
        def __enter__(self):
            return self

        def __exit__(self, *_):
            return False

        def scalar(self, *_):
            return None

    monkeypatch.setattr("app.core.db.CentralSession", EmptyCentralSession)
    app.dependency_overrides[current_principal] = lambda: Principal(
        subject="non-admin", email=None, client_id=None, platform_admin=False, claims={}
    )
    try:
        client = TestClient(app)
        assert client.get("/api/v1/settings/connections").status_code == 403
        assert client.put("/api/v1/settings/connections/aws", json={}).status_code == 403
        assert client.post("/api/v1/settings/connections/jira/test").status_code == 403
        assert client.delete("/api/v1/settings/connections/confluence").status_code == 403
    finally:
        app.dependency_overrides.pop(current_principal, None)


def test_invalid_provider_and_unsafe_urls_rejected(conn_client):
    client, _ = conn_client
    assert client.get("/api/v1/settings/connections/bitbucket").status_code == 422
    assert client.put(
        "/api/v1/settings/connections/github",
        json={"enabled": True, "baseUrl": "file:///etc/passwd"},
    ).status_code == 422
    assert client.put(
        "/api/v1/settings/connections/jira",
        json={"enabled": True, "baseUrl": "https://user:pass@jira.example.test"},
    ).status_code == 422
    assert client.put(
        "/api/v1/settings/connections/confluence",
        json={"enabled": True, "baseUrl": "https://conf.example.test/wiki?debug=1"},
    ).status_code == 422


def test_secrets_encrypted_retained_masked_and_never_serialized(conn_client):
    client, session = conn_client
    gh_token = "ghp_unique_super_secret_token_9876"
    aws_key = "AKIAIOSFODNN7EXAMPLE"
    aws_secret = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"

    gh_res = client.put("/api/v1/settings/connections/github", json={
        "enabled": True,
        "baseUrl": "https://api.github.com",
        "config": {"organization": "nexyom", "repository": "nexyom/rbac"},
        "secrets": {"accessToken": gh_token, "webhookSecret": "whsec_unique_1234"},
    })
    assert gh_res.status_code == 200, gh_res.text
    assert gh_token not in gh_res.text
    assert "whsec_unique_1234" not in gh_res.text
    assert gh_res.json()["secrets"] == {"hasAccessToken": True, "hasWebhookSecret": True}
    assert gh_token not in session.rows["github"].encrypted_secrets
    assert vault_client.decrypt_dict(session.rows["github"].encrypted_secrets)["accessToken"] == gh_token

    # Updating non-secret config with blank secrets preserves existing secrets.
    gh_retain = client.put("/api/v1/settings/connections/github", json={
        "enabled": True,
        "baseUrl": "https://api.github.com",
        "config": {"organization": "nexyom-org", "repository": "nexyom/rbac"},
        "secrets": {"accessToken": "", "webhookSecret": ""},
    })
    assert gh_retain.status_code == 200
    assert vault_client.decrypt_dict(session.rows["github"].encrypted_secrets)["accessToken"] == gh_token
    assert gh_retain.json()["config"]["organization"] == "nexyom-org"

    # AWS masks accessKeyId to last 4 chars and hides secretAccessKey.
    aws_res = client.put("/api/v1/settings/connections/aws", json={
        "enabled": True,
        "config": {"authMethod": "access_key", "region": "us-west-2"},
        "secrets": {"accessKeyId": aws_key, "secretAccessKey": aws_secret},
    })
    assert aws_res.status_code == 200, aws_res.text
    assert aws_key not in aws_res.text
    assert aws_secret not in aws_res.text
    assert aws_res.json()["secrets"]["accessKeyIdHint"] == "****MPLE"
    assert aws_res.json()["secrets"]["hasSecretAccessKey"] is True

    listing = client.get("/api/v1/settings/connections")
    assert listing.status_code == 200
    assert len(listing.json()) == 4
    assert gh_token not in listing.text and aws_secret not in listing.text

    # Audit logs never contain raw secrets.
    assert gh_token not in str([a.metadata_json for a in session.audits])
    assert aws_secret not in str([a.metadata_json for a in session.audits])

    # Disconnect removes the row and resets summary.
    del_res = client.delete("/api/v1/settings/connections/github")
    assert del_res.status_code == 200
    assert "github" not in session.rows
    assert del_res.json()["connection"]["configured"] is False


def test_github_verification_checks_user_org_and_repo(monkeypatch):
    seen = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append((request.method, str(request.url), request.headers.get("authorization")))
        if request.url.path == "/user":
            return httpx.Response(200, json={"login": "octocat", "name": "Octo Cat"}, headers={"x-oauth-scopes": "repo, read:org"})
        if request.url.path == "/orgs/nexyom":
            return httpx.Response(200, json={"login": "nexyom"})
        if request.url.path == "/repos/nexyom/rbac":
            return httpx.Response(200, json={"full_name": "nexyom/rbac", "default_branch": "main", "private": True})
        return httpx.Response(404)

    real_client = httpx.Client
    monkeypatch.setattr(conn_svc.httpx, "Client", lambda **kwargs: real_client(transport=httpx.MockTransport(handler), **kwargs))
    result = conn_svc.test_provider_connection(
        "github",
        "https://api.github.com",
        {"organization": "nexyom", "repository": "nexyom/rbac"},
        {"accessToken": "ghp_test_token"},
    )
    assert result["success"] is True
    assert result["details"]["login"] == "octocat"
    assert result["details"]["organization"] == "nexyom"
    assert result["details"]["repository"] == "nexyom/rbac"
    assert "ghp_test_token" not in str(result)
    assert len(seen) == 3

    # 401 failure does not leak token.
    monkeypatch.setattr(
        conn_svc.httpx,
        "Client",
        lambda **kwargs: real_client(transport=httpx.MockTransport(lambda _req: httpx.Response(401)), **kwargs),
    )
    failed = conn_svc.test_provider_connection("github", "https://api.github.com", {}, {"accessToken": "ghp_bad_token"})
    assert failed["success"] is False
    assert "ghp_bad_token" not in str(failed)


def test_jira_cloud_and_server_and_confluence_verification(monkeypatch):
    seen_headers = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen_headers.append((str(request.url), request.headers.get("authorization")))
        if request.url.path == "/rest/api/3/myself":
            return httpx.Response(200, json={"displayName": "Jira Admin", "emailAddress": "admin@example.test"})
        if request.url.path == "/rest/api/3/project/SEC":
            return httpx.Response(200, json={"key": "SEC", "name": "Security"})
        if request.url.path == "/rest/api/2/myself":
            return httpx.Response(200, json={"displayName": "DC Admin"})
        if request.url.path == "/wiki/rest/api/user/current":
            return httpx.Response(200, json={"displayName": "Conf Admin", "username": "conf-admin"})
        if request.url.path == "/wiki/rest/api/space/ENG":
            return httpx.Response(200, json={"key": "ENG", "name": "Engineering"})
        return httpx.Response(404)

    real_client = httpx.Client
    monkeypatch.setattr(conn_svc.httpx, "Client", lambda **kwargs: real_client(transport=httpx.MockTransport(handler), **kwargs))

    jira_cloud = conn_svc.test_provider_connection(
        "jira",
        "https://acme.atlassian.net",
        {"deploymentType": "cloud", "email": "admin@example.test", "projectKey": "SEC"},
        {"apiToken": "jira-secret-token"},
    )
    assert jira_cloud["success"] is True
    assert jira_cloud["details"]["projectKey"] == "SEC"
    assert "jira-secret-token" not in str(jira_cloud)
    assert seen_headers[0][1].startswith("Basic ")

    jira_server = conn_svc.test_provider_connection(
        "jira",
        "https://jira.internal.test",
        {"deploymentType": "server"},
        {"apiToken": "jira-pat-token"},
    )
    assert jira_server["success"] is True
    assert seen_headers[2][1] == "Bearer jira-pat-token"

    confluence = conn_svc.test_provider_connection(
        "confluence",
        "https://acme.atlassian.net/wiki",
        {"deploymentType": "cloud", "email": "admin@example.test", "spaceKey": "ENG"},
        {"apiToken": "conf-secret-token"},
    )
    assert confluence["success"] is True
    assert confluence["details"]["spaceKey"] == "ENG"
    assert "conf-secret-token" not in str(confluence)


def test_aws_sigv4_get_caller_identity_and_assume_role(monkeypatch):
    calls = []

    def handler(request: httpx.Request) -> httpx.Response:
        form = parse_qs(request.content.decode("utf-8"))
        action = form.get("Action", [""])[0]
        calls.append((action, request.headers.get("authorization", ""), request.headers.get("x-amz-security-token", "")))
        if action == "AssumeRole":
            return httpx.Response(200, text="""
                <AssumeRoleResponse xmlns="https://sts.amazonaws.com/doc/2011-06-15/">
                  <AssumeRoleResult>
                    <Credentials>
                      <AccessKeyId>ASIATEMPKEY123456</AccessKeyId>
                      <SecretAccessKey>tempSecretValue</SecretAccessKey>
                      <SessionToken>tempSessionToken</SessionToken>
                    </Credentials>
                  </AssumeRoleResult>
                </AssumeRoleResponse>
            """)
        if action == "GetCallerIdentity":
            return httpx.Response(200, text="""
                <GetCallerIdentityResponse xmlns="https://sts.amazonaws.com/doc/2011-06-15/">
                  <GetCallerIdentityResult>
                    <UserId>AROAEXAMPLE:nexyom-rbac-check</UserId>
                    <Account>123456789012</Account>
                    <Arn>arn:aws:sts::123456789012:assumed-role/NexyomRole/nexyom-rbac-check</Arn>
                  </GetCallerIdentityResult>
                </GetCallerIdentityResponse>
            """)
        return httpx.Response(400)

    real_client = httpx.Client
    monkeypatch.setattr(conn_svc.httpx, "Client", lambda **kwargs: real_client(transport=httpx.MockTransport(handler), **kwargs))

    result = conn_svc.test_provider_connection(
        "aws",
        "",
        {
            "authMethod": "assume_role",
            "region": "us-east-1",
            "roleArn": "arn:aws:iam::123456789012:role/NexyomRole",
        },
        {
            "accessKeyId": "AKIABASEKEY123456",
            "secretAccessKey": "baseSecretNeverLeaked",
            "externalId": "ext-id-secret",
        },
    )
    assert result["success"] is True
    assert result["details"]["accountId"] == "123456789012"
    assert result["details"]["assumedRole"] is True
    assert "baseSecretNeverLeaked" not in str(result)
    assert "tempSecretValue" not in str(result)
    assert calls[0][0] == "AssumeRole"
    assert calls[0][1].startswith("AWS4-HMAC-SHA256 ")
    assert calls[1][0] == "GetCallerIdentity"
    assert calls[1][2] == "tempSessionToken"

    # Reject unsafe DOCTYPE XML.
    monkeypatch.setattr(
        conn_svc.httpx,
        "Client",
        lambda **kwargs: real_client(
            transport=httpx.MockTransport(lambda _r: httpx.Response(200, text="<!DOCTYPE foo><foo/>")),
            **kwargs,
        ),
    )
    unsafe = conn_svc.test_provider_connection(
        "aws",
        "",
        {"authMethod": "access_key", "region": "us-east-1"},
        {"accessKeyId": "AKIA1234567890", "secretAccessKey": "secret"},
    )
    assert unsafe["success"] is False
    assert "Unsafe XML" in unsafe["message"]
