"""Production-grade external identity & directory connectors.

Supports direct user/group synchronization and connection testing for:
- Microsoft Entra ID (Microsoft Graph API)
- Okta (Okta Directory API)
- Google Workspace (Google Admin SDK Directory API)
- JumpCloud (JumpCloud Directory API)
- OneLogin (OneLogin API v2)
- Ping Identity (PingOne Directory API)
- Generic OIDC (claims mapping + optional REST directory API)
- Generic SAML 2.0 (attribute mapping + optional REST directory API)
- Kerberos / SPNEGO (realm/KDC/keytab validation; delegates directory sync to AD/LDAP)

All outbound URLs pass SSRF validation via ``validate_http_url``.
No secrets are logged or returned.
"""
from __future__ import annotations

import re
from typing import Any
from urllib.parse import urljoin
import httpx
from fastapi import HTTPException
from app.core.url_validation import validate_http_url


def _safe_url(raw: str, label: str) -> str:
    try:
        return validate_http_url(raw, label)
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc


def _as_bool(value: object, default: bool = True) -> bool:
    if value is None or value == "":
        return default
    if isinstance(value, bool):
        return value
    return str(value).strip().lower() in {"true", "1", "yes", "on"}


def _client(verify_tls: bool = True, timeout: float = 15.0) -> httpx.Client:
    return httpx.Client(timeout=timeout, verify=verify_tls, follow_redirects=False, trust_env=False)


def _next_link_header(link_header: str | None) -> str | None:
    if not link_header:
        return None
    for part in link_header.split(","):
        if 'rel="next"' in part or "rel=next" in part:
            m = re.search(r"<([^>]+)>", part)
            if m:
                return m.group(1)
    return None


def _require_fields(cfg: dict, fields: list[tuple[str, str]]) -> None:
    missing = [label for key, label in fields if not str(cfg.get(key) or "").strip()]
    if missing:
        raise HTTPException(status_code=422, detail=f"Missing required field(s): {', '.join(missing)}")


class _BaseConnector:
    source_key: str = ""

    def __init__(self, config: dict | None = None, client_secret: str | None = None, api_token: str | None = None):
        self.cfg = config or {}
        self.client_secret = client_secret or ""
        self.api_token = api_token or ""
        self.verify_tls = _as_bool(self.cfg.get("tlsVerify"), True)

    def test_connection(self) -> dict[str, Any]:
        raise NotImplementedError

    def fetch_directory(self, since_cursor: str | None = None) -> dict[str, Any]:
        raise NotImplementedError


class EntraIDConnector(_BaseConnector):
    source_key = "entra_id"

    def _get_token(self, client: httpx.Client) -> str:
        _require_fields(self.cfg, [("tenantId", "Tenant ID"), ("clientId", "Client ID")])
        if not self.client_secret:
            raise HTTPException(status_code=422, detail="Microsoft Entra ID Client Secret is required for Graph API sync")
        tenant = str(self.cfg["tenantId"]).strip()
        authority = _safe_url(str(self.cfg.get("authorityUrl") or "https://login.microsoftonline.com"), "Entra Authority")
        token_url = f"{authority}/{tenant}/oauth2/v2.0/token"
        resp = client.post(
            token_url,
            data={
                "grant_type": "client_credentials",
                "client_id": self.cfg["clientId"],
                "client_secret": self.client_secret,
                "scope": "https://graph.microsoft.com/.default",
            },
        )
        if resp.status_code >= 400:
            raise HTTPException(status_code=401, detail=f"Entra ID token exchange failed (HTTP {resp.status_code})")
        token = resp.json().get("access_token")
        if not token:
            raise HTTPException(status_code=401, detail="Entra ID token response missing access_token")
        return token

    def _graph_base(self) -> str:
        return _safe_url(str(self.cfg.get("graphBaseUrl") or "https://graph.microsoft.com/v1.0"), "Microsoft Graph")

    def _paged(self, client: httpx.Client, url: str, headers: dict[str, str], max_pages: int = 20) -> list[dict]:
        items: list[dict] = []
        next_url: str | None = url
        for _ in range(max_pages):
            if not next_url:
                break
            _safe_url(next_url, "Microsoft Graph")
            resp = client.get(next_url, headers=headers)
            if resp.status_code >= 400:
                raise HTTPException(status_code=502, detail=f"Microsoft Graph API error (HTTP {resp.status_code})")
            payload = resp.json()
            items.extend(payload.get("value") or [])
            next_url = payload.get("@odata.nextLink")
        return items

    def test_connection(self) -> dict[str, Any]:
        try:
            with _client(self.verify_tls) as client:
                token = self._get_token(client)
                resp = client.get(f"{self._graph_base()}/organization", headers={"Authorization": f"Bearer {token}"})
                if resp.status_code >= 400:
                    return {"success": False, "message": f"Microsoft Graph returned HTTP {resp.status_code}"}
                orgs = resp.json().get("value") or []
                org_name = orgs[0].get("displayName") if orgs else self.cfg.get("tenantId")
                return {"success": True, "message": f"Connected to Microsoft Graph API ({org_name})"}
        except HTTPException as exc:
            return {"success": False, "message": str(exc.detail)}
        except httpx.RequestError as exc:
            return {"success": False, "message": f"Microsoft Graph unreachable: {exc}"}

    def fetch_directory(self, since_cursor: str | None = None) -> dict[str, Any]:
        with _client(self.verify_tls) as client:
            token = self._get_token(client)
            headers = {"Authorization": f"Bearer {token}"}
            base = self._graph_base()
            raw_users = self._paged(client, f"{base}/users?$select=id,displayName,userPrincipalName,mail,accountEnabled,onPremisesImmutableId&$top=999", headers)
            raw_groups = self._paged(client, f"{base}/groups?$select=id,displayName,description&$top=999", headers)
            users_by_id: dict[str, dict] = {}
            for u in raw_users:
                uid = str(u.get("id") or "")
                if not uid:
                    continue
                email = u.get("mail") or u.get("userPrincipalName") or ""
                users_by_id[uid] = {
                    "id": uid,
                    "username": u.get("userPrincipalName") or email or uid,
                    "email": email,
                    "name": u.get("displayName") or email or uid,
                    "enabled": bool(u.get("accountEnabled", True)),
                    "attributes": {"ad_object_guid": u.get("onPremisesImmutableId")} if u.get("onPremisesImmutableId") else {},
                }
            groups: list[dict] = []
            memberships: dict[str, list[dict]] = {}
            for g in raw_groups:
                gid = str(g.get("id") or "")
                if not gid:
                    continue
                groups.append({"id": gid, "name": g.get("displayName") or gid, "description": g.get("description") or "Synced from Microsoft Entra ID"})
                raw_members = self._paged(client, f"{base}/groups/{gid}/members?$select=id,displayName,userPrincipalName,mail,accountEnabled", headers)
                memberships[gid] = [users_by_id[m["id"]] for m in raw_members if m.get("id") in users_by_id]
            return {"groups": groups, "memberships": memberships, "users": list(users_by_id.values()), "cursor": None}


class OktaConnector(_BaseConnector):
    source_key = "okta"

    def _base_url(self) -> str:
        domain = str(self.cfg.get("domain") or "").strip().removeprefix("https://").removeprefix("http://").rstrip("/")
        if not domain:
            raw_url = str(self.cfg.get("url") or "").strip()
            if raw_url:
                return _safe_url(raw_url.split("/oauth2")[0], "Okta")
            raise HTTPException(status_code=422, detail="Okta Domain is required")
        return _safe_url(f"https://{domain}", "Okta")

    def _headers(self) -> dict[str, str]:
        if not self.api_token:
            raise HTTPException(status_code=422, detail="Okta API Token is required for Directory API sync")
        return {"Authorization": f"SSWS {self.api_token}", "Accept": "application/json"}

    def _paged(self, client: httpx.Client, url: str, headers: dict[str, str], max_pages: int = 20) -> list[dict]:
        items: list[dict] = []
        next_url: str | None = url
        for _ in range(max_pages):
            if not next_url:
                break
            _safe_url(next_url, "Okta")
            resp = client.get(next_url, headers=headers)
            if resp.status_code >= 400:
                raise HTTPException(status_code=502, detail=f"Okta Directory API error (HTTP {resp.status_code})")
            items.extend(resp.json() or [])
            next_url = _next_link_header(resp.headers.get("link"))
        return items

    def test_connection(self) -> dict[str, Any]:
        try:
            with _client(self.verify_tls) as client:
                resp = client.get(f"{self._base_url()}/api/v1/users?limit=1", headers=self._headers())
                if resp.status_code >= 400:
                    return {"success": False, "message": f"Okta API returned HTTP {resp.status_code}"}
                return {"success": True, "message": f"Connected to Okta Directory API ({self._base_url()})"}
        except HTTPException as exc:
            return {"success": False, "message": str(exc.detail)}
        except httpx.RequestError as exc:
            return {"success": False, "message": f"Okta unreachable: {exc}"}

    def fetch_directory(self, since_cursor: str | None = None) -> dict[str, Any]:
        with _client(self.verify_tls) as client:
            base = self._base_url()
            headers = self._headers()
            raw_users = self._paged(client, f"{base}/api/v1/users?limit=200", headers)
            raw_groups = self._paged(client, f"{base}/api/v1/groups?limit=200", headers)
            users_by_id: dict[str, dict] = {}
            for u in raw_users:
                uid = str(u.get("id") or "")
                prof = u.get("profile") or {}
                if not uid:
                    continue
                email = prof.get("email") or prof.get("login") or ""
                users_by_id[uid] = {
                    "id": uid,
                    "username": prof.get("login") or email or uid,
                    "email": email,
                    "name": f"{prof.get('firstName', '')} {prof.get('lastName', '')}".strip() or email or uid,
                    "enabled": u.get("status") in {"ACTIVE", "PROVISIONED", "RECOVERY", "PASSWORD_EXPIRED"},
                }
            groups: list[dict] = []
            memberships: dict[str, list[dict]] = {}
            for g in raw_groups:
                gid = str(g.get("id") or "")
                prof = g.get("profile") or {}
                if not gid:
                    continue
                groups.append({"id": gid, "name": prof.get("name") or gid, "description": prof.get("description") or "Synced from Okta"})
                members = self._paged(client, f"{base}/api/v1/groups/{gid}/users?limit=200", headers)
                memberships[gid] = [users_by_id[m["id"]] for m in members if m.get("id") in users_by_id]
            return {"groups": groups, "memberships": memberships, "users": list(users_by_id.values()), "cursor": None}


class GoogleWorkspaceConnector(_BaseConnector):
    source_key = "google_workspace"

    def _base_url(self) -> str:
        return _safe_url(str(self.cfg.get("directoryApiUrl") or "https://admin.googleapis.com/admin/directory/v1"), "Google Admin SDK")

    def _headers(self) -> dict[str, str]:
        if not self.api_token:
            raise HTTPException(status_code=422, detail="Google Admin SDK OAuth2 Access Token (API Token) is required for sync")
        return {"Authorization": f"Bearer {self.api_token}", "Accept": "application/json"}

    def _paged(self, client: httpx.Client, url: str, key: str, headers: dict[str, str], params: dict[str, Any], max_pages: int = 20) -> list[dict]:
        items: list[dict] = []
        p = dict(params)
        for _ in range(max_pages):
            resp = client.get(url, headers=headers, params=p)
            if resp.status_code >= 400:
                raise HTTPException(status_code=502, detail=f"Google Admin SDK error (HTTP {resp.status_code})")
            payload = resp.json()
            items.extend(payload.get(key) or [])
            nxt = payload.get("nextPageToken")
            if not nxt:
                break
            p["pageToken"] = nxt
        return items

    def test_connection(self) -> dict[str, Any]:
        try:
            _require_fields(self.cfg, [("domain", "Workspace Domain")])
            with _client(self.verify_tls) as client:
                resp = client.get(f"{self._base_url()}/users", headers=self._headers(), params={"domain": self.cfg["domain"], "maxResults": 1})
                if resp.status_code >= 400:
                    return {"success": False, "message": f"Google Admin SDK returned HTTP {resp.status_code}"}
                return {"success": True, "message": f"Connected to Google Admin SDK ({self.cfg['domain']})"}
        except HTTPException as exc:
            return {"success": False, "message": str(exc.detail)}
        except httpx.RequestError as exc:
            return {"success": False, "message": f"Google Admin SDK unreachable: {exc}"}

    def fetch_directory(self, since_cursor: str | None = None) -> dict[str, Any]:
        _require_fields(self.cfg, [("domain", "Workspace Domain")])
        with _client(self.verify_tls) as client:
            base = self._base_url()
            headers = self._headers()
            domain = self.cfg["domain"]
            raw_users = self._paged(client, f"{base}/users", "users", headers, {"domain": domain, "maxResults": 500})
            raw_groups = self._paged(client, f"{base}/groups", "groups", headers, {"domain": domain, "maxResults": 200})
            users_by_id: dict[str, dict] = {}
            users_by_email: dict[str, dict] = {}
            for u in raw_users:
                uid = str(u.get("id") or "")
                email = str(u.get("primaryEmail") or "").lower()
                if not uid:
                    continue
                name_obj = u.get("name") or {}
                norm = {
                    "id": uid,
                    "username": email or uid,
                    "email": email,
                    "name": name_obj.get("fullName") or email or uid,
                    "enabled": not bool(u.get("suspended", False)),
                }
                users_by_id[uid] = norm
                if email:
                    users_by_email[email] = norm
            groups: list[dict] = []
            memberships: dict[str, list[dict]] = {}
            for g in raw_groups:
                gid = str(g.get("id") or "")
                if not gid:
                    continue
                groups.append({"id": gid, "name": g.get("name") or g.get("email") or gid, "description": g.get("description") or "Synced from Google Workspace"})
                raw_members = self._paged(client, f"{base}/groups/{gid}/members", "members", headers, {"maxResults": 200})
                memberships[gid] = [
                    users_by_id.get(str(m.get("id"))) or users_by_email.get(str(m.get("email") or "").lower())
                    for m in raw_members
                    if users_by_id.get(str(m.get("id"))) or users_by_email.get(str(m.get("email") or "").lower())
                ]
            return {"groups": groups, "memberships": memberships, "users": list(users_by_id.values()), "cursor": None}


class JumpCloudConnector(_BaseConnector):
    source_key = "jumpcloud"

    def _base_url(self) -> str:
        return _safe_url(str(self.cfg.get("directoryApiUrl") or "https://console.jumpcloud.com"), "JumpCloud")

    def _headers(self) -> dict[str, str]:
        if not self.api_token:
            raise HTTPException(status_code=422, detail="JumpCloud API Key (API Token) is required")
        headers = {"x-api-key": self.api_token, "Accept": "application/json"}
        if self.cfg.get("orgId"):
            headers["x-org-id"] = str(self.cfg["orgId"]).strip()
        return headers

    def test_connection(self) -> dict[str, Any]:
        try:
            with _client(self.verify_tls) as client:
                resp = client.get(f"{self._base_url()}/api/systemusers?limit=1", headers=self._headers())
                if resp.status_code >= 400:
                    return {"success": False, "message": f"JumpCloud API returned HTTP {resp.status_code}"}
                return {"success": True, "message": "Connected to JumpCloud Directory API"}
        except HTTPException as exc:
            return {"success": False, "message": str(exc.detail)}
        except httpx.RequestError as exc:
            return {"success": False, "message": f"JumpCloud unreachable: {exc}"}

    def fetch_directory(self, since_cursor: str | None = None) -> dict[str, Any]:
        with _client(self.verify_tls) as client:
            base = self._base_url()
            headers = self._headers()
            users_resp = client.get(f"{base}/api/systemusers?limit=100", headers=headers)
            if users_resp.status_code >= 400:
                raise HTTPException(status_code=502, detail=f"JumpCloud users API error (HTTP {users_resp.status_code})")
            raw_users = (users_resp.json() or {}).get("results") or []
            users_by_id: dict[str, dict] = {}
            for u in raw_users:
                uid = str(u.get("id") or u.get("_id") or "")
                if not uid:
                    continue
                email = u.get("email") or ""
                users_by_id[uid] = {
                    "id": uid,
                    "username": u.get("username") or email or uid,
                    "email": email,
                    "name": u.get("displayname") or f"{u.get('firstname', '')} {u.get('lastname', '')}".strip() or email or uid,
                    "enabled": not bool(u.get("suspended", False)),
                }
            groups_resp = client.get(f"{base}/api/v2/usergroups?limit=100", headers=headers)
            if groups_resp.status_code >= 400:
                raise HTTPException(status_code=502, detail=f"JumpCloud groups API error (HTTP {groups_resp.status_code})")
            raw_groups = groups_resp.json() or []
            groups: list[dict] = []
            memberships: dict[str, list[dict]] = {}
            for g in raw_groups:
                gid = str(g.get("id") or "")
                if not gid:
                    continue
                groups.append({"id": gid, "name": g.get("name") or gid, "description": g.get("description") or "Synced from JumpCloud"})
                m_resp = client.get(f"{base}/api/v2/usergroups/{gid}/members?limit=100", headers=headers)
                if m_resp.status_code < 400:
                    members = m_resp.json() or []
                    memberships[gid] = [
                        users_by_id[str((m.get("to") or {}).get("id"))]
                        for m in members
                        if str((m.get("to") or {}).get("id")) in users_by_id
                    ]
                else:
                    memberships[gid] = []
            return {"groups": groups, "memberships": memberships, "users": list(users_by_id.values()), "cursor": None}


class OneLoginConnector(_BaseConnector):
    source_key = "onelogin"

    def _base_url(self) -> str:
        region = str(self.cfg.get("region") or "us").strip().lower()
        default = f"https://api.{region}.onelogin.com" if region in {"us", "eu"} else "https://api.us.onelogin.com"
        return _safe_url(str(self.cfg.get("directoryApiUrl") or default), "OneLogin")

    def _get_token(self, client: httpx.Client) -> str:
        _require_fields(self.cfg, [("clientId", "Client ID")])
        if not self.client_secret:
            raise HTTPException(status_code=422, detail="OneLogin Client Secret is required")
        resp = client.post(
            f"{self._base_url()}/auth/oauth2/v2/token",
            json={"grant_type": "client_credentials"},
            auth=(self.cfg["clientId"], self.client_secret),
        )
        if resp.status_code >= 400:
            raise HTTPException(status_code=401, detail=f"OneLogin token failed (HTTP {resp.status_code})")
        token = resp.json().get("access_token")
        if not token:
            raise HTTPException(status_code=401, detail="OneLogin token response missing access_token")
        return token

    def test_connection(self) -> dict[str, Any]:
        try:
            with _client(self.verify_tls) as client:
                token = self._get_token(client)
                resp = client.get(f"{self._base_url()}/api/2/users?limit=1", headers={"Authorization": f"bearer {token}"})
                if resp.status_code >= 400:
                    return {"success": False, "message": f"OneLogin API returned HTTP {resp.status_code}"}
                return {"success": True, "message": "Connected to OneLogin Directory API"}
        except HTTPException as exc:
            return {"success": False, "message": str(exc.detail)}
        except httpx.RequestError as exc:
            return {"success": False, "message": f"OneLogin unreachable: {exc}"}

    def fetch_directory(self, since_cursor: str | None = None) -> dict[str, Any]:
        with _client(self.verify_tls) as client:
            base = self._base_url()
            token = self._get_token(client)
            headers = {"Authorization": f"bearer {token}"}
            users_resp = client.get(f"{base}/api/2/users?limit=100", headers=headers)
            if users_resp.status_code >= 400:
                raise HTTPException(status_code=502, detail=f"OneLogin users API error (HTTP {users_resp.status_code})")
            users_by_id: dict[str, dict] = {}
            for u in users_resp.json() or []:
                uid = str(u.get("id") or "")
                if not uid:
                    continue
                email = u.get("email") or ""
                users_by_id[uid] = {
                    "id": uid,
                    "username": u.get("username") or email or uid,
                    "email": email,
                    "name": f"{u.get('firstname', '')} {u.get('lastname', '')}".strip() or email or uid,
                    "enabled": u.get("status") in {1, 4, 5, None},
                }
            roles_resp = client.get(f"{base}/api/2/roles?limit=100", headers=headers)
            raw_roles = roles_resp.json() if roles_resp.status_code < 400 else []
            groups: list[dict] = []
            memberships: dict[str, list[dict]] = {}
            for g in raw_roles or []:
                gid = str(g.get("id") or "")
                if not gid:
                    continue
                groups.append({"id": gid, "name": g.get("name") or gid, "description": "Synced from OneLogin role"})
                m_resp = client.get(f"{base}/api/2/roles/{gid}/users?limit=100", headers=headers)
                memberships[gid] = [users_by_id[str(m.get("id"))] for m in (m_resp.json() or []) if str(m.get("id")) in users_by_id] if m_resp.status_code < 400 else []
            return {"groups": groups, "memberships": memberships, "users": list(users_by_id.values()), "cursor": None}


class PingIdentityConnector(_BaseConnector):
    source_key = "ping_identity"

    def _region(self) -> str:
        return str(self.cfg.get("region") or "com").strip().lower()

    def _api_base(self) -> str:
        region = self._region()
        return _safe_url(str(self.cfg.get("directoryApiUrl") or f"https://api.pingone.{region}/v1"), "PingOne API")

    def _auth_base(self) -> str:
        region = self._region()
        return _safe_url(str(self.cfg.get("authorityUrl") or f"https://auth.pingone.{region}"), "PingOne Auth")

    def _get_token(self, client: httpx.Client) -> str:
        _require_fields(self.cfg, [("environmentId", "Environment ID"), ("clientId", "Client ID")])
        if not self.client_secret:
            raise HTTPException(status_code=422, detail="Ping Identity Client Secret is required")
        env_id = str(self.cfg["environmentId"]).strip()
        resp = client.post(
            f"{self._auth_base()}/{env_id}/as/token",
            data={"grant_type": "client_credentials"},
            auth=(self.cfg["clientId"], self.client_secret),
        )
        if resp.status_code >= 400:
            raise HTTPException(status_code=401, detail=f"PingOne token failed (HTTP {resp.status_code})")
        token = resp.json().get("access_token")
        if not token:
            raise HTTPException(status_code=401, detail="PingOne token response missing access_token")
        return token

    def test_connection(self) -> dict[str, Any]:
        try:
            with _client(self.verify_tls) as client:
                token = self._get_token(client)
                env_id = str(self.cfg["environmentId"]).strip()
                resp = client.get(f"{self._api_base()}/environments/{env_id}/users?limit=1", headers={"Authorization": f"Bearer {token}"})
                if resp.status_code >= 400:
                    return {"success": False, "message": f"PingOne API returned HTTP {resp.status_code}"}
                return {"success": True, "message": "Connected to PingOne Directory API"}
        except HTTPException as exc:
            return {"success": False, "message": str(exc.detail)}
        except httpx.RequestError as exc:
            return {"success": False, "message": f"PingOne unreachable: {exc}"}

    def fetch_directory(self, since_cursor: str | None = None) -> dict[str, Any]:
        with _client(self.verify_tls) as client:
            token = self._get_token(client)
            env_id = str(self.cfg["environmentId"]).strip()
            headers = {"Authorization": f"Bearer {token}"}
            base = f"{self._api_base()}/environments/{env_id}"
            u_resp = client.get(f"{base}/users?limit=200&expand=memberOfGroups", headers=headers)
            if u_resp.status_code >= 400:
                raise HTTPException(status_code=502, detail=f"PingOne users API error (HTTP {u_resp.status_code})")
            raw_users = ((u_resp.json() or {}).get("_embedded") or {}).get("users") or []
            g_resp = client.get(f"{base}/groups?limit=200", headers=headers)
            raw_groups = ((g_resp.json() or {}).get("_embedded") or {}).get("groups") or [] if g_resp.status_code < 400 else []
            groups = [{"id": str(g["id"]), "name": g.get("name") or g["id"], "description": g.get("description") or "Synced from Ping Identity"} for g in raw_groups if g.get("id")]
            memberships: dict[str, list[dict]] = {g["id"]: [] for g in groups}
            users_by_id: dict[str, dict] = {}
            for u in raw_users:
                uid = str(u.get("id") or "")
                if not uid:
                    continue
                email = u.get("email") or u.get("username") or ""
                name_obj = u.get("name") or {}
                norm = {
                    "id": uid,
                    "username": u.get("username") or email or uid,
                    "email": email,
                    "name": name_obj.get("formatted") or f"{name_obj.get('given', '')} {name_obj.get('family', '')}".strip() or email or uid,
                    "enabled": bool(u.get("enabled", True)),
                }
                users_by_id[uid] = norm
                for mg in ((u.get("_embedded") or {}).get("memberOfGroups") or []):
                    gid = str(mg.get("id") or "")
                    if gid in memberships:
                        memberships[gid].append(norm)
            return {"groups": groups, "memberships": memberships, "users": list(users_by_id.values()), "cursor": None}


class GenericDirectoryAPIConnector(_BaseConnector):
    """Directory API sync for Generic OIDC / Generic SAML providers with configurable attribute mapping."""

    def __init__(self, source_key: str, config: dict | None = None, client_secret: str | None = None, api_token: str | None = None):
        super().__init__(config, client_secret, api_token)
        self.source_key = source_key

    def _headers(self) -> dict[str, str]:
        headers = {"Accept": "application/json"}
        if self.api_token:
            headers["Authorization"] = f"Bearer {self.api_token}"
        return headers

    def test_connection(self) -> dict[str, Any]:
        users_url = str(self.cfg.get("directoryUsersUrl") or "").strip()
        if not users_url:
            return {"success": False, "message": "Configure a Directory Users API URL to test direct sync (claims mapping works on login)."}
        try:
            url = _safe_url(users_url, "Directory Users")
            with _client(self.verify_tls) as client:
                resp = client.get(url, headers=self._headers())
                if resp.status_code >= 400:
                    return {"success": False, "message": f"Directory API returned HTTP {resp.status_code}"}
                return {"success": True, "message": f"Connected to {self.source_key.upper()} directory API"}
        except HTTPException as exc:
            return {"success": False, "message": str(exc.detail)}
        except httpx.RequestError as exc:
            return {"success": False, "message": f"Directory API unreachable: {exc}"}

    def fetch_directory(self, since_cursor: str | None = None) -> dict[str, Any]:
        users_url = _safe_url(str(self.cfg.get("directoryUsersUrl") or ""), "Directory Users")
        groups_url_raw = str(self.cfg.get("directoryGroupsUrl") or "").strip()
        id_key = str(self.cfg.get("userIdClaim") or self.cfg.get("userIdAttr") or "id")
        email_key = str(self.cfg.get("emailClaim") or self.cfg.get("emailAttr") or "email")
        name_key = str(self.cfg.get("nameClaim") or self.cfg.get("nameAttr") or "name")
        groups_key = str(self.cfg.get("groupsClaim") or self.cfg.get("groupsAttr") or "groups")
        with _client(self.verify_tls) as client:
            resp = client.get(users_url, headers=self._headers())
            if resp.status_code >= 400:
                raise HTTPException(status_code=502, detail=f"Directory users API error (HTTP {resp.status_code})")
            payload = resp.json()
            raw_users = payload if isinstance(payload, list) else (payload.get("items") or payload.get("users") or payload.get("Resources") or payload.get("value") or [])
            users_by_id: dict[str, dict] = {}
            group_map: dict[str, dict] = {}
            memberships: dict[str, list[dict]] = {}
            for u in raw_users:
                uid = str(u.get(id_key) or u.get("sub") or u.get("id") or u.get(email_key) or "")
                if not uid:
                    continue
                email = str(u.get(email_key) or "")
                norm = {"id": uid, "username": email or uid, "email": email, "name": str(u.get(name_key) or email or uid), "enabled": bool(u.get("active", u.get("enabled", True)))}
                users_by_id[uid] = norm
                u_groups = u.get(groups_key) or []
                if isinstance(u_groups, str):
                    u_groups = [g.strip() for g in u_groups.split(",") if g.strip()]
                for gname in u_groups:
                    gid = str(gname.get("id") or gname.get("value") or gname.get("name")) if isinstance(gname, dict) else str(gname)
                    label = str(gname.get("displayName") or gname.get("name") or gid) if isinstance(gname, dict) else str(gname)
                    group_map.setdefault(gid, {"id": gid, "name": label, "description": f"Synced from {self.source_key.upper()}"})
                    memberships.setdefault(gid, []).append(norm)
            if groups_url_raw:
                g_resp = client.get(_safe_url(groups_url_raw, "Directory Groups"), headers=self._headers())
                if g_resp.status_code < 400:
                    gp = g_resp.json()
                    raw_groups = gp if isinstance(gp, list) else (gp.get("items") or gp.get("groups") or gp.get("Resources") or gp.get("value") or [])
                    for g in raw_groups:
                        gid = str(g.get("id") or g.get("name") or "")
                        if gid:
                            group_map.setdefault(gid, {"id": gid, "name": str(g.get("displayName") or g.get("name") or gid), "description": str(g.get("description") or f"Synced from {self.source_key.upper()}")})
                            memberships.setdefault(gid, [])
            return {"groups": list(group_map.values()), "memberships": memberships, "users": list(users_by_id.values()), "cursor": None}


def validate_kerberos_config(cfg: dict) -> dict[str, Any]:
    realm = str(cfg.get("kerberosRealm") or "").strip()
    kdc = str(cfg.get("kdcHost") or "").strip()
    spn = str(cfg.get("servicePrincipal") or "").strip()
    if not realm or not kdc:
        return {"success": False, "message": "Kerberos Realm and KDC Host are required. Directory sync requires linking an AD/LDAP provider."}
    if not spn:
        return {"success": False, "message": "Service Principal Name (SPN, e.g. HTTP/app.company.local@REALM) is required for SPNEGO."}
    return {"success": True, "message": f"Kerberos/SPNEGO config validated for realm {realm} (KDC: {kdc}). Note: run Directory Sync via your linked AD/LDAP provider."}


def build_directory_connector(provider_type: str, config: dict | None = None, client_secret: str | None = None, api_token: str | None = None) -> _BaseConnector | None:
    pt = str(provider_type or "").strip().lower()
    if "entra" in pt or pt == "entra_id":
        return EntraIDConnector(config, client_secret, api_token)
    if "okta" in pt:
        return OktaConnector(config, client_secret, api_token)
    if "google" in pt:
        return GoogleWorkspaceConnector(config, client_secret, api_token)
    if "jumpcloud" in pt:
        return JumpCloudConnector(config, client_secret, api_token)
    if "onelogin" in pt:
        return OneLoginConnector(config, client_secret, api_token)
    if "ping" in pt:
        return PingIdentityConnector(config, client_secret, api_token)
    if "saml" in pt:
        return GenericDirectoryAPIConnector("saml", config, client_secret, api_token)
    if "oidc" in pt:
        return GenericDirectoryAPIConnector("oidc", config, client_secret, api_token)
    return None
