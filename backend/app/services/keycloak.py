import httpx
from fastapi import HTTPException
from app.core.config import get_settings


class KeycloakAdminClient:
    """Keycloak Admin REST API client with full pagination, authorization discovery, and realm policy management."""

    def __init__(self, url: str | None = None, realm: str | None = None, client_id: str | None = None, client_secret: str | None = None):
        self.settings = get_settings()
        self.base_url = (url or self.settings.keycloak_url).rstrip("/")
        self.realm = realm or self.settings.keycloak_realm
        self.client_id = client_id or self.settings.keycloak_admin_client_id
        self.client_secret = client_secret if client_secret is not None else self.settings.keycloak_admin_client_secret

    def _token(self) -> str:
        if not self.client_secret:
            raise HTTPException(status_code=503, detail="Keycloak admin client is not configured")
        url = f"{self.base_url}/realms/{self.realm}/protocol/openid-connect/token"
        try:
            response = httpx.post(
                url,
                data={
                    "grant_type": "client_credentials",
                    "client_id": self.client_id,
                    "client_secret": self.client_secret,
                },
                timeout=8,
            )
            response.raise_for_status()
            return response.json()["access_token"]
        except (httpx.HTTPError, KeyError) as exc:
            raise HTTPException(status_code=503, detail="Keycloak admin API unavailable") from exc

    def _admin_get(self, path: str, params: dict | None = None, token: str | None = None):
        tok = token or self._token()
        url = f"{self.base_url}/admin/realms/{self.realm}{path}"
        try:
            response = httpx.get(url, headers={"Authorization": f"Bearer {tok}"}, params=params, timeout=10)
            if response.status_code == 404:
                return None
            if response.status_code == 403:
                raise HTTPException(status_code=403, detail=f"Keycloak admin client lacks permission for {path}")
            response.raise_for_status()
            return response.json() if response.content else None
        except HTTPException:
            raise
        except httpx.HTTPError as exc:
            raise HTTPException(status_code=503, detail=f"Keycloak Admin API unavailable ({path})") from exc

    def _admin_put(self, path: str, payload: dict, token: str | None = None):
        tok = token or self._token()
        url = f"{self.base_url}/admin/realms/{self.realm}{path}"
        try:
            response = httpx.put(url, headers={"Authorization": f"Bearer {tok}"}, json=payload, timeout=10)
            if response.status_code == 403:
                raise HTTPException(status_code=403, detail=f"Keycloak admin client lacks write permission for {path}")
            response.raise_for_status()
            return response.json() if response.content else {"ok": True}
        except HTTPException:
            raise
        except httpx.HTTPError as exc:
            raise HTTPException(status_code=503, detail=f"Keycloak Admin API update failed ({path})") from exc

    def _paginated_get(self, path: str, page_size: int = 100, max_items: int = 10000, params: dict | None = None) -> list[dict]:
        token = self._token()
        items: list[dict] = []
        offset = 0
        try:
            with httpx.Client(timeout=10, headers={"Authorization": f"Bearer {token}"}) as client:
                url = f"{self.base_url}/admin/realms/{self.realm}{path}"
                while offset < max_items:
                    query = {**(params or {}), "first": offset, "max": min(page_size, max_items - offset)}
                    response = client.get(url, params=query)
                    if response.status_code == 403:
                        raise HTTPException(status_code=403, detail=f"Keycloak admin client lacks permission for {path}")
                    if response.status_code == 404:
                        return []
                    response.raise_for_status()
                    page = response.json()
                    if not isinstance(page, list) or not page:
                        break
                    items.extend(page)
                    if len(page) < query["max"]:
                        break
                    offset += len(page)
        except HTTPException:
            raise
        except httpx.HTTPError as exc:
            raise HTTPException(status_code=503, detail=f"Keycloak directory unavailable ({path})") from exc
        return items

    def test_connection(self) -> dict:
        try:
            token = self._token()
            realm_info = self._admin_get("", token=token)
            if isinstance(realm_info, dict):
                return {"success": True, "message": f"Connected to Keycloak realm '{realm_info.get('realm', self.realm)}'", "realm": realm_info.get("realm", self.realm)}
            return {"success": True, "message": "Keycloak token acquired successfully", "realm": self.realm}
        except HTTPException as exc:
            return {"success": False, "message": str(exc.detail), "realm": self.realm}

    def list_items(self, kind: str, limit: int = 5000) -> list[dict]:
        if kind not in {"users", "groups"}:
            raise ValueError("Unsupported Keycloak resource")
        return self._paginated_get(f"/{kind}", page_size=100, max_items=limit)

    def group_members(self, group_id: str, limit: int = 5000) -> list[dict]:
        return self._paginated_get(f"/groups/{group_id}/members", page_size=100, max_items=limit)

    def list_realm_roles(self) -> list[dict]:
        result = self._admin_get("/roles")
        return result if isinstance(result, list) else []

    def list_clients(self) -> list[dict]:
        result = self._admin_get("/clients")
        return result if isinstance(result, list) else []

    def list_client_roles(self, client_uuid: str) -> list[dict]:
        result = self._admin_get(f"/clients/{client_uuid}/roles")
        return result if isinstance(result, list) else []

    def get_client_authz_snapshot(self, client_uuid: str) -> dict:
        """Fetch Keycloak Authorization Services resources, scopes, permissions, and policies for a client."""
        token = self._token()
        base = f"/clients/{client_uuid}/authz/resource-server"
        resources = self._admin_get(f"{base}/resource", params={"max": 500}, token=token) or []
        scopes = self._admin_get(f"{base}/scope", params={"max": 500}, token=token) or []
        permissions = self._admin_get(f"{base}/permission", params={"max": 500}, token=token) or []
        policies = self._admin_get(f"{base}/policy", params={"max": 500}, token=token) or []
        return {
            "resources": resources if isinstance(resources, list) else [],
            "scopes": scopes if isinstance(scopes, list) else [],
            "permissions": permissions if isinstance(permissions, list) else [],
            "policies": policies if isinstance(policies, list) else [],
        }

    def get_realm_security_policies(self) -> dict:
        realm_info = self._admin_get("")
        if not isinstance(realm_info, dict):
            return {}
        return {
            "accessTokenLifespan": int(realm_info.get("accessTokenLifespan", 300)),
            "ssoSessionIdleTimeout": int(realm_info.get("ssoSessionIdleTimeout", 1800)),
            "ssoSessionMaxLifespan": int(realm_info.get("ssoSessionMaxLifespan", 36000)),
            "refreshTokenMaxReuse": int(realm_info.get("refreshTokenMaxReuse", 0)),
            "revokeRefreshToken": bool(realm_info.get("revokeRefreshToken", False)),
            "otpPolicyType": realm_info.get("otpPolicyType") or "totp",
            "registrationAllowed": bool(realm_info.get("registrationAllowed", False)),
            "verifyEmail": bool(realm_info.get("verifyEmail", False)),
            "rememberMe": bool(realm_info.get("rememberMe", False)),
        }

    def update_realm_security_policies(self, policy: dict) -> dict:
        current = self._admin_get("")
        if not isinstance(current, dict):
            raise HTTPException(status_code=503, detail="Unable to read Keycloak realm configuration")
        allowed_keys = {
            "accessTokenLifespan",
            "ssoSessionIdleTimeout",
            "ssoSessionMaxLifespan",
            "refreshTokenMaxReuse",
            "revokeRefreshToken",
            "verifyEmail",
            "rememberMe",
        }
        updated = {**current, **{k: v for k, v in policy.items() if k in allowed_keys}}
        self._admin_put("", updated)

        # Sync MFA / WebAuthn / Passwordless required actions when specified.
        mfa_required = bool(policy.get("mfaRequired", False))
        mfa_methods = [str(m).lower() for m in (policy.get("mfaMethods") or [])]
        if "mfaRequired" in policy or "mfaMethods" in policy:
            actions = self._admin_get("/authentication/required-actions") or []
            alias_map = {
                "CONFIGURE_TOTP": mfa_required and ("totp" in mfa_methods or not mfa_methods),
                "webauthn-register": mfa_required and ("webauthn" in mfa_methods),
                "webauthn-register-passwordless": mfa_required and ("passwordless" in mfa_methods or "passkey" in mfa_methods),
            }
            if isinstance(actions, list):
                for item in actions:
                    alias = item.get("alias")
                    if alias in alias_map:
                        should_enable = alias_map[alias]
                        item["enabled"] = bool(item.get("enabled") or should_enable)
                        item["defaultAction"] = bool(should_enable)
                        self._admin_put(f"/authentication/required-actions/{alias}", item)
        return self.get_realm_security_policies()

    def logout_user_sessions(self, user_id: str) -> dict:
        """Terminate all active Keycloak sessions for the given user ID."""
        if not user_id:
            return {"revoked": False, "message": "Missing user ID"}
        token = self._token()
        url = f"{self.base_url}/admin/realms/{self.realm}/users/{user_id}/logout"
        try:
            response = httpx.post(url, headers={"Authorization": f"Bearer {token}"}, timeout=8)
            if response.status_code == 404:
                return {"revoked": False, "message": "User not found in Keycloak"}
            if response.status_code in {200, 204}:
                return {"revoked": True, "message": "Upstream Keycloak sessions terminated"}
            return {"revoked": False, "message": f"Keycloak logout returned HTTP {response.status_code}"}
        except httpx.HTTPError:
            return {"revoked": False, "message": "Keycloak unavailable for session logout"}
