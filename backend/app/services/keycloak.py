import httpx
from fastapi import HTTPException
from app.core.config import get_settings


class KeycloakAdminClient:
    def __init__(self):
        self.settings = get_settings()

    def _token(self) -> str:
        settings = self.settings
        if not settings.keycloak_admin_client_secret:
            raise HTTPException(status_code=503, detail="Keycloak admin client is not configured")
        url = f"{settings.keycloak_url.rstrip('/')}/realms/{settings.keycloak_realm}/protocol/openid-connect/token"
        try:
            response = httpx.post(url, data={"grant_type": "client_credentials", "client_id": settings.keycloak_admin_client_id, "client_secret": settings.keycloak_admin_client_secret}, timeout=5)
            response.raise_for_status()
            return response.json()["access_token"]
        except (httpx.HTTPError, KeyError) as exc:
            raise HTTPException(status_code=503, detail="Keycloak admin API unavailable") from exc

    def list_items(self, kind: str, limit: int = 500) -> list[dict]:
        if kind not in {"users", "groups"}:
            raise ValueError("Unsupported Keycloak resource")
        token = self._token()
        base = f"{self.settings.keycloak_url.rstrip('/')}/admin/realms/{self.settings.keycloak_realm}/{kind}"
        items: list[dict] = []
        try:
            with httpx.Client(timeout=8, headers={"Authorization": f"Bearer {token}"}) as client:
                for offset in range(0, limit, 100):
                    response = client.get(base, params={"first": offset, "max": min(100, limit - offset)})
                    response.raise_for_status()
                    page = response.json()
                    items.extend(page)
                    if len(page) < 100:
                        break
        except httpx.HTTPError as exc:
            raise HTTPException(status_code=503, detail="Keycloak directory unavailable") from exc
        return items

    def group_members(self, group_id: str, limit: int = 500) -> list[dict]:
        token = self._token()
        base = f"{self.settings.keycloak_url.rstrip('/')}/admin/realms/{self.settings.keycloak_realm}/groups/{group_id}/members"
        members: list[dict] = []
        try:
            with httpx.Client(timeout=8, headers={"Authorization": f"Bearer {token}"}) as client:
                for offset in range(0, limit, 100):
                    response = client.get(base, params={"first": offset, "max": min(100, limit - offset)})
                    response.raise_for_status()
                    page = response.json()
                    members.extend(page)
                    if len(page) < 100:
                        break
        except httpx.HTTPError as exc:
            raise HTTPException(status_code=503, detail="Keycloak group membership unavailable") from exc
        return members
