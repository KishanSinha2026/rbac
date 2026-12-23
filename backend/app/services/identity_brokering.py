import ipaddress
import re
from urllib.parse import urlparse
import httpx
from fastapi import HTTPException
from app.core.config import get_settings
from app.services.keycloak import KeycloakAdminClient


OIDC_TYPES = {"Keycloak", "Microsoft Entra ID", "Okta", "Google", "Other OIDC"}


def _https_url(value: str) -> str:
    parsed = urlparse(value)
    if parsed.scheme != "https" or not parsed.hostname or parsed.username or parsed.password or parsed.fragment:
        raise HTTPException(status_code=422, detail="OIDC discovery and endpoints must use HTTPS URLs")
    if parsed.hostname in {"localhost", "host.docker.internal"} or parsed.hostname.endswith((".local", ".internal")):
        raise HTTPException(status_code=422, detail="Private OIDC endpoints are not allowed")
    try:
        address = ipaddress.ip_address(parsed.hostname)
    except ValueError:
        return value
    if not address.is_global:
        raise HTTPException(status_code=422, detail="Private OIDC endpoints are not allowed")
    return value


def _issuer_url(raw: str, provider_type: str) -> str:
    issuer = _https_url(raw.strip().rstrip("/"))
    if issuer.endswith("/.well-known/openid-configuration"):
        issuer = issuer.removesuffix("/.well-known/openid-configuration")
    parsed = urlparse(issuer)
    if provider_type == "Microsoft Entra ID" and parsed.hostname == "login.microsoftonline.com" and not parsed.path.endswith("/v2.0"):
        issuer += "/v2.0"
    if provider_type == "Microsoft Entra ID":
        issuer = issuer.lower()
    if urlparse(issuer).query:
        raise HTTPException(status_code=422, detail="OIDC issuer URL must not include a query string")
    return issuer


def _discovery(issuer: str) -> dict:
    try:
        response = httpx.get(f"{issuer}/.well-known/openid-configuration", timeout=8, follow_redirects=False)
    except httpx.HTTPError as exc:
        raise HTTPException(status_code=422, detail="OIDC discovery is unreachable from the API server") from exc
    if response.status_code != 200 or len(response.content) > 1_000_000:
        raise HTTPException(status_code=422, detail="OIDC discovery did not return a valid document")
    try:
        metadata = response.json()
    except ValueError as exc:
        raise HTTPException(status_code=422, detail="OIDC discovery response is not JSON") from exc
    if metadata.get("issuer", "").rstrip("/") != issuer:
        raise HTTPException(status_code=422, detail="OIDC issuer does not match the discovery document")
    for key in ("authorization_endpoint", "token_endpoint", "jwks_uri"):
        if not metadata.get(key):
            raise HTTPException(status_code=422, detail=f"OIDC discovery is missing {key}")
        _https_url(metadata[key])
    if metadata.get("userinfo_endpoint"):
        _https_url(metadata["userinfo_endpoint"])
    return metadata


class IdentityBroker:
    def __init__(self, admin: KeycloakAdminClient | None = None):
        self.admin = admin or KeycloakAdminClient()
        self.settings = get_settings()

    def prepare(self, alias: str, name: str, provider_type: str, config: dict, secret: str, status: str) -> tuple[dict, str, str]:
        if provider_type not in OIDC_TYPES or config.get("protocol", "OIDC") != "OIDC":
            raise HTTPException(status_code=422, detail="This connection form supports OIDC providers only")
        if not re.fullmatch(r"[a-z0-9][a-z0-9-]{0,119}", alias):
            raise HTTPException(status_code=422, detail="Invalid identity provider alias")
        if not config.get("url") or not config.get("clientId") or not secret:
            raise HTTPException(status_code=422, detail="Issuer URL, client ID, and client secret are required")
        issuer = _issuer_url(str(config["url"]), provider_type)
        metadata = _discovery(issuer)
        broker_config = {
            "issuer": issuer,
            "authorizationUrl": metadata["authorization_endpoint"],
            "tokenUrl": metadata["token_endpoint"],
            "jwksUrl": metadata["jwks_uri"],
            "userInfoUrl": metadata.get("userinfo_endpoint", ""),
            "clientId": str(config["clientId"]),
            "clientSecret": secret,
            "defaultScope": "openid profile email",
            "validateSignature": "true",
            "useJwksUrl": "true",
            "syncMode": "IMPORT",
        }
        representation = {"alias": alias, "displayName": name, "providerId": "oidc", "enabled": status == "Active", "trustEmail": False, "storeToken": False, "config": broker_config}
        callback = f"{self.settings.issuer}/broker/{alias}/endpoint"
        return representation, issuer, callback

    def _request(self, method: str, path: str, payload: dict | None = None, allow_missing: bool = False) -> dict | list | None:
        url = f"{self.settings.keycloak_url.rstrip('/')}/admin/realms/{self.settings.keycloak_realm}/identity-provider/instances{path}"
        token = self.admin._token()
        try:
            response = httpx.request(method, url, headers={"Authorization": f"Bearer {token}"}, json=payload, timeout=10, follow_redirects=False)
        except httpx.HTTPError as exc:
            raise HTTPException(status_code=503, detail="Keycloak identity broker is unavailable") from exc
        if response.status_code == 404 and allow_missing:
            return None
        if response.status_code == 403:
            needed = "view-identity-providers" if method == "GET" else "manage-identity-providers"
            raise HTTPException(status_code=403, detail=f"Grant nexyom-access-admin the Keycloak {needed} role in this realm")
        if response.status_code == 401:
            raise HTTPException(status_code=503, detail="Keycloak rejected the identity-broker service token")
        if response.status_code == 409:
            raise HTTPException(status_code=409, detail="Identity provider alias already exists in Keycloak")
        if response.status_code < 200 or response.status_code >= 300:
            raise HTTPException(status_code=502, detail=f"Keycloak identity provider operation failed ({response.status_code})")
        return response.json() if response.content else None

    def list_existing(self) -> list[dict]:
        result = self._request("GET", "")
        if not isinstance(result, list):
            raise HTTPException(status_code=502, detail="Keycloak returned an invalid provider list")
        return [{"alias": item.get("alias", ""), "name": item.get("displayName") or item.get("alias", ""), "type": item.get("providerId", ""), "enabled": bool(item.get("enabled", False))} for item in result if item.get("alias")]

    def create(self, representation: dict) -> None:
        self._request("POST", "", representation)

    def update(self, alias: str, representation: dict) -> None:
        existing = self._request("GET", f"/{alias}")
        if not existing:
            raise HTTPException(status_code=404, detail="Identity provider is missing from Keycloak")
        existing.update({key: representation[key] for key in ("displayName", "enabled", "trustEmail", "storeToken")})
        existing["config"] = {**existing.get("config", {}), **representation["config"]}
        self._request("PUT", f"/{alias}", existing)

    def delete(self, alias: str) -> None:
        self._request("DELETE", f"/{alias}", allow_missing=True)
