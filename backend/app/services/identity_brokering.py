import ipaddress
import re
from urllib.parse import urlparse
import xml.etree.ElementTree as ET
import httpx
from fastapi import HTTPException
from app.core.config import get_settings
from app.services.keycloak import KeycloakAdminClient


OIDC_TYPES = {"Keycloak", "Microsoft Entra ID", "Okta", "Google", "Google Workspace", "Other OIDC"}
SAML_TYPES = {"Other SAML", "SAML 2.0", "SAML"}
LDAP_TYPES = {"LDAP", "LDAP / LDAPS", "Active Directory", "AD / LDAP / LDAPS"}
ALL_PROVIDER_TYPES = OIDC_TYPES | SAML_TYPES | LDAP_TYPES


def _https_url(value: str, allow_local: bool = False) -> str:
    parsed = urlparse(value)
    allowed_schemes = {"https", "http"} if allow_local else {"https"}
    if parsed.scheme not in allowed_schemes or not parsed.hostname or parsed.username or parsed.password or parsed.fragment:
        raise HTTPException(status_code=422, detail="OIDC discovery and endpoints must use HTTPS URLs")
    if not allow_local:
        if parsed.hostname in {"localhost", "host.docker.internal"} or parsed.hostname.endswith((".local", ".internal")):
            raise HTTPException(status_code=422, detail="Private OIDC endpoints are not allowed")
        try:
            address = ipaddress.ip_address(parsed.hostname)
            if not address.is_global:
                raise HTTPException(status_code=422, detail="Private OIDC endpoints are not allowed")
        except ValueError:
            pass
    return value


def _issuer_url(raw: str, provider_type: str, allow_local: bool = False) -> str:
    issuer = _https_url(raw.strip().rstrip("/"), allow_local=allow_local)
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


def _discovery(issuer: str, allow_local: bool = False) -> dict:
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
        _https_url(metadata[key], allow_local=allow_local)
    if metadata.get("userinfo_endpoint"):
        _https_url(metadata["userinfo_endpoint"], allow_local=allow_local)
    return metadata


def test_oidc_provider(provider_type: str, config: dict) -> dict:
    allow_local = provider_type == "Keycloak" and get_settings().environment != "production"
    raw_url = str(config.get("issuerUrl") or config.get("url") or "").strip()
    if not raw_url:
        return {"success": False, "message": "Issuer URL is required"}
    try:
        issuer = _issuer_url(raw_url, provider_type, allow_local=allow_local)
        metadata = _discovery(issuer, allow_local=allow_local)
        jwks_uri = metadata.get("jwks_uri", "")
        jwks_resp = httpx.get(jwks_uri, timeout=6, follow_redirects=False)
        if jwks_resp.status_code != 200 or not isinstance(jwks_resp.json().get("keys"), list):
            return {"success": False, "message": "JWKS endpoint did not return signing keys"}
        return {
            "success": True,
            "message": f"OIDC discovery & JWKS validated ({len(jwks_resp.json()['keys'])} keys found)",
            "issuer": issuer,
            "authorizationEndpoint": metadata.get("authorization_endpoint"),
            "tokenEndpoint": metadata.get("token_endpoint"),
            "jwksUri": jwks_uri,
        }
    except HTTPException as exc:
        return {"success": False, "message": str(exc.detail)}
    except Exception:
        return {"success": False, "message": "Unable to validate OIDC discovery endpoint"}


def test_saml_provider(config: dict) -> dict:
    metadata_url = str(config.get("metadataUrl") or config.get("url") or "").strip()
    entity_id = str(config.get("entityId") or "").strip()
    sso_url = str(config.get("ssoUrl") or "").strip()
    idp_cert = str(config.get("idpCert") or "").strip()

    if metadata_url:
        try:
            _https_url(metadata_url, allow_local=get_settings().environment != "production")
            resp = httpx.get(metadata_url, timeout=8, follow_redirects=False)
            if resp.status_code != 200:
                return {"success": False, "message": f"SAML metadata URL returned HTTP {resp.status_code}"}
            root = ET.fromstring(resp.text)
            found_entity = root.attrib.get("entityID") or entity_id
            if not found_entity:
                return {"success": False, "message": "SAML metadata XML is missing entityID"}
            return {"success": True, "message": f"SAML 2.0 metadata validated (entityID: {found_entity})", "entityId": found_entity}
        except ET.ParseError:
            return {"success": False, "message": "SAML metadata response is not valid XML"}
        except HTTPException as exc:
            return {"success": False, "message": str(exc.detail)}
        except httpx.HTTPError:
            return {"success": False, "message": "Unable to reach SAML metadata URL"}

    if not entity_id or not sso_url:
        return {"success": False, "message": "Provide either a SAML Metadata URL or both Entity ID and SSO URL"}
    if not sso_url.startswith("https://"):
        return {"success": False, "message": "SAML SSO URL must use HTTPS"}
    if not idp_cert:
        return {"success": False, "message": "IdP X.509 signing certificate is required when not using Metadata URL"}
    return {"success": True, "message": "SAML 2.0 manual configuration validated", "entityId": entity_id}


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
            "defaultScope": str(config.get("scopes") or "openid profile email"),
            "validateSignature": "true",
            "useJwksUrl": "true",
            "syncMode": "IMPORT",
        }
        representation = {
            "alias": alias,
            "displayName": name,
            "providerId": "oidc",
            "enabled": status == "Active",
            "trustEmail": False,
            "storeToken": False,
            "config": broker_config,
        }
        callback = f"{self.settings.issuer}/broker/{alias}/endpoint"
        return representation, issuer, callback

    def prepare_saml(self, alias: str, name: str, config: dict, status: str) -> tuple[dict, str, str]:
        """Build a Keycloak SAML 2.0 identity provider broker representation (SAML-to-OIDC brokering)."""
        if not re.fullmatch(r"[a-z0-9][a-z0-9-]{0,119}", alias):
            raise HTTPException(status_code=422, detail="Invalid identity provider alias")
        sso_url = str(config.get("ssoUrl") or "").strip()
        entity_id = str(config.get("entityId") or "").strip()
        metadata_url = str(config.get("metadataUrl") or "").strip()
        if not sso_url and not metadata_url:
            raise HTTPException(status_code=422, detail="SAML broker requires SSO URL or Metadata URL")
        if sso_url:
            _https_url(sso_url, allow_local=self.settings.environment != "production")
        if metadata_url:
            _https_url(metadata_url, allow_local=self.settings.environment != "production")
        broker_config = {
            "entityId": entity_id or f"{self.settings.issuer}/broker/{alias}",
            "singleSignOnServiceUrl": sso_url,
            "singleLogoutServiceUrl": str(config.get("sloUrl") or "").strip(),
            "signingCertificate": str(config.get("idpCert") or "").strip(),
            "metadataDescriptorUrl": metadata_url,
            "nameIDPolicyFormat": str(config.get("nameIdFormat") or "urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress"),
            "wantAssertionsSigned": "true" if config.get("wantAssertionsSigned", True) else "false",
            "wantAuthnRequestsSigned": "true" if config.get("signRequests", True) else "false",
            "validateSignature": "true" if config.get("idpCert") else "false",
            "syncMode": "IMPORT",
        }
        representation = {
            "alias": alias,
            "displayName": name,
            "providerId": "saml",
            "enabled": status == "Active",
            "trustEmail": False,
            "storeToken": False,
            "config": broker_config,
        }
        callback = f"{self.settings.issuer}/broker/{alias}/endpoint"
        return representation, entity_id or metadata_url, callback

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
        return [
            {
                "alias": item.get("alias", ""),
                "name": item.get("displayName") or item.get("alias", ""),
                "type": item.get("providerId", ""),
                "enabled": bool(item.get("enabled", False)),
            }
            for item in result
            if item.get("alias")
        ]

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
