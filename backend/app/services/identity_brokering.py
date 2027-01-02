from datetime import datetime, timezone
import ipaddress
import re
from urllib.parse import urlparse
import xml.etree.ElementTree as ET
from cryptography import x509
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


def _pinned_stream_get(url: str, *, allow_local: bool, timeout: float = 8.0, max_bytes: int = 1_000_000) -> tuple[int, bytes]:
    """Perform a DNS-pinned, non-redirecting, proxy-free GET with a strict streaming byte cap."""
    from app.services.scope_resolution import _validate_and_pin_resolver_url
    try:
        pinned_url, host_header = _validate_and_pin_resolver_url(url, allow_private=allow_local)
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=f"Blocked external endpoint: {exc}") from exc
    headers = {"Host": host_header} if host_header else {}
    extensions = {"sni_hostname": host_header.split(":", 1)[0]} if (pinned_url.startswith("https://") and host_header) else {}
    chunks: list[bytes] = []
    total = 0
    with httpx.Client(timeout=timeout, verify=True, follow_redirects=False, trust_env=False) as client:
        with client.stream("GET", pinned_url, headers=headers, extensions=extensions) as resp:
            cl = resp.headers.get("content-length")
            if cl and cl.isdigit() and int(cl) > max_bytes:
                raise HTTPException(status_code=422, detail="External document exceeds maximum allowed size")
            for chunk in resp.iter_bytes():
                total += len(chunk)
                if total > max_bytes:
                    raise HTTPException(status_code=422, detail="External document exceeds maximum allowed size")
                chunks.append(chunk)
            return resp.status_code, b"".join(chunks)


def _discovery(issuer: str, allow_local: bool = False) -> dict:
    try:
        status_code, raw_bytes = _pinned_stream_get(
            f"{issuer}/.well-known/openid-configuration",
            allow_local=allow_local,
            timeout=8.0,
            max_bytes=1_000_000,
        )
    except httpx.HTTPError as exc:
        raise HTTPException(status_code=422, detail="OIDC discovery is unreachable from the API server") from exc
    if status_code != 200:
        raise HTTPException(status_code=422, detail="OIDC discovery did not return a valid document")
    try:
        import json as _json
        metadata = _json.loads(raw_bytes.decode("utf-8"))
    except (ValueError, UnicodeDecodeError) as exc:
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


def _as_bool(value: object, default: bool = True) -> bool:
    if value is None or value == "":
        return default
    if isinstance(value, bool):
        return value
    return str(value).strip().lower() in {"true", "1", "yes", "on"}


def _validate_x509_cert(raw_cert: str) -> dict:
    """Validate an IdP X.509 signing certificate (PEM or bare base64) and check expiry."""
    cleaned = raw_cert.strip()
    if not cleaned:
        raise HTTPException(status_code=422, detail="IdP X.509 signing certificate is empty")
    if "BEGIN CERTIFICATE" not in cleaned:
        cleaned = f"-----BEGIN CERTIFICATE-----\n{cleaned}\n-----END CERTIFICATE-----"
    try:
        cert = x509.load_pem_x509_certificate(cleaned.encode("utf-8"))
    except ValueError as exc:
        raise HTTPException(status_code=422, detail="IdP X.509 signing certificate is invalid") from exc
    not_after = getattr(cert, "not_valid_after_utc", None) or cert.not_valid_after.replace(tzinfo=timezone.utc)
    if not_after < datetime.now(timezone.utc):
        raise HTTPException(status_code=422, detail=f"IdP X.509 signing certificate expired on {not_after.date().isoformat()}")
    return {"subject": cert.subject.rfc4514_string(), "expiresAt": not_after.isoformat()}


def _resolve_oidc_endpoints(config: dict, metadata: dict | None, allow_local: bool = False) -> dict:
    """Resolve OIDC endpoints honoring explicit manual overrides and validating every URL."""
    meta = metadata or {}
    auth_ep = str(config.get("authorizationEndpoint") or meta.get("authorization_endpoint") or "").strip()
    token_ep = str(config.get("tokenEndpoint") or meta.get("token_endpoint") or "").strip()
    userinfo_ep = str(config.get("userinfoEndpoint") or meta.get("userinfo_endpoint") or "").strip()
    jwks_uri = str(config.get("jwksUri") or meta.get("jwks_uri") or "").strip()
    if not auth_ep or not token_ep or not jwks_uri:
        raise HTTPException(status_code=422, detail="OIDC requires authorizationEndpoint, tokenEndpoint, and jwksUri (via discovery or manual config)")
    auth_ep = _https_url(auth_ep, allow_local=allow_local)
    token_ep = _https_url(token_ep, allow_local=allow_local)
    jwks_uri = _https_url(jwks_uri, allow_local=allow_local)
    if userinfo_ep:
        userinfo_ep = _https_url(userinfo_ep, allow_local=allow_local)
    return {
        "authorization_endpoint": auth_ep,
        "token_endpoint": token_ep,
        "userinfo_endpoint": userinfo_ep,
        "jwks_uri": jwks_uri,
    }


def test_oidc_provider(provider_type: str, config: dict) -> dict:
    allow_local = provider_type == "Keycloak" and get_settings().environment != "production"
    raw_url = str(config.get("issuerUrl") or config.get("url") or "").strip()
    if provider_type == "Keycloak" and raw_url and "/realms/" not in raw_url:
        from app.services.keycloak_config import resolve_keycloak_config
        realm = str(config.get("realm") or resolve_keycloak_config().realm or "").strip()
        if realm:
            raw_url = f"{raw_url.rstrip('/')}/realms/{realm}"
    has_manual = all(str(config.get(k) or "").strip() for k in ("authorizationEndpoint", "tokenEndpoint", "jwksUri"))
    if not raw_url and not has_manual:
        return {"success": False, "message": "Issuer URL (or manual authorization, token, and JWKS endpoints) is required"}
    try:
        metadata = None
        issuer = ""
        if raw_url:
            issuer = _issuer_url(raw_url, provider_type, allow_local=allow_local)
            try:
                metadata = _discovery(issuer, allow_local=allow_local)
            except HTTPException:
                if not has_manual:
                    raise
        endpoints = _resolve_oidc_endpoints(config, metadata, allow_local=allow_local)
        jwks_uri = endpoints["jwks_uri"]
        import json as _json
        jwks_status, jwks_bytes = _pinned_stream_get(jwks_uri, allow_local=allow_local, timeout=6.0, max_bytes=1_000_000)
        jwks_data = _json.loads(jwks_bytes.decode("utf-8")) if jwks_status == 200 else {}
        if jwks_status != 200 or not isinstance(jwks_data.get("keys"), list):
            return {"success": False, "message": "JWKS endpoint did not return signing keys"}
        return {
            "success": True,
            "message": f"OIDC {'manual endpoints' if (has_manual and not metadata) else 'discovery'} & JWKS validated ({len(jwks_data['keys'])} keys found)",
            "issuer": issuer or raw_url,
            "authorizationEndpoint": endpoints["authorization_endpoint"],
            "tokenEndpoint": endpoints["token_endpoint"],
            "userinfoEndpoint": endpoints["userinfo_endpoint"],
            "jwksUri": jwks_uri,
        }
    except HTTPException as exc:
        return {"success": False, "message": str(exc.detail)}
    except Exception:
        return {"success": False, "message": "Unable to validate OIDC discovery endpoint"}


def test_saml_provider(config: dict) -> dict:
    allow_local = get_settings().environment != "production"
    metadata_url = str(config.get("metadataUrl") or config.get("url") or "").strip()
    entity_id = str(config.get("entityId") or "").strip()
    sso_url = str(config.get("ssoUrl") or "").strip()
    slo_url = str(config.get("sloUrl") or "").strip()
    acs_url = str(config.get("acsUrl") or "").strip()
    idp_cert = str(config.get("idpCert") or "").strip()
    want_signed = _as_bool(config.get("wantAssertionsSigned"), True)
    sign_requests = _as_bool(config.get("signRequests"), True)

    if not allow_local and not want_signed:
        return {"success": False, "message": "wantAssertionsSigned must remain enabled in production"}
    try:
        if acs_url:
            _https_url(acs_url, allow_local=allow_local)
        if slo_url:
            _https_url(slo_url, allow_local=allow_local)
    except HTTPException as exc:
        return {"success": False, "message": str(exc.detail)}

    cert_info = None
    if idp_cert:
        try:
            cert_info = _validate_x509_cert(idp_cert)
        except HTTPException as exc:
            return {"success": False, "message": str(exc.detail)}

    if metadata_url:
        try:
            _https_url(metadata_url, allow_local=allow_local)
            status_code, raw_bytes = _pinned_stream_get(metadata_url, allow_local=allow_local, timeout=8.0, max_bytes=2_000_000)
            if status_code != 200:
                return {"success": False, "message": f"SAML metadata URL returned HTTP {status_code}"}
            raw_xml = raw_bytes.decode("utf-8", errors="replace")
            lower_xml = raw_xml.lower()
            if "<!doctype" in lower_xml or "<!entity" in lower_xml:
                return {"success": False, "message": "SAML metadata XML must not contain DTD or ENTITY declarations"}
            try:
                from defusedxml import ElementTree as SafeET
                root = SafeET.fromstring(raw_xml)
            except ImportError:
                root = ET.fromstring(raw_xml)  # nosec B314 - DTD/ENTITY rejected above
            found_entity = root.attrib.get("entityID") or entity_id
            if not found_entity:
                return {"success": False, "message": "SAML metadata XML is missing entityID"}
            return {
                "success": True,
                "message": f"SAML 2.0 metadata validated (entityID: {found_entity})",
                "entityId": found_entity,
                "acsUrl": acs_url or None,
                "signRequests": sign_requests,
                "wantAssertionsSigned": want_signed,
                "certificate": cert_info,
            }
        except ET.ParseError:
            return {"success": False, "message": "SAML metadata response is not valid XML"}
        except HTTPException as exc:
            return {"success": False, "message": str(exc.detail)}
        except httpx.HTTPError:
            return {"success": False, "message": "Unable to reach SAML metadata URL"}

    if not entity_id or not sso_url:
        return {"success": False, "message": "Provide either a SAML Metadata URL or both Entity ID and SSO URL"}
    try:
        _https_url(sso_url, allow_local=allow_local)
    except HTTPException as exc:
        return {"success": False, "message": str(exc.detail)}
    if not cert_info:
        return {"success": False, "message": "Valid IdP X.509 signing certificate is required when not using Metadata URL"}
    return {
        "success": True,
        "message": f"SAML 2.0 manual config & certificate validated (expires {cert_info['expiresAt'][:10]})",
        "entityId": entity_id,
        "acsUrl": acs_url or None,
        "signRequests": sign_requests,
        "wantAssertionsSigned": want_signed,
        "certificate": cert_info,
    }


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
        has_manual = all(str(config.get(k) or "").strip() for k in ("authorizationEndpoint", "tokenEndpoint", "jwksUri"))
        issuer = _issuer_url(str(config["url"]), provider_type)
        metadata = None
        try:
            metadata = _discovery(issuer)
        except HTTPException:
            if not has_manual:
                raise
        endpoints = _resolve_oidc_endpoints(config, metadata)
        broker_config = {
            "issuer": issuer,
            "authorizationUrl": endpoints["authorization_endpoint"],
            "tokenUrl": endpoints["token_endpoint"],
            "jwksUrl": endpoints["jwks_uri"],
            "userInfoUrl": endpoints["userinfo_endpoint"],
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
        callback = str(config.get("acsUrl") or "").strip() or f"{self.settings.issuer}/broker/{alias}/endpoint"
        if config.get("acsUrl"):
            _https_url(callback, allow_local=self.settings.environment != "production")
        idp_cert = str(config.get("idpCert") or "").strip()
        if idp_cert:
            _validate_x509_cert(idp_cert)
        want_signed = _as_bool(config.get("wantAssertionsSigned"), True)
        sign_requests = _as_bool(config.get("signRequests"), True)
        if self.settings.environment == "production" and not want_signed:
            raise HTTPException(status_code=422, detail="wantAssertionsSigned must remain enabled in production")
        broker_config = {
            "entityId": entity_id or f"{self.settings.issuer}/broker/{alias}",
            "singleSignOnServiceUrl": sso_url,
            "singleLogoutServiceUrl": str(config.get("sloUrl") or "").strip(),
            "signingCertificate": idp_cert,
            "metadataDescriptorUrl": metadata_url,
            "nameIDPolicyFormat": str(config.get("nameIdFormat") or "urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress"),
            "wantAssertionsSigned": "true" if want_signed else "false",
            "wantAuthnRequestsSigned": "true" if sign_requests else "false",
            "validateSignature": "true" if (idp_cert or metadata_url or want_signed) else "false",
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
        return representation, entity_id or metadata_url, callback

    def _request(self, method: str, path: str, payload: dict | None = None, allow_missing: bool = False) -> dict | list | None:
        url = f"{self.admin.base_url}/admin/realms/{self.admin.realm}/identity-provider/instances{path}"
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
