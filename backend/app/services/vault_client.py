"""HashiCorp Vault KV v2 client and application connection auth header builder.

All secrets are decrypted only in-memory for outbound authentication and are NEVER logged or serialized.
"""
import base64
import hashlib
import json
import secrets
from urllib.parse import urlsplit
import httpx
from fastapi import HTTPException
from app.core.security import decrypt, encrypt


def generate_access_key() -> tuple[str, str, str]:
    """Generate a high-entropy application access key, returning (plaintext_once, prefix, sha256_hex)."""
    raw = f"nx_app_{secrets.token_urlsafe(32)}"
    prefix = raw[:14]
    digest = hashlib.sha256(raw.encode("utf-8")).hexdigest()
    return raw, prefix, digest


def verify_access_key(candidate: str, stored_hash: str | None) -> bool:
    if not candidate or not stored_hash:
        return False
    digest = hashlib.sha256(candidate.encode("utf-8")).hexdigest()
    return secrets.compare_digest(digest, stored_hash)


def encrypt_dict(data: dict) -> str:
    return encrypt(json.dumps(data))


def decrypt_dict(ciphertext: str | None) -> dict:
    if not ciphertext:
        return {}
    try:
        parsed = json.loads(decrypt(ciphertext))
        return parsed if isinstance(parsed, dict) else {}
    except Exception:
        return {}


class VaultClient:
    """Minimal HashiCorp Vault KV v2 client supporting Token and AppRole authentication."""

    def __init__(self, vault_config: dict, vault_secrets: dict):
        self.url = str(vault_config.get("url") or "").strip().rstrip("/")
        self.mount = str(vault_config.get("mount") or "secret").strip().strip("/")
        self.secret_path = str(vault_config.get("secretPath") or "").strip().strip("/")
        self.namespace = str(vault_config.get("namespace") or "").strip()
        self.auth_method = str(vault_config.get("authMethod") or "Token")
        from app.core.config import get_settings
        is_prod = str(get_settings().environment).strip().lower() == "production"
        self.verify_tls = True if is_prod else bool(vault_config.get("verifyTls", True))
        self.role_id = str(vault_config.get("roleId") or vault_secrets.get("roleId") or "").strip()
        self.token = str(vault_secrets.get("token") or "").strip()
        self.secret_id = str(vault_secrets.get("secretId") or "").strip()

    def _validate_url(self) -> None:
        if not self.url:
            raise HTTPException(status_code=422, detail="Vault URL is required")
        parsed = urlsplit(self.url)
        if parsed.scheme not in {"http", "https"} or not parsed.hostname:
            raise HTTPException(status_code=422, detail="Vault URL must be a valid HTTP(S) URL")

    def _base_headers(self, token: str | None = None) -> dict[str, str]:
        headers = {"Accept": "application/json"}
        if self.namespace:
            headers["X-Vault-Namespace"] = self.namespace
        if token:
            headers["X-Vault-Token"] = token
        return headers

    def _resolve_token(self, client: httpx.Client) -> str:
        if self.auth_method == "AppRole":
            if not self.role_id or not self.secret_id:
                raise HTTPException(status_code=422, detail="Vault AppRole requires both Role ID and Secret ID")
            resp = client.post(
                f"{self.url}/v1/auth/approle/login",
                headers=self._base_headers(),
                json={"role_id": self.role_id, "secret_id": self.secret_id},
            )
            if resp.status_code != 200:
                raise HTTPException(status_code=502, detail=f"Vault AppRole login failed (HTTP {resp.status_code})")
            token = ((resp.json() or {}).get("auth") or {}).get("client_token")
            if not token:
                raise HTTPException(status_code=502, detail="Vault AppRole response missing client token")
            return str(token)
        if not self.token:
            raise HTTPException(status_code=422, detail="Vault token is required")
        return self.token

    def read_secret_data(self) -> dict:
        self._validate_url()
        if not self.secret_path:
            raise HTTPException(status_code=422, detail="Vault secret path is required")
        try:
            with httpx.Client(timeout=6.0, verify=self.verify_tls, follow_redirects=False, trust_env=False) as client:
                token = self._resolve_token(client)
                url = f"{self.url}/v1/{self.mount}/data/{self.secret_path}"
                resp = client.get(url, headers=self._base_headers(token))
        except httpx.RequestError as exc:
            raise HTTPException(status_code=503, detail="Cannot reach HashiCorp Vault from the RBAC server") from exc
        if resp.status_code == 403:
            raise HTTPException(status_code=403, detail="Vault denied access to the configured secret path")
        if resp.status_code == 404:
            raise HTTPException(status_code=404, detail="Vault secret path was not found")
        if resp.status_code < 200 or resp.status_code >= 300:
            raise HTTPException(status_code=502, detail=f"Vault read failed (HTTP {resp.status_code})")
        body = resp.json() or {}
        # KV v2 nests secrets under data.data; KV v1 uses data.
        outer = body.get("data") or {}
        inner = outer.get("data") if isinstance(outer.get("data"), dict) else outer
        return inner if isinstance(inner, dict) else {}

    def test_connection(self) -> dict:
        try:
            data = self.read_secret_data()
            keys = sorted(str(k) for k in data.keys())
            return {
                "success": True,
                "message": f"Connected to Vault and verified secret path ({len(keys)} key(s) available)",
                "availableKeys": keys,
            }
        except HTTPException as exc:
            return {"success": False, "message": str(exc.detail), "availableKeys": []}
        except Exception:
            return {"success": False, "message": "Unexpected error connecting to Vault", "availableKeys": []}


def build_outbound_auth_headers(app_record) -> tuple[dict[str, str], str | None]:
    """Build outbound HTTP authentication headers for validating/calling the protected application.
    Returns (headers, error_message_if_any)."""
    method = str(getattr(app_record, "auth_method", "None") or "None")
    if method == "None":
        return {}, None

    creds = decrypt_dict(getattr(app_record, "encrypted_credentials", None))

    if method == "API Key":
        header_name = str(creds.get("headerName") or "X-API-Key").strip()
        secret_key = str(creds.get("secretKey") or "")
        if not secret_key:
            return {}, "API Key / Secret Key is not configured"
        return {header_name: secret_key}, None

    if method == "Bearer Token":
        token = str(creds.get("bearerToken") or "")
        if not token:
            return {}, "Bearer Token is not configured"
        return {"Authorization": f"Bearer {token}"}, None

    if method == "Basic Auth":
        username = str(creds.get("username") or "")
        password = str(creds.get("password") or "")
        if not username or not password:
            return {}, "Basic Auth username and password are required"
        encoded = base64.b64encode(f"{username}:{password}".encode("utf-8")).decode("ascii")
        return {"Authorization": f"Basic {encoded}"}, None

    if method == "Client Credentials":
        token_url = str(creds.get("tokenUrl") or "").strip()
        client_id = str(creds.get("clientId") or "").strip()
        client_secret = str(creds.get("clientSecret") or "")
        scope = str(creds.get("scopes") or "").strip()
        if not token_url or not client_id or not client_secret:
            return {}, "OAuth2 Token URL, Client ID, and Client Secret are required"
        try:
            from app.services.scope_resolution import _validate_and_pin_resolver_url
            pinned_url, host_header = _validate_and_pin_resolver_url(token_url, allow_private=True)
            req_headers = {"Host": host_header} if host_header else {}
            extensions = {"sni_hostname": host_header.split(":", 1)[0]} if (pinned_url.startswith("https://") and host_header) else {}
            payload = {"grant_type": "client_credentials", "client_id": client_id, "client_secret": client_secret}
            if scope:
                payload["scope"] = scope
            with httpx.Client(timeout=5.0, verify=True, follow_redirects=False, trust_env=False) as client:
                resp = client.post(pinned_url, data=payload, headers=req_headers, extensions=extensions)
            resp.raise_for_status()
            access_token = (resp.json() or {}).get("access_token")
            if not access_token:
                return {}, "OAuth2 token endpoint did not return access_token"
            return {"Authorization": f"Bearer {access_token}"}, None
        except ValueError as exc:
            return {}, f"Invalid OAuth2 token URL: {exc}"
        except Exception:
            return {}, "Unable to obtain OAuth2 client credentials token"

    if method == "Vault":
        vault_cfg = getattr(app_record, "vault_config", None) or {}
        vault_secrets = decrypt_dict(getattr(app_record, "encrypted_vault_secret", None))
        try:
            data = VaultClient(vault_cfg, vault_secrets).read_secret_data()
        except HTTPException as exc:
            return {}, str(exc.detail)
        key_field = str(vault_cfg.get("secretKeyField") or "api_key").strip()
        header_name = str(vault_cfg.get("headerName") or "X-API-Key").strip()
        value = data.get(key_field)
        if not value:
            return {}, f"Vault secret is missing field '{key_field}'"
        if header_name.lower() == "authorization" and not str(value).lower().startswith("bearer "):
            return {"Authorization": f"Bearer {value}"}, None
        return {header_name: str(value)}, None

    return {}, f"Unsupported credential method: {method}"
