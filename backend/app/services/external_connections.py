"""External integration connection clients for GitHub, Jira, Confluence, and AWS.

All credentials are decrypted strictly in-memory for outbound verification requests
and are NEVER logged, echoed, or included in serialized responses or error messages.
"""
from __future__ import annotations

import base64
from datetime import datetime, timezone
import hashlib
import hmac
import re
from urllib.parse import quote, urlencode, urlsplit
import xml.etree.ElementTree as ET

import httpx


SUPPORTED_PROVIDERS = ("github", "jira", "confluence", "aws")
DEFAULT_BASE_URLS = {
    "github": "https://api.github.com",
    "jira": "",
    "confluence": "",
    "aws": "",
}
_AWS_REGION_RE = re.compile(r"^[a-z]{2}(?:-[a-z0-9]+)+-\d+$|^[a-z0-9-]+$")
_REPO_SEGMENT_RE = re.compile(r"^[A-Za-z0-9._-]+$")
_AWS_ARN_RE = re.compile(r"^arn:aws[a-z-]*:iam::\d{12}:role/.+$")


def validate_http_url(url: str, label: str, *, allow_empty: bool = False) -> str:
    cleaned = str(url or "").strip().rstrip("/")
    if not cleaned:
        if allow_empty:
            return ""
        raise ValueError(f"{label} URL is required")
    parsed = urlsplit(cleaned)
    if parsed.scheme not in {"http", "https"} or not parsed.hostname:
        raise ValueError(f"{label} URL must be a valid http:// or https:// URL")
    if parsed.username or parsed.password:
        raise ValueError(f"{label} URL must not include embedded credentials")
    if parsed.query or parsed.fragment:
        raise ValueError(f"{label} URL must not include query parameters or fragments")
    return cleaned


def _http_client(verify_tls: bool) -> httpx.Client:
    return httpx.Client(
        timeout=8.0,
        verify=verify_tls,
        follow_redirects=False,
        trust_env=False,
    )


def _basic_auth_header(username: str, secret: str) -> str:
    encoded = base64.b64encode(f"{username}:{secret}".encode("utf-8")).decode("ascii")
    return f"Basic {encoded}"


def _mask_hint(value: str) -> str:
    cleaned = str(value or "").strip()
    if not cleaned:
        return ""
    if len(cleaned) <= 4:
        return "****"
    return f"****{cleaned[-4:]}"


def serialize_connection(provider: str, record=None, secrets: dict | None = None) -> dict:
    secrets = secrets or {}
    config = dict(getattr(record, "config_json", None) or {}) if record else {}
    base_url = (getattr(record, "base_url", None) or DEFAULT_BASE_URLS.get(provider, "")) if record else DEFAULT_BASE_URLS.get(provider, "")
    enabled = bool(getattr(record, "enabled", False)) if record else False
    verify_tls = bool(getattr(record, "verify_tls", True)) if record else True
    configured = bool(record and (record.encrypted_secrets or record.base_url or record.config_json))

    if provider == "github":
        secret_summary = {
            "hasAccessToken": bool(secrets.get("accessToken")),
            "hasWebhookSecret": bool(secrets.get("webhookSecret")),
        }
        normalized_config = {
            "organization": str(config.get("organization") or ""),
            "repository": str(config.get("repository") or ""),
        }
    elif provider == "jira":
        secret_summary = {
            "hasApiToken": bool(secrets.get("apiToken")),
        }
        normalized_config = {
            "deploymentType": str(config.get("deploymentType") or "cloud"),
            "email": str(config.get("email") or ""),
            "projectKey": str(config.get("projectKey") or ""),
        }
    elif provider == "confluence":
        secret_summary = {
            "hasApiToken": bool(secrets.get("apiToken")),
        }
        normalized_config = {
            "deploymentType": str(config.get("deploymentType") or "cloud"),
            "email": str(config.get("email") or ""),
            "spaceKey": str(config.get("spaceKey") or ""),
        }
    elif provider == "aws":
        access_key_id = str(secrets.get("accessKeyId") or "")
        secret_summary = {
            "hasAccessKeyId": bool(access_key_id),
            "accessKeyIdHint": _mask_hint(access_key_id),
            "hasSecretAccessKey": bool(secrets.get("secretAccessKey")),
            "hasSessionToken": bool(secrets.get("sessionToken")),
            "hasExternalId": bool(secrets.get("externalId")),
        }
        normalized_config = {
            "authMethod": str(config.get("authMethod") or "access_key"),
            "region": str(config.get("region") or "us-east-1"),
            "roleArn": str(config.get("roleArn") or ""),
            "accountId": str(config.get("accountId") or ""),
        }
    else:
        raise ValueError(f"Unsupported provider: {provider}")

    return {
        "provider": provider,
        "configured": configured,
        "enabled": enabled,
        "baseUrl": base_url,
        "verifyTls": verify_tls,
        "config": normalized_config,
        "secrets": secret_summary,
        "lastTestedAt": getattr(record, "last_tested_at", None) if record else None,
        "lastTestStatus": getattr(record, "last_test_status", None) if record else None,
        "lastTestMessage": getattr(record, "last_test_message", None) if record else None,
        "lastTestDetails": dict(getattr(record, "last_test_details", None) or {}) if record else {},
        "updatedAt": getattr(record, "updated_at", None) if record else None,
    }


def _extract_json_message(resp: httpx.Response) -> str:
    try:
        data = resp.json()
        if isinstance(data, dict):
            for key in ("message", "error", "errorMessage"):
                val = data.get(key)
                if isinstance(val, str) and val.strip():
                    return val.strip()[:240]
            errs = data.get("errorMessages")
            if isinstance(errs, list) and errs and isinstance(errs[0], str):
                return errs[0].strip()[:240]
    except Exception:
        pass
    return f"HTTP {resp.status_code}"


def test_github_connection(base_url: str, config: dict, secrets: dict, verify_tls: bool = True) -> dict:
    try:
        api_url = validate_http_url(base_url or DEFAULT_BASE_URLS["github"], "GitHub API")
    except ValueError as exc:
        return {"success": False, "message": str(exc), "details": {}}

    token = str(secrets.get("accessToken") or "").strip()
    if not token:
        return {"success": False, "message": "GitHub personal access token is required before testing", "details": {}}

    org = str(config.get("organization") or "").strip()
    repo = str(config.get("repository") or "").strip()
    headers = {
        "Authorization": f"Bearer {token}",
        "Accept": "application/vnd.github+json",
        "X-GitHub-Api-Version": "2022-11-28",
        "User-Agent": "Nexyom-Access-RBAC",
    }

    try:
        with _http_client(verify_tls) as client:
            user_resp = client.get(f"{api_url}/user", headers=headers)
            if user_resp.status_code == 401:
                return {"success": False, "message": "GitHub rejected the access token (HTTP 401 Unauthorized)", "details": {}}
            if user_resp.status_code == 403:
                return {"success": False, "message": f"GitHub denied access ({_extract_json_message(user_resp)})", "details": {}}
            if user_resp.status_code != 200:
                return {"success": False, "message": f"GitHub API error: {_extract_json_message(user_resp)}", "details": {}}
            user_data = user_resp.json() or {}
            login = str(user_data.get("login") or "")
            scopes_header = str(user_resp.headers.get("x-oauth-scopes") or "").strip()
            details: dict = {
                "login": login,
                "name": str(user_data.get("name") or ""),
                "scopes": [s.strip() for s in scopes_header.split(",") if s.strip()] if scopes_header else [],
            }
            notes = [f"Authenticated as @{login or 'unknown'}"]

            if org:
                org_resp = client.get(f"{api_url}/orgs/{quote(org, safe='')}", headers=headers)
                if org_resp.status_code != 200:
                    return {
                        "success": False,
                        "message": f"Authenticated as @{login}, but organization '{org}' could not be verified ({_extract_json_message(org_resp)})",
                        "details": details,
                    }
                org_data = org_resp.json() or {}
                details["organization"] = str(org_data.get("login") or org)
                notes.append(f"org '{details['organization']}' verified")

            if repo:
                parts = [p.strip() for p in repo.split("/")]
                if len(parts) != 2 or not all(_REPO_SEGMENT_RE.match(p) for p in parts):
                    return {
                        "success": False,
                        "message": "Default repository must be in 'owner/repo' format",
                        "details": details,
                    }
                repo_resp = client.get(f"{api_url}/repos/{quote(parts[0], safe='')}/{quote(parts[1], safe='')}", headers=headers)
                if repo_resp.status_code != 200:
                    return {
                        "success": False,
                        "message": f"Authenticated as @{login}, but repository '{repo}' could not be verified ({_extract_json_message(repo_resp)})",
                        "details": details,
                    }
                repo_data = repo_resp.json() or {}
                details["repository"] = str(repo_data.get("full_name") or repo)
                details["defaultBranch"] = str(repo_data.get("default_branch") or "")
                details["private"] = bool(repo_data.get("private", False))
                notes.append(f"repo '{details['repository']}' verified")

            return {"success": True, "message": " · ".join(notes), "details": details}
    except httpx.RequestError:
        return {"success": False, "message": "Cannot reach the GitHub API endpoint from the RBAC server", "details": {}}
    except Exception:
        return {"success": False, "message": "Unexpected error while verifying GitHub connection", "details": {}}


def _atlassian_headers(deployment_type: str, email: str, token: str) -> tuple[dict[str, str] | None, str | None]:
    headers = {"Accept": "application/json", "User-Agent": "Nexyom-Access-RBAC"}
    if deployment_type == "cloud":
        if not email:
            return None, "Account email is required for Atlassian Cloud API token authentication"
        headers["Authorization"] = _basic_auth_header(email, token)
    else:
        headers["Authorization"] = _basic_auth_header(email, token) if email else f"Bearer {token}"
    return headers, None


def test_jira_connection(base_url: str, config: dict, secrets: dict, verify_tls: bool = True) -> dict:
    try:
        jira_url = validate_http_url(base_url, "Jira")
    except ValueError as exc:
        return {"success": False, "message": str(exc), "details": {}}

    deployment_type = "server" if str(config.get("deploymentType") or "cloud").lower() == "server" else "cloud"
    email = str(config.get("email") or "").strip()
    project_key = str(config.get("projectKey") or "").strip()
    token = str(secrets.get("apiToken") or "").strip()
    if not token:
        return {"success": False, "message": "Jira API token or personal access token is required before testing", "details": {}}

    headers, err = _atlassian_headers(deployment_type, email, token)
    if err or not headers:
        return {"success": False, "message": err or "Invalid Jira authentication configuration", "details": {}}

    api_ver = "3" if deployment_type == "cloud" else "2"
    try:
        with _http_client(verify_tls) as client:
            me_resp = client.get(f"{jira_url}/rest/api/{api_ver}/myself", headers=headers)
            if me_resp.status_code == 401:
                return {"success": False, "message": "Jira rejected the credentials (HTTP 401 Unauthorized)", "details": {}}
            if me_resp.status_code == 403:
                return {"success": False, "message": "Jira denied access (HTTP 403 Forbidden)", "details": {}}
            if me_resp.status_code != 200:
                return {"success": False, "message": f"Jira API error: {_extract_json_message(me_resp)}", "details": {}}
            me_data = me_resp.json() or {}
            display_name = str(me_data.get("displayName") or me_data.get("name") or "")
            details: dict = {
                "displayName": display_name,
                "emailAddress": str(me_data.get("emailAddress") or email),
                "deploymentType": deployment_type,
                "apiVersion": f"v{api_ver}",
            }
            notes = [f"Connected to Jira as {display_name or 'authenticated user'}"]

            if project_key:
                proj_resp = client.get(f"{jira_url}/rest/api/{api_ver}/project/{quote(project_key, safe='')}", headers=headers)
                if proj_resp.status_code != 200:
                    return {
                        "success": False,
                        "message": f"Authenticated to Jira, but project '{project_key}' could not be verified ({_extract_json_message(proj_resp)})",
                        "details": details,
                    }
                proj_data = proj_resp.json() or {}
                details["projectKey"] = str(proj_data.get("key") or project_key)
                details["projectName"] = str(proj_data.get("name") or "")
                notes.append(f"project '{details['projectKey']}' verified")

            return {"success": True, "message": " · ".join(notes), "details": details}
    except httpx.RequestError:
        return {"success": False, "message": "Cannot reach the Jira server from the RBAC server", "details": {}}
    except Exception:
        return {"success": False, "message": "Unexpected error while verifying Jira connection", "details": {}}


def test_confluence_connection(base_url: str, config: dict, secrets: dict, verify_tls: bool = True) -> dict:
    try:
        conf_url = validate_http_url(base_url, "Confluence")
    except ValueError as exc:
        return {"success": False, "message": str(exc), "details": {}}

    deployment_type = "server" if str(config.get("deploymentType") or "cloud").lower() == "server" else "cloud"
    email = str(config.get("email") or "").strip()
    space_key = str(config.get("spaceKey") or "").strip()
    token = str(secrets.get("apiToken") or "").strip()
    if not token:
        return {"success": False, "message": "Confluence API token or personal access token is required before testing", "details": {}}

    headers, err = _atlassian_headers(deployment_type, email, token)
    if err or not headers:
        return {"success": False, "message": err or "Invalid Confluence authentication configuration", "details": {}}

    try:
        with _http_client(verify_tls) as client:
            me_resp = client.get(f"{conf_url}/rest/api/user/current", headers=headers)
            if me_resp.status_code == 401:
                return {"success": False, "message": "Confluence rejected the credentials (HTTP 401 Unauthorized)", "details": {}}
            if me_resp.status_code == 403:
                return {"success": False, "message": "Confluence denied access (HTTP 403 Forbidden)", "details": {}}
            if me_resp.status_code != 200:
                return {"success": False, "message": f"Confluence API error: {_extract_json_message(me_resp)}", "details": {}}
            me_data = me_resp.json() or {}
            display_name = str(me_data.get("displayName") or me_data.get("username") or me_data.get("publicName") or "")
            details: dict = {
                "displayName": display_name,
                "username": str(me_data.get("username") or me_data.get("email") or email),
                "deploymentType": deployment_type,
            }
            notes = [f"Connected to Confluence as {display_name or 'authenticated user'}"]

            if space_key:
                space_resp = client.get(f"{conf_url}/rest/api/space/{quote(space_key, safe='')}", headers=headers)
                if space_resp.status_code != 200:
                    return {
                        "success": False,
                        "message": f"Authenticated to Confluence, but space '{space_key}' could not be verified ({_extract_json_message(space_resp)})",
                        "details": details,
                    }
                space_data = space_resp.json() or {}
                details["spaceKey"] = str(space_data.get("key") or space_key)
                details["spaceName"] = str(space_data.get("name") or "")
                notes.append(f"space '{details['spaceKey']}' verified")

            return {"success": True, "message": " · ".join(notes), "details": details}
    except httpx.RequestError:
        return {"success": False, "message": "Cannot reach the Confluence server from the RBAC server", "details": {}}
    except Exception:
        return {"success": False, "message": "Unexpected error while verifying Confluence connection", "details": {}}


def _hmac_sha256(key: bytes, message: str) -> bytes:
    return hmac.new(key, message.encode("utf-8"), hashlib.sha256).digest()


def _sign_aws_sts_request(
    endpoint_url: str,
    region: str,
    body: str,
    access_key_id: str,
    secret_access_key: str,
    session_token: str = "",
    now: datetime | None = None,
) -> tuple[str, dict[str, str]]:
    parsed = urlsplit(endpoint_url)
    host = parsed.netloc
    canonical_uri = parsed.path or "/"
    if not canonical_uri.startswith("/"):
        canonical_uri = f"/{canonical_uri}"

    timestamp = now or datetime.now(timezone.utc)
    amz_date = timestamp.strftime("%Y%m%dT%H%M%SZ")
    date_stamp = timestamp.strftime("%Y%m%d")
    service = "sts"
    content_type = "application/x-www-form-urlencoded; charset=utf-8"

    canonical_headers_map = {
        "content-type": content_type,
        "host": host,
        "x-amz-date": amz_date,
    }
    if session_token:
        canonical_headers_map["x-amz-security-token"] = session_token

    sorted_keys = sorted(canonical_headers_map.keys())
    canonical_headers = "".join(f"{k}:{canonical_headers_map[k]}\n" for k in sorted_keys)
    signed_headers = ";".join(sorted_keys)
    payload_hash = hashlib.sha256(body.encode("utf-8")).hexdigest()

    canonical_request = "\n".join([
        "POST",
        canonical_uri,
        "",
        canonical_headers,
        signed_headers,
        payload_hash,
    ])
    credential_scope = f"{date_stamp}/{region}/{service}/aws4_request"
    string_to_sign = "\n".join([
        "AWS4-HMAC-SHA256",
        amz_date,
        credential_scope,
        hashlib.sha256(canonical_request.encode("utf-8")).hexdigest(),
    ])

    k_date = _hmac_sha256(f"AWS4{secret_access_key}".encode("utf-8"), date_stamp)
    k_region = _hmac_sha256(k_date, region)
    k_service = _hmac_sha256(k_region, service)
    k_signing = _hmac_sha256(k_service, "aws4_request")
    signature = hmac.new(k_signing, string_to_sign.encode("utf-8"), hashlib.sha256).hexdigest()

    headers = {
        "Content-Type": content_type,
        "Host": host,
        "X-Amz-Date": amz_date,
        "Authorization": (
            f"AWS4-HMAC-SHA256 Credential={access_key_id}/{credential_scope}, "
            f"SignedHeaders={signed_headers}, Signature={signature}"
        ),
    }
    if session_token:
        headers["X-Amz-Security-Token"] = session_token
    return f"{endpoint_url}{'' if parsed.path else '/'}", headers


def _parse_aws_xml(xml_text: str) -> ET.Element:
    upper = xml_text.upper()
    if "<!DOCTYPE" in upper or "<!ENTITY" in upper:
        raise ValueError("Unsafe XML response received from AWS STS")
    return ET.fromstring(xml_text)


def _xml_text(root: ET.Element, tag_suffix: str) -> str:
    for elem in root.iter():
        local_name = elem.tag.rsplit("}", 1)[-1]
        if local_name == tag_suffix and elem.text:
            return elem.text.strip()
    return ""


def _parse_aws_error(xml_text: str, status_code: int) -> str:
    try:
        root = _parse_aws_xml(xml_text)
        code = _xml_text(root, "Code")
        msg = _xml_text(root, "Message")
        if code and msg:
            return f"{code}: {msg[:200]}"
        if code:
            return code
    except Exception:
        pass
    return f"HTTP {status_code}"


def test_aws_connection(base_url: str, config: dict, secrets: dict, verify_tls: bool = True) -> dict:
    region = str(config.get("region") or "us-east-1").strip().lower()
    if not _AWS_REGION_RE.match(region):
        return {"success": False, "message": "Invalid AWS region format", "details": {}}

    try:
        custom_endpoint = validate_http_url(base_url, "AWS STS endpoint", allow_empty=True)
    except ValueError as exc:
        return {"success": False, "message": str(exc), "details": {}}

    sts_domain = "amazonaws.com.cn" if region.startswith("cn-") else "amazonaws.com"
    endpoint_url = custom_endpoint or f"https://sts.{region}.{sts_domain}"
    auth_method = "assume_role" if str(config.get("authMethod") or "access_key") == "assume_role" else "access_key"
    role_arn = str(config.get("roleArn") or "").strip()

    access_key_id = str(secrets.get("accessKeyId") or "").strip()
    secret_access_key = str(secrets.get("secretAccessKey") or "").strip()
    session_token = str(secrets.get("sessionToken") or "").strip()
    external_id = str(secrets.get("externalId") or "").strip()

    if not access_key_id or not secret_access_key:
        return {
            "success": False,
            "message": "AWS Access Key ID and Secret Access Key are required before testing",
            "details": {},
        }
    if auth_method == "assume_role" and not _AWS_ARN_RE.match(role_arn):
        return {
            "success": False,
            "message": "A valid IAM Role ARN (arn:aws:iam::<account-id>:role/<name>) is required for Assume Role",
            "details": {},
        }

    assumed = False
    try:
        with _http_client(verify_tls) as client:
            if auth_method == "assume_role":
                params = {
                    "Action": "AssumeRole",
                    "Version": "2011-06-15",
                    "RoleArn": role_arn,
                    "RoleSessionName": "nexyom-rbac-check",
                }
                if external_id:
                    params["ExternalId"] = external_id
                assume_body = urlencode(params)
                req_url, req_headers = _sign_aws_sts_request(
                    endpoint_url, region, assume_body, access_key_id, secret_access_key, session_token
                )
                assume_resp = client.post(req_url, content=assume_body, headers=req_headers)
                if assume_resp.status_code != 200:
                    return {
                        "success": False,
                        "message": f"AWS AssumeRole failed ({_parse_aws_error(assume_resp.text, assume_resp.status_code)})",
                        "details": {"region": region},
                    }
                assume_root = _parse_aws_xml(assume_resp.text)
                temp_key = _xml_text(assume_root, "AccessKeyId")
                temp_secret = _xml_text(assume_root, "SecretAccessKey")
                temp_token = _xml_text(assume_root, "SessionToken")
                if not temp_key or not temp_secret or not temp_token:
                    return {
                        "success": False,
                        "message": "AWS AssumeRole response did not contain temporary credentials",
                        "details": {"region": region},
                    }
                access_key_id, secret_access_key, session_token = temp_key, temp_secret, temp_token
                assumed = True

            id_body = urlencode({"Action": "GetCallerIdentity", "Version": "2011-06-15"})
            req_url, req_headers = _sign_aws_sts_request(
                endpoint_url, region, id_body, access_key_id, secret_access_key, session_token
            )
            id_resp = client.post(req_url, content=id_body, headers=req_headers)
            if id_resp.status_code != 200:
                return {
                    "success": False,
                    "message": f"AWS STS verification failed ({_parse_aws_error(id_resp.text, id_resp.status_code)})",
                    "details": {"region": region},
                }
            id_root = _parse_aws_xml(id_resp.text)
            account_id = _xml_text(id_root, "Account")
            arn = _xml_text(id_root, "Arn")
            user_id = _xml_text(id_root, "UserId")
            details = {
                "accountId": account_id,
                "arn": arn,
                "userId": user_id,
                "region": region,
                "assumedRole": assumed,
            }
            mode_note = " (via AssumeRole)" if assumed else ""
            return {
                "success": True,
                "message": f"Verified AWS account {account_id or 'unknown'} in {region}{mode_note}",
                "details": details,
            }
    except httpx.RequestError:
        return {"success": False, "message": "Cannot reach the AWS STS endpoint from the RBAC server", "details": {"region": region}}
    except ValueError as exc:
        return {"success": False, "message": str(exc), "details": {"region": region}}
    except Exception:
        return {"success": False, "message": "Unexpected error while verifying AWS access", "details": {"region": region}}


def test_provider_connection(provider: str, base_url: str, config: dict, secrets: dict, verify_tls: bool = True) -> dict:
    if provider == "github":
        return test_github_connection(base_url, config, secrets, verify_tls)
    if provider == "jira":
        return test_jira_connection(base_url, config, secrets, verify_tls)
    if provider == "confluence":
        return test_confluence_connection(base_url, config, secrets, verify_tls)
    if provider == "aws":
        return test_aws_connection(base_url, config, secrets, verify_tls)
    return {"success": False, "message": f"Unsupported provider: {provider}", "details": {}}
