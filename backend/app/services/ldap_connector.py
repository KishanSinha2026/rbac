import ssl
import uuid
from datetime import datetime, timezone
from urllib.parse import urlparse
from fastapi import HTTPException
from app.core.config import get_settings


def _normalize_ldap_guid(raw: object) -> str:
    if isinstance(raw, bytes) and len(raw) == 16:
        return str(uuid.UUID(bytes_le=raw))
    return str(raw or "").strip()


def _parse_ldap_timestamp(raw: str | None) -> str | None:
    if not raw:
        return None
    cleaned = str(raw).strip()
    if len(cleaned) >= 14 and cleaned[:14].isdigit():
        return cleaned[:14] + "Z"
    return cleaned


def _as_bool(value: object) -> bool:
    if isinstance(value, str):
        return value.strip().lower() in {"true", "1", "yes", "on"}
    return bool(value)


class LDAPConnector:
    """Enterprise Active Directory / LDAP / LDAPS connector with TLS verification, pagination, and incremental sync."""

    def __init__(self, config: dict | None = None, bind_password: str | None = None):
        settings = get_settings()
        cfg = config or {}
        flavor = str(cfg.get("directoryFlavor") or "").strip().lower()
        is_generic_ldap = flavor == "ldap"
        default_user_filter = "(objectClass=inetOrgPerson)" if is_generic_ldap else "(objectClass=user)"
        default_group_filter = "(objectClass=groupOfNames)" if is_generic_ldap else "(objectClass=group)"
        default_uid_attr = "entryUUID" if is_generic_ldap else settings.ldap_user_id_attr
        default_username_attr = "uid" if is_generic_ldap else "sAMAccountName"
        default_gid_attr = "entryUUID" if is_generic_ldap else settings.ldap_user_id_attr
        self.directory_flavor = "ldap" if is_generic_ldap else "active_directory"
        self.url = str(cfg.get("url") or settings.ldap_url or "").strip()
        parsed = urlparse(self.url) if self.url else None
        self.use_ssl = _as_bool(cfg.get("useSsl", parsed.scheme == "ldaps" if parsed else settings.ldap_use_ssl))
        self.start_tls = _as_bool(cfg.get("startTls", settings.ldap_starttls))
        self.tls_verify = _as_bool(cfg.get("tlsVerify", settings.ldap_tls_verify))
        self.tls_min_version = str(cfg.get("tlsMinVersion") or "TLSv1.2").strip()
        self.ca_cert_path = str(cfg.get("caCertPath") or settings.ldap_ca_cert_path or "").strip()
        self.referral_handling = str(cfg.get("referralHandling") or "follow").strip().lower()
        self.nested_groups = _as_bool(cfg.get("nestedGroups", True))
        try:
            self.connect_timeout = max(1, min(int(cfg.get("connectTimeout") or 8), 60))
            self.receive_timeout = max(1, min(int(cfg.get("receiveTimeout") or 10), 120))
        except (TypeError, ValueError):
            self.connect_timeout, self.receive_timeout = 8, 10
        self.auth_method = str(cfg.get("authMethod") or "Simple").strip()
        self.bind_dn = str(cfg.get("bindDn") or settings.ldap_bind_dn or "").strip()
        self.bind_password = bind_password if bind_password is not None else settings.ldap_bind_password
        self.base_dn = str(cfg.get("baseDn") or settings.ldap_base_dn or "").strip()
        self.user_base_dn = str(cfg.get("userBaseDn") or settings.ldap_user_base_dn or self.base_dn).strip()
        self.group_base_dn = str(cfg.get("groupBaseDn") or settings.ldap_group_base_dn or self.base_dn).strip()
        self.user_filter = str(cfg.get("userFilter") or (default_user_filter if is_generic_ldap else (settings.ldap_user_filter or default_user_filter))).strip()
        self.group_filter = str(cfg.get("groupFilter") or (default_group_filter if is_generic_ldap else (settings.ldap_group_filter or default_group_filter))).strip()
        self.user_id_attr = str(cfg.get("userIdAttr") or default_uid_attr).strip()
        self.username_attr = str(cfg.get("usernameAttr") or default_username_attr).strip()
        self.group_id_attr = str(cfg.get("groupIdAttr") or default_gid_attr).strip()
        self.email_attr = str(cfg.get("emailAttr") or settings.ldap_email_attr).strip()
        self.name_attr = str(cfg.get("nameAttr") or settings.ldap_name_attr).strip()
        self.group_name_attr = str(cfg.get("groupNameAttr") or settings.ldap_group_name_attr).strip()
        self.group_member_attr = str(cfg.get("groupMemberAttr") or settings.ldap_group_member_attr).strip()
        try:
            self.page_size = int(cfg.get("pageSize") or settings.ldap_page_size or 500)
        except (TypeError, ValueError) as exc:
            raise HTTPException(status_code=422, detail="LDAP page size must be a number from 1 to 1000") from exc
        if not 1 <= self.page_size <= 1000:
            raise HTTPException(status_code=422, detail="LDAP page size must be a number from 1 to 1000")
        self.group_scope = str(cfg.get("groupScope") or "all").strip()
        selected = cfg.get("selectedGroupDns") or []
        self.selected_group_dns = {dn.strip().lower() for dn in selected if isinstance(dn, str) and dn.strip()} if isinstance(selected, list) else set()

        if parsed and parsed.scheme == "ldaps":
            self.use_ssl = True

    def _validate_config(self) -> None:
        if not self.url:
            raise HTTPException(status_code=422, detail="LDAP/LDAPS URL is required")
        parsed = urlparse(self.url)
        if parsed.scheme not in {"ldap", "ldaps"} or not parsed.hostname:
            raise HTTPException(status_code=422, detail="LDAP URL must start with ldap:// or ldaps://")
        if parsed.scheme == "ldap" and self.use_ssl:
            raise HTTPException(status_code=422, detail="Use an ldaps:// URL for TLS from connection")
        if self.start_tls and self.use_ssl:
            raise HTTPException(status_code=422, detail="Choose either LDAPS or StartTLS, not both")
        if self.auth_method not in {"Simple", "NTLM", "Anonymous"}:
            raise HTTPException(status_code=422, detail="Unsupported LDAP bind method")
        if self.auth_method != "Anonymous" and (not self.bind_dn or not self.bind_password):
            raise HTTPException(status_code=422, detail="Bind identity and password are required for this LDAP connection")
        from app.core.config import get_settings
        if str(get_settings().environment).strip().lower() == "production" and self.auth_method != "Anonymous" and not self.use_ssl and not self.start_tls:
            raise HTTPException(status_code=422, detail="Authenticated plaintext LDAP connections are not allowed in production; enable LDAPS or StartTLS")
        if self.group_scope not in {"all", "selected"}:
            raise HTTPException(status_code=422, detail="Invalid LDAP group scope")
        if self.group_scope == "selected" and not self.selected_group_dns:
            raise HTTPException(status_code=422, detail="Choose at least one AD group distinguished name")
        if not self.base_dn and not (self.user_base_dn and self.group_base_dn):
            raise HTTPException(status_code=422, detail="Base DN is required for AD/LDAP synchronization")

    def _connect(self):
        self._validate_config()
        try:
            import ldap3
        except ImportError as exc:
            raise HTTPException(status_code=503, detail="ldap3 library is not installed on the server") from exc

        parsed = urlparse(self.url)
        port = parsed.port or (636 if self.use_ssl else 389)
        from app.core.config import get_settings
        eff_tls_verify = True if str(get_settings().environment).strip().lower() == "production" else self.tls_verify
        validate = ssl.CERT_REQUIRED if eff_tls_verify else ssl.CERT_NONE
        tls_ver = ssl.PROTOCOL_TLSv1_2
        if self.tls_min_version == "TLSv1.3" and hasattr(ssl, "PROTOCOL_TLS_CLIENT"):
            tls_ver = ssl.PROTOCOL_TLS_CLIENT
        tls = ldap3.Tls(validate=validate, version=tls_ver, ca_certs_file=self.ca_cert_path or None) if (self.use_ssl or self.start_tls) else None
        server = ldap3.Server(parsed.hostname, port=port, use_ssl=self.use_ssl, tls=tls, connect_timeout=self.connect_timeout, get_info=ldap3.BASE)
        conn = ldap3.Connection(
            server,
            user=self.bind_dn if self.auth_method != "Anonymous" else None,
            password=self.bind_password if self.auth_method != "Anonymous" else None,
            authentication={"Simple": ldap3.SIMPLE, "NTLM": ldap3.NTLM, "Anonymous": ldap3.ANONYMOUS}[self.auth_method],
            auto_bind=False,
            raise_exceptions=False,
            receive_timeout=self.receive_timeout,
            auto_referrals=(self.referral_handling == "follow"),
        )
        if not conn.open():
            raise HTTPException(status_code=503, detail="Unable to connect to AD/LDAP server")
        if self.start_tls and not self.use_ssl:
            if not conn.start_tls():
                conn.unbind()
                raise HTTPException(status_code=503, detail="LDAP StartTLS negotiation failed")
        if not conn.bind():
            detail = conn.result.get("description") or "LDAP bind authentication failed"
            conn.unbind()
            raise HTTPException(status_code=401, detail=f"AD/LDAP bind failed: {detail}")
        return conn

    def test_connection(self) -> dict:
        conn = None
        try:
            conn = self._connect()
            vendor = ""
            if conn.server.info and getattr(conn.server.info, "vendor_name", None):
                vendor = str(conn.server.info.vendor_name)
            return {
                "success": True,
                "message": f"AD/LDAP connection and bind succeeded{f' ({vendor})' if vendor else ''}",
                "useSsl": self.use_ssl,
                "tlsVerified": self.tls_verify,
            }
        except HTTPException as exc:
            return {"success": False, "message": str(exc.detail), "useSsl": self.use_ssl, "tlsVerified": self.tls_verify}
        except Exception:
            return {"success": False, "message": "Unexpected AD/LDAP connectivity error", "useSsl": self.use_ssl, "tlsVerified": self.tls_verify}
        finally:
            if conn is not None:
                try:
                    conn.unbind()
                except Exception:
                    pass

    def _paged_search(self, conn, search_base: str, search_filter: str, attributes: list[str]) -> list[dict]:
        import ldap3

        results: list[dict] = []
        cookie = None
        while True:
            conn.search(
                search_base=search_base,
                search_filter=search_filter,
                search_scope=ldap3.SUBTREE,
                attributes=attributes,
                paged_size=self.page_size,
                paged_cookie=cookie,
            )
            for entry in conn.entries:
                results.append(entry.entry_attributes_as_dict | {"_dn": entry.entry_dn})
            controls = (conn.result or {}).get("controls") or {}
            paged = controls.get("1.2.840.113556.1.4.319") or {}
            cookie = (paged.get("value") or {}).get("cookie")
            if not cookie:
                break
        return results

    def list_groups(self) -> list[dict]:
        """Discover groups for explicit selection without importing users or memberships."""
        conn = self._connect()
        try:
            rows = self._paged_search(conn, self.group_base_dn, self.group_filter, [self.group_name_attr, "description"])
            return [
                {"dn": str(row["_dn"]), "name": str((row.get(self.group_name_attr) or [row["_dn"]])[0])}
                for row in rows if row.get("_dn")
            ]
        finally:
            conn.unbind()

    def fetch_directory(self, since_cursor: str | None = None) -> dict:
        """Fetch paginated users, groups, and group memberships from AD/LDAP. Supports incremental whenChanged cursor."""
        conn = self._connect()
        try:
            user_filter = self.user_filter
            group_filter = self.group_filter
            if since_cursor:
                safe_cursor = _parse_ldap_timestamp(since_cursor)
                if safe_cursor:
                    user_filter = f"(&{self.user_filter}(|(whenChanged>={safe_cursor})(modifyTimestamp>={safe_cursor})))"
                    group_filter = f"(&{self.group_filter}(|(whenChanged>={safe_cursor})(modifyTimestamp>={safe_cursor})))"

            raw_users = self._paged_search(
                conn,
                self.user_base_dn,
                user_filter,
                list(dict.fromkeys([self.user_id_attr, self.username_attr, "uid", "sAMAccountName", self.email_attr, self.name_attr, "userAccountControl", "whenChanged", "modifyTimestamp"])),
            )
            raw_groups = self._paged_search(
                conn,
                self.group_base_dn,
                group_filter,
                list(dict.fromkeys([self.group_id_attr, self.user_id_attr, self.group_name_attr, "description", self.group_member_attr, "whenChanged", "modifyTimestamp"])),
            )
            # In incremental sync, unchanged users are missing from raw_users; fetch full user DN map so group
            # membership resolution never drops unchanged members when a group entry changes.
            membership_source_users = raw_users
            if since_cursor and raw_groups:
                membership_source_users = self._paged_search(
                    conn,
                    self.user_base_dn,
                    self.user_filter,
                    list(dict.fromkeys([self.user_id_attr, self.username_attr, "uid", "sAMAccountName", self.email_attr, self.name_attr, "userAccountControl"])),
                )

            users_by_dn: dict[str, dict] = {}
            users: list[dict] = []
            for raw in raw_users:
                dn = raw.get("_dn", "")
                subject = _normalize_ldap_guid((raw.get(self.user_id_attr) or raw.get(self.username_attr) or raw.get("uid") or raw.get("sAMAccountName") or [dn])[0])
                if not subject:
                    continue
                username = str((raw.get(self.username_attr) or raw.get("uid") or raw.get("sAMAccountName") or [subject])[0] or subject).strip()
                email = str((raw.get(self.email_attr) or [""])[0] or "").strip() or None
                name = str((raw.get(self.name_attr) or raw.get(self.username_attr) or [email or username or subject])[0] or subject).strip()
                uac = raw.get("userAccountControl") or []
                enabled = True
                if uac:
                    try:
                        enabled = (int(uac[0]) & 2) == 0
                    except (ValueError, TypeError):
                        enabled = True
                user_obj = {"id": subject, "username": username, "dn": dn, "email": email, "name": name, "enabled": enabled}
                users.append(user_obj)
                if dn:
                    users_by_dn[dn.lower()] = user_obj

            if since_cursor and raw_groups:
                for raw in membership_source_users:
                    dn = raw.get("_dn", "")
                    if not dn or dn.lower() in users_by_dn:
                        continue
                    subject = _normalize_ldap_guid((raw.get(self.user_id_attr) or raw.get(self.username_attr) or raw.get("uid") or raw.get("sAMAccountName") or [dn])[0])
                    if not subject:
                        continue
                    username = str((raw.get(self.username_attr) or raw.get("uid") or raw.get("sAMAccountName") or [subject])[0] or subject).strip()
                    email = str((raw.get(self.email_attr) or [""])[0] or "").strip() or None
                    name = str((raw.get(self.name_attr) or raw.get(self.username_attr) or [email or username or subject])[0] or subject).strip()
                    uac = raw.get("userAccountControl") or []
                    enabled = True
                    if uac:
                        try:
                            enabled = (int(uac[0]) & 2) == 0
                        except (ValueError, TypeError):
                            enabled = True
                    users_by_dn[dn.lower()] = {"id": subject, "username": username, "dn": dn, "email": email, "name": name, "enabled": enabled}

            groups_by_dn: dict[str, dict] = {}
            all_group_member_dns: dict[str, list[str]] = {}
            for raw in raw_groups:
                dn = str(raw.get("_dn") or "").strip()
                if dn:
                    groups_by_dn[dn.lower()] = raw
                    all_group_member_dns[dn.lower()] = [str(mdn).strip() for mdn in (raw.get(self.group_member_attr) or []) if str(mdn).strip()]

            def _resolve_members(root_dn: str) -> list[dict]:
                resolved: dict[str, dict] = {}
                visited_groups: set[str] = set()
                stack = [root_dn.lower()]
                while stack:
                    gdn = stack.pop()
                    if gdn in visited_groups:
                        continue
                    visited_groups.add(gdn)
                    for mdn in all_group_member_dns.get(gdn, []):
                        key = mdn.lower()
                        if key in users_by_dn:
                            u = users_by_dn[key]
                            resolved[u["id"]] = u
                        elif self.nested_groups and key in groups_by_dn and key not in visited_groups:
                            stack.append(key)
                return list(resolved.values())

            groups: list[dict] = []
            memberships: dict[str, list[dict]] = {}
            for raw in raw_groups:
                dn = raw.get("_dn", "")
                if self.group_scope == "selected" and str(dn).strip().lower() not in self.selected_group_dns:
                    continue
                gid = _normalize_ldap_guid((raw.get(self.group_id_attr) or raw.get(self.user_id_attr) or [dn])[0])
                gname = str((raw.get(self.group_name_attr) or [gid])[0] or gid).strip()
                desc = str((raw.get("description") or ["Synced from AD/LDAP"])[0] or "Synced from AD/LDAP")
                groups.append({"id": gid, "dn": dn, "name": gname, "description": desc})
                memberships[gid] = _resolve_members(str(dn))

            cursor = datetime.now(timezone.utc).strftime("%Y%m%d%H%M%S.0Z")
            return {"users": users, "groups": groups, "memberships": memberships, "cursor": cursor}
        finally:
            try:
                conn.unbind()
            except Exception:
                pass
