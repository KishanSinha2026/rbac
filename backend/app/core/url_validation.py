import ipaddress
from urllib.parse import urlsplit


BLOCKED_HOSTS = {"metadata.google.internal", "metadata.goog", "0.0.0.0"}


def is_blocked_ip(ip: ipaddress.IPv4Address | ipaddress.IPv6Address, *, allow_private: bool = True) -> bool:
    """Block metadata/link-local/unspecified/multicast IPs, unwrapping IPv4-mapped IPv6 addresses."""
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        ip = ip.ipv4_mapped
    if ip.is_link_local or ip.is_unspecified or ip.is_multicast:
        return True
    if not allow_private and (ip.is_private or ip.is_loopback or ip.is_reserved):
        return True
    return False


def validate_http_url(raw_url: str, label: str = "URL", *, allow_private: bool = True) -> str:
    """Validate an outbound http/https URL and block metadata/link-local/mapped-IPv6 targets."""
    cleaned = str(raw_url or "").strip()
    if not cleaned:
        raise ValueError(f"{label} URL is required")
    parsed = urlsplit(cleaned)
    if parsed.scheme not in {"http", "https"}:
        raise ValueError(f"{label} URL must use http or https")
    if not parsed.hostname:
        raise ValueError(f"{label} URL must include a hostname")
    if parsed.username or parsed.password:
        raise ValueError(f"{label} URL must not include embedded credentials")
    if parsed.fragment:
        raise ValueError(f"{label} URL must not include a fragment")
    host = parsed.hostname.lower().strip("[]")
    if host in BLOCKED_HOSTS:
        raise ValueError(f"{label} URL host is not allowed")
    try:
        ip = ipaddress.ip_address(host)
        if is_blocked_ip(ip, allow_private=allow_private):
            raise ValueError(f"{label} URL host is not allowed")
    except ValueError as exc:
        if "not allowed" in str(exc):
            raise
    return cleaned.rstrip("/")
