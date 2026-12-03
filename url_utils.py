"""Shared URL normalization used by training, domain analysis, and inference."""
from urllib.parse import urlsplit, urlunsplit
import ipaddress

import idna


MAX_URL_LENGTH = 8192


def normalize_url(value):
    """Return a scheme-free URL with a canonical ASCII hostname."""
    text = str(value).strip()
    if not text or len(text) > MAX_URL_LENGTH or any(c.isspace() for c in text):
        raise ValueError("Enter a URL without spaces, up to 8,192 characters.")
    if text.startswith("//"):
        text = "https:" + text
    elif "://" not in text:
        text = "https://" + text
    try:
        parts = urlsplit(text)
        if parts.scheme.lower() not in ("http", "https") or not parts.hostname:
            raise ValueError
        port = parts.port
        host = parts.hostname.rstrip(".")
        try:
            ipaddress.ip_address(host)
            ascii_host = host.lower()
        except ValueError:
            ascii_host = idna.encode(host, uts46=True, std3_rules=True).decode("ascii").lower()
        authority = f"[{ascii_host}]" if ":" in ascii_host else ascii_host
        if port is not None:
            authority += f":{port}"
        if parts.username is not None:
            userinfo = parts.username
            if parts.password is not None:
                userinfo += ":" + parts.password
            authority = userinfo + "@" + authority
    except (UnicodeError, ValueError) as exc:
        raise ValueError("Enter a valid HTTP or HTTPS web address.") from exc

    return urlunsplit(("", authority, parts.path or "/", parts.query, parts.fragment))[2:]


def canonical_full_url(value):
    """Canonicalize URL host/scheme for exact feed matching; retain path, query, and fragment."""
    text = str(value).strip()
    if not text or len(text) > MAX_URL_LENGTH:
        raise ValueError("Invalid URL length.")
    if text.startswith("//"):
        text = "https:" + text
    elif "://" not in text:
        text = "https://" + text
    parts = urlsplit(text)
    if parts.scheme.lower() not in ("http", "https"):
        raise ValueError("Only HTTP and HTTPS URLs are supported.")
    normalized = normalize_url(text)
    normalized_parts = urlsplit("https://" + normalized)
    authority = normalized_parts.netloc
    return urlunsplit(
        (parts.scheme.lower(), authority, normalized_parts.path, normalized_parts.query, normalized_parts.fragment)
    )
