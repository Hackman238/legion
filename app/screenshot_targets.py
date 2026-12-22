"""
Shared helpers for choosing hostname-vs-IP targets for commands and URLs.
"""

from __future__ import annotations

import ipaddress
import re
import socket
from functools import lru_cache
from typing import Dict, Optional, Tuple

from app.hostsfile import normalize_hostname_alias
from app.nmap_enrichment import is_unknown_hostname
from app.target_validation import is_safe_host, require_safe_host, require_safe_port

_NUMERIC_TARGET_COMMAND_PATTERNS = (
    re.compile(r"(?i)\blegion_banner_target="),
    re.compile(r"(?i)\b(?:nc|netcat)\b(?:(?![;&|()]).)*\s-n(?:\s|$)"),
    re.compile(r"(?i)\b(?:nc|netcat)\b(?:(?![;&|()]).)*\s-[A-Za-z]*n[A-Za-z]*(?:\s|$)"),
    re.compile(r"(?i)^\s*nbtscan\b"),
    re.compile(r"(?i)^\s*unicornscan\b"),
    re.compile(r"(?i)\bsmbenum\.sh\b"),  # nbtscan, nmblookup and `net -I` in it take only addresses
)
_TLS_WEB_SERVICE_IDS = {"https", "ssl", "https-alt", "https?", "ssl/http", "ssl|http"}


@lru_cache(maxsize=1024)
def resolve_hostname_addresses(hostname: str) -> Tuple[str, ...]:
    candidate = normalize_hostname_alias(hostname)
    if not candidate or is_unknown_hostname(candidate):
        return tuple()

    resolved = []
    seen = set()
    try:
        records = socket.getaddrinfo(candidate, None, family=socket.AF_UNSPEC, type=socket.SOCK_STREAM)
    except socket.gaierror:
        return tuple()
    except Exception:
        return tuple()

    for record in records:
        try:
            sockaddr = record[4]
            address = str(sockaddr[0]).strip()
        except Exception:
            continue
        if not address or address in seen:
            continue
        seen.add(address)
        resolved.append(address)
    return tuple(resolved)


def choose_preferred_host(hostname: str, ip: str, *, prefer_unresolved_hostname: bool = False) -> str:
    ip_text = str(ip or "").strip()
    candidate = normalize_hostname_alias(hostname)
    if not candidate or is_unknown_hostname(candidate):
        return ip_text or candidate
    if resolve_hostname_addresses(candidate):
        return candidate
    if prefer_unresolved_hostname:
        return candidate
    return ip_text or candidate


def command_prefers_numeric_target(command_template: str) -> bool:
    raw = str(command_template or "").strip()
    if not raw:
        return False
    return any(pattern.search(raw) for pattern in _NUMERIC_TARGET_COMMAND_PATTERNS)


def choose_preferred_command_host(hostname: str, ip: str, command_template: str) -> str:
    if command_prefers_numeric_target(command_template):
        return str(ip or "").strip() or normalize_hostname_alias(hostname)
    return choose_preferred_host(hostname, ip, prefer_unresolved_hostname=True)


def _normalized_ip_token(value: str) -> str:
    token = str(value or "").strip()
    if token.startswith("[") and token.endswith("]"):
        token = token[1:-1]
    if "%" in token and ":" in token:
        token = token.split("%", 1)[0]
    if not token:
        return ""
    try:
        return str(ipaddress.ip_address(token))
    except ValueError:
        return token.lower()


def _resolved_addresses_include_ip(addresses: Tuple[str, ...], ip: str) -> bool:
    expected = _normalized_ip_token(ip)
    if not expected:
        return False
    return any(_normalized_ip_token(address) == expected for address in addresses)


def choose_preferred_web_scheme(service_name: str) -> str:
    token = str(service_name or "").strip().rstrip("?").lower()
    if token in _TLS_WEB_SERVICE_IDS:
        return "https"
    if token.startswith("https") or token.endswith("ssl") or token.endswith("tls"):
        return "https"
    return "http"


def apply_preferred_target_placeholders(
        template: str,
        *,
        hostname: str,
        ip: str,
        port: Optional[str] = None,
        output: Optional[str] = None,
        service_name: str = "",
        extra_placeholders: Optional[Dict[str, str]] = None,
) -> Tuple[str, str]:
    """Fill in a command template. The result is run by a shell, so an unsafe host or port raises ValueError."""
    command = str(template or "")
    target_host = choose_preferred_command_host(hostname, ip, command)
    if str(ip or "").strip():
        require_safe_host(ip)
        if not is_safe_host(target_host):  # an odd stored host name: the address does as well
            target_host = str(ip).strip()
    elif target_host:
        require_safe_host(target_host)
    if port is not None:
        require_safe_port(port)
    command = command.replace("[IP]", target_host)
    if port is not None:
        command = command.replace("[PORT]", str(port))
        command = command.replace(
            "[WEB_URL]",
            f"{choose_preferred_web_scheme(service_name)}://{target_host}:{str(port)}",
        )
    if output is not None:
        command = command.replace("[OUTPUT]", str(output))
    for placeholder, replacement in dict(extra_placeholders or {}).items():
        token = str(placeholder or "").strip().upper()
        if not token:
            continue
        command = command.replace(f"[{token}]", str(replacement or ""))
    return command, target_host


def choose_preferred_screenshot_host(hostname: str, ip: str) -> str:
    ip_text = str(ip or "").strip()
    candidate = normalize_hostname_alias(hostname)
    if not candidate or is_unknown_hostname(candidate):
        return ip_text or candidate

    resolved_addresses = resolve_hostname_addresses(candidate)
    if not resolved_addresses:
        return ip_text or candidate
    if not ip_text or _resolved_addresses_include_ip(resolved_addresses, ip_text):
        return candidate
    return ip_text or candidate


def resolve_deferred_target(target) -> str:
    """Turn a queued screenshot/browser target into a string.

    Targets may be queued as callables (see Controller._deferred_target_url) so that choosing the
    preferred host, which can need a DNS lookup, happens on the worker thread rather than the UI thread.
    """
    if callable(target):
        target = target()
    return str(target)
