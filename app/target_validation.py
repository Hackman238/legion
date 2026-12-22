"""What may stand in for a target in a tool command.

Tool commands are shell command lines with the host, the port and the output path pasted into a template, so
those values must not be able to carry shell syntax or start an option. They come from places nobody vetted:
an agent's `run_tool` arguments, an imported scan report, a target list, a discovery tool's output. Quoting at
the substitution is not enough (some templates quote the placeholder themselves), so the values are restricted
to the characters real addresses, host names and ports are made of.
"""
from __future__ import annotations

import ipaddress
import re
from typing import Any

# \w is Unicode-aware on purpose: an internationalised name is harmless to a shell.
_HOSTNAME = re.compile(r"\w(?:[\w.-]{0,252}\w)?\.?")
_ZONE = re.compile(r"[A-Za-z0-9_.-]{1,32}")
_PORT = re.compile(r"[0-9]{1,5}(?:[,-][0-9]{1,5}){0,63}")
_PROTOCOL = re.compile(r"[a-z0-9]{1,8}")
# nmap target expressions: addresses, CIDR, octet ranges and lists, wildcards, host names, IPv6 with a zone.
_SCAN_TARGET = re.compile(r"[\w*\[:][\w.:/%*,\[\]-]{0,254}")


def is_safe_host(value: Any) -> bool:
    """An IP address (with an optional IPv6 zone), a CIDR block or a host name, and nothing else."""
    text = str(value or "")
    if _HOSTNAME.fullmatch(text):
        return True
    address, separator, zone = text.partition("%")
    if separator and not _ZONE.fullmatch(zone):
        return False
    try:
        ipaddress.ip_network(address, strict=False)
    except ValueError:
        return False
    return True


def is_safe_port(value: Any) -> bool:
    """A port number, or a list or range of them; empty for host-level actions."""
    text = str(value if value is not None else "")
    if not text:
        return True
    return bool(_PORT.fullmatch(text)) and all(int(part) <= 65535 for part in re.split(r"[,-]", text))


def is_safe_protocol(value: Any) -> bool:
    return bool(_PROTOCOL.fullmatch(str(value or "")))


def is_safe_scan_target(value: Any) -> bool:
    """One nmap target expression. A leading dash would be read as an nmap option, so it is never a target."""
    return bool(_SCAN_TARGET.fullmatch(str(value or "")))


def require_safe_host(value: Any) -> str:
    text = str(value or "").strip()
    if not is_safe_host(text):
        raise ValueError(f"Invalid host: {text[:80]!r} is not an IP address or host name.")
    return text


def require_safe_port(value: Any) -> str:
    text = str(value if value is not None else "").strip()
    if not is_safe_port(text):
        raise ValueError(f"Invalid port: {text[:80]!r} is not a port number.")
    return text


def require_safe_protocol(value: Any) -> str:
    text = str(value or "").strip().lower()
    if not is_safe_protocol(text):
        raise ValueError(f"Invalid protocol: {text[:80]!r}.")
    return text


def require_safe_scan_target(value: Any) -> str:
    text = str(value or "").strip()
    if not is_safe_scan_target(text):
        raise ValueError(
            f"Invalid scan target: {text[:80]!r}. Use IP addresses, CIDR blocks, ranges or host names; "
            "nmap options belong in the nmap arguments."
        )
    return text
