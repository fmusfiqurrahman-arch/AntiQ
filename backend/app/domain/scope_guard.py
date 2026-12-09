"""Scope Authorization & SSRF Defense-in-Depth Guard (FR-001, FR-002, SEC-010, SEC-011).

Enforces:
- Canonical IP/CIDR parsing via stdlib `ipaddress` (defeats IPv4-mapped IPv6, octal tricks)
- Mandatory hard denylist: loopback, link-local (incl. 169.254.169.254 cloud metadata),
  multicast, unspecified, reserved ranges
- Authorization status ('approved') and active time window check (valid_from <= now <= valid_until)
- Resolve-then-connect DNS pinning (re-resolves and validates IP right before socket connect)
"""
from __future__ import annotations

import fnmatch
import ipaddress
import re
import socket
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Iterable, List, Optional, Tuple


# Hard SSRF denylist ALWAYS applied even inside an approved scope (SEC-011)
HARD_DENY_NETWORKS_V4 = [
    ipaddress.ip_network("0.0.0.0/8"),         # Current network / unspecified
    ipaddress.ip_network("127.0.0.0/8"),       # Loopback
    ipaddress.ip_network("169.254.0.0/16"),    # Link-local & AWS/GCP/Azure metadata (169.254.169.254)
    ipaddress.ip_network("224.0.0.0/4"),       # Multicast
    ipaddress.ip_network("240.0.0.0/4"),       # Reserved
]

HARD_DENY_NETWORKS_V6 = [
    ipaddress.ip_network("::/128"),            # Unspecified
    ipaddress.ip_network("::1/128"),           # Loopback
    ipaddress.ip_network("fe80::/10"),         # Link-local
    ipaddress.ip_network("ff00::/8"),          # Multicast
]

HOSTNAME_RE = re.compile(
    r"^(?=.{1,253}$)(?:[a-zA-Z0-9](?:[a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,63}$"
)


def canonicalize_ip(raw: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address:
    """Parse IP strictly and unwrap IPv4-mapped IPv6 addresses (e.g. ::ffff:127.0.0.1)."""
    addr = ipaddress.ip_address(raw.strip())
    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
        return addr.ipv4_mapped
    return addr


def is_hard_denied_ip(addr: ipaddress.IPv4Address | ipaddress.IPv6Address) -> Tuple[bool, Optional[str]]:
    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
        addr = addr.ipv4_mapped
    if isinstance(addr, ipaddress.IPv4Address):
        for net in HARD_DENY_NETWORKS_V4:
            if addr in net:
                return True, f"IP {addr} falls in denied reserved/metadata range {net} (SEC-011)"
    else:
        for net in HARD_DENY_NETWORKS_V6:
            if addr in net:
                return True, f"IP {addr} falls in denied reserved range {net} (SEC-011)"
    return False, None


def validate_scope_cidrs(cidrs: List[str], max_ipv4_prefix: int = 16) -> List[str]:
    """Validate CIDR list when creating a Scope Authorization (API-040)."""
    errors: List[str] = []
    if not cidrs:
        return ["allowed_cidrs must contain at least one CIDR range"]
    for idx, raw in enumerate(cidrs):
        try:
            net = ipaddress.ip_network(raw.strip(), strict=False)
        except ValueError:
            errors.append(f"allowed_cidrs[{idx}]: invalid CIDR syntax '{raw}'")
            continue
        if isinstance(net, ipaddress.IPv4Network) and net.prefixlen < max_ipv4_prefix:
            errors.append(f"allowed_cidrs[{idx}]: IPv4 range '{raw}' exceeds max allowed /{max_ipv4_prefix}")
        # Check overlap with hard-denied ranges
        deny_list = HARD_DENY_NETWORKS_V4 if isinstance(net, ipaddress.IPv4Network) else HARD_DENY_NETWORKS_V6
        for denied in deny_list:
            if net.overlaps(denied):
                errors.append(f"allowed_cidrs[{idx}]: '{raw}' overlaps denied range {denied} (SEC-011)")
                break
    return errors


def validate_scope_active(scope) -> Optional[str]:
    """Ensure a ScopeAuthorization is approved and within its time window."""
    if scope is None:
        return "Scope authorization not found"
    if scope.status != "approved":
        return f"Scope authorization status is '{scope.status}'; must be 'approved' (FR-001)"
    now = datetime.now(timezone.utc)
    vf = scope.valid_from if scope.valid_from.tzinfo else scope.valid_from.replace(tzinfo=timezone.utc)
    vu = scope.valid_until if scope.valid_until.tzinfo else scope.valid_until.replace(tzinfo=timezone.utc)
    if now < vf:
        return f"Scope authorization is not active yet (starts {vf.isoformat()})"
    if now > vu:
        return f"Scope authorization expired at {vu.isoformat()}"
    return None


@dataclass
class ResolvedTarget:
    original: str
    hostname: Optional[str]
    ip: str
    port: int


def _hostname_allowed(hostname: str, allowed_hostnames: Iterable[str]) -> bool:
    h = hostname.lower().rstrip(".")
    for pat in allowed_hostnames or []:
        p = pat.lower().strip().rstrip(".")
        if not p:
            continue
        if p == h or fnmatch.fnmatch(h, p):
            return True
    return False


def _ip_in_allowed_cidrs(addr: ipaddress.IPv4Address | ipaddress.IPv6Address, allowed_cidrs: Iterable[str]) -> bool:
    for raw in allowed_cidrs or []:
        try:
            net = ipaddress.ip_network(raw.strip(), strict=False)
            if isinstance(addr, ipaddress.IPv4Address) and isinstance(net, ipaddress.IPv4Network) and addr in net:
                return True
            if isinstance(addr, ipaddress.IPv6Address) and isinstance(net, ipaddress.IPv6Network) and addr in net:
                return True
        except ValueError:
            continue
    return False


def resolve_and_validate_target(
    target: str,
    port: int,
    allowed_cidrs: List[str],
    allowed_hostnames: List[str],
    allowed_ports: List[int],
) -> Tuple[Optional[ResolvedTarget], Optional[str]]:
    """Resolve-then-validate target against scope and hard SSRF denylist (FR-002, SEC-011).

    Returns (ResolvedTarget, None) on success, or (None, error_message) on denial.
    """
    t = target.strip()
    if not t:
        return None, "Empty target"
    if port not in allowed_ports:
        return None, f"Port {port} is not in allowed_ports {allowed_ports}"

    # Reject URLs/schemes/paths
    if "://" in t or "/" in t or "@" in t or " " in t:
        return None, f"Target '{t}' must be a bare IP or hostname (no URL scheme or path)"

    # Try parsing directly as IP
    try:
        addr = canonicalize_ip(t)
        denied, reason = is_hard_denied_ip(addr)
        if denied:
            return None, reason
        if not _ip_in_allowed_cidrs(addr, allowed_cidrs):
            return None, f"IP {addr} is outside authorized CIDRs"
        return ResolvedTarget(original=t, hostname=None, ip=str(addr), port=port), None
    except ValueError:
        pass

    # Otherwise validate hostname syntax
    if not HOSTNAME_RE.match(t):
        return None, f"Invalid hostname syntax: '{t}'"

    # Resolve DNS at connect/validation time
    try:
        infos = socket.getaddrinfo(t, port, type=socket.SOCK_STREAM)
    except socket.gaierror as exc:
        return None, f"DNS resolution failed for '{t}': {exc}"

    resolved_ips: List[ipaddress.IPv4Address | ipaddress.IPv6Address] = []
    for family, _socktype, _proto, _canon, sockaddr in infos:
        if family in (socket.AF_INET, socket.AF_INET6):
            try:
                resolved_ips.append(canonicalize_ip(sockaddr[0]))
            except ValueError:
                continue

    if not resolved_ips:
        return None, f"No valid IP addresses resolved for '{t}'"

    # Check EVERY resolved IP against hard denylist (defeats DNS rebinding to 127.0.0.1 / 169.254.169.254)
    for addr in resolved_ips:
        denied, reason = is_hard_denied_ip(addr)
        if denied:
            return None, f"Hostname '{t}' resolves to denied IP: {reason}"

    host_explicitly_allowed = _hostname_allowed(t, allowed_hostnames)
    # Pick first resolved IP that satisfies scope (either in allowed_cidrs, or hostname is explicitly in allowed_hostnames)
    for addr in resolved_ips:
        if _ip_in_allowed_cidrs(addr, allowed_cidrs) or host_explicitly_allowed:
            return ResolvedTarget(original=t, hostname=t, ip=str(addr), port=port), None

    return (
        None,
        f"'{t}' resolves to {resolved_ips[0]}, not within authorized CIDRs or allowed_hostnames",
    )


def expand_targets_input(raw_targets: List[str], max_targets: int = 256) -> Tuple[List[str], List[str]]:
    """Expand CIDR inputs (up to max_targets hosts) and pass through hostnames/IPs."""
    expanded: List[str] = []
    errors: List[str] = []
    for item in raw_targets:
        s = item.strip()
        if not s:
            continue
        if "/" in s and "://" not in s:
            try:
                net = ipaddress.ip_network(s, strict=False)
                hosts = list(net.hosts()) if net.num_addresses > 2 else list(net)
                if len(expanded) + len(hosts) > max_targets:
                    errors.append(f"Target expansion exceeds max {max_targets} targets per job")
                    break
                expanded.extend(str(h) for h in hosts)
                continue
            except ValueError:
                errors.append(f"Invalid CIDR target '{s}'")
                continue
        expanded.append(s)
        if len(expanded) > max_targets:
            errors.append(f"Target count exceeds max {max_targets} targets per job")
            break
    return expanded, errors
