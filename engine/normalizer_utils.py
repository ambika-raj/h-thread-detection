"""Path prefix and network subnet normalization utilities.

Addresses the two Phase 1 real-world edge cases:
  1. Dynamic file paths (e.g., PostgreSQL WAL files) -> safe directory prefixes
     without over-generalizing security-sensitive directories (/etc, /root, /proc).
  2. Ephemeral Docker container IPs (e.g., 172.18.0.3) -> /16 RFC1918 bridge subnets
     while preserving exact /32 external IPs so C2/exfiltration egress is always caught.
"""

from __future__ import annotations

import ipaddress
import posixpath
import re
from typing import Iterable, Tuple


# Paths that must never be generalized into broad wildcards during learning
EXACT_SENSITIVE_PREFIXES = (
    "/etc/shadow",
    "/etc/gshadow",
    "/etc/passwd",
    "/etc/sudoers",
    "/root",
    "/var/run/secrets",
    "/tmp",
    "/dev/shm",
    "/var/tmp",
)

# High-value sensitive targets that escalate severity when accessed unexpectedly
HIGH_SENSITIVITY_PATTERNS = (
    re.compile(r"^/etc/shadow$"),
    re.compile(r"^/etc/gshadow$"),
    re.compile(r"^/etc/passwd$"),
    re.compile(r"^/etc/sudoers"),
    re.compile(r"^/proc/\d+/environ$"),
    re.compile(r"^/proc/1/environ$"),
    re.compile(r"^/root(/|$)"),
    re.compile(r"^/var/run/secrets(/|$)"),
    re.compile(r"^/host(/|$)"),
)

UNTRUSTED_EXEC_PREFIXES = ("/tmp/", "/dev/shm/", "/var/tmp/")

# Known volatile container directories safe to generalize to directory prefix/*
VOLATILE_PREFIX_ROOTS = (
    "/var/lib/postgresql/data",
    "/var/log/nginx",
    "/var/cache/nginx",
    "/usr/share/nginx/html",
    "/usr/local/lib/python",
    "/app",
)


def normalize_file_prefix(raw_path: str) -> str:
    """Normalize a file path into an allowlist prefix or exact path."""
    path = posixpath.normpath(raw_path.strip())
    if not path.startswith("/"):
        return path

    # Keep security-critical / scratch paths exact
    for sensitive in EXACT_SENSITIVE_PREFIXES:
        if path == sensitive or path.startswith(sensitive + "/"):
            return path

    # Normalize PID-specific proc entries if encountered legitimately (except environ)
    if path.startswith("/proc/") and not path.endswith("/environ"):
        parts = path.split("/")
        if len(parts) >= 4 and parts[2].isdigit():
            return f"/proc/*/{'/'.join(parts[3:])}"
        return path

    # Generalize known volatile container data/log/library trees
    for root in VOLATILE_PREFIX_ROOTS:
        if path.startswith(root) and path != root:
            # Find the actual root prefix (handle python3.11 dynamic version segment)
            if root == "/usr/local/lib/python":
                parts = path.split("/")
                if len(parts) >= 5:
                    return "/".join(parts[:5]) + "/*"
            return f"{root}/*"

    # Never generalize /etc/* or top-level system directories
    if path.startswith("/etc/"):
        parts = path.split("/")
        # e.g., /etc/nginx/nginx.conf -> /etc/nginx/*, but /etc/passwd stays exact
        if len(parts) >= 4:
            return f"/etc/{parts[2]}/*"
        return path

    parts = [p for p in path.split("/") if p]
    if len(parts) >= 4:
        return "/" + "/".join(parts[:3]) + "/*"
    return path


def path_matches_allowlist(raw_path: str, allowed_prefixes: Iterable[str]) -> bool:
    """Check whether raw_path matches an exact entry or directory/* prefix."""
    path = posixpath.normpath(raw_path.strip())
    for allowed in allowed_prefixes:
        if allowed.endswith("/*"):
            base = allowed[:-1]  # keeps trailing '/'
            if path.startswith(base) or path == base.rstrip("/"):
                return True
        elif path == allowed:
            return True
    return False


def is_high_sensitivity_path(raw_path: str) -> bool:
    """Return True if accessing this path unexpectedly should escalate alert severity."""
    path = posixpath.normpath(raw_path.strip())
    return any(pattern.match(path) for pattern in HIGH_SENSITIVITY_PATTERNS)


def is_untrusted_exec_path(executable_path: str) -> bool:
    """Return True if an executable runs from a writable scratch location."""
    path = posixpath.normpath(executable_path.strip())
    return any(path.startswith(prefix) for prefix in UNTRUSTED_EXEC_PREFIXES)


def normalize_network_dest(dest_ip: str, dest_port: int) -> Tuple[str, int]:
    """Normalize ephemeral Docker bridge IPs to /16 subnet; keep external IPs as /32."""
    ip_str = dest_ip.strip()
    try:
        ip_obj = ipaddress.ip_address(ip_str)
    except ValueError:
        return (ip_str, int(dest_port))

    if ip_obj.is_loopback:
        return (f"{ip_obj}/32" if ip_obj.version == 4 else f"{ip_obj}/128", int(dest_port))

    if ip_obj.version == 4 and ip_obj.is_private:
        # Docker bridge networks allocate /16 subnets like 172.17.0.0/16, 172.18.0.0/16
        net = ipaddress.ip_network(f"{ip_obj}/16", strict=False)
        return (str(net), int(dest_port))

    cidr_suffix = 32 if ip_obj.version == 4 else 128
    return (f"{ip_obj}/{cidr_suffix}", int(dest_port))


def network_dest_allowed(
    dest_ip: str, dest_port: int, allowed_destinations: Iterable[Tuple[str, int]]
) -> bool:
    """Check if (dest_ip, dest_port) falls inside any learned (CIDR, port) allowlist."""
    port = int(dest_port)
    normalized_key = normalize_network_dest(dest_ip, port)
    allowed_set = set(allowed_destinations)
    if normalized_key in allowed_set:
        return True

    try:
        ip_obj = ipaddress.ip_address(dest_ip.strip())
    except ValueError:
        return (dest_ip.strip(), port) in allowed_set

    for cidr, allowed_port in allowed_set:
        if allowed_port != port:
            continue
        try:
            if ip_obj in ipaddress.ip_network(cidr, strict=False):
                return True
        except ValueError:
            continue
    return False
