from __future__ import annotations
import ipaddress
import re
import socket
from urllib.parse import urlparse

MAX_HOSTS = 256

def _is_ipv4(s: str) -> bool:
    try:
        ipaddress.IPv4Address(s)
        return True
    except Exception:
        return False

def normalize_target_input(target: str) -> dict:
    t = target.strip()

    # URL
    if "://" in t:
        u = urlparse(t)
        host = u.hostname or ""
        return {"kind": "url", "host": host, "raw": t}

    # CIDR
    if "/" in t:
        return {"kind": "cidr", "raw": t}

    # Range "a-b" (allow spaces)
    if "-" in t and re.search(r"\d+\.\d+\.\d+\.\d+\s*-\s*\d+\.\d+\.\d+\.\d+", t):
        a, b = [x.strip() for x in t.split("-", 1)]
        return {"kind": "range", "start": a, "end": b, "raw": t}

    # Single IP
    if _is_ipv4(t):
        return {"kind": "ip", "host": t, "raw": t}

    # Domain
    return {"kind": "domain", "host": t, "raw": t}

def resolve_domain_to_ips(host: str) -> list[str]:
    ips = set()
    for family, _, _, _, sockaddr in socket.getaddrinfo(host, None, socket.AF_INET):
        if family == socket.AF_INET:
            ips.add(sockaddr[0])
    return sorted(ips)

def expand_to_ips(target: str, max_hosts: int = MAX_HOSTS) -> tuple[list[str], str]:
    """
    Returns (ips, requested_target_normalized)
    """
    meta = normalize_target_input(target)

    if meta["kind"] in ("domain", "url"):
        ips = resolve_domain_to_ips(meta["host"])
        if not ips:
            raise ValueError(f"Could not resolve: {target}")
        # MVP: scan resolved IPs but still enforce limit
        if len(ips) > max_hosts:
            raise ValueError(f"Too many resolved IPs ({len(ips)}). Max {max_hosts}.")
        return ips, meta["raw"]

    if meta["kind"] == "ip":
        return [meta["host"]], meta["raw"]

    if meta["kind"] == "cidr":
        net = ipaddress.IPv4Network(meta["raw"], strict=False)
        # hosts() excludes network/broadcast
        ips = [str(ip) for ip in net.hosts()]
        if len(ips) > max_hosts:
            raise ValueError(f"CIDR too large ({len(ips)} hosts). Max {max_hosts}.")
        return ips, meta["raw"]

    if meta["kind"] == "range":
        a = ipaddress.IPv4Address(meta["start"])
        b = ipaddress.IPv4Address(meta["end"])
        if int(a) > int(b):
            a, b = b, a  # auto-swap
        count = int(b) - int(a) + 1
        if count > max_hosts:
            raise ValueError(f"Range too large ({count} IPs). Max {max_hosts}.")
        ips = [str(ipaddress.IPv4Address(int(a) + i)) for i in range(count)]
        return ips, meta["raw"]

    raise ValueError("Unsupported target")
