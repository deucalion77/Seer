from __future__ import annotations
import socket
from urllib.parse import urlparse

def normalize_target(target: str) -> dict:
    """
    Accepts: IP, domain, or URL.
    Returns: { "input": ..., "kind": "ip|domain|url", "host": ..., "port_hint": int|None }
    """
    t = target.strip()

    # If it looks like a URL, parse it
    if "://" in t:
        u = urlparse(t)
        host = u.hostname or ""
        port_hint = u.port
        return {"input": t, "kind": "url", "host": host, "port_hint": port_hint, "scheme": u.scheme}

    # Try IP
    try:
        socket.inet_pton(socket.AF_INET, t)
        return {"input": t, "kind": "ip", "host": t, "port_hint": None, "scheme": None}
    except OSError:
        pass

    # Otherwise treat as domain
    return {"input": t, "kind": "domain", "host": t, "port_hint": None, "scheme": None}

def resolve_host_to_ips(host: str) -> list[str]:
    """
    Resolve host -> list of IPv4 addresses (MVP).
    """
    ips: set[str] = set()
    for family, _, _, _, sockaddr in socket.getaddrinfo(host, None, socket.AF_INET):
        if family == socket.AF_INET:
            ips.add(sockaddr[0])
    return sorted(ips)
