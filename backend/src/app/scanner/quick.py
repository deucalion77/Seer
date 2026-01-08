from __future__ import annotations
import asyncio
import ssl
import re
from datetime import datetime, timezone
from typing import Optional

TOP_PORTS_100 = [
    80, 443, 22, 21, 25, 53, 110, 139, 143, 445,
    3389, 3306, 5432, 6379, 27017, 9200, 5601, 8080, 8443, 8000,
    111, 135, 161, 389, 636, 1433, 1521, 2049, 5900, 5938,
    5000, 5001, 7070, 8888, 9090, 10000, 11211, 1883, 8883, 5683,
] + list(range(8001, 8021))  # keep MVP reasonable

def pick_ports(max_ports: int) -> list[int]:
    ports = TOP_PORTS_100[:]
    # Ensure we have enough ports if max_ports > len(list)
    ports = ports[:max_ports]
    return ports

async def tcp_connect(ip: str, port: int, timeout_s: float) -> bool:
    try:
        await asyncio.wait_for(asyncio.open_connection(ip, port), timeout=timeout_s)
        return True
    except Exception:
        return False

async def scan_ports(ip: str, ports: list[int], concurrency: int, timeout_s: float) -> list[int]:
    sem = asyncio.Semaphore(concurrency)
    open_ports: list[int] = []

    async def worker(p: int):
        async with sem:
            ok = await tcp_connect(ip, p, timeout_s)
            if ok:
                open_ports.append(p)

    await asyncio.gather(*(worker(p) for p in ports))
    return sorted(set(open_ports))

async def grab_ssh_banner(ip: str, timeout_s: float) -> Optional[str]:
    try:
        reader, writer = await asyncio.wait_for(asyncio.open_connection(ip, 22), timeout=timeout_s)
        data = await asyncio.wait_for(reader.readline(), timeout=timeout_s)
        writer.close()
        return data.decode(errors="ignore").strip()[:200] if data else None
    except Exception:
        return None

async def http_probe(ip: str, port: int, timeout_s: float) -> dict:
    """
    Very light HTTP probe: send HEAD then GET / if needed. Extract Server header and <title>.
    """
    result = {"status": None, "server": None, "title": None}
    try:
        reader, writer = await asyncio.wait_for(asyncio.open_connection(ip, port), timeout=timeout_s)

        req = (
            "HEAD / HTTP/1.1\r\n"
            f"Host: {ip}\r\n"
            "User-Agent: Seer/0.1\r\n"
            "Connection: close\r\n\r\n"
        )
        writer.write(req.encode())
        await writer.drain()

        raw = await asyncio.wait_for(reader.read(4096), timeout=timeout_s)
        text = raw.decode(errors="ignore")

        # status
        m = re.search(r"HTTP/\d\.\d\s+(\d+)", text)
        if m:
            result["status"] = int(m.group(1))

        # server header
        m = re.search(r"\nServer:\s*([^\r\n]+)", text, re.IGNORECASE)
        if m:
            result["server"] = m.group(1).strip()[:120]

        writer.close()

        # If we didn't get a title (HEAD won't), try a tiny GET for title
        if port in (80, 8080, 8000, 8888, 5000, 5601, 9200) or port == 443:
            # Only GET if port is likely web
            reader2, writer2 = await asyncio.wait_for(asyncio.open_connection(ip, port), timeout=timeout_s)
            req2 = (
                "GET / HTTP/1.1\r\n"
                f"Host: {ip}\r\n"
                "User-Agent: Seer/0.1\r\n"
                "Connection: close\r\n\r\n"
            )
            writer2.write(req2.encode())
            await writer2.drain()
            raw2 = await asyncio.wait_for(reader2.read(8192), timeout=timeout_s)
            html = raw2.decode(errors="ignore")
            mt = re.search(r"<title[^>]*>(.*?)</title>", html, re.IGNORECASE | re.DOTALL)
            if mt:
                title = re.sub(r"\s+", " ", mt.group(1)).strip()
                result["title"] = title[:160]
            writer2.close()

        return result
    except Exception:
        return result

async def tls_probe(ip: str, timeout_s: float) -> dict:
    """
    Light TLS probe on 443: cert CN/issuer/SAN/expiry.
    """
    out = {"cn": None, "issuer": None, "san": None, "not_after": None}
    try:
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE

        reader, writer = await asyncio.wait_for(
            asyncio.open_connection(ip, 443, ssl=ctx, server_hostname=ip),
            timeout=timeout_s
        )

        ssl_obj = writer.get_extra_info("ssl_object")
        if ssl_obj:
            cert = ssl_obj.getpeercert()
            # subject CN
            subj = cert.get("subject", [])
            cn = None
            for tup in subj:
                for k, v in tup:
                    if k.lower() == "commonname":
                        cn = v
            out["cn"] = cn

            # issuer
            issuer = cert.get("issuer", [])
            issuer_str_parts = []
            for tup in issuer:
                for k, v in tup:
                    issuer_str_parts.append(f"{k}={v}")
            out["issuer"] = ", ".join(issuer_str_parts)[:200] if issuer_str_parts else None

            # SAN
            san = cert.get("subjectAltName", [])
            san_list = [v for (k, v) in san if k.lower() == "dns"]
            out["san"] = san_list[:10] if san_list else None

            # expiry
            na = cert.get("notAfter")
            if na:
                # format like "Jun  1 12:00:00 2026 GMT"
                dt = datetime.strptime(na, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
                out["not_after"] = dt.isoformat()

        writer.close()
        return out
    except Exception:
        return out

async def quick_scan(ip: str, max_ports: int, concurrency: int, timeout_s: float, do_http: bool, do_tls: bool, do_ssh: bool) -> dict:
    ports = pick_ports(max_ports)
    open_ports = await scan_ports(ip, ports, concurrency, timeout_s)

    services = []
    # Basic service objects
    for p in open_ports:
        svc = {
            "service_id": f"tcp/{p}",
            "port": p,
            "proto": "tcp",
            "service_guess": None,
            "product": None,
            "version": None,
            "banner_hash": None,
            "banner_sample": None,
            "http": None,
            "tls": None,
            "ssh": None,
        }
        services.append(svc)

    # HTTP probe on common web ports that are open
    if do_http:
        web_ports = [p for p in open_ports if p in (80, 8080, 8000, 8888, 5000, 5601, 9200, 8443)]
        for p in web_ports:
            http = await http_probe(ip, p, timeout_s)
            for svc in services:
                if svc["port"] == p:
                    svc["http"] = http
                    # heuristics
                    if http.get("server"):
                        svc["product"] = http["server"].split("/")[0].strip()[:40]
                    svc["service_guess"] = "http"

    # TLS probe on 443 if open
    if do_tls and 443 in open_ports:
        tls = await tls_probe(ip, timeout_s)
        for svc in services:
            if svc["port"] == 443:
                svc["tls"] = tls
                svc["service_guess"] = (svc["service_guess"] or "https")

    # SSH banner on 22 if open
    if do_ssh and 22 in open_ports:
        banner = await grab_ssh_banner(ip, timeout_s)
        for svc in services:
            if svc["port"] == 22:
                svc["ssh"] = {"banner": banner}
                svc["service_guess"] = "ssh"
                svc["banner_sample"] = banner

    return {
        "ip": ip,
        "open_ports": open_ports,
        "services": services,
        "findings": []  # MVP: we’ll add enrichment later
    }
