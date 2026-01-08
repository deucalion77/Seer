from __future__ import annotations
from datetime import datetime, timezone
from app.db.opensearch import get_client

def now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()

def create_scan_session(scan_id: str, requested_target: str, mode: str) -> None:
    os = get_client()
    doc = {
        "scan_id": scan_id,
        "requested_target": requested_target,
        "mode": mode,
        "status": "queued",
        "start_time": now_iso(),
        "end_time": None,
        "error": None,
        "ips_total": 0,
        "ips_scanned": 0,
        "devices_found": 0,
        "ports_checked": 0,
    }
    os.index(index="scan_sessions", id=scan_id, body=doc, refresh=True)

def update_scan_session(scan_id: str, patch: dict) -> None:
    os = get_client()
    os.update(index="scan_sessions", id=scan_id, body={"doc": patch}, refresh=True)

def store_scan_result(scan_id: str, ip: str, device_type: str | None, open_ports: list[int], services: list[dict]) -> None:
    os = get_client()
    doc = {
        "scan_id": scan_id,
        "ip": ip,
        "timestamp": now_iso(),
        "device_type": device_type,
        "open_ports": open_ports,
        "services": services,
    }
    # unique per scan+ip
    doc_id = f"{scan_id}:{ip}"
    os.index(index="scan_results", id=doc_id, body=doc, refresh=True)

def get_scan_session(scan_id: str) -> dict | None:
    os = get_client()
    try:
        return os.get(index="scan_sessions", id=scan_id)["_source"]
    except Exception:
        return None

def list_scan_results(scan_id: str, size: int = 200) -> list[dict]:
    os = get_client()
    resp = os.search(
        index="scan_results",
        body={
            "size": size,
            "query": {"term": {"scan_id": scan_id}},
            "sort": [{"ip": {"order": "asc"}}]
        },
    )
    return [h["_source"] for h in resp.get("hits", {}).get("hits", [])]
