from __future__ import annotations
from datetime import datetime, timezone
import uuid
from app.db.opensearch import get_client
from app.core.config import settings
from opensearchpy.exceptions import NotFoundError

def now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()

#def upsert_assets_current(asset_id: str, doc: dict) -> None:
#    os = get_client()
#    os.index(index=settings.INDEX_ASSETS, id=asset_id, body=doc, refresh=True)

def upsert_assets_current(asset_id: str, new_doc: dict) -> None:
    os = get_client()

    # Try to fetch existing doc to preserve first_seen
    try:
        old = os.get(index=settings.INDEX_ASSETS, id=asset_id)
        old_src = old.get("_source", {}) or {}
        first_seen = old_src.get("first_seen") or new_doc.get("first_seen")
    except Exception:
        first_seen = new_doc.get("first_seen")

    # Always update last_seen to "now"
    new_doc["first_seen"] = first_seen

    os.index(index=settings.INDEX_ASSETS, id=asset_id, body=new_doc, refresh=True)

def append_observation(doc: dict) -> str:
    os = get_client()
    obs_id = doc.get("obs_id") or str(uuid.uuid4())
    os.index(index=settings.INDEX_OBS, id=obs_id, body={**doc, "obs_id": obs_id}, refresh=True)
    return obs_id

def build_asset_doc(asset_id: str, target_input: str, ip: str, scan_result: dict) -> dict:
    # very simple device_type inference
    device_type = None
    for s in scan_result.get("services", []):
        http = s.get("http") or {}
        server = http.get("server")
        if server:
            device_type = server.split("/")[0].lower()
            break

    ts = now_iso()
    return {
        "asset_id": asset_id,
        "ip": ip,
        "hostname": None,
        "tags": ["on_demand"],
        "env": "local",
        "owner": None,

        "device_type": device_type,
        "device_vendor": None,
        "device_model": None,

        "open_ports": scan_result.get("open_ports", []),

        "risk_score": 0,
        "risk_level": "info",
        "risk_reasons": [],

        "first_seen": ts,
        "last_seen": ts,

        "services": scan_result.get("services", []),
        "findings": scan_result.get("findings", []),

        "meta": {
            "target_input": target_input
        }
    }

def build_observation_doc(asset_id: str, ip: str, scan_id: str, source: str, scan_result: dict) -> dict:
    return {
        "obs_id": str(uuid.uuid4()),
        "scan_id": scan_id,
        "source": source,
        "asset_id": asset_id,
        "ip": ip,
        "timestamp": now_iso(),
        "services": scan_result.get("services", []),
        "findings": scan_result.get("findings", [])
    }
