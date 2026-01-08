from __future__ import annotations
import asyncio
import uuid
from fastapi import APIRouter, HTTPException
from pydantic import BaseModel, Field
from typing import Literal

from app.scanner.expand import expand_to_ips, MAX_HOSTS
from app.scanner.quick import quick_scan, pick_ports
from app.services.scan_store import (
    create_scan_session, update_scan_session, store_scan_result,
    get_scan_session, list_scan_results
)
from app.services.indexer import build_asset_doc, build_observation_doc, upsert_assets_current, append_observation

router = APIRouter()

class ScanCreateRequest(BaseModel):
    target: str = Field(..., description="IP, domain/URL, CIDR, or start-end range")
    mode: Literal["silent", "quick"] = "quick"
    options: dict = Field(default_factory=lambda: {"http": True, "tls": True, "ssh": True})
    max_hosts: int = Field(256, ge=1, le=256)

class ScanCreateResponse(BaseModel):
    scan_id: str
    status: str

@router.post("/scans", response_model=ScanCreateResponse)
async def create_scan(req: ScanCreateRequest):
    # Safety/guardrail (you should only scan assets you own or are authorized to test)
    ips, requested = expand_to_ips(req.target, max_hosts=min(req.max_hosts, MAX_HOSTS))

    scan_id = str(uuid.uuid4())
    create_scan_session(scan_id=scan_id, requested_target=requested, mode=req.mode)
    update_scan_session(scan_id, {"status": "running", "ips_total": len(ips), "ips_scanned": 0, "devices_found": 0, "ports_checked": 0})

    asyncio.create_task(_run_range_scan(scan_id, ips, req))
    return ScanCreateResponse(scan_id=scan_id, status="running")

@router.get("/scans/{scan_id}")
def scan_status(scan_id: str):
    s = get_scan_session(scan_id)
    if not s:
        raise HTTPException(status_code=404, detail="scan_id not found")
    return s

@router.get("/scans/{scan_id}/results")
def scan_results(scan_id: str, size: int = 200):
    s = get_scan_session(scan_id)
    if not s:
        raise HTTPException(status_code=404, detail="scan_id not found")
    return {"scan_id": scan_id, "results": list_scan_results(scan_id, size=size)}

async def _run_range_scan(scan_id: str, ips: list[str], req: ScanCreateRequest):
    try:
        # mode tuning
        if req.mode == "silent":
            max_ports = 50
            concurrency = 40
            timeout_s = 2.0
        else:
            max_ports = 100
            concurrency = 80
            timeout_s = 1.5

        ports_per_host = len(pick_ports(max_ports))
        ips_scanned = 0
        devices_found = 0

        for ip in ips:
            scan_result = await quick_scan(
                ip=ip,
                max_ports=max_ports,
                concurrency=concurrency,
                timeout_s=timeout_s,
                do_http=bool(req.options.get("http", True)),
                do_tls=bool(req.options.get("tls", True)),
                do_ssh=bool(req.options.get("ssh", True)),
            )

            ips_scanned += 1
            open_ports = scan_result.get("open_ports", [])
            if open_ports:
                devices_found += 1

            # derive device_type quickly (same heuristic you used)
            device_type = None
            for s in scan_result.get("services", []):
                http = s.get("http") or {}
                server = http.get("server")
                if server:
                    device_type = server.split("/")[0].lower()
                    break

            # store per-scan table row
            store_scan_result(
                scan_id=scan_id,
                ip=ip,
                device_type=device_type,
                open_ports=open_ports,
                services=[{"port": s["port"], "proto": s["proto"], "service_guess": s["service_guess"], "product": s.get("product"), "version": s.get("version")} for s in scan_result.get("services", [])],
            )

            # also store into assets_current + observations (so DB page gets populated)
            asset_id = ip
            asset_doc = build_asset_doc(asset_id=asset_id, target_input=req.target, ip=ip, scan_result=scan_result)
            obs_doc = build_observation_doc(asset_id=asset_id, ip=ip, scan_id=scan_id, source="range_scan", scan_result=scan_result)
            upsert_assets_current(asset_id, asset_doc)
            append_observation(obs_doc)

            # update session counters
            update_scan_session(scan_id, {
                "ips_scanned": ips_scanned,
                "devices_found": devices_found,
                "ports_checked": ips_scanned * ports_per_host,
            })

        update_scan_session(scan_id, {"status": "done", "end_time": __import__("app.services.scan_store").services.scan_store.now_iso()})
    except Exception as e:
        update_scan_session(scan_id, {"status": "error", "error": str(e), "end_time": __import__("app.services.scan_store").services.scan_store.now_iso()})
