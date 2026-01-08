from __future__ import annotations
import asyncio
import uuid
from fastapi import APIRouter, HTTPException
from app.schemas.scan import ScanRequest, ScanStatusResponse
from app.scanner.targets import normalize_target, resolve_host_to_ips
from app.scanner.quick import quick_scan
from app.services.indexer import build_asset_doc, build_observation_doc, upsert_assets_current, append_observation

router = APIRouter()

# MVP in-memory job store (good enough for phase 1)
JOBS: dict[str, dict] = {}

@router.post("/scan", response_model=ScanStatusResponse)
async def start_scan(req: ScanRequest):
    # Guardrail: user responsibility
    # (You’ll also put this in UI later.)
    scan_id = str(uuid.uuid4())
    JOBS[scan_id] = {"status": "queued", "error": None, "result": None}

    # fire-and-forget background task (async)
    asyncio.create_task(_run_scan(scan_id, req))
    return ScanStatusResponse(scan_id=scan_id, status="running")

@router.get("/scan/{scan_id}", response_model=ScanStatusResponse)
def get_scan(scan_id: str):
    job = JOBS.get(scan_id)
    if not job:
        raise HTTPException(status_code=404, detail="scan_id not found")
    return ScanStatusResponse(scan_id=scan_id, status=job["status"], error=job["error"], result=job["result"])

async def _run_scan(scan_id: str, req: ScanRequest):
    try:
        JOBS[scan_id]["status"] = "running"

        t = normalize_target(req.target)
        host = t["host"]
        ips = [host] if t["kind"] == "ip" else resolve_host_to_ips(host)
        if not ips:
            raise RuntimeError(f"Could not resolve target: {req.target}")

        # MVP: scan first IP only (avoids “internet-scale” behavior)
        ip = ips[0]

        # Mode tuning
        if req.mode == "silent":
            max_ports = min(req.max_ports, 50)
            concurrency = min(req.concurrency, 40)
            timeout_s = max(req.timeout_s, 2.0)
        else:
            max_ports = req.max_ports
            concurrency = req.concurrency
            timeout_s = req.timeout_s

        scan_result = await quick_scan(
            ip=ip,
            max_ports=max_ports,
            concurrency=concurrency,
            timeout_s=timeout_s,
            do_http=req.options.http,
            do_tls=req.options.tls,
            do_ssh=req.options.ssh
        )

        asset_id = ip  # MVP: use IP as asset_id
        asset_doc = build_asset_doc(asset_id=asset_id, target_input=req.target, ip=ip, scan_result=scan_result)
        obs_doc = build_observation_doc(asset_id=asset_id, ip=ip, scan_id=scan_id, source="on_demand", scan_result=scan_result)

        # Store in OpenSearch
        upsert_assets_current(asset_id, asset_doc)
        append_observation(obs_doc)

        JOBS[scan_id]["result"] = {"asset_id": asset_id, **scan_result}
        JOBS[scan_id]["status"] = "done"
    except Exception as e:
        JOBS[scan_id]["status"] = "error"
        JOBS[scan_id]["error"] = str(e)
