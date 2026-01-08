from pydantic import BaseModel, Field
from typing import Optional, Dict, Any, List, Literal

ScanMode = Literal["silent", "quick"]

class ScanOptions(BaseModel):
    port_scan: bool = True
    http: bool = True
    tls: bool = True
    ssh: bool = True

class ScanRequest(BaseModel):
    target: str = Field(..., description="IP, domain, or URL")
    mode: ScanMode = "quick"
    options: ScanOptions = ScanOptions()
    # MVP guardrails:
    max_ports: int = Field(100, ge=10, le=200, description="Top ports to scan (MVP limit)")
    concurrency: int = Field(80, ge=10, le=200, description="Connection concurrency cap")
    timeout_s: float = Field(1.5, ge=0.5, le=5.0, description="Per-connection timeout seconds")

class ScanStatusResponse(BaseModel):
    scan_id: str
    status: Literal["queued", "running", "done", "error"]
    error: Optional[str] = None
    result: Optional[Dict[str, Any]] = None
