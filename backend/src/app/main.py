from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from app.api.v1.health import router as health_router
from app.api.v1.search import router as search_router
from app.api.v1.assets import router as assets_router
from app.api.v1.scan import router as scan_router
from app.api.v1.scans import router as scans_router

app = FastAPI(title="Seer API", version="0.1.0")

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

app.include_router(health_router, prefix="/api/v1", tags=["health"])
app.include_router(search_router, prefix="/api/v1", tags=["search"])
app.include_router(assets_router, prefix="/api/v1", tags=["assets"])
app.include_router(scan_router, prefix="/api/v1", tags=["scan"])
app.include_router(scans_router, prefix="/api/v1", tags=["scans"])
