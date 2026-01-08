from fastapi import APIRouter
from app.db.opensearch import get_client

router = APIRouter()

@router.get("/health")
def health():
    os = get_client()
    info = os.info()
    return {"status": "ok", "opensearch_version": info.get("version", {}).get("number")}