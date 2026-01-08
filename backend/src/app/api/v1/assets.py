from fastapi import APIRouter, HTTPException
from app.db.opensearch import get_client
from app.core.config import settings

router = APIRouter()

@router.get("/assets/{asset_id}")
def get_asset(asset_id: str):
    os = get_client()
    try:
        doc = os.get(index=settings.INDEX_ASSETS, id=asset_id)
        return doc["_source"] | {"_id": doc["_id"]}
    except Exception:
        raise HTTPException(status_code=404, detail="Asset not found")