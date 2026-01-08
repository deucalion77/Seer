from fastapi import APIRouter, Query
from app.db.opensearch import get_client
from app.core.config import settings

router = APIRouter()

@router.get("/search")
def search(q: str = Query(..., description="IP, hostname, keyword")):
    os = get_client()

    body = {
        "size": 50,
        "query": {
            "bool": {
                "should": [
                    {"term": {"ip": q}},
                    {"term": {"hostname": q}},
                    {"match": {"hostname.text": q}},
                    {"match": {"services.banner_sample": q}},
                    {"term": {"findings.cve_id": q}},
                    {"match": {"findings.title": q}},
                    {"match": {"findings.type": q}}
                ],
                "minimum_should_match": 1
            }
        },
        "sort": [{"risk_score": "desc"}, {"last_seen": "desc"}]
    }

    res = os.search(index=settings.INDEX_ASSETS, body=body)
    hits = [h["_source"] | {"_id": h["_id"]} for h in res["hits"]["hits"]]
    return {"count": len(hits), "results": hits}