from opensearchpy import OpenSearch
from app.core.config import settings

def get_client() -> OpenSearch:
    return OpenSearch(hosts=[settings.OPENSEARCH_URL])