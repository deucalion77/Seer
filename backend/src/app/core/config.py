from pydantic_settings import BaseSettings, SettingsConfigDict

class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", extra="ignore")

    OPENSEARCH_URL: str = "http://localhost:9200"
    INDEX_ASSETS: str = "assets_current"
    INDEX_OBS: str = "observations"

settings = Settings()