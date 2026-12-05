"""Application configuration loaded from environment variables."""

from functools import lru_cache
from typing import List
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    APP_NAME: str = "SentinelMail Forensics"
    APP_ENV: str = "development"
    DEBUG: bool = False

    SECRET_KEY: str = "dev-only-insecure-secret-key-change-in-production-64chars"
    ALGORITHM: str = "HS256"
    ACCESS_TOKEN_EXPIRE_MINUTES: int = 60
    TOKEN_ENCRYPTION_KEY: str = ""

    DATABASE_URL: str = "sqlite:///./sentinelmail.db"
    CORS_ORIGINS: str = "http://localhost:5173,http://127.0.0.1:5173"

    GOOGLE_CLIENT_ID: str = ""
    GOOGLE_CLIENT_SECRET: str = ""
    GOOGLE_REDIRECT_URI: str = "http://localhost:8000/api/accounts/gmail/callback"

    VIRUSTOTAL_API_KEY: str = ""
    URLHAUS_API_KEY: str = ""

    GEOIP_CITY_DB_PATH: str = ""
    GEOIP_ASN_DB_PATH: str = ""

    ML_MODEL_DIR: str = "./ml_models"
    ENABLE_DISTILBERT: bool = False
    DISTILBERT_MODEL_NAME: str = "distilbert-base-uncased"

    MAX_URL_FETCH_BYTES: int = 1048576
    URL_FETCH_TIMEOUT_SECONDS: int = 8
    RATE_LIMIT_PER_MINUTE: int = 120

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )

    @property
    def cors_origins_list(self) -> List[str]:
        return [o.strip() for o in self.CORS_ORIGINS.split(",") if o.strip()]


@lru_cache
def get_settings() -> Settings:
    return Settings()
