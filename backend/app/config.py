"""Application configuration using Pydantic Settings."""

from functools import lru_cache
from typing import List
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    """Application settings loaded from environment variables or .env file."""

    APP_NAME: str = "KavachUPI"
    ENVIRONMENT: str = "development"
    DEBUG: bool = True

    # PostgreSQL primary; SQLite fallback for local dev/testing
    DATABASE_URL: str = "sqlite:///./kavachupi_dev.db"

    JWT_SECRET_KEY: str = "dev-only-secret-key-change-in-production-32chars"
    JWT_ALGORITHM: str = "HS256"
    ACCESS_TOKEN_EXPIRE_MINUTES: int = 60

    CORS_ORIGINS: str = "http://localhost:5173,http://127.0.0.1:5173"

    # Module 4: Pretrained Hugging Face Kavach Scam Classifier (ONNX Runtime)
    SCAM_MODEL_REPO_ID: str = "shravan37/kavach-scam-classifier"
    SCAM_MODEL_DIR: str = ""  # Optional local override directory containing kavach.int8.onnx & sentencepiece.bpe.model
    SCAM_MODEL_THRESHOLD: float = 0.35
    SCAM_MAX_MESSAGE_LENGTH: int = 2000
    SCAM_AUTO_DOWNLOAD: bool = True

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )

    @property
    def cors_origins_list(self) -> List[str]:
        return [origin.strip() for origin in self.CORS_ORIGINS.split(",") if origin.strip()]


@lru_cache
def get_settings() -> Settings:
    return Settings()
