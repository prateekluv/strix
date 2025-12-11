"""Cloud service configuration and settings."""

from pathlib import Path

from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    """Application settings loaded from environment variables."""

    model_config = SettingsConfigDict(env_file=".env", env_file_encoding="utf-8")

    # Database configuration
    database_url: str = "sqlite:///./strix_cloud.db"
    redis_url: str = "redis://localhost:6379/0"

    # Security configuration
    secret_key: str = ""
    debug: bool = False

    # Storage configuration
    storage_root: Path = Path("./storage")

    # Server configuration
    host: str = "0.0.0.0"
    port: int = 8000
    workers: int = 1

    # LLM defaults per organization
    default_llm_provider: str = "openai"
    default_llm_model: str = "gpt-4"


def get_settings() -> Settings:
    """Get the current application settings."""
    return Settings()
