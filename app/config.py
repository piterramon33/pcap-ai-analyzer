"""Configuración leída de variables de entorno o de un archivo .env."""

from functools import lru_cache
from pathlib import Path

from pydantic_settings import BaseSettings, SettingsConfigDict

PROJECT_ROOT = Path(__file__).resolve().parent.parent


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=PROJECT_ROOT / ".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )

    llm_api_key: str = ""
    llm_base_url: str = "https://openrouter.ai/api/v1"
    llm_model: str = "anthropic/claude-haiku-5.5"
    llm_timeout_seconds: float = 60.0
    # Tope de tokens de la respuesta. Los modelos que razonan antes de contestar
    # gastan parte de este tope en ese razonamiento: subilo si el JSON llega cortado.
    llm_max_tokens: int = 1500

    max_upload_mb: int = 100
    # Carpeta temporal para las subidas. Vacío = carpeta temporal del sistema.
    upload_dir: str = ""

    @property
    def max_upload_bytes(self) -> int:
        return self.max_upload_mb * 1024 * 1024

    @property
    def llm_enabled(self) -> bool:
        return bool(self.llm_api_key.strip())


@lru_cache
def get_settings() -> Settings:
    return Settings()
