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

    # Modo demo: límites para publicar la app abierta a cualquiera (ver app/demo.py).
    demo_mode: bool = False
    demo_daily_llm_reports: int = 40
    demo_analyses_per_hour: int = 10
    demo_max_upload_mb: int = 5
    demo_max_packets: int = 200_000
    # Proxies de confianza delante de la app que agregan X-Forwarded-For. 0 = ignorarlo.
    demo_trusted_proxy_hops: int = 0

    @property
    def effective_upload_mb(self) -> int:
        return min(self.max_upload_mb, self.demo_max_upload_mb) if self.demo_mode else self.max_upload_mb

    @property
    def max_upload_bytes(self) -> int:
        return self.effective_upload_mb * 1024 * 1024

    @property
    def llm_enabled(self) -> bool:
        return bool(self.llm_api_key.strip())


@lru_cache
def get_settings() -> Settings:
    return Settings()
