"""
Tüm konfigürasyon ayarları ortam değişkenlerinden veya .env dosyasından okunur.
Pydantic-Settings kullanılarak tip-güvenli ve doğrulanmış erişim sağlanır.
"""

from __future__ import annotations

import secrets
from functools import lru_cache
from pathlib import Path
from typing import Annotated, Literal

from pydantic import (
    AnyHttpUrl,
    Field,
    field_validator,
    model_validator,
)
from pydantic_settings import BaseSettings, SettingsConfigDict

# Alt-konfigürasyonlar

class DatabaseSettings(BaseSettings):
    url: str = Field(
        default="sqlite+aiosqlite:///./firewall.db",
        description="Async SQLAlchemy bağlantı URL'si",
    )
    pool_size: int = Field(default=10, ge=1, le=100)
    max_overflow: int = Field(default=20, ge=0)
    pool_timeout: int = Field(default=30, ge=5)
    echo: bool = Field(default=False, description="SQL sorgularını logla (sadece dev)")

    model_config = SettingsConfigDict(env_prefix="DATABASE_")


class AnthropicSettings(BaseSettings):
    api_key: str = Field(default="", description="Anthropic API anahtarı")
    model: str = Field(
        default="claude-opus-4-5",
        description="LLM judge için kullanılacak model",
    )
    max_tokens: int = Field(default=512, ge=64, le=4096)
    timeout_seconds: int = Field(default=10, ge=1, le=60)

    model_config = SettingsConfigDict(env_prefix="ANTHROPIC_")

    @field_validator("api_key")
    @classmethod
    def validate_api_key(cls, v: str) -> str:
        if v and not v.startswith("sk-ant-"):
            raise ValueError("Anthropic API key must start with 'sk-ant-'")
        return v


class MLSettings(BaseSettings):
    model_path: Path = Field(
        default=Path("./models/classifier.joblib"),
        description="Joblib model dosyası yolu",
    )
    threshold: float = Field(
        default=0.75,
        ge=0.0,
        le=1.0,
        description="ML sınıflandırıcı karar eşiği",
    )
    batch_size: int = Field(default=32, ge=1)

    model_config = SettingsConfigDict(env_prefix="ML_")


class EnsembleSettings(BaseSettings):
    regex_weight: float = Field(default=1.0, ge=0.0, le=10.0)
    ml_weight: float = Field(default=2.0, ge=0.0, le=10.0)
    llm_weight: float = Field(default=3.0, ge=0.0, le=10.0)
    block_threshold: float = Field(default=4.0, ge=0.0)
    warn_threshold: float = Field(default=2.0, ge=0.0)

    model_config = SettingsConfigDict(env_prefix="ENSEMBLE_")

    @model_validator(mode="after")
    def warn_below_block(self) -> "EnsembleSettings":
        if self.warn_threshold >= self.block_threshold:
            raise ValueError(
                f"warn_threshold ({self.warn_threshold}) must be less than "
                f"block_threshold ({self.block_threshold})"
            )
        return self


class RateLimitSettings(BaseSettings):
    enabled: bool = Field(default=True)
    default: str = Field(
        default="100/minute",
        description="slowapi formatı: '100/minute', '1000/hour' vb.",
    )
    burst: int = Field(default=20, ge=1, description="Anlık burst izni")

    model_config = SettingsConfigDict(env_prefix="RATE_LIMIT_")


class LogSettings(BaseSettings):
    level: Literal["DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"] = "INFO"
    format: Literal["json", "console"] = "json"
    file: Path | None = Field(default=None, description="Log dosyası yolu (None = stdout)")

    model_config = SettingsConfigDict(env_prefix="LOG_")

# Ana Konfigürasyon

class Settings(BaseSettings):
    """
    Uygulama genelinde tek doğruluk kaynağı.
    `get_settings()` factory üzerinden erişin — doğrudan örnekleme yapmayın.
    """

    # Uygulama
    app_env: Literal["development", "staging", "production"] = "development"
    app_host: str = "0.0.0.0"
    app_port: int = Field(default=8000, ge=1, le=65535)
    app_secret_key: str = Field(
        default_factory=lambda: secrets.token_hex(32),
        description="JWT imzalama anahtarı",
    )
    app_api_key: str = Field(
        default_factory=lambda: secrets.token_urlsafe(32),
        description="Dahili istemci API anahtarı",
    )

    # CORS
    cors_origins: list[str] = Field(
        default=["http://localhost:3000", "http://localhost:8501"],
    )

    # Dedektör toggle'ları
    regex_enabled: bool = True
    ml_enabled: bool = True
    llm_judge_enabled: bool = True

    # Girdi limitleri
    max_input_length: int = Field(default=32_000, ge=100)

    # Alt-konfigürasyonlar (nested env prefix ile)
    # Örn: DATABASE_URL, ANTHROPIC_API_KEY, ML_THRESHOLD, vb.
    database: DatabaseSettings = Field(default_factory=DatabaseSettings)
    anthropic: AnthropicSettings = Field(default_factory=AnthropicSettings)
    ml: MLSettings = Field(default_factory=MLSettings)
    ensemble: EnsembleSettings = Field(default_factory=EnsembleSettings)
    rate_limit: RateLimitSettings = Field(default_factory=RateLimitSettings)
    log: LogSettings = Field(default_factory=LogSettings)

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        case_sensitive=False,
        extra="ignore",
        # Alt-konfigürasyonlar kendi prefix'lerini taşır
        env_nested_delimiter="__",
    )

    # Türetilmiş özellikler 

    @property
    def is_production(self) -> bool:
        return self.app_env == "production"

    @property
    def is_development(self) -> bool:
        return self.app_env == "development"

    @property
    def llm_judge_available(self) -> bool:
        """LLM judge hem etkinleştirilmiş hem API key mevcut olmalı."""
        return self.llm_judge_enabled and bool(self.anthropic.api_key)

    # Doğrulamalar 

    @model_validator(mode="after")
    def warn_missing_api_key(self) -> "Settings":
        if self.llm_judge_enabled and not self.anthropic.api_key:
            import warnings
            warnings.warn(
                "LLM_JUDGE_ENABLED=true but ANTHROPIC_API_KEY is not set. "
                "LLM judge will be disabled at runtime.",
                UserWarning,
                stacklevel=2,
            )
        return self

    @model_validator(mode="after")
    def production_checks(self) -> "Settings":
        if self.is_production:
            if self.database.echo:
                raise ValueError("DATABASE_ECHO must be false in production")
            if self.log.level == "DEBUG":
                raise ValueError("LOG_LEVEL=DEBUG is not allowed in production")
        return self

    def display(self) -> str:
        """Gizli değerleri maskeleyerek okunabilir konfigürasyon özeti döndür."""
        lines = [
            f"  app_env         = {self.app_env}",
            f"  app_host:port   = {self.app_host}:{self.app_port}",
            f"  database.url    = {self.database.url[:40]}...",
            f"  llm_judge       = {'enabled' if self.llm_judge_available else 'disabled'}",
            f"  ml_enabled      = {self.ml_enabled}",
            f"  regex_enabled   = {self.regex_enabled}",
            f"  log.level       = {self.log.level}",
            f"  log.format      = {self.log.format}",
        ]
        return "\n".join(lines)

# Singleton Factory

@lru_cache(maxsize=1)
def get_settings() -> Settings:
    """
    Uygulama başına tek bir Settings örneği döndürür.
    Test ortamında override için:
        app.dependency_overrides[get_settings] = lambda: Settings(app_env="development")
    """
    return Settings()