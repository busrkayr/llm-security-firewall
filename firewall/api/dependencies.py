"""
FastAPI Dependency Injection konteyneri.
Tüm servisler burada oluşturulur ve route'lara inject edilir.
Singleton pattern: ensemble detector uygulama ömrü boyunca tek örnektir.
"""

from __future__ import annotations

import time
from functools import lru_cache
from typing import Annotated

import structlog
from fastapi import Depends, HTTPException, Request, Security
from fastapi.security import APIKeyHeader

from firewall.core.config import Settings, get_settings
from firewall.core.exceptions import AuthenticationError
from firewall.detectors.ensemble import EnsembleDetector

logger = structlog.get_logger(__name__)

# API Key Header

API_KEY_HEADER = APIKeyHeader(name="X-API-Key", auto_error=False)

# Singleton Ensemble

_ensemble_instance: EnsembleDetector | None = None
_app_start_time: float = time.time()


def get_ensemble(
    settings: Annotated[Settings, Depends(get_settings)],
) -> EnsembleDetector:
    """
    Uygulama genelinde tek EnsembleDetector örneği döndürür.
    İlk çağrıda oluşturulur (lazy init).
    """
    global _ensemble_instance
    if _ensemble_instance is None:
        logger.info("ensemble.creating")
        _ensemble_instance = EnsembleDetector.from_settings(settings)
        logger.info("ensemble.ready")
    return _ensemble_instance


def reset_ensemble() -> None:
    """Test izolasyonu için singleton'ı sıfırla."""
    global _ensemble_instance
    _ensemble_instance = None


def get_uptime() -> float:
    return time.time() - _app_start_time

# Kimlik Doğrulama

async def verify_api_key(
    api_key: Annotated[str | None, Security(API_KEY_HEADER)],
    settings: Annotated[Settings, Depends(get_settings)],
) -> str:
    """
    X-API-Key header doğrulaması.
    Geçersiz → 401 HTTP hatası.
    Döndürür: geçerli API key'in ilk 8 karakteri (loglama için).
    """
    if not api_key:
        raise HTTPException(
            status_code=401,
            detail={
                "error":   "AUTHENTICATION_ERROR",
                "message": "X-API-Key header is required",
            },
        )

    if api_key != settings.app_api_key:
        logger.warning(
            "auth.invalid_api_key",
            hint=api_key[:4] + "****" if len(api_key) > 4 else "****",
        )
        raise HTTPException(
            status_code=401,
            detail={
                "error":   "AUTHENTICATION_ERROR",
                "message": "Invalid API key",
            },
        )

    return api_key[:8]

# İstemci IP

def get_client_ip(request: Request) -> str:
    """
    Gerçek istemci IP'sini döndürür.
    Proxy arkasındaysa X-Forwarded-For header'ına bakar.
    """
    forwarded_for = request.headers.get("X-Forwarded-For")
    if forwarded_for:
        # "client, proxy1, proxy2" → ilk değer gerçek istemci
        return forwarded_for.split(",")[0].strip()
    real_ip = request.headers.get("X-Real-IP")
    if real_ip:
        return real_ip.strip()
    if request.client:
        return request.client.host
    return "unknown"

# Tip Kısayolları

SettingsDep  = Annotated[Settings,        Depends(get_settings)]
EnsembleDep  = Annotated[EnsembleDetector, Depends(get_ensemble)]
ApiKeyDep    = Annotated[str,              Depends(verify_api_key)]
ClientIPDep  = Annotated[str,             Depends(get_client_ip)]