"""
FastAPI Uygulama create_app() fonksiyonu:
  - Middleware'leri kayıt eder
  - Router'ları bağlar
  - Exception handler'ları tanımlar
  - Lifespan (startup/shutdown) yönetir
  - Logging'i başlatır
Çalıştırma:      uvicorn firewall.api.app:app --reload
"""

from __future__ import annotations

import logging
import sys
import time
from collections.abc import AsyncGenerator
from contextlib import asynccontextmanager

import structlog
from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from slowapi import Limiter, _rate_limit_exceeded_handler
from slowapi.errors import RateLimitExceeded
from slowapi.middleware import SlowAPIMiddleware
from slowapi.util import get_remote_address

from firewall.api.dependencies import get_ensemble, get_settings, reset_ensemble
from firewall.api.middleware import (
    RequestLoggingMiddleware,
    SecurityHeadersMiddleware,
)
from firewall.api.routes import root_router, v1_router
from firewall.core.config import Settings
from firewall.core.exceptions import FirewallError

# Yapılandırılmış Loglama Kurulumu

def configure_logging(settings: Settings) -> None:
    """structlog + stdlib logging entegrasyonu."""

    log_level = getattr(logging, settings.log.level, logging.INFO)

    shared_processors: list = [
        structlog.contextvars.merge_contextvars,
        structlog.stdlib.add_log_level,
        structlog.stdlib.add_logger_name,
        structlog.processors.TimeStamper(fmt="iso"),
        structlog.processors.StackInfoRenderer(),
    ]

    if settings.log.format == "json":
        renderer = structlog.processors.JSONRenderer()
    else:
        renderer = structlog.dev.ConsoleRenderer(colors=True)

    structlog.configure(
        processors=shared_processors + [
            structlog.stdlib.ProcessorFormatter.wrap_for_formatter,
        ],
        wrapper_class=structlog.make_filtering_bound_logger(log_level),
        context_class=dict,
        logger_factory=structlog.stdlib.LoggerFactory(),
        cache_logger_on_first_use=True,
    )

    formatter = structlog.stdlib.ProcessorFormatter(
        processor=renderer,
        foreign_pre_chain=shared_processors,
    )

    handler = logging.StreamHandler(sys.stdout)
    handler.setFormatter(formatter)

    root_logger = logging.getLogger()
    root_logger.handlers = [handler]
    root_logger.setLevel(log_level)

    # Gürültülü library loglarını sustur
    for noisy_lib in ("uvicorn.access", "httpx", "httpcore", "anthropic"):
        logging.getLogger(noisy_lib).setLevel(logging.WARNING)

# Lifespan (Startup / Shutdown)

@asynccontextmanager
async def lifespan(app: FastAPI) -> AsyncGenerator[None, None]:
    """
    Startup:  dedektörleri ısıt, bağlantıları kur
    Shutdown: kaynakları serbest bırak
    """
    settings = get_settings()
    configure_logging(settings)

    log = structlog.get_logger("lifespan")
    log.info("firewall.starting", env=settings.app_env, version="1.0.0")
    log.info("firewall.config\n" + settings.display())

    # Ensemble'ı ısıt (lazy init'i startup'a çek)
    ensemble = get_ensemble(settings)
    health   = await ensemble.health_check()
    log.info("firewall.detectors_ready", health=health)

    _startup_time = time.time()

    yield  # ← uygulama burada çalışır

    log.info(
        "firewall.shutting_down",
        uptime_seconds=round(time.time() - _startup_time, 1),
    )
    reset_ensemble()

# Rate Limiter

limiter = Limiter(
    key_func=get_remote_address,
    default_limits=["200/minute"],
    storage_uri="memory://",    # Prod: "redis://localhost:6379"
)

# Uygulama Fabrikası

def create_app(settings: Settings | None = None) -> FastAPI:
    """
    FastAPI uygulamasını oluşturur ve yapılandırır.
    Test ortamında özel settings geçilebilir.
    """
    cfg = settings or get_settings()

    app = FastAPI(
        title="LLM Security Firewall",
        description=(
            "Production-grade Prompt Injection Detector.\n\n"
            "**OWASP LLM Top 10** uyumlu üç katmanlı güvenlik duvarı:\n"
            "- Regex pattern matching\n"
            "- ML sınıflandırıcı\n"
            "- LLM Judge (Claude-as-judge)\n\n"
            "Her istek **BLOCK / WARN / ALLOW** kararı ve ayrıntılı tehdit raporu alır."
        ),
        version="1.0.0",
        docs_url="/docs",
        redoc_url="/redoc",
        openapi_url="/openapi.json",
        lifespan=lifespan,
        # Production'da doc'ları kapat
        # docs_url=None if cfg.is_production else "/docs",
    )

    # State 
    app.state.limiter = limiter

    # Middleware
    # 1. Rate limiter (en dışta — flooda karşı ilk bariyer)
    app.add_middleware(SlowAPIMiddleware)

    # 2. CORS
    app.add_middleware(
        CORSMiddleware,
        allow_origins=cfg.cors_origins,
        allow_credentials=True,
        allow_methods=["GET", "POST"],
        allow_headers=["Content-Type", "X-API-Key", "X-Request-ID"],
        expose_headers=["X-Request-ID", "X-Process-Time-Ms"],
    )

    # 3. İstek loglama
    app.add_middleware(RequestLoggingMiddleware)

    # 4. Güvenlik header'ları (en içte — her yanıta eklenir)
    app.add_middleware(SecurityHeadersMiddleware)

    # Exception Handlers
    app.add_exception_handler(RateLimitExceeded, _rate_limit_exceeded_handler)
    app.add_exception_handler(FirewallError, _firewall_error_handler)
    app.add_exception_handler(RequestValidationError, _validation_error_handler)
    app.add_exception_handler(Exception, _unhandled_error_handler)

    # Routers
    app.include_router(root_router)
    app.include_router(v1_router)

    return app

# Exception Handler Fonk

async def _firewall_error_handler(request: Request, exc: FirewallError) -> JSONResponse:
    return JSONResponse(
        status_code=exc.status_code,
        content=exc.to_dict(),
    )


async def _validation_error_handler(
    request: Request,
    exc: RequestValidationError,
) -> JSONResponse:
    errors = exc.errors()
    first  = errors[0] if errors else {}
    return JSONResponse(
        status_code=422,
        content={
            "error":   "INPUT_VALIDATION_ERROR",
            "message": f"Validation failed: {first.get('msg', 'unknown')}",
            "detail":  {"errors": errors},
        },
    )


async def _unhandled_error_handler(request: Request, exc: Exception) -> JSONResponse:
    log = structlog.get_logger("error_handler")
    log.error(
        "unhandled_exception",
        path=request.url.path,
        error=str(exc),
        exc_info=True,
    )
    return JSONResponse(
        status_code=500,
        content={
            "error":   "INTERNAL_ERROR",
            "message": "An unexpected error occurred. Please try again.",
        },
    )

# Singleton Uygulama Örneği (uvicorn)

app = create_app()

# CLI Giriş Noktası

def main() -> None:
    """make dev / firewall CLI komutu için giriş noktası."""
    import uvicorn
    settings = get_settings()
    uvicorn.run(
        "firewall.api.app:app",
        host=settings.app_host,
        port=settings.app_port,
        reload=settings.is_development,
        log_config=None,  # structlog yönetiyor
        access_log=False,
    )


if __name__ == "__main__":
    main()