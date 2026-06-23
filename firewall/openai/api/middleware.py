"""
FastAPI Middleware Katmanı.
Yüklenen middleware'ler (dıştan içe sırayla):
    1. SecurityHeadersMiddleware  — HTTP güvenlik başlıkları
    2. RequestLoggingMiddleware   — Yapılandırılmış istek/yanıt loglama
    3. SlowAPI (rate limiter)     — app.py içinde eklenir
"""

from __future__ import annotations

import time
import uuid
from typing import Callable

import structlog
from fastapi import Request, Response
from starlette.middleware.base import BaseHTTPMiddleware
from starlette.types import ASGIApp

logger = structlog.get_logger(__name__)

# 1. Güvenlik Headers

class SecurityHeadersMiddleware(BaseHTTPMiddleware):
    """
    Her yanıta HTTP güvenlik header'ları ekler.
    OWASP Secure Headers Project önerilerine göre yapılandırılmıştır.
    """

    SECURITY_HEADERS = {
        "X-Content-Type-Options":    "nosniff",
        "X-Frame-Options":           "DENY",
        "X-XSS-Protection":          "1; mode=block",
        "Referrer-Policy":           "strict-origin-when-cross-origin",
        "Content-Security-Policy":   "default-src 'none'; frame-ancestors 'none'",
        "Permissions-Policy":        "geolocation=(), microphone=(), camera=()",
        "Cache-Control":             "no-store",
        "Strict-Transport-Security": "max-age=63072000; includeSubDomains; preload",
    }

    async def dispatch(self, request: Request, call_next: Callable) -> Response:
        response: Response = await call_next(request)
        for header, value in self.SECURITY_HEADERS.items():
            response.headers[header] = value
        return response

# 2. İstek Loglama + Request ID

class RequestLoggingMiddleware(BaseHTTPMiddleware):
    """
    Her HTTP isteği için yapılandırılmış JSON logu yazar.
    X-Request-ID header'ı ile istek takibi sağlar.
    """

    SKIP_PATHS = {"/health", "/metrics", "/favicon.ico"}

    async def dispatch(self, request: Request, call_next: Callable) -> Response:
        # Sağlık kontrol endpoint'lerini loglamayı atla
        if request.url.path in self.SKIP_PATHS:
            return await call_next(request)

        # Request ID oluştur veya mevcut olanı al
        request_id = (
            request.headers.get("X-Request-ID")
            or f"req_{uuid.uuid4().hex[:12]}"
        )

        # State'e kaydet — route handler'lardan erişilebilir
        request.state.request_id = request_id

        start = time.perf_counter()

        # Yapılandırılmış logger bağlamı
        bound_logger = logger.bind(
            request_id=request_id,
            method=request.method,
            path=request.url.path,
            client_ip=self._get_ip(request),
            user_agent=request.headers.get("User-Agent", "")[:100],
        )

        bound_logger.info("http.request")

        try:
            response: Response = await call_next(request)
        except Exception as exc:
            duration_ms = (time.perf_counter() - start) * 1000
            bound_logger.error(
                "http.error",
                status_code=500,
                duration_ms=round(duration_ms, 2),
                error=str(exc),
                exc_info=True,
            )
            raise

        duration_ms = (time.perf_counter() - start) * 1000

        log_level = "warning" if response.status_code >= 400 else "info"
        getattr(bound_logger, log_level)(
            "http.response",
            status_code=response.status_code,
            duration_ms=round(duration_ms, 2),
            content_length=response.headers.get("content-length", 0),
        )

        # Yanıta da ekle
        response.headers["X-Request-ID"] = request_id
        response.headers["X-Process-Time-Ms"] = str(round(duration_ms, 2))

        return response

    @staticmethod
    def _get_ip(request: Request) -> str:
        forwarded = request.headers.get("X-Forwarded-For")
        if forwarded:
            return forwarded.split(",")[0].strip()
        return request.client.host if request.client else "unknown"

# 3. Rate Limit Hata İşleyici 

async def rate_limit_exceeded_handler(request: Request, exc: Exception) -> Response:
    """
    SlowAPI rate limit aşıldığında standart JSON hata yanıtı döndürür.
    app.py'de exception_handler olarak kaydedilir.
    """
    from fastapi.responses import JSONResponse
    from slowapi.errors import RateLimitExceeded

    if isinstance(exc, RateLimitExceeded):
        return JSONResponse(
            status_code=429,
            content={
                "error":   "RATE_LIMIT_EXCEEDED",
                "message": f"Rate limit exceeded: {exc.detail}",
                "detail":  {"retry_after_seconds": 60},
            },
            headers={"Retry-After": "60"},
        )
    # Fallback
    return JSONResponse(
        status_code=500,
        content={"error": "INTERNAL_ERROR", "message": "Unexpected error"},
    )