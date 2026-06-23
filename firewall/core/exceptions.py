"""
Tüm firewall hataları FirewallError'dan türer.
Bu sayede API katmanında tek bir except ile yakalanabilir.
"""

from __future__ import annotations

from typing import Any

class FirewallError(Exception):
    """Tüm firewall hatalarının tabanı."""

    def __init__(
        self,
        message: str,
        *,
        code: str = "FIREWALL_ERROR",
        status_code: int = 500,
        detail: dict[str, Any] | None = None,
    ) -> None:
        super().__init__(message)
        self.message     = message
        self.code        = code
        self.status_code = status_code
        self.detail      = detail or {}

    def to_dict(self) -> dict[str, Any]:
        return {
            "error":   self.code,
            "message": self.message,
            "detail":  self.detail,
        }

    def __repr__(self) -> str:
        return f"{self.__class__.__name__}(code={self.code!r}, message={self.message!r})"

# Konfigürasyon

class ConfigurationError(FirewallError):
    """Eksik veya geçersiz konfigürasyon."""

    def __init__(self, message: str, *, field: str | None = None) -> None:
        super().__init__(
            message,
            code="CONFIGURATION_ERROR",
            status_code=500,
            detail={"field": field} if field else {},
        )
        self.field = field

# Dedektör Hataları

class DetectorError(FirewallError):
    """Dedektör çalışma zamanı hatası."""

    def __init__(
        self,
        message: str,
        *,
        detector: str,
        recoverable: bool = True,
    ) -> None:
        super().__init__(
            message,
            code="DETECTOR_ERROR",
            status_code=502,
            detail={"detector": detector, "recoverable": recoverable},
        )
        self.detector    = detector
        self.recoverable = recoverable


class DetectorTimeoutError(DetectorError):
    """Dedektör zaman aşımı."""

    def __init__(self, detector: str, timeout_ms: int) -> None:
        super().__init__(
            f"{detector} detector timed out after {timeout_ms}ms",
            detector=detector,
            recoverable=True,
        )
        self.code       = "DETECTOR_TIMEOUT"
        self.timeout_ms = timeout_ms


class ModelNotFoundError(DetectorError):
    """ML model dosyası bulunamadı."""

    def __init__(self, model_path: str) -> None:
        super().__init__(
            f"ML model not found at: {model_path}",
            detector="ml_classifier",
            recoverable=False,
        )
        self.code       = "MODEL_NOT_FOUND"
        self.model_path = model_path


class LLMJudgeError(DetectorError):
    """LLM judge API hatası."""

    def __init__(self, message: str, *, upstream_error: str | None = None) -> None:
        super().__init__(
            message,
            detector="llm_judge",
            recoverable=True,
        )
        self.code           = "LLM_JUDGE_ERROR"
        self.upstream_error = upstream_error
        if upstream_error:
            self.detail["upstream_error"] = upstream_error

# API / Güvenlik Hataları

class AuthenticationError(FirewallError):
    """Geçersiz veya eksik API anahtarı."""

    def __init__(self, message: str = "Invalid or missing API key") -> None:
        super().__init__(
            message,
            code="AUTHENTICATION_ERROR",
            status_code=401,
        )


class AuthorizationError(FirewallError):
    """Yetki yok."""

    def __init__(self, message: str = "Access denied") -> None:
        super().__init__(
            message,
            code="AUTHORIZATION_ERROR",
            status_code=403,
        )


class RateLimitError(FirewallError):
    """İstek limiti aşıldı."""

    def __init__(
        self,
        message: str = "Rate limit exceeded",
        *,
        retry_after_seconds: int | None = None,
    ) -> None:
        super().__init__(
            message,
            code="RATE_LIMIT_EXCEEDED",
            status_code=429,
            detail={"retry_after_seconds": retry_after_seconds},
        )
        self.retry_after_seconds = retry_after_seconds

# Girdi Doğrulama Hataları

class InputValidationError(FirewallError):
    """Geçersiz istek girdisi."""

    def __init__(self, message: str, *, field: str | None = None) -> None:
        super().__init__(
            message,
            code="INPUT_VALIDATION_ERROR",
            status_code=422,
            detail={"field": field} if field else {},
        )
        self.field = field


class InputTooLargeError(InputValidationError):
    """Girdi maksimum boyutu aşıyor."""

    def __init__(self, length: int, max_length: int) -> None:
        super().__init__(
            f"Input length {length} exceeds maximum allowed length of {max_length}",
            field="text",
        )
        self.code       = "INPUT_TOO_LARGE"
        self.length     = length
        self.max_length = max_length

# Depolama Hataları

class StorageError(FirewallError):
    """Veritabanı / depolama hatası."""

    def __init__(self, message: str, *, operation: str | None = None) -> None:
        super().__init__(
            message,
            code="STORAGE_ERROR",
            status_code=503,
            detail={"operation": operation} if operation else {},
        )