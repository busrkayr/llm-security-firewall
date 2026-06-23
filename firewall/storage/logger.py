"""
Yapılandırılmış Loglama Servisi.
structlog tabanlı, her log satırı JSON formatında yayınlanır.
Güvenlik olayları için ayrı kanallar (SECURITY, AUDIT, PERFORMANCE).
Özellikler:
    - Her log kaydında request_id, dedektör adı, ortam bilgisi
    - Hassas veri maskeleme (otomatik)
    - Log rotasyonu (dosyaya yazarken)
    - Performans metrikleri kanalı
    - Güvenlik uyarısı kanalı (BLOCK kararları)
"""

from __future__ import annotations

import logging
import os
import re
import sys
from pathlib import Path
from typing import Any

import structlog
from structlog.typing import EventDict, WrappedLogger

# Hassas Veri Maskeleme Processor

# Maskelenecek alanlar
_SENSITIVE_KEYS = frozenset({
    "password", "passwd", "secret", "api_key", "apikey",
    "access_token", "refresh_token", "private_key",
    "authorization", "x-api-key", "bearer",
    "credit_card", "ssn", "social_security",
})

# Maskelenecek pattern'lar (değer içinde)
_SENSITIVE_PATTERNS = [
    (re.compile(r"sk-ant-[A-Za-z0-9\-_]{20,}", re.IGNORECASE), "sk-ant-***MASKED***"),
    (re.compile(r"Bearer\s+[A-Za-z0-9\-_\.]{20,}", re.IGNORECASE), "Bearer ***MASKED***"),
    (re.compile(r"\b[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Z|a-z]{2,}\b"), "***EMAIL***"),
    (re.compile(r"\b(?:\d[ \-]?){13,16}\b"), "***CARD***"),  # kredi kartı
]


def _mask_sensitive_value(value: str) -> str:
    """Değer string ise içindeki hassas desenleri maskeler."""
    if not isinstance(value, str) or len(value) < 8:
        return value
    for pattern, replacement in _SENSITIVE_PATTERNS:
        value = pattern.sub(replacement, value)
    return value


def mask_sensitive_data(
    logger: WrappedLogger,
    method_name: str,
    event_dict: EventDict,
) -> EventDict:
    """
    structlog processor: log event dict içindeki hassas verileri maskeler.
    """
    for key in list(event_dict.keys()):
        if key.lower().replace("-", "_") in _SENSITIVE_KEYS:
            val = event_dict[key]
            if isinstance(val, str):
                event_dict[key] = val[:4] + "***MASKED***"
            else:
                event_dict[key] = "***MASKED***"
        elif isinstance(event_dict[key], str):
            event_dict[key] = _mask_sensitive_value(event_dict[key])
        elif isinstance(event_dict[key], dict):
            # İç içe dict'lerde de maskele
            for sub_key, sub_val in event_dict[key].items():
                if sub_key.lower() in _SENSITIVE_KEYS and isinstance(sub_val, str):
                    event_dict[key][sub_key] = sub_val[:4] + "***MASKED***"
    return event_dict

# Ortam Bilgisi Processor

def add_app_context(
    logger: WrappedLogger,
    method_name: str,
    event_dict: EventDict,
) -> EventDict:
    """Her log kaydına uygulama meta bilgisi ekler."""
    event_dict.setdefault("app",     "llm-firewall")
    event_dict.setdefault("version", "1.0.0")
    event_dict.setdefault("env",     os.getenv("APP_ENV", "development"))
    return event_dict

# FirewallLogger Sınıfı

class FirewallLogger:
    """
    Uygulama genelinde kullanılan yapılandırılmış logger.

    Kullanım:
        logger = FirewallLogger.get("my_module")
        logger.security_block(
            request_id="req_abc",
            threat="PROMPT_INJECTION",
            risk=0.97,
            client_ip="192.168.1.0",
        )
    """

    # Log kanalları (Python logger isimleri)
    CHANNEL_SECURITY    = "firewall.security"
    CHANNEL_AUDIT       = "firewall.audit"
    CHANNEL_PERFORMANCE = "firewall.performance"
    CHANNEL_APP         = "firewall.app"

    def __init__(self, name: str) -> None:
        self._log = structlog.get_logger(name)
        self._security_log = structlog.get_logger(self.CHANNEL_SECURITY)
        self._audit_log    = structlog.get_logger(self.CHANNEL_AUDIT)
        self._perf_log     = structlog.get_logger(self.CHANNEL_PERFORMANCE)

    @classmethod
    def get(cls, name: str) -> "FirewallLogger":
        return cls(name)

    # Güvenlik Olayları 

    def security_block(
        self,
        *,
        request_id: str,
        threat_categories: list[str],
        owasp_ids: list[str],
        risk_score: float,
        client_ip: str | None,
        context: str,
        latency_ms: float,
    ) -> None:
        """BLOCK kararı için güvenlik logu."""
        self._security_log.warning(
            "security.block",
            request_id=request_id,
            threat_categories=threat_categories,
            owasp_ids=owasp_ids,
            risk_score=round(risk_score, 4),
            client_ip=client_ip,
            context=context,
            latency_ms=round(latency_ms, 2),
            severity="HIGH",
        )

    def security_warn(
        self,
        *,
        request_id: str,
        threat_categories: list[str],
        risk_score: float,
        client_ip: str | None,
    ) -> None:
        """WARN kararı için güvenlik logu."""
        self._security_log.info(
            "security.warn",
            request_id=request_id,
            threat_categories=threat_categories,
            risk_score=round(risk_score, 4),
            client_ip=client_ip,
            severity="MEDIUM",
        )

    def security_allow(
        self,
        *,
        request_id: str,
        risk_score: float,
    ) -> None:
        """ALLOW kararı (sadece yüksek hacimli sistemlerde DEBUG'da loglanır)."""
        self._security_log.debug(
            "security.allow",
            request_id=request_id,
            risk_score=round(risk_score, 4),
            severity="NONE",
        )

    # Performans Metrikleri 

    def perf_metric(
        self,
        *,
        detector: str,
        latency_ms: float,
        risk_score: float,
        threat_count: int,
        verdict: str,
    ) -> None:
        """Dedektör performans metriği."""
        self._perf_log.info(
            "perf.detector",
            detector=detector,
            latency_ms=round(latency_ms, 2),
            risk_score=round(risk_score, 4),
            threat_count=threat_count,
            verdict=verdict,
        )

    def perf_slow_request(
        self,
        *,
        request_id: str,
        latency_ms: float,
        threshold_ms: float,
        detectors_used: list[str],
    ) -> None:
        """Yavaş istek uyarısı."""
        self._perf_log.warning(
            "perf.slow_request",
            request_id=request_id,
            latency_ms=round(latency_ms, 2),
            threshold_ms=threshold_ms,
            detectors_used=detectors_used,
        )

    # Audit 

    def audit_saved(self, *, audit_id: str, request_id: str) -> None:
        self._audit_log.debug(
            "audit.saved",
            audit_id=audit_id,
            request_id=request_id,
        )

    def audit_purged(self, *, count: int, cutoff_days: int) -> None:
        self._audit_log.info(
            "audit.purged",
            deleted_count=count,
            cutoff_days=cutoff_days,
        )

    # Genel 

    def info(self, event: str, **kwargs: Any) -> None:
        self._log.info(event, **kwargs)

    def warning(self, event: str, **kwargs: Any) -> None:
        self._log.warning(event, **kwargs)

    def error(self, event: str, **kwargs: Any) -> None:
        self._log.error(event, **kwargs)

    def debug(self, event: str, **kwargs: Any) -> None:
        self._log.debug(event, **kwargs)

# Logging Kurulumu

def setup_logging(
    level: str = "INFO",
    fmt: str = "json",
    log_file: Path | None = None,
) -> None:
    """
    structlog + stdlib logging entegrasyonu.
    app.py lifespan'inde çağrılır — tekrar çağırılabilir (idempotent).
    """
    log_level = getattr(logging, level.upper(), logging.INFO)

    shared_processors: list[Any] = [
        structlog.contextvars.merge_contextvars,
        structlog.stdlib.add_log_level,
        structlog.stdlib.add_logger_name,
        structlog.processors.TimeStamper(fmt="iso", utc=True),
        structlog.processors.StackInfoRenderer(),
        structlog.processors.ExceptionRenderer(),
        add_app_context,
        mask_sensitive_data,
    ]

    if fmt == "json":
        final_processor: Any = structlog.processors.JSONRenderer()
    else:
        final_processor = structlog.dev.ConsoleRenderer(
            colors=sys.stdout.isatty(),
            exception_formatter=structlog.dev.plain_traceback,
        )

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
        processor=final_processor,
        foreign_pre_chain=shared_processors,
    )

    handlers: list[logging.Handler] = []

    # Stdout handler
    stdout_handler = logging.StreamHandler(sys.stdout)
    stdout_handler.setFormatter(formatter)
    handlers.append(stdout_handler)

    # Dosya handler (isteğe bağlı, rotasyonlu)
    if log_file:
        from logging.handlers import RotatingFileHandler
        log_file.parent.mkdir(parents=True, exist_ok=True)
        file_handler = RotatingFileHandler(
            filename=log_file,
            maxBytes=50 * 1024 * 1024,  # 50 MB
            backupCount=5,
            encoding="utf-8",
        )
        file_handler.setFormatter(formatter)
        handlers.append(file_handler)

    # Stdlib root logger
    root = logging.getLogger()
    root.handlers = handlers
    root.setLevel(log_level)

    # Güvenlik kanalı için ayrı seviye (her zaman WARNING+)
    logging.getLogger(FirewallLogger.CHANNEL_SECURITY).setLevel(logging.WARNING)

    # Gürültülü kütüphaneleri sustur
    for lib in ("uvicorn.access", "httpx", "httpcore", "anthropic", "passlib"):
        logging.getLogger(lib).setLevel(logging.WARNING)

# Singleton Factory

_loggers: dict[str, FirewallLogger] = {}


def get_logger(name: str) -> FirewallLogger:
    """Modül adıyla FirewallLogger örneği döndürür (cache'li)."""
    if name not in _loggers:
        _loggers[name] = FirewallLogger(name)
    return _loggers[name]