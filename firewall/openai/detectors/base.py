"""
Tüm dedektörlerin türediği soyut taban sınıf.

Her dedektör:
  1. analyze() metodunu implement eder
  2. Timeout korumasına sahiptir
  3. Yapılandırılmış hata raporlaması yapar
  4. is_ready() ile sağlık durumunu bildirir
"""

from __future__ import annotations

import asyncio
import time
from abc import ABC, abstractmethod
from typing import final

import structlog

from firewall.core.constants import DetectorType
from firewall.core.exceptions import DetectorTimeoutError
from firewall.core.models import AnalysisRequest, DetectorResult

logger = structlog.get_logger(__name__)


class AbstractDetector(ABC):
    """
    Tüm dedektörlerin soyut taban sınıfı.

    Kullanım:
        class MyDetector(AbstractDetector):
            detector_type = DetectorType.REGEX

            async def _analyze(self, request: AnalysisRequest) -> DetectorResult:
                ...

            async def is_ready(self) -> bool:
                return True
    """

    # Her alt sınıf bu değeri override etmeli
    detector_type: DetectorType
    default_timeout_ms: int = 5_000

    def __init__(self, timeout_ms: int | None = None) -> None:
        self._timeout_ms = timeout_ms or self.default_timeout_ms
        self._call_count = 0
        self._error_count = 0
        self._total_latency_ms = 0.0
        self._log = structlog.get_logger(self.__class__.__name__)

    # Public API 

    @final
    async def analyze(self, request: AnalysisRequest) -> DetectorResult:
        """
        Analizi çalıştır. Timeout ve hata yönetimini üstlenir.
        Alt sınıflar bu metodu override etmemeli — _analyze() kullanmalı.
        """
        start = time.perf_counter()
        self._call_count += 1

        try:
            result = await asyncio.wait_for(
                self._analyze(request),
                timeout=self._timeout_ms / 1000,
            )
            latency = (time.perf_counter() - start) * 1000
            self._total_latency_ms += latency

            self._log.debug(
                "detector.success",
                detector=self.detector_type.value,
                threats=len(result.threats),
                risk_score=result.risk_score,
                latency_ms=round(latency, 2),
            )

            # Latency'yi güncelle (DetectorResult immutable, yeni nesne döndür)
            return DetectorResult(
                detector=result.detector,
                threats=result.threats,
                risk_score=result.risk_score,
                latency_ms=round(latency, 2),
                error=result.error,
                skipped=result.skipped,
            )

        except asyncio.TimeoutError:
            self._error_count += 1
            latency = (time.perf_counter() - start) * 1000
            self._log.warning(
                "detector.timeout",
                detector=self.detector_type.value,
                timeout_ms=self._timeout_ms,
            )
            raise DetectorTimeoutError(self.detector_type.value, self._timeout_ms)

        except Exception as exc:
            self._error_count += 1
            latency = (time.perf_counter() - start) * 1000
            self._log.error(
                "detector.error",
                detector=self.detector_type.value,
                error=str(exc),
                latency_ms=round(latency, 2),
                exc_info=True,
            )
            return DetectorResult(
                detector=self.detector_type,
                threats=[],
                risk_score=0.0,
                latency_ms=round(latency, 2),
                error=str(exc),
                skipped=False,
            )

    @abstractmethod
    async def _analyze(self, request: AnalysisRequest) -> DetectorResult:
        """Alt sınıf implementasyonu. Timeout koruması dışarıda sağlanır."""
        ...

    @abstractmethod
    async def is_ready(self) -> bool:
        """Dedektörün kullanıma hazır olup olmadığını döndürür."""
        ...

    # İstatistikler 

    @property
    def stats(self) -> dict[str, float | int | str]:
        avg_latency = (
            self._total_latency_ms / self._call_count
            if self._call_count > 0
            else 0.0
        )
        error_rate = (
            self._error_count / self._call_count
            if self._call_count > 0
            else 0.0
        )
        return {
            "detector":        self.detector_type.value,
            "call_count":      self._call_count,
            "error_count":     self._error_count,
            "error_rate":      round(error_rate, 4),
            "avg_latency_ms":  round(avg_latency, 2),
        }

    def __repr__(self) -> str:
        return (
            f"{self.__class__.__name__}("
            f"type={self.detector_type.value!r}, "
            f"timeout_ms={self._timeout_ms})"
        )