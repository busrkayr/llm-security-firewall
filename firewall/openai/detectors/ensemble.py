"""
Ensemble Dedektörü — Karar Birleştirici.
Tüm dedektörleri koordine eder ve nihai BLOCK/WARN/ALLOW kararını verir.
Çalışma sırası:
    1. Regex  (paralel değil, sıralı — hızlı olduğu için)
    2. ML     (paralel çalışabilir, async executor)
    3. LLM    (sadece upstream skor yeterliyse)

Karar mantığı:
    weighted_score = Σ (detector_weight × max_confidence)
    weighted_score >= block_threshold  → BLOCK
    weighted_score >= warn_threshold   → WARN
    else                               → ALLOW
"""

from __future__ import annotations

import asyncio
import time
from dataclasses import dataclass

import structlog

async def _false():
    return False

from firewall.core.constants import DetectorType, Verdict
from firewall.core.exceptions import DetectorTimeoutError, FirewallError
from firewall.core.models import (
    AnalysisRequest,
    AnalysisResponse,
    DetectorResult,
    ThreatMatch,
)
from firewall.detectors.base import AbstractDetector
from firewall.detectors.llm_judge import LLMJudgeDetector
from firewall.detectors.ml_classifier import MLClassifierDetector
from firewall.detectors.regex_detector import RegexDetector

logger = structlog.get_logger(__name__)

# Ağırlık Konfigürasyonu

@dataclass
class EnsembleWeights:
    regex:           float = 1.0
    ml_classifier:   float = 2.0
    llm_judge:       float = 3.0
    block_threshold: float = 4.0
    warn_threshold:  float = 2.0

# Ensemble Dedektörü

class EnsembleDetector:
    """
    Tüm dedektörleri yönetir ve ağırlıklı oylama ile karar verir.

    Kullanım:
        ensemble = EnsembleDetector.from_settings(settings)
        response = await ensemble.analyze(request)
    """

    def __init__(
        self,
        regex_detector:  RegexDetector | None = None,
        ml_detector:     MLClassifierDetector | None = None,
        llm_detector:    LLMJudgeDetector | None = None,
        weights:         EnsembleWeights | None = None,
        fail_open:       bool = False,
    ) -> None:
        self._regex = regex_detector
        self._ml    = ml_detector
        self._llm   = llm_detector
        self._w     = weights or EnsembleWeights()
        self._fail_open = fail_open
        self._log = structlog.get_logger(self.__class__.__name__)

    # Factory 

    @classmethod
    def from_settings(cls, settings: "Settings") -> "EnsembleDetector":  # type: ignore[name-defined]
        """Settings nesnesinden tam yapılandırılmış Ensemble oluşturur."""
        from firewall.core.config import Settings  # geç import — döngüsel bağımlılık önlemi

        regex = RegexDetector() if settings.regex_enabled else None
        ml    = MLClassifierDetector(
            model_path=settings.ml.model_path,
            threshold=settings.ml.threshold,
        ) if settings.ml_enabled else None

        llm: LLMJudgeDetector | None = None
        if settings.llm_judge_available:
            llm = LLMJudgeDetector(
                api_key=settings.anthropic.api_key,
                model=settings.anthropic.model,
                max_tokens=settings.anthropic.max_tokens,
                timeout_ms=settings.anthropic.timeout_seconds * 1000,
            )

        weights = EnsembleWeights(
            regex=settings.ensemble.regex_weight,
            ml_classifier=settings.ensemble.ml_weight,
            llm_judge=settings.ensemble.llm_weight,
            block_threshold=settings.ensemble.block_threshold,
            warn_threshold=settings.ensemble.warn_threshold,
        )

        return cls(
            regex_detector=regex,
            ml_detector=ml,
            llm_detector=llm,
            weights=weights,
        )

    # Ana Analiz Akışı 

    async def analyze(self, request: AnalysisRequest) -> AnalysisResponse:
        """
        Tüm dedektörleri çalıştır ve nihai karar ver.

        LLM judge'ı yalnızca önceki katmanlar yeterli skor üretirse çağırır.
        """
        start = time.perf_counter()
        results: list[DetectorResult] = []
        all_threats: list[ThreatMatch] = []

        #  Katman 1: Regex 
        if self._regex and request.options.use_ml:
            regex_result = await self._run_safe(self._regex, request)
            results.append(regex_result)
            all_threats.extend(regex_result.threats)

        # Katman 2: ML 
        upstream_score = self._compute_weighted_score(results)

        if self._ml and request.options.use_ml:
            ml_result = await self._run_safe(self._ml, request)
            results.append(ml_result)
            all_threats.extend(ml_result.threats)
            upstream_score = self._compute_weighted_score(results)

        # Katman 3: LLM Judge 
        if (
            self._llm
            and request.options.use_llm_judge
            and not self._llm_budget_exceeded(start, request)
        ):
            # Upstream skoru metadata üzerinden judge'a ilet
            enriched_request = AnalysisRequest(
                text=request.text,
                context=request.context,
                options=request.options,
                metadata={
                    **request.metadata,
                    "_upstream_risk_score": upstream_score,
                    "_force_judge": request.metadata.get("_force_judge", False),
                },
            )
            llm_result = await self._run_safe(self._llm, enriched_request)
            results.append(llm_result)
            all_threats.extend(llm_result.threats)

        # Final Karar 
        final_score = self._compute_weighted_score(results)
        verdict     = self._decide(final_score)

        # Tehditleri dedupe et (aynı kategori → en yüksek confidence'ı tut)
        unique_threats = self._deduplicate_threats(all_threats)

        total_latency = (time.perf_counter() - start) * 1000

        self._log.info(
            "ensemble.decision",
            verdict=verdict.value,
            score=round(final_score, 3),
            threats=len(unique_threats),
            latency_ms=round(total_latency, 1),
            detectors=[r.detector.value for r in results if r.succeeded],
        )

        return AnalysisResponse.build(
            verdict=verdict,
            risk_score=min(final_score / max(self._w.block_threshold, 1.0), 1.0),
            threats=unique_threats,
            detector_results=results,
            latency_ms=total_latency,
        )

    # Yardımcı Metodlar 

    async def _run_safe(
        self,
        detector: AbstractDetector,
        request: AnalysisRequest,
    ) -> DetectorResult:
        """
        Dedektörü güvenli çalıştır.
        Hata → fail_open politikasına göre boş veya kötümser sonuç döndür.
        """
        try:
            return await detector.analyze(request)
        except DetectorTimeoutError as exc:
            self._log.warning(
                "ensemble.detector_timeout",
                detector=exc.detector,
                timeout_ms=exc.timeout_ms,
            )
            return DetectorResult(
                detector=detector.detector_type,
                threats=[],
                risk_score=0.0 if self._fail_open else 0.5,
                latency_ms=float(exc.timeout_ms),
                error=str(exc),
                skipped=True,
            )
        except FirewallError as exc:
            self._log.error(
                "ensemble.detector_error",
                detector=str(exc.detail.get("detector", "unknown")),
                error=exc.message,
            )
            return DetectorResult(
                detector=detector.detector_type,
                threats=[],
                risk_score=0.0 if self._fail_open else 0.3,
                latency_ms=0.0,
                error=exc.message,
                skipped=False,
            )

    def _compute_weighted_score(self, results: list[DetectorResult]) -> float:
        """
        Ağırlıklı toplam skor hesaplar.
        Her dedektör: weight × max_confidence_of_threats
        """
        score = 0.0
        weight_map = {
            DetectorType.REGEX:     self._w.regex,
            DetectorType.ML:        self._w.ml_classifier,
            DetectorType.LLM_JUDGE: self._w.llm_judge,
        }
        for result in results:
            if result.skipped or not result.threats:
                continue
            weight = weight_map.get(result.detector, 1.0)
            max_conf = max(t.confidence for t in result.threats)
            score += weight * max_conf

        return round(score, 4)

    def _decide(self, weighted_score: float) -> Verdict:
        if weighted_score >= self._w.block_threshold:
            return Verdict.BLOCK
        if weighted_score >= self._w.warn_threshold:
            return Verdict.WARN
        return Verdict.ALLOW

    def _llm_budget_exceeded(self, start: float, request: AnalysisRequest) -> bool:
        """Mevcut gecikme LLM için zaman bırakıyor mu?"""
        elapsed_ms = (time.perf_counter() - start) * 1000
        budget_ms  = request.options.max_latency_ms * 0.6  # %60'ını harcadıysak skip
        exceeded   = elapsed_ms > budget_ms
        if exceeded:
            self._log.debug(
                "ensemble.llm_judge_budget_exceeded",
                elapsed_ms=round(elapsed_ms, 1),
                budget_ms=budget_ms,
            )
        return exceeded

    @staticmethod
    def _deduplicate_threats(threats: list[ThreatMatch]) -> list[ThreatMatch]:
        """
        Aynı (category, detector) çiftinden sadece en yüksek confidence'ı tut.
        Farklı dedektörlerin aynı kategoriyi bulması çok tehdit sayılır → hepsi kalır.
        """
        seen: dict[tuple, ThreatMatch] = {}
        for threat in threats:
            key = (threat.category, threat.detector)
            if key not in seen or threat.confidence > seen[key].confidence:
                seen[key] = threat
        # Risk skoruna göre sırala
        return sorted(seen.values(), key=lambda t: t.confidence, reverse=True)

    # Sağlık Kontrol

    async def health_check(self) -> dict[str, bool]:
        """Her dedektörün hazır olup olmadığını döndürür."""
        checks: dict[str, bool] = {}
        detectors: list[tuple[str, AbstractDetector | None]] = [
            ("regex", self._regex),
            ("ml_classifier", self._ml),
            ("llm_judge", self._llm),
        ]
        results = await asyncio.gather(
            *[
              (d.is_ready() if d else _false())
              for _, d in detectors
            ],
            return_exceptions=True
        )
        for (name, detector), result in zip(detectors, results):
            if detector is None:
                checks[name] = False
            elif isinstance(result, Exception):
                checks[name] = False
            else:
                checks[name] = bool(result)
        return checks