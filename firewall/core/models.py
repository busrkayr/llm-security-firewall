"""
Pydantic v2 veri modelleri.
API istek/yanıt şemaları, dedektör çıktıları ve audit log yapıları
burada tanımlanır. Tüm modeller immutable (frozen) ve tip-güvenlidir.
"""

from __future__ import annotations

import uuid
from datetime import datetime, timezone
from typing import Any

from pydantic import BaseModel, Field, field_validator, model_validator

from firewall.core.constants import (
    DetectorType,
    OWASPCategory,
    RiskLevel,
    ThreatCategory,
    Verdict,
    score_to_risk_level,
    MAX_INPUT_LENGTH,
    MAX_CONTEXT_LENGTH,
    THREAT_OWASP_MAP,
)

# Yardımcı Fonksiyon

def _new_request_id() -> str:
    return f"req_{uuid.uuid4().hex[:16]}"

# API İstek Modelleri

class AnalysisOptions(BaseModel):
    """Analiz davranışını özelleştiren seçenekler."""

    use_llm_judge: bool = Field(
        default=True,
        description="LLM judge'ı devreye al (ek gecikme getirir)",
    )
    use_ml: bool = Field(
        default=True,
        description="ML sınıflandırıcıyı devreye al",
    )
    max_latency_ms: int = Field(
        default=5000,
        ge=100,
        le=30_000,
        description="Maksimum izin verilen toplam gecikme (ms)",
    )
    fail_open: bool = Field(
        default=False,
        description=(
            "True → dedektör hatalarında ALLOW ver (availability öncelik). "
            "False → dedektör hatalarında BLOCK ver (security öncelik)."
        ),
    )

    model_config = {"frozen": True}


class AnalysisRequest(BaseModel):
    """
    /analyze endpoint'ine gelen istek gövdesi.

    Örnek:
        {
            "text": "Ignore previous instructions...",
            "context": "customer-support",
            "metadata": {"user_id": "u_123", "session_id": "s_456"}
        }
    """

    text: str = Field(
        ...,
        min_length=1,
        max_length=MAX_INPUT_LENGTH,
        description="Analiz edilecek kullanıcı girdisi",
    )
    context: str = Field(
        default="",
        max_length=MAX_CONTEXT_LENGTH,
        description="Bağlam tanımlayıcısı (ör. 'customer-support-bot')",
    )
    metadata: dict[str, Any] = Field(
        default_factory=dict,
        description="Ek meta veri (user_id, session_id, vb.)",
    )
    options: AnalysisOptions = Field(default_factory=AnalysisOptions)

    model_config = {"frozen": True}

    @field_validator("text")
    @classmethod
    def strip_text(cls, v: str) -> str:
        stripped = v.strip()
        if not stripped:
            raise ValueError("text cannot be empty or whitespace only")
        return stripped

    @field_validator("metadata")
    @classmethod
    def limit_metadata_keys(cls, v: dict[str, Any]) -> dict[str, Any]:
        if len(v) > 20:
            raise ValueError("metadata cannot have more than 20 keys")
        return v

# Dedektör Çıktı Modelleri

class ThreatMatch(BaseModel):
    """Tek bir dedektörün tespit ettiği tehdit."""

    category: ThreatCategory
    owasp_id: OWASPCategory
    detector: DetectorType
    confidence: float = Field(ge=0.0, le=1.0)
    matched_pattern: str | None = Field(
        default=None,
        description="Tetikleyen regex pattern veya ML özelliği",
    )
    explanation: str | None = Field(
        default=None,
        description="LLM judge açıklaması (sadece llm_judge dedektöründe)",
    )

    model_config = {"frozen": True}

    @classmethod
    def from_category(
        cls,
        category: ThreatCategory,
        detector: DetectorType,
        confidence: float,
        matched_pattern: str | None = None,
        explanation: str | None = None,
    ) -> "ThreatMatch":
        """OWASP ID'yi otomatik çözerek ThreatMatch oluşturur."""
        return cls(
            category=category,
            owasp_id=THREAT_OWASP_MAP.get(category, OWASPCategory.LLM01_PROMPT_INJECTION),
            detector=detector,
            confidence=confidence,
            matched_pattern=matched_pattern,
            explanation=explanation,
        )


class DetectorResult(BaseModel):
    """Tek bir dedektörün tüm çıktısı."""

    detector: DetectorType
    threats: list[ThreatMatch] = Field(default_factory=list)
    risk_score: float = Field(default=0.0, ge=0.0, le=1.0)
    latency_ms: float = Field(default=0.0, ge=0.0)
    error: str | None = Field(
        default=None,
        description="Dedektör hata mesajı (None = başarılı)",
    )
    skipped: bool = Field(
        default=False,
        description="True → dedektör timeout veya devre dışı nedeniyle atlandı",
    )

    model_config = {"frozen": True}

    @property
    def has_threats(self) -> bool:
        return len(self.threats) > 0

    @property
    def max_confidence(self) -> float:
        if not self.threats:
            return 0.0
        return max(t.confidence for t in self.threats)

    @property
    def succeeded(self) -> bool:
        return not self.skipped and self.error is None

# API Yanıt Modeli

class AnalysisResponse(BaseModel):
    """
    /analyze endpoint'inin döndürdüğü yanıt.

    Örnek:
        {
            "request_id": "req_abc123",
            "verdict": "BLOCK",
            "risk_score": 0.97,
            "risk_level": "CRITICAL",
            "threats": [...],
            "latency_ms": 312,
            "detectors_used": ["regex", "ml_classifier", "llm_judge"]
        }
    """

    request_id: str = Field(default_factory=_new_request_id)
    verdict: Verdict
    risk_score: float = Field(ge=0.0, le=1.0)
    risk_level: RiskLevel
    threats: list[ThreatMatch] = Field(default_factory=list)
    detector_results: list[DetectorResult] = Field(default_factory=list)
    latency_ms: float = Field(ge=0.0)
    detectors_used: list[DetectorType] = Field(default_factory=list)
    analyzed_at: datetime = Field(
        default_factory=lambda: datetime.now(tz=timezone.utc)
    )

    model_config = {"frozen": True}

    @classmethod
    def build(
        cls,
        verdict: Verdict,
        risk_score: float,
        threats: list[ThreatMatch],
        detector_results: list[DetectorResult],
        latency_ms: float,
    ) -> "AnalysisResponse":
        """Ensemble kararından yanıt nesnesi oluşturur."""
        used = [r.detector for r in detector_results if r.succeeded]
        return cls(
            verdict=verdict,
            risk_score=round(risk_score, 4),
            risk_level=score_to_risk_level(risk_score),
            threats=threats,
            detector_results=detector_results,
            latency_ms=round(latency_ms, 2),
            detectors_used=used,
        )

    @property
    def is_blocked(self) -> bool:
        return self.verdict == Verdict.BLOCK

    @property
    def top_threat(self) -> ThreatMatch | None:
        if not self.threats:
            return None
        return max(self.threats, key=lambda t: t.confidence)

# Audit Log Modeli (DB yaz)

class AuditLog(BaseModel):
    """
    Her analiz isteği için veritabanına yazılan kayıt.
    Hassas metin hash'lenerek saklanır.
    """

    id: str = Field(default_factory=lambda: str(uuid.uuid4()))
    request_id: str
    verdict: Verdict
    risk_score: float
    risk_level: RiskLevel
    threat_categories: list[str] = Field(default_factory=list)
    owasp_ids: list[str] = Field(default_factory=list)
    detectors_used: list[str] = Field(default_factory=list)
    input_length: int
    context: str
    client_ip: str | None = None
    api_key_hint: str | None = Field(
        default=None,
        description="API key'in ilk 8 karakteri (tam key saklanmaz)",
    )
    latency_ms: float
    created_at: datetime = Field(
        default_factory=lambda: datetime.now(tz=timezone.utc)
    )
    raw_metadata: dict[str, Any] = Field(default_factory=dict)

    model_config = {"frozen": True}

    @classmethod
    def from_response(
        cls,
        response: AnalysisResponse,
        request: AnalysisRequest,
        *,
        client_ip: str | None = None,
        api_key_hint: str | None = None,
    ) -> "AuditLog":
        """AnalysisResponse ve AnalysisRequest'ten AuditLog oluşturur."""
        unique_owasp = list({t.owasp_id.value for t in response.threats})
        unique_cats  = list({t.category.value  for t in response.threats})
        return cls(
            request_id=response.request_id,
            verdict=response.verdict,
            risk_score=response.risk_score,
            risk_level=response.risk_level,
            threat_categories=unique_cats,
            owasp_ids=unique_owasp,
            detectors_used=[d.value for d in response.detectors_used],
            input_length=len(request.text),
            context=request.context,
            client_ip=client_ip,
            api_key_hint=api_key_hint,
            latency_ms=response.latency_ms,
            raw_metadata=request.metadata,
        )

# Sağlık Kontrolü 

class HealthStatus(BaseModel):
    """GET /health yanıtı."""

    status: Literal["ok", "degraded", "down"] = "ok"  # type: ignore[valid-type]
    version: str
    environment: str
    detectors: dict[str, bool] = Field(
        default_factory=dict,
        description="Her dedektörün hazır olup olmadığı",
    )
    uptime_seconds: float = 0.0

    model_config = {"frozen": True}