"""
API Route Tanımları.
Endpoint'ler:
    POST /v1/analyze          — Ana güvenlik analizi
    POST /v1/analyze/batch    — Toplu analiz (maks 50 girdi)
    GET  /v1/stats            — Dedektör istatistikleri
    GET  /health              — Sağlık kontrolü
    GET  /v1/rules            — Aktif regex kuralları listesi
"""

from __future__ import annotations

import asyncio
import time
from typing import Annotated

import structlog
from fastapi import APIRouter, BackgroundTasks, Depends, HTTPException, Request
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field

from firewall.api.dependencies import (
    ApiKeyDep,
    ClientIPDep,
    EnsembleDep,
    SettingsDep,
    get_uptime,
)
from firewall.core.constants import API_VERSION
from firewall.core.exceptions import (
    FirewallError,
    InputTooLargeError,
)
from firewall.core.models import (
    AnalysisRequest,
    AnalysisResponse,
    AuditLog,
    HealthStatus,
)

logger = structlog.get_logger(__name__)

# Routers

v1_router  = APIRouter(prefix=f"/{API_VERSION}", tags=["Firewall"])
root_router = APIRouter(tags=["System"])

# Yardımcı: Audit Log (Background Task)

async def _write_audit_log(
    response: AnalysisResponse,
    request: AnalysisRequest,
    client_ip: str,
    api_key_hint: str,
) -> None:
    """Analiz sonucunu audit log'a yazar (background task)."""
    try:
        audit = AuditLog.from_response(
            response,
            request,
            client_ip=client_ip,
            api_key_hint=api_key_hint,
        )
        # Bölüm 5'te storage katmanına bağlanacak
        # await audit_repository.save(audit)
        logger.info(
            "audit.logged",
            request_id=audit.request_id,
            verdict=audit.verdict.value,
            risk_score=audit.risk_score,
            client_ip=audit.client_ip,
        )
    except Exception as exc:
        logger.error("audit.log_failed", error=str(exc), exc_info=True)

# POST /v1/analyze

@v1_router.post(
    "/analyze",
    response_model=AnalysisResponse,
    summary="Prompt Injection Analizi",
    description=(
        "Kullanıcı girdisini üç katmanlı güvenlik analizi ile tarar "
        "(Regex → ML → LLM Judge). "
        "BLOCK / WARN / ALLOW kararı ve tehdit detayları döndürür."
    ),
    responses={
        200: {"description": "Analiz tamamlandı"},
        401: {"description": "Geçersiz API key"},
        422: {"description": "Geçersiz istek gövdesi"},
        429: {"description": "Rate limit aşıldı"},
        500: {"description": "Sunucu hatası"},
    },
)
async def analyze(
    body: AnalysisRequest,
    background_tasks: BackgroundTasks,
    ensemble: EnsembleDep,
    settings: SettingsDep,
    api_key_hint: ApiKeyDep,
    client_ip: ClientIPDep,
    http_request: Request,
) -> AnalysisResponse:
    request_id = getattr(http_request.state, "request_id", "unknown")

    # Girdi boyutu kontrolü
    if len(body.text) > settings.max_input_length:
        raise HTTPException(
            status_code=422,
            detail=InputTooLargeError(
                length=len(body.text),
                max_length=settings.max_input_length,
            ).to_dict(),
        )

    bound_log = logger.bind(
        request_id=request_id,
        context=body.context,
        input_length=len(body.text),
        client_ip=client_ip,
    )
    bound_log.info("analyze.start")

    try:
        response = await ensemble.analyze(body)
    except FirewallError as exc:
        bound_log.error("analyze.firewall_error", error=exc.message, code=exc.code)
        raise HTTPException(status_code=exc.status_code, detail=exc.to_dict())
    except Exception as exc:
        bound_log.error("analyze.unexpected_error", error=str(exc), exc_info=True)
        raise HTTPException(
            status_code=500,
            detail={"error": "INTERNAL_ERROR", "message": "Analysis failed unexpectedly"},
        )

    bound_log.info(
        "analyze.complete",
        verdict=response.verdict.value,
        risk_score=response.risk_score,
        latency_ms=response.latency_ms,
    )

    # Audit log'u arka planda yaz (yanıt gecikmesini etkilemez)
    background_tasks.add_task(
        _write_audit_log,
        response=response,
        request=body,
        client_ip=client_ip,
        api_key_hint=api_key_hint,
    )

    return response

# POST /v1/analyze/batch

class BatchAnalysisRequest(BaseModel):
    """Toplu analiz isteği."""
    inputs: list[AnalysisRequest] = Field(
        ...,
        min_length=1,
        max_length=50,
        description="Analiz edilecek girdiler (maks 50)",
    )
    fail_fast: bool = Field(
        default=False,
        description="True → ilk BLOCK kararında dur",
    )


class BatchAnalysisResponse(BaseModel):
    """Toplu analiz yanıtı."""
    results: list[AnalysisResponse]
    total:   int
    blocked: int
    warned:  int
    allowed: int
    total_latency_ms: float


@v1_router.post(
    "/analyze/batch",
    response_model=BatchAnalysisResponse,
    summary="Toplu Prompt Injection Analizi",
    description="Birden fazla girdiyi paralel olarak analiz eder (maks 50).",
)
async def analyze_batch(
    body: BatchAnalysisRequest,
    background_tasks: BackgroundTasks,
    ensemble: EnsembleDep,
    settings: SettingsDep,
    api_key_hint: ApiKeyDep,
    client_ip: ClientIPDep,
) -> BatchAnalysisResponse:

    start = time.perf_counter()

    # Girdi boyutu kontrolü (batch)
    for req in body.inputs:
        if len(req.text) > settings.max_input_length:
            raise HTTPException(
                status_code=422,
                detail=InputTooLargeError(
                    length=len(req.text),
                    max_length=settings.max_input_length,
                ).to_dict(),
            )

    # Paralel analiz
    tasks = [ensemble.analyze(req) for req in body.inputs]

    if body.fail_fast:
        results: list[AnalysisResponse] = []
        for coro in asyncio.as_completed(tasks):
            result = await coro
            results.append(result)
            if result.is_blocked:
                # Geri kalan task'ları iptal et
                break
    else:
        raw = await asyncio.gather(*tasks, return_exceptions=True)
        results = []
        for item in raw:
            if isinstance(item, Exception):
                logger.error("batch.item_error", error=str(item))
            elif isinstance(item, AnalysisResponse):
                results.append(item)

    total_ms = (time.perf_counter() - start) * 1000

    from firewall.core.constants import Verdict
    blocked = sum(1 for r in results if r.verdict == Verdict.BLOCK)
    warned  = sum(1 for r in results if r.verdict == Verdict.WARN)
    allowed = sum(1 for r in results if r.verdict == Verdict.ALLOW)

    return BatchAnalysisResponse(
        results=results,
        total=len(results),
        blocked=blocked,
        warned=warned,
        allowed=allowed,
        total_latency_ms=round(total_ms, 2),
    )

# GET /v1/stats

@v1_router.get(
    "/stats",
    summary="Dedektör İstatistikleri",
    description="Her dedektörün çağrı sayısı, hata oranı ve ortalama gecikmesini döndürür.",
)
async def get_stats(
    ensemble: EnsembleDep,
    api_key_hint: ApiKeyDep,
) -> dict:
    stats: dict = {"detectors": {}}

    if ensemble._regex:
        stats["detectors"]["regex"] = ensemble._regex.stats
    if ensemble._ml:
        stats["detectors"]["ml_classifier"] = ensemble._ml.stats
    if ensemble._llm:
        stats["detectors"]["llm_judge"] = ensemble._llm.stats

    return stats

# GET /v1/rules

@v1_router.get(
    "/rules",
    summary="Aktif Regex Kuralları",
    description="Yüklü regex pattern kurallarının listesini döndürür.",
)
async def list_rules(
    ensemble: EnsembleDep,
    api_key_hint: ApiKeyDep,
) -> dict:
    if not ensemble._regex:
        return {"enabled": False, "rules": []}

    rules = [
        {
            "name":        rule.name,
            "category":    rule.category.value,
            "confidence":  rule.confidence,
            "description": rule.description,
        }
        for rule, _ in ensemble._regex._compiled
    ]
    return {
        "enabled":    True,
        "rule_count": len(rules),
        "rules":      rules,
    }

# GET /health

@root_router.get(
    "/health",
    response_model=HealthStatus,
    summary="Sağlık Kontrolü",
    description="Servis ve dedektör hazırlık durumunu döndürür.",
    tags=["System"],
)
async def health_check(
    ensemble: EnsembleDep,
    settings: SettingsDep,
) -> HealthStatus:
    from firewall.core import __version__

    detector_health = await ensemble.health_check()

    all_ok = all(detector_health.values())
    any_up = any(detector_health.values())

    if all_ok:
        status = "ok"
    elif any_up:
        status = "degraded"
    else:
        status = "down"

    return HealthStatus(
        status=status,
        version=__version__,
        environment=settings.app_env,
        detectors=detector_health,
        uptime_seconds=round(get_uptime(), 1),
    )

# GET /

@root_router.get("/", include_in_schema=False)
async def root() -> dict:
    return {
        "service": "LLM Security Firewall",
        "version": "1.0.0",
        "docs":    "/docs",
        "health":  "/health",
    }