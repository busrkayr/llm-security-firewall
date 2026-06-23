"""
Repository Katmanı — Veritabanı CRUD Operasyonları.
Repository pattern: route handler'lar doğrudan SQL yazmaz,
bu sınıflar üzerinden erişir. Test edilebilirlik için mock edilebilir.

Sınıflar:
    AuditLogRepository  — Audit log kayıt ve sorgulama
    StatsRepository     — Günlük istatistik toplama
"""

from __future__ import annotations

import json
from datetime import date, datetime, timedelta, timezone
from typing import Any, Sequence

import structlog
from sqlalchemy import and_, desc, func, select, update
from sqlalchemy.ext.asyncio import AsyncSession

from firewall.core.constants import Verdict
from firewall.core.models import AuditLog
from firewall.storage.database import AuditLogORM, DetectorStatORM

logger = structlog.get_logger(__name__)

# AuditLog Repository

class AuditLogRepository:
    """
    Audit log tablosu üzerinde CRUD operasyonları.

    Kullanım:
        repo = AuditLogRepository(session)
        await repo.save(audit_log)
        results = await repo.find_blocked(limit=100)
    """

    def __init__(self, session: AsyncSession) -> None:
        self._session = session
        self._log = structlog.get_logger(self.__class__.__name__)

    # Yazma 

    async def save(self, audit: AuditLog) -> AuditLogORM:
        """
        AuditLog Pydantic modelini ORM nesnesine dönüştürüp kaydeder.
        IP adresi maskelenerek saklanır (GDPR uyumluluğu).
        """
        orm = AuditLogORM(
            id=audit.id,
            request_id=audit.request_id,
            verdict=audit.verdict.value,
            risk_score=audit.risk_score,
            risk_level=audit.risk_level.value,
            threat_categories=json.dumps(audit.threat_categories),
            owasp_ids=json.dumps(audit.owasp_ids),
            detectors_used=json.dumps(audit.detectors_used),
            input_length=audit.input_length,
            context=audit.context,
            client_ip=self._mask_ip(audit.client_ip),
            api_key_hint=audit.api_key_hint,
            latency_ms=audit.latency_ms,
            created_at=audit.created_at,
            raw_metadata=json.dumps(audit.raw_metadata),
        )

        self._session.add(orm)
        await self._session.flush()  # ID'yi al ama commit etme

        self._log.debug(
            "audit.saved",
            id=orm.id,
            verdict=orm.verdict,
            risk=orm.risk_score,
        )
        return orm

    async def save_many(self, audits: list[AuditLog]) -> list[AuditLogORM]:
        """Batch insert — toplu kayıt için."""
        results = []
        for audit in audits:
            results.append(await self.save(audit))
        return results

    # Okuma 

    async def get_by_id(self, audit_id: str) -> AuditLogORM | None:
        result = await self._session.execute(
            select(AuditLogORM).where(AuditLogORM.id == audit_id)
        )
        return result.scalar_one_or_none()

    async def get_by_request_id(self, request_id: str) -> AuditLogORM | None:
        result = await self._session.execute(
            select(AuditLogORM).where(AuditLogORM.request_id == request_id)
        )
        return result.scalar_one_or_none()

    async def find_recent(
        self,
        limit: int = 100,
        offset: int = 0,
    ) -> Sequence[AuditLogORM]:
        """En son N kaydı döndürür."""
        result = await self._session.execute(
            select(AuditLogORM)
            .order_by(desc(AuditLogORM.created_at))
            .limit(limit)
            .offset(offset)
        )
        return result.scalars().all()

    async def find_blocked(
        self,
        since: datetime | None = None,
        limit: int = 200,
    ) -> Sequence[AuditLogORM]:
        """BLOCK kararı alan kayıtları döndürür."""
        since = since or (datetime.now(tz=timezone.utc) - timedelta(hours=24))
        result = await self._session.execute(
            select(AuditLogORM)
            .where(
                and_(
                    AuditLogORM.verdict == Verdict.BLOCK.value,
                    AuditLogORM.created_at >= since,
                )
            )
            .order_by(desc(AuditLogORM.created_at))
            .limit(limit)
        )
        return result.scalars().all()

    async def find_by_ip(
        self,
        masked_ip: str,
        since: datetime | None = None,
        limit: int = 100,
    ) -> Sequence[AuditLogORM]:
        """Belirli bir IP'den gelen istekleri döndürür."""
        since = since or (datetime.now(tz=timezone.utc) - timedelta(hours=1))
        result = await self._session.execute(
            select(AuditLogORM)
            .where(
                and_(
                    AuditLogORM.client_ip == masked_ip,
                    AuditLogORM.created_at >= since,
                )
            )
            .order_by(desc(AuditLogORM.created_at))
            .limit(limit)
        )
        return result.scalars().all()

    async def find_high_risk(
        self,
        min_score: float = 0.7,
        since: datetime | None = None,
        limit: int = 100,
    ) -> Sequence[AuditLogORM]:
        """Yüksek risk skoruna sahip kayıtları döndürür."""
        since = since or (datetime.now(tz=timezone.utc) - timedelta(hours=24))
        result = await self._session.execute(
            select(AuditLogORM)
            .where(
                and_(
                    AuditLogORM.risk_score >= min_score,
                    AuditLogORM.created_at >= since,
                )
            )
            .order_by(desc(AuditLogORM.risk_score))
            .limit(limit)
        )
        return result.scalars().all()

    # Aggregasyon 

    async def count_by_verdict(
        self,
        since: datetime | None = None,
    ) -> dict[str, int]:
        """
        Son N saatte kararların dağılımını döndürür.
        Örn: {"BLOCK": 12, "WARN": 45, "ALLOW": 843}
        """
        since = since or (datetime.now(tz=timezone.utc) - timedelta(hours=24))
        result = await self._session.execute(
            select(AuditLogORM.verdict, func.count().label("cnt"))
            .where(AuditLogORM.created_at >= since)
            .group_by(AuditLogORM.verdict)
        )
        rows = result.all()
        return {row.verdict: row.cnt for row in rows}

    async def avg_risk_score(
        self,
        since: datetime | None = None,
    ) -> float:
        """Son N saatin ortalama risk skoru."""
        since = since or (datetime.now(tz=timezone.utc) - timedelta(hours=24))
        result = await self._session.execute(
            select(func.avg(AuditLogORM.risk_score))
            .where(AuditLogORM.created_at >= since)
        )
        val = result.scalar_one_or_none()
        return float(val) if val is not None else 0.0

    async def top_threat_categories(
        self,
        since: datetime | None = None,
        limit: int = 10,
    ) -> list[dict[str, Any]]:
        """
        En sık görülen tehdit kategorileri.
        NOT: JSON string içinde arama yapar — büyük tablolar için yavaş olabilir.
        Prod'da bu sorgu ayrı bir stats tablosundan yapılmalı.
        """
        since = since or (datetime.now(tz=timezone.utc) - timedelta(hours=24))
        result = await self._session.execute(
            select(AuditLogORM.threat_categories, func.count().label("cnt"))
            .where(
                and_(
                    AuditLogORM.created_at >= since,
                    AuditLogORM.threat_categories != "[]",
                )
            )
            .group_by(AuditLogORM.threat_categories)
            .order_by(desc("cnt"))
            .limit(limit)
        )
        return [
            {"categories": row.threat_categories, "count": row.cnt}
            for row in result.all()
        ]

    async def request_volume_by_hour(
        self,
        hours: int = 24,
    ) -> list[dict[str, Any]]:
        """Saatlik istek hacmini döndürür (grafik için)."""
        since = datetime.now(tz=timezone.utc) - timedelta(hours=hours)

        # SQLite ve PostgreSQL için uyumlu saat-bazlı gruplandırma
        result = await self._session.execute(
            select(
                func.strftime("%Y-%m-%d %H:00:00", AuditLogORM.created_at).label("hour"),
                func.count().label("total"),
                func.sum(
                    func.cast(AuditLogORM.verdict == Verdict.BLOCK.value, Integer)
                ).label("blocked"),
            )
            .where(AuditLogORM.created_at >= since)
            .group_by("hour")
            .order_by("hour")
        )

        from sqlalchemy import Integer
        return [
            {
                "hour":    row.hour,
                "total":   row.total,
                "blocked": int(row.blocked or 0),
            }
            for row in result.all()
        ]

    async def delete_older_than(self, days: int = 90) -> int:
        """
        N günden eski kayıtları siler (veri saklama politikası).
        Silinen kayıt sayısını döndürür.
        """
        cutoff = datetime.now(tz=timezone.utc) - timedelta(days=days)
        result = await self._session.execute(
            select(func.count())
            .where(AuditLogORM.created_at < cutoff)
        )
        count = result.scalar_one()

        from sqlalchemy import delete
        await self._session.execute(
            delete(AuditLogORM).where(AuditLogORM.created_at < cutoff)
        )

        self._log.info(
            "audit.purged",
            deleted_count=count,
            cutoff_days=days,
        )
        return count

    # Yardımcı 

    @staticmethod
    def _mask_ip(ip: str | None) -> str | None:
        """
        IP adresini maskeler (GDPR uyumluluğu).
        IPv4: son oktet → 0  (192.168.1.100 → 192.168.1.0)
        IPv6: son 80 bit → 0 (::1 gibi loopback korunur)
        """
        if not ip or ip == "unknown":
            return ip
        if ":" in ip:
            # IPv6 — son iki grubu maskele
            parts = ip.split(":")
            if len(parts) >= 4:
                parts[-1] = "0"
                parts[-2] = "0"
                return ":".join(parts)
            return ip
        # IPv4
        parts = ip.split(".")
        if len(parts) == 4:
            parts[-1] = "0"
            return ".".join(parts)
        return ip

# Stats Repository

class StatsRepository:
    """
    Günlük dedektör istatistiklerini toplar ve sorgular.
    Dashboard grafikleri ve raporlama için kullanılır.
    """

    def __init__(self, session: AsyncSession) -> None:
        self._session = session

    async def upsert_daily_stat(
        self,
        detector: str,
        stat_date: date,
        *,
        is_block: bool = False,
        is_error: bool = False,
        latency_ms: float = 0.0,
        risk_score: float = 0.0,
    ) -> None:
        """
        Günlük istatistiği artımsal olarak günceller.
        Kayıt yoksa oluşturur, varsa günceller (UPSERT emülasyonu).
        """
        date_str = stat_date.isoformat()

        result = await self._session.execute(
            select(DetectorStatORM).where(
                and_(
                    DetectorStatORM.detector == detector,
                    DetectorStatORM.date    == date_str,
                )
            )
        )
        stat = result.scalar_one_or_none()

        if stat is None:
            stat = DetectorStatORM(
                detector=detector,
                date=date_str,
                call_count=1,
                error_count=1 if is_error else 0,
                block_count=1 if is_block else 0,
                avg_latency_ms=latency_ms,
                avg_risk_score=risk_score,
            )
            self._session.add(stat)
        else:
            # Ağırlıklı ortalama güncelleme
            n = stat.call_count
            stat.call_count    += 1
            stat.error_count   += 1 if is_error else 0
            stat.block_count   += 1 if is_block else 0
            stat.avg_latency_ms = (stat.avg_latency_ms * n + latency_ms) / (n + 1)
            stat.avg_risk_score = (stat.avg_risk_score * n + risk_score)  / (n + 1)

        await self._session.flush()

    async def get_daily_stats(
        self,
        detector: str | None = None,
        days: int = 30,
    ) -> Sequence[DetectorStatORM]:
        """Son N günün istatistiklerini döndürür."""
        cutoff = (datetime.now(tz=timezone.utc) - timedelta(days=days)).date().isoformat()
        query = select(DetectorStatORM).where(DetectorStatORM.date >= cutoff)
        if detector:
            query = query.where(DetectorStatORM.detector == detector)
        query = query.order_by(DetectorStatORM.date.asc())
        result = await self._session.execute(query)
        return result.scalars().all()

    async def summary(self) -> dict[str, Any]:
        """Tüm detektörlerin özet istatistikleri."""
        result = await self._session.execute(
            select(
                DetectorStatORM.detector,
                func.sum(DetectorStatORM.call_count).label("total_calls"),
                func.sum(DetectorStatORM.error_count).label("total_errors"),
                func.sum(DetectorStatORM.block_count).label("total_blocks"),
                func.avg(DetectorStatORM.avg_latency_ms).label("avg_latency"),
                func.avg(DetectorStatORM.avg_risk_score).label("avg_risk"),
            )
            .group_by(DetectorStatORM.detector)
        )
        return {
            row.detector: {
                "total_calls":  row.total_calls  or 0,
                "total_errors": row.total_errors or 0,
                "total_blocks": row.total_blocks or 0,
                "avg_latency_ms": round(float(row.avg_latency or 0), 2),
                "avg_risk_score": round(float(row.avg_risk    or 0), 4),
                "error_rate": round(
                    (row.total_errors or 0) / max(row.total_calls or 1, 1), 4
                ),
            }
            for row in result.all()
        }