"""
Async Veritabanı Katmanı.
SQLAlchemy 2.0 async engine + session yönetimi.
SQLite (dev) ve PostgreSQL (prod) destekler.
ORM Modelleri:
    AuditLogORM  — Her analiz isteğinin kalıcı kaydı
    DetectorStatORM — Dedektör performans metrikleri
Kullanım:
    async with Database.session() as session:
        await session.execute(...)
"""

from __future__ import annotations

import json
from datetime import datetime, timezone
from typing import AsyncGenerator

import structlog
from sqlalchemy import (
    JSON,
    Boolean,
    DateTime,
    Float,
    Index,
    Integer,
    String,
    Text,
    event,
)
from sqlalchemy.ext.asyncio import (
    AsyncSession,
    async_sessionmaker,
    create_async_engine,
)
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column

logger = structlog.get_logger(__name__)

# ORM Taban Sınıfı

class Base(DeclarativeBase):
    """Tüm ORM modellerinin tabanı."""
    pass

# ORM Modelleri

class AuditLogORM(Base):
    """
    Audit log tablosu — her analiz isteğinin kalıcı kaydı.

    Hassas girdi metni SAKLANMAZ — sadece uzunluğu ve hash'i.
    GDPR uyumluluğu için PII içeren alanlar maskelenir.
    """

    __tablename__ = "audit_logs"

    # Birincil anahtar
    id: Mapped[str] = mapped_column(String(36), primary_key=True)

    # İstek kimliği
    request_id: Mapped[str] = mapped_column(
        String(32), nullable=False, index=True
    )

    # Karar
    verdict: Mapped[str] = mapped_column(String(10), nullable=False, index=True)
    risk_score: Mapped[float] = mapped_column(Float, nullable=False)
    risk_level: Mapped[str] = mapped_column(String(10), nullable=False)

    # Tehdit bilgileri (JSON array olarak)
    threat_categories: Mapped[str] = mapped_column(
        Text, nullable=False, default="[]"
    )
    owasp_ids: Mapped[str] = mapped_column(
        Text, nullable=False, default="[]"
    )
    detectors_used: Mapped[str] = mapped_column(
        Text, nullable=False, default="[]"
    )

    # Girdi meta bilgisi (içerik değil)
    input_length: Mapped[int] = mapped_column(Integer, nullable=False)
    context: Mapped[str] = mapped_column(String(1000), nullable=False, default="")

    # İstemci bilgisi (maskelenmiş)
    client_ip: Mapped[str | None] = mapped_column(String(45), nullable=True)
    api_key_hint: Mapped[str | None] = mapped_column(String(16), nullable=True)

    # Performans
    latency_ms: Mapped[float] = mapped_column(Float, nullable=False)

    # Zaman damgası
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        default=lambda: datetime.now(tz=timezone.utc),
        index=True,
    )

    # Ek meta veri
    raw_metadata: Mapped[str] = mapped_column(Text, nullable=False, default="{}")

    # İndeks
    __table_args__ = (
        Index("ix_audit_verdict_created", "verdict", "created_at"),
        Index("ix_audit_risk_score",      "risk_score"),
        Index("ix_audit_client_ip",       "client_ip"),
    )

    def __repr__(self) -> str:
        return (
            f"AuditLogORM(id={self.id!r}, "
            f"verdict={self.verdict!r}, "
            f"risk={self.risk_score:.2f})"
        )


class DetectorStatORM(Base):
    """
    Dedektör performans istatistikleri.
    Günlük bazda toplanır — dashboard grafikleri için.
    """

    __tablename__ = "detector_stats"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    detector:       Mapped[str]   = mapped_column(String(30),  nullable=False)
    date:           Mapped[str]   = mapped_column(String(10),  nullable=False)  # YYYY-MM-DD
    call_count:     Mapped[int]   = mapped_column(Integer,     nullable=False, default=0)
    error_count:    Mapped[int]   = mapped_column(Integer,     nullable=False, default=0)
    block_count:    Mapped[int]   = mapped_column(Integer,     nullable=False, default=0)
    avg_latency_ms: Mapped[float] = mapped_column(Float,       nullable=False, default=0.0)
    avg_risk_score: Mapped[float] = mapped_column(Float,       nullable=False, default=0.0)

    __table_args__ = (
        Index("ix_stat_detector_date", "detector", "date", unique=True),
    )

# Database Sınıfı

class Database:
    """
    Async veritabanı bağlantı yöneticisi.

    Kullanım:
        db = Database(url="sqlite+aiosqlite:///./firewall.db")
        await db.init()

        async with db.session() as session:
            result = await session.execute(select(AuditLogORM))

        await db.close()
    """

    def __init__(
        self,
        url: str,
        pool_size: int = 10,
        max_overflow: int = 20,
        pool_timeout: int = 30,
        echo: bool = False,
    ) -> None:
        self._url = url
        self._log = structlog.get_logger(self.__class__.__name__)

        # SQLite için pool parametreleri geçersiz
        is_sqlite = url.startswith("sqlite")
        engine_kwargs: dict = {"echo": echo}

        if not is_sqlite:
            engine_kwargs.update({
                "pool_size":    pool_size,
                "max_overflow": max_overflow,
                "pool_timeout": pool_timeout,
                "pool_pre_ping": True,  # stale bağlantıları temizle
            })

        self._engine = create_async_engine(url, **engine_kwargs)
        self._session_factory = async_sessionmaker(
            bind=self._engine,
            class_=AsyncSession,
            expire_on_commit=False,  # commit sonrası lazy load sorunu önler
            autoflush=False,
        )

        # SQLite için WAL modu etkinleştir (eşzamanlı okuma/yazma)
        if is_sqlite:
            @event.listens_for(self._engine.sync_engine, "connect")
            def set_sqlite_pragma(dbapi_conn, _):  # type: ignore
                cursor = dbapi_conn.cursor()
                cursor.execute("PRAGMA journal_mode=WAL")
                cursor.execute("PRAGMA foreign_keys=ON")
                cursor.execute("PRAGMA synchronous=NORMAL")
                cursor.close()

    async def init(self) -> None:
        """Tabloları oluştur (Alembic yoksa)."""
        async with self._engine.begin() as conn:
            await conn.run_sync(Base.metadata.create_all)
        self._log.info("database.initialized", url=self._url[:50])

    async def close(self) -> None:
        """Engine bağlantı havuzunu kapat."""
        await self._engine.dispose()
        self._log.info("database.closed")

    def session(self) -> async_sessionmaker[AsyncSession]:
        """Session factory döndürür — context manager olarak kullanın."""
        return self._session_factory

    async def health_check(self) -> bool:
        """Veritabanı bağlantısını test eder."""
        try:
            from sqlalchemy import text
            async with self._session_factory() as session:
                await session.execute(text("SELECT 1"))
            return True
        except Exception as exc:
            self._log.error("database.health_check_failed", error=str(exc))
            return False

    @classmethod
    def from_settings(cls, settings: "Settings") -> "Database":  # type: ignore[name-defined]
        from firewall.core.config import Settings
        return cls(
            url=settings.database.url,
            pool_size=settings.database.pool_size,
            max_overflow=settings.database.max_overflow,
            pool_timeout=settings.database.pool_timeout,
            echo=settings.database.echo,
        )

# Singleton & FastAPI Dependency

_db_instance: Database | None = None


def init_database(settings: "Settings") -> Database:  # type: ignore[name-defined]
    global _db_instance
    if _db_instance is None:
        _db_instance = Database.from_settings(settings)
    return _db_instance


def get_db() -> Database:
    if _db_instance is None:
        raise RuntimeError(
            "Database not initialized. Call init_database(settings) at startup."
        )
    return _db_instance


async def get_session() -> AsyncGenerator[AsyncSession, None]:
    """FastAPI Depends() ile kullanım için async generator."""
    db = get_db()
    async with db.session()() as session:
        try:
            yield session
            await session.commit()
        except Exception:
            await session.rollback()
            raise