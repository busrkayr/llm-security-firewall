"""Core modülleri — config, modeller, sabitler, istisnalar."""

from firewall.core.config import Settings, get_settings
from firewall.core.constants import ThreatCategory, Verdict, DetectorType, OWASPCategory
from firewall.core.exceptions import (
    FirewallError,
    DetectorError,
    ConfigurationError,
    RateLimitError,
    AuthenticationError,
)
from firewall.core.models import (
    AnalysisRequest,
    AnalysisResponse,
    ThreatMatch,
    DetectorResult,
    AuditLog,
)

__all__ = [
    # Config
    "Settings",
    "get_settings",
    # Constants
    "ThreatCategory",
    "Verdict",
    "DetectorType",
    "OWASPCategory",
    # Exceptions
    "FirewallError",
    "DetectorError",
    "ConfigurationError",
    "RateLimitError",
    "AuthenticationError",
    # Models
    "AnalysisRequest",
    "AnalysisResponse",
    "ThreatMatch",
    "DetectorResult",
    "AuditLog",
]
