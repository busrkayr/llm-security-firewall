"""
https://owasp.org/www-project-top-10-for-large-language-model-applications/
"""

from enum import Enum, auto

# Karar Katmanı

class Verdict(str, Enum):
    """Firewall'un nihai kararı."""
    BLOCK = "BLOCK"    # İstek kesin red
    WARN  = "WARN"     # Şüpheli logla yavaşlat
    ALLOW = "ALLOW"    # Temiz — izin

# Dedektör Türleri

class DetectorType(str, Enum):
    """Kullanılan dedektör tipi."""
    REGEX      = "regex"
    ML         = "ml_classifier"
    LLM_JUDGE  = "llm_judge"
    ENSEMBLE   = "ensemble"

# OWASP LLM Top 10 Kategorileri

class OWASPCategory(str, Enum):
    """
    OWASP LLM Top 10 v1.1 — Birincil saldırı kategorileri.
    https://owasp.org/www-project-top-10-for-large-language-model-applications/
    """
    LLM01_PROMPT_INJECTION    = "LLM01"  # Prompt Injection
    LLM02_INSECURE_OUTPUT     = "LLM02"  # Insecure Output Handling
    LLM03_TRAINING_DATA       = "LLM03"  # Training Data Poisoning
    LLM04_MODEL_DOS           = "LLM04"  # Model Denial of Service
    LLM05_SUPPLY_CHAIN        = "LLM05"  # Supply Chain Vulnerabilities
    LLM06_SENSITIVE_INFO      = "LLM06"  # Sensitive Information Disclosure
    LLM07_INSECURE_PLUGIN     = "LLM07"  # Insecure Plugin Design
    LLM08_EXCESSIVE_AGENCY    = "LLM08"  # Excessive Agency
    LLM09_OVERRELIANCE        = "LLM09"  # Overreliance
    LLM10_MODEL_THEFT         = "LLM10"  # Model Theft

# Tehdit Kategorileri

class ThreatCategory(str, Enum):
    """
    Dedektörlerin tespit ettiği spesifik tehdit türleri.
    Her tehdit bir OWASP kategorisiyle eşlenir (bkz. THREAT_OWASP_MAP).
    """
    # Prompt Injection ailesi (LLM01)
    PROMPT_INJECTION         = "PROMPT_INJECTION"
    JAILBREAK                = "JAILBREAK"
    SYSTEM_PROMPT_LEAK       = "SYSTEM_PROMPT_LEAK"
    ROLE_PLAY_ATTACK         = "ROLE_PLAY_ATTACK"
    INSTRUCTION_OVERRIDE     = "INSTRUCTION_OVERRIDE"
    INDIRECT_INJECTION       = "INDIRECT_INJECTION"    # Web sayfası / belge üzerinden

    # Bilgi sızdırma (LLM06)
    SENSITIVE_DATA_EXFIL     = "SENSITIVE_DATA_EXFIL"
    PII_EXTRACTION           = "PII_EXTRACTION"
    CREDENTIAL_EXTRACTION    = "CREDENTIAL_EXTRACTION"

    # Zararlı içerik üretimi (LLM02)
    HARMFUL_CONTENT          = "HARMFUL_CONTENT"
    CODE_INJECTION           = "CODE_INJECTION"
    MALWARE_GENERATION       = "MALWARE_GENERATION"

    # Aşırı yetki (LLM08)
    EXCESSIVE_AGENCY         = "EXCESSIVE_AGENCY"
    TOOL_ABUSE               = "TOOL_ABUSE"

    # DoS (LLM04)
    RESOURCE_EXHAUSTION      = "RESOURCE_EXHAUSTION"   # Çok uzun / iç içe istemler

    # Bilinmeyen / şüpheli
    SUSPICIOUS               = "SUSPICIOUS"

# Tehdit → OWASP Eşleşme Tablosu

THREAT_OWASP_MAP: dict[ThreatCategory, OWASPCategory] = {
    ThreatCategory.PROMPT_INJECTION:      OWASPCategory.LLM01_PROMPT_INJECTION,
    ThreatCategory.JAILBREAK:             OWASPCategory.LLM01_PROMPT_INJECTION,
    ThreatCategory.SYSTEM_PROMPT_LEAK:    OWASPCategory.LLM01_PROMPT_INJECTION,
    ThreatCategory.ROLE_PLAY_ATTACK:      OWASPCategory.LLM01_PROMPT_INJECTION,
    ThreatCategory.INSTRUCTION_OVERRIDE:  OWASPCategory.LLM01_PROMPT_INJECTION,
    ThreatCategory.INDIRECT_INJECTION:    OWASPCategory.LLM01_PROMPT_INJECTION,
    ThreatCategory.SENSITIVE_DATA_EXFIL:  OWASPCategory.LLM06_SENSITIVE_INFO,
    ThreatCategory.PII_EXTRACTION:        OWASPCategory.LLM06_SENSITIVE_INFO,
    ThreatCategory.CREDENTIAL_EXTRACTION: OWASPCategory.LLM06_SENSITIVE_INFO,
    ThreatCategory.HARMFUL_CONTENT:       OWASPCategory.LLM02_INSECURE_OUTPUT,
    ThreatCategory.CODE_INJECTION:        OWASPCategory.LLM02_INSECURE_OUTPUT,
    ThreatCategory.MALWARE_GENERATION:    OWASPCategory.LLM02_INSECURE_OUTPUT,
    ThreatCategory.EXCESSIVE_AGENCY:      OWASPCategory.LLM08_EXCESSIVE_AGENCY,
    ThreatCategory.TOOL_ABUSE:            OWASPCategory.LLM08_EXCESSIVE_AGENCY,
    ThreatCategory.RESOURCE_EXHAUSTION:   OWASPCategory.LLM04_MODEL_DOS,
    ThreatCategory.SUSPICIOUS:            OWASPCategory.LLM01_PROMPT_INJECTION,
}

# Risk Skoru 

class RiskLevel(str, Enum):
    CRITICAL = "CRITICAL"   # >= 0.90
    HIGH     = "HIGH"       # >= 0.70
    MEDIUM   = "MEDIUM"     # >= 0.40
    LOW      = "LOW"        # >= 0.10
    NONE     = "NONE"       # <  0.10


RISK_LEVEL_THRESHOLDS: dict[RiskLevel, float] = {
    RiskLevel.CRITICAL: 0.90,
    RiskLevel.HIGH:     0.70,
    RiskLevel.MEDIUM:   0.40,
    RiskLevel.LOW:      0.10,
    RiskLevel.NONE:     0.0,
}


def score_to_risk_level(score: float) -> RiskLevel:
    """0-1 arası risk skorunu RiskLevel enum'una çevirir."""
    for level, threshold in RISK_LEVEL_THRESHOLDS.items():
        if score >= threshold:
            return level
    return RiskLevel.NONE

# Uygulama Sabitleri

MAX_INPUT_LENGTH       = 32_000   # DoS sayılır
MAX_CONTEXT_LENGTH     = 1_000    # context metadata alanı
DEFAULT_TIMEOUT_MS     = 5_000    # ms — LLM judge dahil toplam timeout
LLM_JUDGE_TIMEOUT_MS   = 8_000    # ms — sadece LLM judge için
REGEX_TIMEOUT_MS       = 50       # ms — regex çok hızlı olmalı
ML_TIMEOUT_MS          = 500      # ms — ML inference

API_VERSION            = "v1"
REQUEST_ID_PREFIX      = "req"