import re
from functools import lru_cache


_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?-----END [A-Z0-9 ]*PRIVATE KEY-----", re.S), "PRIVATE_KEY"),
    (re.compile(r"\b(?:aws[_-]?)?(?:secret[_-]?access[_-]?key|session[_-]?token)['\"]?\s*[:=]\s*['\"]?[A-Za-z0-9/+=_-]{20,}['\"]?", re.I), "AWS_SECRET_CREDENTIAL"),
    (re.compile(r"\b(?:api[_-]?key|access[_-]?token|refresh[_-]?token|client[_-]?secret|private[_-]?key|(?:evidence|signing)[_-]?seed|password|passwd|secret|seed|token|credentials?)\b['\"]?\s*[:=]\s*(?:\"[^\"]*\"|'[^']*'|[^\s,;]{4,})", re.I), "SECRET_CREDENTIAL"),
    (re.compile(r"\bBearer\s+[A-Za-z0-9._~+/-]+=*", re.I), "BEARER_TOKEN"),
    (re.compile(r"\b(?:eyJ[A-Za-z0-9_-]{5,})\.[A-Za-z0-9_-]{2,}\.[A-Za-z0-9_-]{2,}\b"), "JWT"),
    (re.compile(r"\b(?:AKIA|ASIA|AIDA|AROA)[A-Z0-9]{16}\b"), "AWS_KEY"),
    (re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"), "EMAIL"),
    (re.compile(r"\b(?:\d[ -]?){13,19}\b"), "CREDIT_CARD"),
    (re.compile(r"(?<!\w)\+?\d[\d .()/-]{7,}\d(?!\w)"), "PHONE"),
)


def redact(text: str, *, max_chars: int = 16_384) -> str:
    """Mask known high-risk values before logs enter prompts or checkpoints."""
    if len(text) > max_chars:
        raise ValueError("untrusted text exceeds configured size limit")
    for pattern, entity in _PATTERNS:
        text = pattern.sub(f"[REDACTED_{entity}]", text)
    return text


def wrap_untrusted(text: str, *, max_chars: int = 16_384) -> str:
    text = redact(text, max_chars=max_chars)
    text = text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
    return f"<untrusted_pod_logs>{text}</untrusted_pod_logs>"


@lru_cache(maxsize=1)
def _presidio_engines():
    try:
        from presidio_analyzer import AnalyzerEngine, Pattern, PatternRecognizer, RecognizerRegistry
        from presidio_analyzer.nlp_engine import NoOpNlpEngine
        from presidio_anonymizer import AnonymizerEngine
    except ImportError as exc:
        raise RuntimeError("Presidio is required before any text can be sent to an LLM") from exc

    patterns = {
        "EMAIL_ADDRESS": r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b",
        "PHONE_NUMBER": r"(?<!\w)\+?\d[\d .()/-]{7,}\d(?!\w)",
        "CREDIT_CARD": r"\b(?:\d[ -]?){13,19}\b",
        "AWS_ACCESS_KEY": r"\b(?:AKIA|ASIA|AIDA|AROA)[A-Z0-9]{16}\b",
        "AWS_SECRET_CREDENTIAL": r"(?i)\b(?:aws[_-]?)?(?:secret[_-]?access[_-]?key|session[_-]?token)['\"]?\s*[:=]\s*['\"]?[A-Za-z0-9/+=_-]{20,}['\"]?",
        "JWT": r"\beyJ[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{2,}\.[A-Za-z0-9_-]{2,}\b",
        "BEARER_TOKEN": r"\bBearer\s+[A-Za-z0-9._~+/-]+=*",
        "PRIVATE_KEY": r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?-----END [A-Z0-9 ]*PRIVATE KEY-----",
    }
    registry = RecognizerRegistry(supported_languages=["en"])
    for entity, expression in patterns.items():
        registry.add_recognizer(
            PatternRecognizer(
                supported_entity=entity,
                patterns=[Pattern(name=f"quantumshield_{entity.lower()}", regex=expression, score=0.95)],
                supported_language="en",
            )
        )
    analyzer = AnalyzerEngine(
        registry=registry,
        nlp_engine=NoOpNlpEngine(models=[{"lang_code": "en", "model_name": "no-op"}]),
        supported_languages=["en"],
        default_score_threshold=0.0,
    )
    return analyzer, AnonymizerEngine(), list(patterns)


def redact_for_llm(text: str, *, max_chars: int = 16_384) -> str:
    """Require Presidio before provider-bound text; failure propagates to the caller."""
    text = redact(text, max_chars=max_chars)
    analyzer, anonymizer, entities = _presidio_engines()
    results = analyzer.analyze(text=text, language="en", entities=entities)
    return anonymizer.anonymize(text=text, analyzer_results=results).text
