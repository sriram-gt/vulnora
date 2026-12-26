"""Ephemeral transport input and safe, publishable observation findings."""
from dataclasses import dataclass, field


@dataclass(frozen=True)
class PageObservation:
    """Private parser input, never a serialized report or log record."""
    url: str = field(repr=False)
    status: int | None
    headers: tuple[tuple[str, str], ...] = field(repr=False)
    body: str = field(repr=False)
    body_truncated: bool = False
    tls_protocol: str | None = None
    tls_expires: str | None = None
    error: str | None = None


@dataclass(frozen=True)
class WebsiteFinding:
    rule_id: str
    title: str
    severity: str
    evidence: str
    remediation: str
    confidence: str = "observed"
