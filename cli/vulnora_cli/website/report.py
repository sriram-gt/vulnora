"""The public report contract, shared by JSON, terminal and API output."""
from __future__ import annotations

import ipaddress
from datetime import datetime
from typing import Annotated, Literal, Self
from urllib.parse import urlsplit

from pydantic import AfterValidator, BaseModel, ConfigDict, Field, model_validator


def origin_of_validated_url(url: str) -> str:
    """Discard the path before parsing; callers pass a transport-validated URL."""
    scheme, sep, rest = url.partition("://")
    if not sep or scheme.lower() not in {"http", "https"}:
        raise ValueError("Invalid website audit origin.")
    # urlsplit caches its argument. Parse only the authority, and never hand
    # it potential userinfo, query strings or fragment data if a caller erred.
    authority = rest.partition("/")[0]
    if not authority.isascii() or any(c in authority for c in "@?#\\%"):
        raise ValueError("Invalid website audit origin.")
    if not authority or any(ord(c) < 33 or ord(c) > 126 for c in authority):
        raise ValueError("Invalid website audit origin.")
    parsed = urlsplit(f"{scheme}://{authority}")
    host = parsed.hostname
    port = 443 if scheme.lower() == "https" else 80
    if not host or parsed.port not in (None, port):
        raise ValueError("Invalid website audit origin.")
    display = f"[{host}]" if ":" in host else host
    if authority.lower() not in (display, f"{display}:{port}"):
        raise ValueError("Invalid website audit origin.")
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        authority = host.lower()
    else:
        authority = f"[{ip.compressed}]" if ip.version == 6 else ip.compressed
    return f"{scheme.lower()}://{authority}"


def _printable(text: str) -> str:
    if not text.isprintable() or not text.strip():
        raise ValueError("Expected printable report text.")
    return text


Text = Annotated[str, Field(min_length=1, max_length=1024), AfterValidator(_printable)]
Check = Literal["response", "transport", "response_headers", "page_markup"]


class _PublicFields(BaseModel):
    # Projection is intentional: never pass extra engine/response fields on.
    model_config = ConfigDict(strict=True, extra="ignore", hide_input_in_errors=True)


class WebsiteFinding(_PublicFields):
    rule_id: Annotated[str, Field(pattern=r"^[a-zA-Z0-9_.-]{1,96}$")]
    title: Text
    severity: Literal["info", "low", "medium", "high", "critical"]
    evidence: Text
    remediation: Text
    confidence: Literal["observed", "limited-sample"]


class WebsiteCoverage(_PublicFields):
    check: Check
    status: Literal["observed", "partial", "not_checked", "failed"]
    detail: Text


class WebsiteAuditReport(_PublicFields):
    target: Annotated[str, Field(min_length=1, max_length=261)]
    mode: Literal["passive-website"]
    status: Literal["complete", "partial", "failed"]
    checked_at: Annotated[str, Field(pattern=r"^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z$")]
    http_status: Annotated[int, Field(ge=200, le=599)] | None
    findings: Annotated[list[WebsiteFinding], Field(max_length=128)]
    coverage: Annotated[list[WebsiteCoverage], Field(min_length=4, max_length=4)]
    limitations: Annotated[list[Text], Field(min_length=1, max_length=16)]

    @model_validator(mode="after")
    def consistent(self) -> Self:
        # The regex fixes the wire format; reject impossible calendar dates too.
        datetime.fromisoformat(self.checked_at)
        checks = {row.check: row.status for row in self.coverage}
        if len(checks) != 4 or len({f.rule_id for f in self.findings}) != len(self.findings):
            raise ValueError("Duplicate or missing website report entries.")
        if self.status == "failed":
            if (self.http_status is not None or self.findings or checks["response"] != "failed"
                    or any(status != "not_checked" for check, status in checks.items() if check != "response")):
                raise ValueError("Inconsistent failed website report.")
        else:
            if self.http_status is None or checks["response"] != "observed":
                raise ValueError("No observed response for website report.")
            all_observed = all(s == "observed" for s in checks.values())
            if (self.status == "complete") != all_observed:
                raise ValueError("Inconsistent website audit coverage.")
            if all_observed and (not 200 <= self.http_status < 300 or self.http_status in (204, 205, 206)):
                raise ValueError("Response cannot establish complete markup coverage.")
        return self

    @classmethod
    def for_request(cls, data: dict, url: str) -> Self:
        report = cls.model_validate(data)
        if report.target != origin_of_validated_url(url):
            raise ValueError("Report target does not match the requested origin.")
        return report
