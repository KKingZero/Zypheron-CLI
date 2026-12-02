"""Schemas for the desktop -> dashboard sync contract (/api/sync/*).

The desktop app (Electron) pushes findings here as they are created/updated in
its local SQLite. Field names mirror the desktop `Vulnerability` /
`VulnerabilityEvidence` types (electron/types/database.ts) so the mapping is 1:1.
"""

from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, Field, field_validator

Severity = Literal["critical", "high", "medium", "low", "info"]
FindingStatus = Literal["open", "confirmed", "false_positive", "fixed", "accepted"]


class EvidencePayload(BaseModel):
    """Desktop VulnerabilityEvidence — small text kept inline, files referenced."""

    proof_of_concept: str | None = Field(None, max_length=50_000)
    screenshots: list[str] = Field(default_factory=list, max_length=20)
    logs: list[str] = Field(default_factory=list, max_length=20)
    payloads: list[str] = Field(default_factory=list, max_length=20)


class EngagementSync(BaseModel):
    """Parent project/engagement, upserted lazily on first finding."""

    desktop_project_id: str = Field(..., max_length=128)
    name: str = Field(..., max_length=200)
    client_name: str | None = Field(None, max_length=200)
    target: str | None = Field(None, max_length=500)
    status: Literal["active", "paused", "completed", "archived"] = "active"


class FindingSync(BaseModel):
    """A single desktop vulnerability pushed to the dashboard.

    Two modes:
    - Collaboration: `engagement_id` set -> the finding joins an existing shared
      firm engagement (caller must be a member of that engagement's firm).
    - Solo: `engagement_id` omitted -> `engagement` block is upserted into the
      caller's auto-provisioned personal firm (per-project engagement).
    """

    desktop_vuln_id: str = Field(..., max_length=128)
    engagement_id: str | None = Field(None, max_length=64)
    engagement: EngagementSync | None = None
    scan_id: str | None = Field(None, max_length=128)
    title: str = Field(..., max_length=300)
    description: str | None = Field(None, max_length=100_000)
    severity: Severity = "info"
    category: str | None = Field(None, max_length=100)
    cwe_id: str | None = Field(None, max_length=32)
    cvss_score: float | None = None
    url: str | None = Field(None, max_length=2000)
    parameter: str | None = Field(None, max_length=200)
    method: str | None = Field(None, max_length=16)
    request: str | None = Field(None, max_length=100_000)
    response: str | None = Field(None, max_length=100_000)
    recommendation: str | None = Field(None, max_length=20_000)
    references: list[str] = Field(default_factory=list, max_length=50)
    status: FindingStatus = "open"
    evidence: EvidencePayload | None = None
    # epoch millis from desktop; converted to ISO before storage
    discovered_at: int | None = None
    updated_at: int | None = None


class SyncResult(BaseModel):
    finding_id: str
    engagement_id: str
    action: Literal["created", "updated", "skipped_stale"]


_EVIDENCE_MIME = {
    "image/png",
    "image/jpeg",
    "image/gif",
    "image/webp",
    "text/plain",
    "application/json",
    "application/octet-stream",
    "application/vnd.tcpdump.pcap",
}

# Signed upload URLs cannot see the PUT body. Callers must declare the size,
# and anything over this cap is refused before a URL is issued.
MAX_EVIDENCE_BYTES = 10_485_760


class EvidenceSignRequest(BaseModel):
    finding_desktop_vuln_id: str = Field(..., max_length=128)
    kind: Literal["poc", "screenshot", "log", "payload"]
    filename: str = Field(..., min_length=1, max_length=255)
    sha256: str | None = Field(None, pattern=r"^[A-Fa-f0-9]{64}$")
    mime: str | None = Field(None, max_length=127)
    size_bytes: int = Field(..., ge=1, le=MAX_EVIDENCE_BYTES)

    @field_validator("mime")
    @classmethod
    def allowed_mime(cls, value: str | None) -> str | None:
        if value is None:
            return None
        normalized = value.lower()
        if normalized not in _EVIDENCE_MIME:
            raise ValueError("unsupported evidence mime type")
        return normalized


class EvidenceSignResponse(BaseModel):
    upload_url: str
    storage_path: str
    token: str | None = None
