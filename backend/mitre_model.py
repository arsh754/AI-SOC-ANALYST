from datetime import datetime, timezone

from pydantic import BaseModel, Field


class MITRETechniqueMapping(BaseModel):
    """
    Represents a mapping between observed security
    behavior and a MITRE ATT&CK technique.
    """

    mapping_id: str

    investigation_id: str

    technique_id: str

    technique_name: str

    tactic: str

    description: str

    confidence: float = Field(
        ge=0.0,
        le=1.0,
    )

    source_alert_ids: list[str] = Field(
        default_factory=list
    )

    source_evidence_ids: list[str] = Field(
        default_factory=list
    )

    created_at: datetime = Field(
        default_factory=lambda: datetime.now(timezone.utc)
    )

    mapping_source: str = "rule_based"