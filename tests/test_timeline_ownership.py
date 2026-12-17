from datetime import datetime, timezone

import pytest

from backend.evidence_model import SecurityEvidence
from backend.investigation_model import SecurityInvestigation
from timeline.timeline_engine import build_timeline


def test_timeline_rejects_evidence_from_another_investigation():
    """
    A timeline must not include evidence that belongs to a
    different investigation.
    """

    investigation = SecurityInvestigation(
        investigation_id="INV-A",
        incident_id="INC-A",
        objective="Investigate incident A.",
    )

    evidence_a = SecurityEvidence(
        evidence_id="EVD-A",
        investigation_id="INV-A",
        timestamp=datetime(
            2026,
            1,
            1,
            10,
            0,
            tzinfo=timezone.utc,
        ),
        evidence_type="process",
        source="test",
        description="Evidence belonging to investigation A.",
    )

    evidence_b = SecurityEvidence(
        evidence_id="EVD-B",
        investigation_id="INV-B",
        timestamp=datetime(
            2026,
            1,
            1,
            10,
            1,
            tzinfo=timezone.utc,
        ),
        evidence_type="file",
        source="test",
        description="Evidence belonging to investigation B.",
    )

    # EVD-B belongs to INV-B, so building a timeline for
    # INV-A with both items should be rejected.
    with pytest.raises(ValueError):
        build_timeline(
            investigation=investigation,
            evidence=[evidence_a, evidence_b],
        )