from datetime import datetime, timezone

import pytest

from backend.alert_model import SecurityAlert
from backend.event_model import SecurityEvent
from backend.incident_model import SecurityIncident
from backend.investigation_model import SecurityInvestigation
from collectors.evidence_collector import collect_evidence


def test_evidence_collector_rejects_wrong_incident():
    """
    Evidence from one incident must not be attached to an
    investigation belonging to a different incident.
    """

    investigation = SecurityInvestigation(
        investigation_id="INV-A",
        incident_id="INC-A",
        objective="Investigate incident A.",
    )

    incident = SecurityIncident(
        incident_id="INC-B",
        title="Incident B",
        attack_type="Suspicious Process",
        category="Process",
        severity="medium",
        confidence=0.8,
        correlation_score=0.6,
        description="A different incident.",
        alert_ids=["ALT-B"],
    )

    alert = SecurityAlert(
        alert_id="ALT-B",
        attack_type="Suspicious Process",
        category="Process",
        severity="medium",
        confidence=0.8,
        detection_rule="SUSPICIOUS_PROCESS",
        description="Potentially suspicious process.",
        source_event_ids=["EVENT-B"],
    )

    event = SecurityEvent(
        event_id="EVENT-B",
        timestamp=datetime(
            2026,
            1,
            1,
            tzinfo=timezone.utc,
        ),
        host="test-host",
        event_type="process",
        action="process_started",
        source="test",
        severity="medium",
        description="Test process event.",
        process_path="/usr/bin/curl",
        raw_message="Process started: curl",
    )

    # The investigation belongs to INC-A, but the supplied
    # incident is INC-B. The collector should reject the mix-up.
    with pytest.raises(ValueError):
        collect_evidence(
            investigation=investigation,
            incident=incident,
            alerts=[alert],
            events=[event],
        )