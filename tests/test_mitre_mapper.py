from datetime import datetime, timezone

from backend.alert_model import SecurityAlert
from backend.evidence_model import SecurityEvidence
from backend.investigation_model import SecurityInvestigation
from backend.mitre_model import MITRETechniqueMapping

from mitre.mitre_mapper import (
    map_alert_to_mitre,
    map_alerts_to_mitre,
)


def create_investigation() -> SecurityInvestigation:
    return SecurityInvestigation(
        investigation_id="INV-001",
        incident_id="INC-001",
        objective="Investigate suspicious activity.",
    )


def create_evidence() -> list[SecurityEvidence]:
    timestamp = datetime.now(timezone.utc)

    return [
        SecurityEvidence(
            evidence_id="EVD-001",
            investigation_id="INV-001",
            timestamp=timestamp,
            evidence_type="authentication",
            source="test_source",
            description="Failed login.",
            source_event_ids=["EVENT-001"],
            source_alert_ids=["ALT-001"],
        ),
        SecurityEvidence(
            evidence_id="EVD-002",
            investigation_id="INV-001",
            timestamp=timestamp,
            evidence_type="privilege",
            source="test_source",
            description="sudo executed.",
            source_event_ids=["EVENT-002"],
            source_alert_ids=["ALT-002"],
        ),
    ]


def test_brute_force_maps_to_t1110():
    investigation = create_investigation()

    alert = SecurityAlert(
        alert_id="ALT-001",
        attack_type="Brute Force",
        category="Authentication",
        severity="high",
        confidence=0.90,
        detection_rule="BRUTE_FORCE_AUTH",
        description="Multiple failed logins.",
        source_event_ids=["EVENT-001"],
    )

    mapping = map_alert_to_mitre(
        investigation=investigation,
        alert=alert,
        evidence=create_evidence(),
    )

    assert isinstance(
        mapping,
        MITRETechniqueMapping,
    )

    assert mapping.technique_id == "T1110"
    assert mapping.technique_name == "Brute Force"
    assert mapping.tactic == "Credential Access"


def test_privilege_escalation_maps_to_sudo():
    investigation = create_investigation()

    alert = SecurityAlert(
        alert_id="ALT-002",
        attack_type="Privilege Escalation",
        category="Privilege",
        severity="high",
        confidence=0.85,
        detection_rule="PRIVILEGE_ESCALATION",
        description="sudo detected.",
        source_event_ids=["EVENT-002"],
    )

    mapping = map_alert_to_mitre(
        investigation=investigation,
        alert=alert,
        evidence=create_evidence(),
    )

    assert mapping is not None
    assert mapping.technique_id == "T1548.003"
    assert mapping.technique_name == (
        "Sudo and Sudo Caching"
    )
    assert mapping.tactic == "Privilege Escalation"


def test_mapping_preserves_evidence_traceability():
    investigation = create_investigation()

    alert = SecurityAlert(
        alert_id="ALT-001",
        attack_type="Brute Force",
        category="Authentication",
        severity="high",
        confidence=0.90,
        detection_rule="BRUTE_FORCE_AUTH",
        description="Multiple failed logins.",
        source_event_ids=["EVENT-001"],
    )

    mapping = map_alert_to_mitre(
        investigation=investigation,
        alert=alert,
        evidence=create_evidence(),
    )

    assert mapping is not None

    assert mapping.source_alert_ids == [
        "ALT-001"
    ]

    assert mapping.source_evidence_ids == [
        "EVD-001"
    ]


def test_unsupported_alert_returns_none():
    investigation = create_investigation()

    alert = SecurityAlert(
        alert_id="ALT-003",
        attack_type="Suspicious Network Activity",
        category="Network",
        severity="medium",
        confidence=0.75,
        detection_rule="TEST_NETWORK",
        description="Suspicious network activity.",
        source_event_ids=["EVENT-999"],
    )

    mapping = map_alert_to_mitre(
        investigation=investigation,
        alert=alert,
        evidence=create_evidence(),
    )

    assert mapping is None


def test_multiple_alerts_produce_multiple_mappings():
    investigation = create_investigation()

    alerts = [
        SecurityAlert(
            alert_id="ALT-001",
            attack_type="Brute Force",
            category="Authentication",
            severity="high",
            confidence=0.90,
            detection_rule="BRUTE_FORCE_AUTH",
            description="Multiple failed logins.",
            source_event_ids=["EVENT-001"],
        ),
        SecurityAlert(
            alert_id="ALT-002",
            attack_type="Privilege Escalation",
            category="Privilege",
            severity="high",
            confidence=0.85,
            detection_rule="PRIVILEGE_ESCALATION",
            description="sudo detected.",
            source_event_ids=["EVENT-002"],
        ),
    ]

    mappings = map_alerts_to_mitre(
        investigation=investigation,
        alerts=alerts,
        evidence=create_evidence(),
    )

    assert len(mappings) == 2

    assert {
        mapping.technique_id
        for mapping in mappings
    } == {
        "T1110",
        "T1548.003",
    }


def test_mapping_uses_alert_confidence():
    investigation = create_investigation()

    alert = SecurityAlert(
        alert_id="ALT-001",
        attack_type="Brute Force",
        category="Authentication",
        severity="high",
        confidence=0.73,
        detection_rule="BRUTE_FORCE_AUTH",
        description="Multiple failed logins.",
        source_event_ids=["EVENT-001"],
    )

    mapping = map_alert_to_mitre(
        investigation=investigation,
        alert=alert,
        evidence=create_evidence(),
    )

    assert mapping is not None
    assert mapping.confidence == 0.73


def test_mapping_uses_investigation_id():
    investigation = create_investigation()

    alert = SecurityAlert(
        alert_id="ALT-001",
        attack_type="Brute Force",
        category="Authentication",
        severity="high",
        confidence=0.90,
        detection_rule="BRUTE_FORCE_AUTH",
        description="Multiple failed logins.",
        source_event_ids=["EVENT-001"],
    )

    mapping = map_alert_to_mitre(
        investigation=investigation,
        alert=alert,
        evidence=create_evidence(),
    )

    assert mapping is not None
    assert mapping.investigation_id == "INV-001"