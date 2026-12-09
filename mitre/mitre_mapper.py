from uuid import uuid4

from backend.alert_model import SecurityAlert
from backend.evidence_model import SecurityEvidence
from backend.investigation_model import SecurityInvestigation
from backend.mitre_model import MITRETechniqueMapping


MITRE_RULES = {
    "Brute Force": {
        "technique_id": "T1110",
        "technique_name": "Brute Force",
        "tactic": "Credential Access",
        "description": (
            "Repeated authentication failures may indicate "
            "attempts to gain account access through brute force."
        ),
    },
    "Privilege Escalation": {
        "technique_id": "T1548.003",
        "technique_name": "Sudo and Sudo Caching",
        "tactic": "Privilege Escalation",
        "description": (
            "Use of sudo may represent activity involving "
            "privilege elevation mechanisms."
        ),
    },
    "Suspicious Process": {
        "technique_id": "T1059.004",
        "technique_name": "Unix Shell",
        "tactic": "Execution",
        "description": (
            "Execution of Unix shell interpreters may represent "
            "command or script execution."
        ),
    },
}


def map_alert_to_mitre(
    investigation: SecurityInvestigation,
    alert: SecurityAlert,
    evidence: list[SecurityEvidence],
) -> MITRETechniqueMapping | None:
    """
    Map a single security alert to a MITRE ATT&CK technique.

    Returns None when no supported mapping exists.
    """

    rule = MITRE_RULES.get(
        alert.attack_type
    )

    if rule is None:
        return None

    alert_event_ids = set(
        alert.source_event_ids
    )

    related_evidence = [
        item
        for item in evidence
        if any(
            event_id in alert_event_ids
            for event_id in item.source_event_ids
        )
    ]

    evidence_ids = [
        item.evidence_id
        for item in related_evidence
    ]

    return MITRETechniqueMapping(
        mapping_id=(
            f"MITRE-{uuid4().hex[:8].upper()}"
        ),
        investigation_id=(
            investigation.investigation_id
        ),
        technique_id=rule["technique_id"],
        technique_name=rule["technique_name"],
        tactic=rule["tactic"],
        description=rule["description"],
        confidence=alert.confidence,
        source_alert_ids=[
            alert.alert_id
        ],
        source_evidence_ids=evidence_ids,
    )


def map_alerts_to_mitre(
    investigation: SecurityInvestigation,
    alerts: list[SecurityAlert],
    evidence: list[SecurityEvidence],
) -> list[MITRETechniqueMapping]:
    """
    Map all supported security alerts to MITRE ATT&CK.
    """

    mappings = []

    for alert in alerts:
        mapping = map_alert_to_mitre(
            investigation=investigation,
            alert=alert,
            evidence=evidence,
        )

        if mapping is not None:
            mappings.append(mapping)

    return mappings