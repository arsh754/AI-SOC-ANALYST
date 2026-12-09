from datetime import datetime, timezone

from backend.event_model import SecurityEvent
from backend.alert_model import SecurityAlert
from detections.suspicious_process import detect_suspicious_process


def create_process_event(
    event_id: str,
    process_path: str,
) -> SecurityEvent:
    """
    Create a sample process event for the tests.
    """

    return SecurityEvent(
        event_id=event_id,
        timestamp=datetime.now(timezone.utc),
        host="test-host",
        event_type="process",
        action="process_started",
        source="test",
        severity="medium",
        username="testuser",
        description="Test process activity",
        subsystem="test",
        category="process",
        process_path=process_path,
        file_path=None,
        message_type="Default",
        raw_message=f"Process started: {process_path}",
    )


def test_suspicious_process_detected():
    """
    A curl process should produce a standardized alert.
    """

    events = [
        create_process_event(
            "process-1",
            "/usr/bin/curl",
        )
    ]

    alerts = detect_suspicious_process(events)

    assert len(alerts) == 1

    alert = alerts[0]

    assert isinstance(alert, SecurityAlert)

    assert alert.attack_type == "Suspicious Process"
    assert alert.category == "Process"
    assert alert.severity == "medium"
    assert alert.confidence == 0.80
    assert alert.detection_rule == "SUSPICIOUS_PROCESS"

    assert alert.process == "curl"
    assert alert.host == "test-host"
    assert alert.username == "testuser"

    assert alert.source_event_ids == ["process-1"]


def test_suspicious_shell_detected():
    """
    A bash process should produce a suspicious-process alert.
    """

    events = [
        create_process_event(
            "process-2",
            "/bin/bash",
        )
    ]

    alerts = detect_suspicious_process(events)

    assert len(alerts) == 1

    alert = alerts[0]

    assert isinstance(alert, SecurityAlert)
    assert alert.attack_type == "Suspicious Process"
    assert alert.process == "bash"


def test_normal_process_not_detected():
    """
    A process outside the suspicious list should not create an alert.
    """

    events = [
        create_process_event(
            "process-3",
            "/usr/bin/python3",
        )
    ]

    alerts = detect_suspicious_process(events)

    assert len(alerts) == 0


def test_alert_preserves_event_timestamp():
    """
    The alert should use the time of the source event.
    """

    event = create_process_event(
        "process-timestamp",
        "/usr/bin/curl",
    )

    # Give the event a fixed time in the past.
    event.timestamp = datetime(
        2020,
        1,
        1,
        10,
        0,
        tzinfo=timezone.utc,
    )

    alerts = detect_suspicious_process([event])

    assert len(alerts) == 1

    alert = alerts[0]

    # The alert must keep the original event time.
    assert alert.timestamp == event.timestamp