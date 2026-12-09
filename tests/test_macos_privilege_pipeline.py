from collectors.macos_log_collector import parse_log
from detections.privilege_escalation import (
    detect_privilege_escalation,
)


def test_parsed_sudo_event_reaches_privilege_detector():
    """
    A parsed sudo event should be available to the
    privilege-escalation detector.
    """

    raw_log = {
        "timestamp": "2026-09-07T12:00:00+05:30",
        "eventMessage": "Authorization request",
        "subsystem": "com.apple.security",
        "category": "authorization",
        "processImagePath": "/usr/bin/sudo",
        "messageType": "Default",
    }

    # Convert the sample raw log into a SecurityEvent.
    event = parse_log(raw_log)

    # Confirm how the current parser classifies this sample.
    assert event.event_type == "privilege"
    assert event.action == "sudo"
    assert event.process_path == "/usr/bin/sudo"

    # Give the parsed event to the privilege detector.
    alerts = detect_privilege_escalation([event])

    # We want one alert linked back to the original event.
    assert len(alerts) == 1

    alert = alerts[0]

    assert alert.attack_type == "Privilege Escalation"
    assert alert.process == "sudo"
    assert alert.source_event_ids == [event.event_id]
    assert alert.timestamp == event.timestamp