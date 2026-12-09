from datetime import datetime, timedelta, timezone

from backend.event_model import SecurityEvent
from backend.alert_model import SecurityAlert

from detections.network_activity import (
    detect_suspicious_network_activity,
)


def create_network_event(
    event_id: str,
    timestamp: datetime,
    message: str,
) -> SecurityEvent:
    return SecurityEvent(
        event_id=event_id,
        timestamp=timestamp,
        host="test-host",
        event_type="network",
        action="network_connection",
        source="test",
        severity="low",
        description=message,
        subsystem="network",
        category="connection",
        process_path="/usr/bin/networkd",
        message_type="Default",
        raw_message=message,
    )


def test_suspicious_port_detected():
    start_time = datetime.now(timezone.utc)

    events = [
        create_network_event(
            "network-1",
            start_time,
            "Connection established to 192.168.1.10:4444",
        )
    ]

    alerts = detect_suspicious_network_activity(events)

    assert len(alerts) == 1

    alert = alerts[0]

    assert isinstance(alert, SecurityAlert)
    assert alert.attack_type == (
        "Suspicious Network Activity"
    )
    assert alert.category == "Network"
    assert alert.severity == "medium"
    assert alert.detection_rule == (
        "SUSPICIOUS_NETWORK_PORT"
    )


def test_repeated_connections_detected():
    start_time = datetime.now(timezone.utc)

    events = []

    for i in range(5):
        events.append(
            create_network_event(
                f"network-{i}",
                start_time + timedelta(seconds=i * 30),
                "Connection established to 192.168.1.20:443",
            )
        )

    alerts = detect_suspicious_network_activity(events)

    assert len(alerts) == 1

    alert = alerts[0]

    assert isinstance(alert, SecurityAlert)
    assert alert.attack_type == (
        "Suspicious Network Activity"
    )
    assert alert.category == "Network"
    assert alert.detection_rule == (
        "REPEATED_NETWORK_CONNECTIONS"
    )
    assert alert.event_count == 5


def test_normal_network_activity_not_detected():
    start_time = datetime.now(timezone.utc)

    events = [
        create_network_event(
            "network-normal",
            start_time,
            "Connection established to 192.168.1.20:443",
        )
    ]

    alerts = detect_suspicious_network_activity(events)

    assert len(alerts) == 0


def test_suspicious_port_alert_preserves_event_timestamp():
    """
    A single-event port alert should use that event's time.
    """

    event_time = datetime(
        2020, 1, 1, 10, 0, tzinfo=timezone.utc
    )

    event = create_network_event(
        "network-port-time",
        event_time,
        "Connection established to 192.168.1.10:4444",
    )

    alerts = detect_suspicious_network_activity([event])

    assert len(alerts) == 1

    alert = alerts[0]

    assert alert.detection_rule == "SUSPICIOUS_NETWORK_PORT"
    assert alert.timestamp == event_time


def test_repeated_connection_alert_uses_latest_event_timestamp():
    """
    A repeated-connection alert should use the latest included
    event's time, even if the input is in reverse order.
    """

    start_time = datetime(
        2020, 1, 1, 10, 0, tzinfo=timezone.utc
    )

    events = []

    for i in range(5):
        events.append(
            create_network_event(
                f"network-time-{i}",
                start_time + timedelta(minutes=i),
                "Connection established to 192.168.1.20:443",
            )
        )

    # Give the detector events from newest to oldest.
    reversed_events = list(reversed(events))

    alerts = detect_suspicious_network_activity(reversed_events)

    assert len(alerts) == 1

    alert = alerts[0]

    assert alert.detection_rule == "REPEATED_NETWORK_CONNECTIONS"

    # events[-1] is the latest event: 10:04 AM.
    assert alert.timestamp == events[-1].timestamp