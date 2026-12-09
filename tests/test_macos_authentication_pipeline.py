from datetime import datetime, timedelta, timezone

from collectors.macos_log_collector import parse_log
from detections.brute_force import detect_brute_force


def make_raw_login_log(
    message: str,
    timestamp: str,
) -> dict:
    """
    Create a sample raw authentication log for testing.
    """

    return {
        "timestamp": timestamp,
        "eventMessage": message,
        "subsystem": "com.apple.loginwindow",
        "category": "authentication",
        "processImagePath": (
            "/System/Library/CoreServices/loginwindow"
        ),
        "messageType": "Error",
    }


def test_parser_extracts_source_ip_from_failed_login_message():
    """
    A supported failed-login message should put its source IP
    into the normalized SecurityEvent.
    """

    raw_log = make_raw_login_log(
        message="Login failed for user alice from 192.0.2.10",
        timestamp="2026-09-07T12:00:00+05:30",
    )

    event = parse_log(raw_log)

    assert event.event_type == "authentication"
    assert event.action == "login_failed"
    assert event.source_ip == "192.0.2.10"


def test_parser_rejects_invalid_ipv4_address():
    """
    An invalid IPv4 address should not be stored as a source IP.
    """

    raw_log = make_raw_login_log(
        message="Login failed for user alice from 999.0.2.10",
        timestamp="2026-09-07T12:00:00+05:30",
    )

    event = parse_log(raw_log)

    assert event.event_type == "authentication"
    assert event.action == "login_failed"
    assert event.source_ip is None


def test_parser_does_not_guess_ip_from_unsupported_format():
    """
    An IP elsewhere in an unsupported message should not
    automatically be treated as the source.
    """

    raw_log = make_raw_login_log(
        message=(
            "Login failed; server 192.0.2.10 reported an error"
        ),
        timestamp="2026-09-07T12:00:00+05:30",
    )

    event = parse_log(raw_log)

    assert event.event_type == "authentication"
    assert event.action == "login_failed"
    assert event.source_ip is None


def test_parsed_failed_logins_reach_brute_force_detector():
    """
    Five parsed failed logins from the same IP should reach
    the brute-force detector and produce an alert.
    """

    start_time = datetime(
        2026,
        9,
        7,
        12,
        0,
        tzinfo=timezone.utc,
    )

    events = []

    for i in range(5):
        event_time = start_time + timedelta(seconds=i * 30)

        raw_log = make_raw_login_log(
            message=(
                "Login failed for user alice from 192.0.2.10"
            ),
            timestamp=event_time.isoformat(),
        )

        event = parse_log(raw_log)
        events.append(event)

    alerts = detect_brute_force(events)

    assert len(alerts) == 1

    alert = alerts[0]

    assert alert.attack_type == "Brute Force"
    assert alert.source_ip == "192.0.2.10"
    assert alert.event_count == 5
    assert alert.source_event_ids == [
        event.event_id for event in events
    ]
    assert alert.timestamp == events[-1].timestamp