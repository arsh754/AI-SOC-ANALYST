from datetime import datetime, timedelta, timezone

from collectors.macos_log_collector import parse_log
from detections.brute_force import detect_brute_force


def make_authentication_failure(timestamp: str) -> dict:
    """
    Create a sample based on the observed macOS JSON record.

    The private value and identifier are replaced with
    placeholders. No source IP is supplied.
    """

    return {
        "timestamp": timestamp,
        "eventMessage": (
            "Authentication failed for <private> "
            "(example-identifier): ODErrorCredentialsInvalid"
        ),
        "subsystem": "com.apple.opendirectoryd",
        "category": "auth",
        "processImagePath": "/usr/libexec/opendirectoryd",
        "messageType": "Error",
        "activityIdentifier": 7969523,
    }


def test_redacted_authentication_failure_has_no_guessed_source():
    """
    The parser should recognize the failure without inventing
    a username or source IP.
    """

    raw_log = make_authentication_failure(
        "2026-12-09T14:02:09+05:30"
    )

    event = parse_log(raw_log)

    assert event.event_type == "authentication"
    assert event.action == "login_failed"
    assert event.username is None
    assert event.source_ip is None


def test_repeated_failures_without_source_ip_do_not_create_ip_alert():
    """
    The IP-based rule cannot group failures by source when
    no source IP is available.
    """

    start_time = datetime(
        2026,
        12,
        9,
        10,
        0,
        tzinfo=timezone.utc,
    )

    events = []

    for i in range(5):
        event_time = start_time + timedelta(seconds=i * 30)

        raw_log = make_authentication_failure(
            event_time.isoformat()
        )

        events.append(parse_log(raw_log))

    assert len(events) == 5
    assert all(event.action == "login_failed" for event in events)
    assert all(event.source_ip is None for event in events)

    alerts = detect_brute_force(events)

    assert alerts == []


def test_parser_preserves_observed_macos_timestamp():
    """
    Verify that the timestamp format seen in the actual macOS
    JSON record is parsed rather than replaced with current time.
    """

    raw_log = make_authentication_failure(
        "2026-12-09 14:02:09.376388+0530"
    )

    event = parse_log(raw_log)

    expected_time = datetime(
        2026,
        12,
        9,
        14,
        2,
        9,
        376388,
        tzinfo=timezone(timedelta(hours=5, minutes=30)),
    )

    assert event.timestamp == expected_time
    assert event.process_path == "/usr/libexec/opendirectoryd"
    assert event.source_ip is None