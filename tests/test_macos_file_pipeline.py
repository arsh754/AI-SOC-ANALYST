from collectors.macos_log_collector import parse_log
from detections.file_activity import detect_suspicious_file_activity


def make_raw_log(message: str) -> dict:
    """
    Create a sample raw log record for the tests.
    """

    return {
        "timestamp": "2026-09-07T12:00:00+05:30",
        "eventMessage": message,
        "subsystem": "filesystem",
        "category": "file",
        "processImagePath": "/usr/bin/test",
        "messageType": "Default",
    }


def test_parsed_file_event_reaches_detector():
    """
    A supported file-created message should become an event
    that the file detector can examine.
    """

    raw_log = make_raw_log(
        "File created: /tmp/test.sh"
    )

    event = parse_log(raw_log)

    alerts = detect_suspicious_file_activity([event])

    assert event.file_path == "/tmp/test.sh"
    assert len(alerts) == 1

    alert = alerts[0]

    assert alert.file_path == "/tmp/test.sh"
    assert alert.source_event_ids == [event.event_id]
    assert alert.timestamp == event.timestamp


def test_unsupported_file_message_does_not_guess_path():
    """
    An unsupported message format should leave file_path empty.
    """

    raw_log = make_raw_log(
        "File created without a clear path"
    )

    event = parse_log(raw_log)

    assert event.event_type == "file"
    assert event.file_path is None

    alerts = detect_suspicious_file_activity([event])

    assert alerts == []


def test_relative_file_path_is_not_extracted():
    """
    The supported format currently requires an absolute path.
    """

    raw_log = make_raw_log(
        "File created: test.sh"
    )

    event = parse_log(raw_log)

    assert event.event_type == "file"
    assert event.file_path is None