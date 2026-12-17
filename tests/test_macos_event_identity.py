from collectors.macos_log_collector import parse_log


def make_raw_log(message: str) -> dict:
    """
    Create a sample macOS log for event-ID tests.
    """

    return {
        "timestamp": "2026-12-09T10:00:00+00:00",
        "activityIdentifier": 12345,
        "eventMessage": message,
        "subsystem": "test",
        "category": "system",
        "processImagePath": "/usr/bin/test",
        "messageType": "Default",
    }


def test_different_records_do_not_share_an_event_id():
    """
    Two records with the same timestamp and activity identifier,
    but different messages, should receive different event IDs.
    """

    first_raw_log = make_raw_log("First system message")
    second_raw_log = make_raw_log("Second system message")

    first_event = parse_log(first_raw_log)
    second_event = parse_log(second_raw_log)

    assert first_event.raw_message != second_event.raw_message
    assert first_event.event_id != second_event.event_id


def test_same_record_produces_the_same_event_id():
    """
    Parsing the same record twice on the same host should
    produce the same event ID.
    """

    raw_log = make_raw_log("A system message")

    first_event = parse_log(raw_log)
    second_event = parse_log(raw_log)

    assert first_event.event_id == second_event.event_id