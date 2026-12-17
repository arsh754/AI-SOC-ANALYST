import pytest

from collectors.macos_log_collector import parse_log


def make_raw_log() -> dict:
    """
    Create a sample raw macOS log without a timestamp.
    """

    return {
        "eventMessage": "Network connection established",
        "subsystem": "com.apple.network",
        "category": "connection",
        "processImagePath": "/usr/bin/networkd",
        "messageType": "Default",
    }


def test_missing_timestamp_is_rejected():
    """
    A log with no timestamp must not be assigned the current time.
    """

    raw_log = make_raw_log()

    with pytest.raises(ValueError):
        parse_log(raw_log)


def test_invalid_timestamp_is_rejected():
    """
    An invalid timestamp must not be assigned the current time.
    """

    raw_log = make_raw_log()
    raw_log["timestamp"] = "not-a-valid-timestamp"

    with pytest.raises(ValueError):
        parse_log(raw_log)