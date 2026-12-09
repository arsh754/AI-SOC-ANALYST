from datetime import datetime, timedelta, timezone

from backend.event_model import SecurityEvent
from correlation.correlator import calculate_correlation_score
from detections.suspicious_process import detect_suspicious_process
from detections.privilege_escalation import detect_privilege_escalation


def create_process_event(
    event_id: str,
    timestamp: datetime,
    process_path: str,
) -> SecurityEvent:
    """
    Create a sample process event with a chosen timestamp.
    """

    return SecurityEvent(
        event_id=event_id,
        timestamp=timestamp,
        host="test-host",
        event_type="process",
        action="process_started",
        source="test",
        severity="medium",
        username=None,
        source_ip=None,
        description="Test process activity",
        subsystem="test",
        category="process",
        process_path=process_path,
        file_path=None,
        message_type="Default",
        raw_message=f"Process started: {process_path}",
    )


def test_event_timestamps_affect_correlation_score():
    """
    Alerts created from events close in time should receive
    the correlator's time-proximity score.
    """

    start_time = datetime(
        2020,
        1,
        1,
        10,
        0,
        tzinfo=timezone.utc,
    )

    # A suspicious process occurred at 10:00.
    process_event = create_process_event(
        event_id="process-1",
        timestamp=start_time,
        process_path="/usr/bin/curl",
    )

    # A privilege-related process occurred at 10:02.
    close_privilege_event = create_process_event(
        event_id="privilege-close",
        timestamp=start_time + timedelta(minutes=2),
        process_path="/usr/bin/sudo",
    )

    # Another privilege-related process occurred at 11:00.
    later_privilege_event = create_process_event(
        event_id="privilege-later",
        timestamp=start_time + timedelta(hours=1),
        process_path="/usr/bin/sudo",
    )

    process_alert = detect_suspicious_process(
        [process_event]
    )[0]

    close_alert = detect_privilege_escalation(
        [close_privilege_event]
    )[0]

    later_alert = detect_privilege_escalation(
        [later_privilege_event]
    )[0]

    # First check that each detector preserved its event's time.
    assert process_alert.timestamp == process_event.timestamp
    assert close_alert.timestamp == close_privilege_event.timestamp
    assert later_alert.timestamp == later_privilege_event.timestamp

    close_score = calculate_correlation_score(
        process_alert,
        close_alert,
    )

    later_score = calculate_correlation_score(
        process_alert,
        later_alert,
    )

    # Same host: +0.30
    # Related attack types: +0.10
    # Within ten minutes: +0.15
    assert close_score == 0.55

    # Same host: +0.30
    # Related attack types: +0.10
    # One hour apart: no time-proximity points
    assert later_score == 0.40