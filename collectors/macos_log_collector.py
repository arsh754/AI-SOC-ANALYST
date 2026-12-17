import hashlib
import ipaddress
import json
import re
import socket
import subprocess
from datetime import datetime, timezone

from backend.event_model import SecurityEvent


def collect_macos_logs(minutes: int = 1) -> list[dict]:
    """
    Collect macOS Unified Log events from the last few minutes.
    """

    command = [
        "log",
        "show",
        "--last",
        f"{minutes}m",
        "--style",
        "json",
    ]

    result = subprocess.run(
        command,
        capture_output=True,
        text=True,
    )

    if result.returncode != 0:
        print("Error collecting macOS logs:")
        print(result.stderr)
        return []

    try:
        logs = json.loads(result.stdout)
    except json.JSONDecodeError:
        print("Could not parse macOS log output as JSON.")
        return []

    if not isinstance(logs, list):
        print("Unexpected macOS log format.")
        return []

    return logs


def parse_timestamp(timestamp: str | None) -> datetime:
    """
    Convert a macOS timestamp into a timezone-aware datetime.

    Raise ValueError when the timestamp is missing or invalid.
    """

    if not isinstance(timestamp, str) or not timestamp.strip():
        raise ValueError("Log timestamp is missing or empty.")

    try:
        event_time = datetime.fromisoformat(
            timestamp.strip().replace("Z", "+00:00")
        )

    except ValueError as error:
        raise ValueError(
            f"Invalid log timestamp: {timestamp!r}"
        ) from error

    # Preserve the existing behavior for timestamps
    # that have no time-zone information.
    if event_time.tzinfo is None:
        event_time = event_time.replace(
            tzinfo=timezone.utc
        )

    return event_time


def classify_macos_event(
    raw_log: dict,
) -> tuple[str, str]:
    """
    Determine the broad event type and specific action.

    This function identifies what happened.
    It does NOT decide whether the activity is malicious.
    """

    message = (
        raw_log.get("eventMessage") or ""
    ).strip().lower()

    subsystem = (
        raw_log.get("subsystem") or ""
    ).strip().lower()

    category = (
        raw_log.get("category") or ""
    ).strip().lower()

    process_path = (
        raw_log.get("processImagePath") or ""
    ).strip().lower()

    combined = " ".join(
        [
            message,
            subsystem,
            category,
            process_path,
        ]
    )

    # Authentication
    authentication_indicators = [
        "loginwindow",
        "authentication",
        "authd",
        "opendirectory",
        "securityagent",
        "login failed",
        "login succeeded",
        "password incorrect",
    ]

    if any(
        indicator in combined
        for indicator in authentication_indicators
    ):

        if any(
            indicator in combined
            for indicator in [
                "login failed",
                "failed login",
                "authentication failed",
                "auth failed",
                "password incorrect",
                "invalid password",
            ]
        ):
            return "authentication", "login_failed"

        if any(
            indicator in combined
            for indicator in [
                "login succeeded",
                "login successful",
                "authentication succeeded",
                "authentication successful",
            ]
        ):
            return "authentication", "login_success"

        return "authentication", "authentication_event"

    # Privilege / authorization
    if "/sudo" in combined or " sudo " in f" {combined} ":

        return "privilege", "sudo"

    if any(
        indicator in combined
        for indicator in [
            "authorization",
            "authorizationexecute",
            "privilege",
            "securityagent",
        ]
    ):

        return "privilege", "authorization_event"

    # File activity
    if any(
        indicator in combined
        for indicator in [
            "file created",
            "file modified",
            "file deleted",
            "file renamed",
            "createfile",
            "removefile",
        ]
    ):

        if "file created" in combined or "createfile" in combined:
            return "file", "file_created"

        if "file modified" in combined:
            return "file", "file_modified"

        if "file deleted" in combined or "removefile" in combined:
            return "file", "file_deleted"

        if "file renamed" in combined:
            return "file", "file_renamed"

        return "file", "file_event"

    # Process activity
    if any(
        indicator in combined
        for indicator in [
            "process started",
            "process launched",
            "process exited",
            "process terminated",
        ]
    ):

        if (
            "process started" in combined
            or "process launched" in combined
        ):
            return "process", "process_started"

        if (
            "process exited" in combined
            or "process terminated" in combined
        ):
            return "process", "process_exited"

        return "process", "process_event"

    # Network activity
    if any(
        indicator in combined
        for indicator in [
            "dns",
            "socket",
            "tcp",
            "udp",
            "connection",
            "cfnetwork",
            "mdns",
            "wifimanager",
            "network",
        ]
    ):

        if "dns" in combined:
            return "network", "dns_activity"

        if "connection" in combined:
            return "network", "connection"

        return "network", "network_event"

    # General system activity
    return "system", "log_event"


def extract_file_path(message: str) -> str | None:
    """
    Extract a file path from the supported sample format:

        File created: /absolute/path

    Return None when the message doesn't match that format.
    """

    prefix = "file created:"

    # Check the prefix without changing the path's original case.
    if not message.lower().startswith(prefix):
        return None

    # Take the text after "File created:" and remove surrounding spaces.
    path = message[len(prefix):].strip()

    # For now, accept only an absolute path.
    if not path.startswith("/"):
        return None

    return path


def extract_failed_login_source_ip(message: str) -> str | None:
    """
    Extract an IPv4 address from this supported sample format:

        Login failed for user alice from 192.0.2.10

    Return None for unsupported formats or invalid addresses.
    """

    match = re.fullmatch(
        r"Login failed for user \S+ from (\S+)",
        message,
        flags=re.IGNORECASE,
    )

    if match is None:
        return None

    candidate = match.group(1)

    try:
        address = ipaddress.IPv4Address(candidate)
    except ipaddress.AddressValueError:
        return None

    return str(address)


def create_macos_event_id(
    raw_log: dict,
    host: str,
) -> str:
    """
    Create a repeatable ID from the host and raw JSON record.

    Identical records from the same named host receive the same ID.
    """

    identity_data = {
        "host": host,
        "raw_log": raw_log,
    }

    # Sorting keys makes dictionary key order consistent.
    serialized_data = json.dumps(
        identity_data,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
    )

    # SHA-256 works on bytes, so encode the JSON text as UTF-8.
    digest = hashlib.sha256(
        serialized_data.encode("utf-8")
    ).hexdigest()

    return f"macos-{digest}"


def parse_log(raw_log: dict) -> SecurityEvent:
    """
    Convert one raw macOS log event into SecurityEvent.
    """

    timestamp = raw_log.get("timestamp")

    event_time = parse_timestamp(timestamp)

    message = (
        raw_log.get("eventMessage") or ""
    ).strip()

    subsystem = raw_log.get("subsystem") or None
    category = raw_log.get("category") or None
    process_path = raw_log.get("processImagePath") or None
    message_type = raw_log.get("messageType") or None

    event_type, action = classify_macos_event(
        raw_log
    )

    # Extract a path only for the supported file-created format.
    file_path = None

    if event_type == "file" and action == "file_created":
        file_path = extract_file_path(message)

    # Extract an IP only for the supported failed-login format.
    source_ip = None

    if event_type == "authentication" and action == "login_failed":
        source_ip = extract_failed_login_source_ip(message)

    description = (
        message
        if message
        else "macOS system event"
    )

    host = socket.gethostname()

    event_id = create_macos_event_id(
        raw_log=raw_log,
        host=host,
    )

    return SecurityEvent(
        event_id=event_id,
        timestamp=event_time,
        host=host,
        event_type=event_type,
        action=action,
        source="macos_unified_log",
        severity="low",
        source_ip=source_ip,
        description=description,
        subsystem=subsystem,
        category=category,
        process_path=process_path,
        file_path=file_path,
        message_type=message_type,
        raw_message=message,
    )


if __name__ == "__main__":

    print("AI SOC Analyst - macOS Log Collector")
    print("--------------------------------------")

    raw_logs = collect_macos_logs(minutes=1)

    print(
        f"Collected {len(raw_logs)} raw log events."
    )

    if raw_logs:

        print("\nFirst parsed SecurityEvent:")

        event = parse_log(raw_logs[0])

        print(event)

        print("\nEvent classification:")
        print(f"  Type:   {event.event_type}")
        print(f"  Action: {event.action}")
        print(f"  Source: {event.source}")