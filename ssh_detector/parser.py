"""SSH/syslog parser for ssh_soc_detector."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
from enum import Enum
from pathlib import Path
import re
from typing import Dict, Iterator, Optional


class EventType(str, Enum):
    """Supported SSH authentication event types."""

    FAILED_EXISTING_USER = "failed_existing_user"
    FAILED_INVALID_USER = "failed_invalid_user"
    ACCEPTED_LOGIN = "accepted_login"
    INVALID_USER_ATTEMPT = "invalid_user_attempt"
    PREAUTH_DISCONNECT = "preauth_disconnect"


@dataclass(frozen=True)
class LogEntry:
    """Normalized SSH authentication log entry."""

    timestamp: datetime
    ip: Optional[str]
    username: Optional[str]
    event_type: EventType
    raw_line: str


RE_SYSLOG_PREFIX = re.compile(
    r"^(?P<month>[A-Z][a-z]{2})\s+(?P<day>\d{1,2})\s+"
    r"(?P<time>\d{2}:\d{2}:\d{2})\s+\S+\s+sshd\[\d+\]:\s+(?P<message>.+)$"
)

RE_FAILED_INVALID_USER = re.compile(
    r"Failed (?:password|publickey) for invalid user (?P<user>\S+) from (?P<ip>[0-9a-fA-F:.]+)\b"
)

RE_FAILED_EXISTING_USER = re.compile(
    r"Failed (?:password|publickey) for (?P<user>\S+) from (?P<ip>[0-9a-fA-F:.]+)\b"
)

RE_ACCEPTED_LOGIN = re.compile(
    r"Accepted (?:password|publickey|keyboard-interactive/pam) for (?P<user>\S+) from (?P<ip>[0-9a-fA-F:.]+)\b"
)

RE_INVALID_USER_ATTEMPT = re.compile(
    r"Invalid user (?P<user>\S+) from (?P<ip>[0-9a-fA-F:.]+)\b"
)

RE_PREAUTH_DISCONNECT = re.compile(
    r"(?:Received disconnect from|Connection closed by(?: authenticating user \S+| invalid user \S+)?)\s+"
    r"(?P<ip>[0-9a-fA-F:.]+)\b.*\[preauth\]"
)


class LogParser:
    """Line-by-line SSH syslog parser with read/parsed/ignored and event counters."""

    def __init__(self, default_year: int = 2024) -> None:
        self.default_year = default_year
        self.lines_read = 0
        self.lines_parsed = 0
        self.lines_ignored = 0
        self.event_counts: Dict[str, int] = {e.value: 0 for e in EventType}

    def _parse_timestamp(self, month: str, day: str, time_str: str) -> Optional[datetime]:
        try:
            return datetime.strptime(
                f"{self.default_year} {month} {int(day):02d} {time_str}",
                "%Y %b %d %H:%M:%S",
            )
        except ValueError:
            return None

    def parse_line(self, line: str) -> Optional[LogEntry]:
        """Parse a single raw syslog line into a LogEntry, or None if unrecognized."""
        cleaned = line.lstrip("\ufeff").strip()
        if not cleaned:
            return None

        prefix_match = RE_SYSLOG_PREFIX.match(cleaned)
        if not prefix_match:
            return None

        timestamp = self._parse_timestamp(
            prefix_match.group("month"),
            prefix_match.group("day"),
            prefix_match.group("time"),
        )
        if timestamp is None:
            return None

        message = prefix_match.group("message")

        if match := RE_FAILED_INVALID_USER.search(message):
            return LogEntry(
                timestamp=timestamp,
                ip=match.group("ip"),
                username=match.group("user"),
                event_type=EventType.FAILED_INVALID_USER,
                raw_line=cleaned,
            )

        if match := RE_FAILED_EXISTING_USER.search(message):
            return LogEntry(
                timestamp=timestamp,
                ip=match.group("ip"),
                username=match.group("user"),
                event_type=EventType.FAILED_EXISTING_USER,
                raw_line=cleaned,
            )

        if match := RE_ACCEPTED_LOGIN.search(message):
            return LogEntry(
                timestamp=timestamp,
                ip=match.group("ip"),
                username=match.group("user"),
                event_type=EventType.ACCEPTED_LOGIN,
                raw_line=cleaned,
            )

        if match := RE_INVALID_USER_ATTEMPT.search(message):
            return LogEntry(
                timestamp=timestamp,
                ip=match.group("ip"),
                username=match.group("user"),
                event_type=EventType.INVALID_USER_ATTEMPT,
                raw_line=cleaned,
            )

        if match := RE_PREAUTH_DISCONNECT.search(message):
            return LogEntry(
                timestamp=timestamp,
                ip=match.group("ip"),
                username=None,
                event_type=EventType.PREAUTH_DISCONNECT,
                raw_line=cleaned,
            )

        return None

    def parse_file(self, file_path: str | Path) -> Iterator[LogEntry]:
        """Lazily yield parsed LogEntry objects from a log file."""
        path = Path(file_path)
        self.lines_read = 0
        self.lines_parsed = 0
        self.lines_ignored = 0
        self.event_counts = {e.value: 0 for e in EventType}

        with path.open("r", encoding="utf-8-sig", errors="replace") as handle:
            for raw_line in handle:
                self.lines_read += 1
                entry = self.parse_line(raw_line)
                if entry is not None:
                    self.lines_parsed += 1
                    self.event_counts[entry.event_type.value] += 1
                    yield entry
                else:
                    self.lines_ignored += 1