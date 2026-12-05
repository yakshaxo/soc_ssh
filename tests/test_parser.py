"""Unit tests for ssh_detector.parser (Step 1.5)."""

from pathlib import Path
from ssh_detector.parser import EventType, LogParser


def test_parse_failed_existing_user():
    parser = LogParser(default_year=2024)
    line = "Dec 10 07:01:10 LabSZ sshd[24200]: Failed password for root from 198.51.100.42 port 52684 ssh2"
    entry = parser.parse_line(line)
    assert entry is not None
    assert entry.event_type == EventType.FAILED_EXISTING_USER
    assert entry.username == "root"
    assert entry.ip == "198.51.100.42"


def test_parse_failed_invalid_user():
    parser = LogParser(default_year=2024)
    line = "Dec 10 06:56:02 LabSZ sshd[24200]: Failed password for invalid user admin from 173.234.31.186 port 38926 ssh2"
    entry = parser.parse_line(line)
    assert entry is not None
    assert entry.event_type == EventType.FAILED_INVALID_USER
    assert entry.username == "admin"
    assert entry.ip == "173.234.31.186"


def test_parse_accepted_login():
    parser = LogParser(default_year=2024)
    line = "Dec 10 07:05:10 LabSZ sshd[24200]: Accepted password for root from 198.51.100.42 port 52690 ssh2"
    entry = parser.parse_line(line)
    assert entry is not None
    assert entry.event_type == EventType.ACCEPTED_LOGIN
    assert entry.username == "root"
    assert entry.ip == "198.51.100.42"


def test_parse_invalid_user_attempt():
    parser = LogParser(default_year=2024)
    line = "Dec 10 06:55:46 LabSZ sshd[24200]: Invalid user webmaster from 173.234.31.186"
    entry = parser.parse_line(line)
    assert entry is not None
    assert entry.event_type == EventType.INVALID_USER_ATTEMPT
    assert entry.username == "webmaster"
    assert entry.ip == "173.234.31.186"


def test_parse_preauth_disconnect():
    parser = LogParser(default_year=2024)
    line = "Dec 10 06:55:48 LabSZ sshd[24200]: Received disconnect from 173.234.31.186: 11: Bye Bye [preauth]"
    entry = parser.parse_line(line)
    assert entry is not None
    assert entry.event_type == EventType.PREAUTH_DISCONNECT
    assert entry.ip == "173.234.31.186"


def test_parse_malformed_line_returns_none():
    parser = LogParser(default_year=2024)
    assert parser.parse_line("THIS IS NOT A VALID SYSLOG LINE") is None
    assert parser.parse_line("") is None


def test_parse_file_counters_and_bom(tmp_path: Path):
    log_file = tmp_path / "bom_sample.log"
    content = (
        "\ufeff"
        "Dec 10 07:01:10 LabSZ sshd[1]: Failed password for root from 198.51.100.42 port 5000 ssh2\n"
        "Dec 10 07:02:10 LabSZ sshd[2]: Accepted password for root from 198.51.100.42 port 5001 ssh2\n"
        "malformed noise line\n"
    )
    log_file.write_text(content, encoding="utf-8")

    parser = LogParser(default_year=2024)
    entries = list(parser.parse_file(log_file))

    assert len(entries) == 2
    assert parser.lines_read == 3
    assert parser.lines_parsed == 2
    assert parser.lines_ignored == 1