from datetime import datetime, timedelta

from ssh_detector.detectors import (
    BruteForceDetector,
    CompromiseDetector,
    DetectionEngine,
    Severity,
    UserEnumerationDetector,
)
from ssh_detector.parser import EventType, LogEntry


def make_entry(
    ts: datetime,
    ip: str = "192.0.2.10",
    user: str = "admin",
    event: EventType = EventType.FAILED_INVALID_USER,
) -> LogEntry:
    return LogEntry(
        timestamp=ts,
        ip=ip,
        username=user,
        event_type=event,
        raw_line=f"{ts.isoformat()} {ip} {user} {event.value}",
    )


def test_brute_force_positive_negative_and_boundary() -> None:
    base = datetime(2024, 12, 10, 10, 0, 0)
    detector = BruteForceDetector(threshold=3, window_minutes=10)

    # Cas négatif : seulement 2 échecs
    neg_entries = [
        make_entry(base, user="u1"),
        make_entry(base + timedelta(minutes=2), user="u2"),
    ]
    assert detector.detect(neg_entries) == []

    # Cas limite positif : exactement 3 échecs dans la fenêtre de 10 minutes
    boundary_entries = [
        make_entry(base, user="u1"),
        make_entry(base + timedelta(minutes=4), user="u2"),
        make_entry(base + timedelta(minutes=9), user="u3"),
    ]
    alerts = detector.detect(boundary_entries)
    assert len(alerts) == 1
    assert alerts[0].rule_name == "BruteForceDetector"
    assert alerts[0].event_count == 3
    assert alerts[0].severity == Severity.HIGH

    # Cas limite négatif : les 2 premiers échecs sortent de la fenêtre (> 10 min)
    expired_entries = [
        make_entry(base),
        make_entry(base + timedelta(minutes=1)),
        make_entry(base + timedelta(minutes=20)),
    ]
    assert detector.detect(expired_entries) == []


def test_user_enumeration_positive_negative_and_boundary() -> None:
    base = datetime(2024, 12, 10, 11, 0, 0)
    detector = UserEnumerationDetector(min_users=3, window_minutes=15)

    # Cas négatif : 4 échecs mais seulement 2 utilisateurs distincts
    neg_entries = [
        make_entry(base, user="root"),
        make_entry(base + timedelta(seconds=10), user="root"),
        make_entry(base + timedelta(seconds=20), user="admin"),
        make_entry(base + timedelta(seconds=30), user="admin"),
    ]
    assert detector.detect(neg_entries) == []

    # Cas limite positif : exactement 3 utilisateurs distincts
    pos_entries = [
        make_entry(base, user="root"),
        make_entry(base + timedelta(seconds=10), user="admin"),
        make_entry(base + timedelta(seconds=20), user="postgres"),
    ]
    alerts = detector.detect(pos_entries)
    assert len(alerts) == 1
    assert alerts[0].rule_name == "UserEnumerationDetector"
    assert alerts[0].event_count == 3
    assert alerts[0].severity == Severity.MEDIUM


def test_compromise_positive_negative_and_boundary() -> None:
    base = datetime(2024, 12, 10, 12, 0, 0)
    detector = CompromiseDetector(window_minutes=15, min_prior_failures=3)

    # Cas négatif : connexion réussie sans échecs préalables
    clean_login = [make_entry(base, user="ubuntu", event=EventType.ACCEPTED_LOGIN)]
    assert detector.detect(clean_login) == []

    # Cas négatif (sous le seuil) : seulement 2 échecs avant la connexion réussie
    too_few_failures = [
        make_entry(base, user="ubuntu", event=EventType.FAILED_EXISTING_USER),
        make_entry(base + timedelta(minutes=1), user="ubuntu", event=EventType.FAILED_EXISTING_USER),
        make_entry(base + timedelta(minutes=2), user="ubuntu", event=EventType.ACCEPTED_LOGIN),
    ]
    assert detector.detect(too_few_failures) == []

    # Cas limite positif : 3 échecs puis connexion réussie dans la fenêtre
    compromised = [
        make_entry(base, user="ubuntu", event=EventType.FAILED_EXISTING_USER),
        make_entry(base + timedelta(minutes=2), user="ubuntu", event=EventType.FAILED_EXISTING_USER),
        make_entry(base + timedelta(minutes=5), user="ubuntu", event=EventType.FAILED_EXISTING_USER),
        make_entry(base + timedelta(minutes=8), user="ubuntu", event=EventType.ACCEPTED_LOGIN),
    ]
    alerts = detector.detect(compromised)
    assert len(alerts) == 1
    assert alerts[0].rule_name == "CompromiseDetector"
    assert alerts[0].severity == Severity.CRITICAL


def test_detection_engine_sorting() -> None:
    base = datetime(2024, 12, 10, 13, 0, 0)
    events = [
        # Déclenche UserEnumerationDetector (MEDIUM) et BruteForceDetector (HIGH) à 13:00
        make_entry(base, ip="10.0.0.5", user="u1"),
        make_entry(base + timedelta(seconds=5), ip="10.0.0.5", user="u2"),
        make_entry(base + timedelta(seconds=10), ip="10.0.0.5", user="u3"),
        # Déclenche BruteForceDetector (HIGH) puis CompromiseDetector (CRITICAL)
        make_entry(base + timedelta(minutes=1), ip="10.0.0.9", user="app", event=EventType.FAILED_EXISTING_USER),
        make_entry(base + timedelta(minutes=2), ip="10.0.0.9", user="app", event=EventType.FAILED_EXISTING_USER),
        make_entry(base + timedelta(minutes=3), ip="10.0.0.9", user="app", event=EventType.FAILED_EXISTING_USER),
        make_entry(base + timedelta(minutes=4), ip="10.0.0.9", user="app", event=EventType.ACCEPTED_LOGIN),
    ]

    engine = DetectionEngine(
        [
            UserEnumerationDetector(min_users=3, window_minutes=15),
            BruteForceDetector(threshold=3, window_minutes=15),
            CompromiseDetector(window_minutes=15, min_prior_failures=3),
        ]
    )
    alerts = engine.run(events)

    assert [a.severity for a in alerts] == [
        Severity.CRITICAL,
        Severity.HIGH,
        Severity.HIGH,
        Severity.MEDIUM,
    ]
    assert alerts[1].ip == "10.0.0.5"
    assert alerts[2].ip == "10.0.0.9"