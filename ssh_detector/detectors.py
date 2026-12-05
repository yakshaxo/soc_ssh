from __future__ import annotations

from abc import ABC, abstractmethod
from collections import defaultdict, deque
from dataclasses import dataclass
from datetime import datetime, timedelta
from enum import IntEnum
from typing import Iterable

from ssh_detector.parser import EventType, LogEntry


class Severity(IntEnum):
    LOW = 1
    MEDIUM = 2
    HIGH = 3
    CRITICAL = 4

    @property
    def label(self) -> str:
        return self.name


@dataclass(frozen=True)
class Alert:
    severity: Severity
    rule_name: str
    ip: str
    event_count: int
    start_time: datetime
    end_time: datetime
    description: str


class Detector(ABC):
    """Interface commune Ã  toutes les rÃ¨gles de dÃ©tection d'intrusion SSH."""

    @abstractmethod
    def detect(self, entries: Iterable[LogEntry]) -> list[Alert]:
        """Analyse un flux d'événements et retourne une liste d'alertes."""


FAILED_EVENTS: frozenset[EventType] = frozenset(
    {
        EventType.FAILED_EXISTING_USER,
        EventType.FAILED_INVALID_USER,
        EventType.INVALID_USER_ATTEMPT,
    }
)


class BruteForceDetector(Detector):
    """DÃ©tecte au moins N échecs d'authentification depuis une IP dans une fenêtre de T minutes."""

    def __init__(
        self,
        threshold: int = 5,
        window_minutes: int = 10,
        severity: Severity = Severity.HIGH,
    ) -> None:
        if threshold < 1 or window_minutes < 1:
            raise ValueError("threshold et window_minutes doivent Ãªtre >= 1.")
        self.threshold = threshold
        self.window = timedelta(minutes=window_minutes)
        self.severity = severity

    def detect(self, entries: Iterable[LogEntry]) -> list[Alert]:
        windows: dict[str, deque[LogEntry]] = defaultdict(deque)
        alerted_in_burst: set[str] = set()
        alerts: list[Alert] = []

        for entry in entries:
            if entry.event_type not in FAILED_EVENTS:
                continue

            q = windows[entry.ip]
            cutoff = entry.timestamp - self.window
            while q and q[0].timestamp < cutoff:
                q.popleft()

            q.append(entry)

            if len(q) < self.threshold:
                alerted_in_burst.discard(entry.ip)
            elif entry.ip not in alerted_in_burst:
                alerted_in_burst.add(entry.ip)
                minutes = int(self.window.total_seconds() // 60)
                alerts.append(
                    Alert(
                        severity=self.severity,
                        rule_name="BruteForceDetector",
                        ip=entry.ip,
                        event_count=len(q),
                        start_time=q[0].timestamp,
                        end_time=q[-1].timestamp,
                        description=(
                            f"{len(q)} échecs d'authentification depuis {entry.ip} "
                            f"dans une fenêtre de {minutes} min."
                        ),
                    )
                )

        return alerts


class UserEnumerationDetector(Detector):
    """DÃ©tecte lorsqu'une mÃªme IP teste au moins K noms d'utilisateurs distincts."""

    def __init__(
        self,
        min_users: int = 5,
        window_minutes: int = 15,
        severity: Severity = Severity.MEDIUM,
    ) -> None:
        if min_users < 1 or window_minutes < 1:
            raise ValueError("min_users et window_minutes doivent Ãªtre >= 1.")
        self.min_users = min_users
        self.window = timedelta(minutes=window_minutes)
        self.severity = severity

    def detect(self, entries: Iterable[LogEntry]) -> list[Alert]:
        events_by_ip: dict[str, deque[LogEntry]] = defaultdict(deque)
        user_counts: dict[str, dict[str, int]] = defaultdict(lambda: defaultdict(int))
        emitted_in_burst: set[str] = set()
        alerts: list[Alert] = []

        for entry in entries:
            if entry.event_type not in FAILED_EVENTS:
                continue

            q = events_by_ip[entry.ip]
            counts = user_counts[entry.ip]
            cutoff = entry.timestamp - self.window

            while q and q[0].timestamp < cutoff:
                expired = q.popleft()
                counts[expired.username] -= 1
                if counts[expired.username] <= 0:
                    del counts[expired.username]

            q.append(entry)
            counts[entry.username] += 1

            distinct_users = len(counts)
            if distinct_users < self.min_users:
                emitted_in_burst.discard(entry.ip)
            elif entry.ip not in emitted_in_burst:
                emitted_in_burst.add(entry.ip)
                alerts.append(
                    Alert(
                        severity=self.severity,
                        rule_name="UserEnumerationDetector",
                        ip=entry.ip,
                        event_count=distinct_users,
                        start_time=q[0].timestamp,
                        end_time=q[-1].timestamp,
                        description=(
                            f"{distinct_users} noms d'utilisateurs distincts testés "
                            f"depuis {entry.ip}."
                        ),
                    )
                )

        return alerts


class CompromiseDetector(Detector):
    """DÃ©tecte une connexion réussie après plusieurs échecs récents depuis la mÃªme IP."""

    def __init__(self, window_minutes: int = 15, min_prior_failures: int = 3) -> None:
        if window_minutes < 1 or min_prior_failures < 1:
            raise ValueError("window_minutes et min_prior_failures doivent Ãªtre >= 1.")
        self.window = timedelta(minutes=window_minutes)
        self.min_prior_failures = min_prior_failures

    def detect(self, entries: Iterable[LogEntry]) -> list[Alert]:
        prior_failures: dict[str, deque[LogEntry]] = defaultdict(deque)
        alerts: list[Alert] = []

        for entry in entries:
            q = prior_failures[entry.ip]
            cutoff = entry.timestamp - self.window
            while q and q[0].timestamp < cutoff:
                q.popleft()

            if entry.event_type in FAILED_EVENTS:
                q.append(entry)
            elif entry.event_type == EventType.ACCEPTED_LOGIN:
                if len(q) >= self.min_prior_failures:
                    alerts.append(
                        Alert(
                            severity=Severity.CRITICAL,
                            rule_name="CompromiseDetector",
                            ip=entry.ip,
                            event_count=len(q) + 1,
                            start_time=q[0].timestamp,
                            end_time=entry.timestamp,
                            description=(
                                f"Connexion réussie pour '{entry.username}' depuis {entry.ip} "
                                f"après {len(q)} échecs d'authentification récents."
                            ),
                        )
                    )
                    q.clear()

        return alerts


class IsolationForestDetector(Detector):
    """DÃ©tecteur d'anomalies optionnel basÃ© sur IsolationForest par adresse IP."""

    def __init__(
        self,
        contamination: float = 0.15,
        min_ips: int = 5,
        random_state: int = 42,
        severity: Severity = Severity.LOW,
    ) -> None:
        if not (0.0 < contamination < 0.5):
            raise ValueError("contamination doit Ãªtre comprise entre 0.0 (exclu) et 0.5 (exclu).")
        if min_ips < 2:
            raise ValueError("min_ips doit Ãªtre >= 2.")
        self.contamination = contamination
        self.min_ips = min_ips
        self.random_state = random_state
        self.severity = severity

    def detect(self, entries: Iterable[LogEntry]) -> list[Alert]:
        event_list = list(entries)
        if not event_list:
            return []

        try:
            from sklearn.ensemble import IsolationForest  # type: ignore[import-not-found]
        except ImportError:
            return []

        grouped: dict[str, list[LogEntry]] = defaultdict(list)
        for entry in event_list:
            grouped[entry.ip].append(entry)

        if len(grouped) < self.min_ips:
            return []

        ips: list[str] = []
        features: list[list[float]] = []
        windows: dict[str, tuple[datetime, datetime, int, int, int, int, float]] = {}

        for ip, ip_entries in grouped.items():
            ordered = sorted(ip_entries, key=lambda e: e.timestamp)
            start_ts = ordered[0].timestamp
            end_ts = ordered[-1].timestamp
            duration_min = max((end_ts - start_ts).total_seconds() / 60.0, 1.0)

            total_cnt = len(ordered)
            fail_cnt = sum(1 for e in ordered if e.event_type in FAILED_EVENTS)
            succ_cnt = sum(1 for e in ordered if e.event_type == EventType.ACCEPTED_LOGIN)
            distinct_users = len({e.username for e in ordered if e.username})
            rate_per_min = total_cnt / duration_min

            ips.append(ip)
            features.append([
                float(total_cnt),
                float(fail_cnt),
                float(distinct_users),
                float(succ_cnt),
                float(rate_per_min),
            ])
            windows[ip] = (
                start_ts,
                end_ts,
                total_cnt,
                fail_cnt,
                distinct_users,
                succ_cnt,
                rate_per_min,
            )

        model = IsolationForest(
            contamination=self.contamination,
            random_state=self.random_state,
        )
        preds = model.fit_predict(features)
        scores = model.decision_function(features)

        alerts: list[Alert] = []
        for ip, pred, score in zip(ips, preds, scores):
            if int(pred) == -1:
                (
                    start_ts,
                    end_ts,
                    total_cnt,
                    fail_cnt,
                    distinct_users,
                    succ_cnt,
                    rate_per_min,
                ) = windows[ip]
                alerts.append(
                    Alert(
                        severity=self.severity,
                        rule_name="IsolationForestDetector",
                        ip=ip,
                        event_count=total_cnt,
                        start_time=start_ts,
                        end_time=end_ts,
                        description=(
                            f"Anomalie statistique (IsolationForest, score={float(score):.2f}) pour {ip} : "
                            f"{total_cnt} événements, {fail_cnt} échecs, {distinct_users} utilisateurs, "
                            f"{succ_cnt} succÃ¨s ({rate_per_min:.2f} evt/min)."
                        ),
                    )
                )

        return alerts


class DetectionEngine:
    """ExÃ©cute un ensemble de dÃ©tecteurs et trie les alertes par sÃ©vÃ©ritÃ© puis par date."""

    def __init__(self, detectors: list[Detector]) -> None:
        self.detectors = detectors

    def run(self, entries: Iterable[LogEntry]) -> list[Alert]:
        events = list(entries)
        collected: list[Alert] = []
        for detector in self.detectors:
            collected.extend(detector.detect(events))

        return sorted(
            collected,
            key=lambda alert: (-int(alert.severity), alert.start_time, alert.ip, alert.rule_name),
        )

### 3. `ssh_detector/cli.py`
