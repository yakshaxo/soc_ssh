"""Analytics, forensic integrity hashing, and chart generation for ssh_soc_detector."""

from __future__ import annotations

from collections import Counter
from dataclasses import dataclass, field
import hashlib
from pathlib import Path
from typing import Dict, Iterable, List, Tuple

import matplotlib

# Configure headless Agg backend before importing pyplot so chart rendering works
# reliably in non-interactive environments such as CLI runs, CI, or Windows services.
matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402

from ssh_detector.parser import EventType, LogEntry

# Event types representing failed SSH authentication attempts.
FAILED_EVENTS = {
    EventType.FAILED_EXISTING_USER,
    EventType.FAILED_INVALID_USER,
}


@dataclass
class AnalyticsSummary:
    """Aggregated authentication metrics computed from parsed SSH log entries."""

    total_failures: int = 0
    invalid_user_failures: int = 0
    invalid_user_failure_ratio: float = 0.0
    event_counts: Dict[str, int] = field(default_factory=dict)
    top_failing_ips: List[Tuple[str, int]] = field(default_factory=list)
    top_targeted_users: List[Tuple[str, int]] = field(default_factory=list)
    hourly_failures: Dict[int, int] = field(default_factory=dict)


def compute_sha256(file_path: str | Path, chunk_size: int = 65536) -> str:
    """Compute and return the lowercase hexadecimal SHA-256 digest of a file."""
    path = Path(file_path)
    if chunk_size <= 0:
        raise ValueError("chunk_size must be a positive integer.")

    digest = hashlib.sha256()
    try:
        with path.open("rb") as handle:
            while True:
                chunk = handle.read(chunk_size)
                if not chunk:
                    break
                digest.update(chunk)
    except OSError as exc:
        raise OSError(f"Unable to compute SHA-256 digest for '{path}': {exc}") from exc

    return digest.hexdigest()


def analyze_entries(
    entries: Iterable[LogEntry],
    top_n: int = 10,
) -> AnalyticsSummary:
    """Aggregate SSH event counts, failure ratios, top IPs, targeted users, and hourly stats."""
    limit = max(0, int(top_n))

    # Initialize all known EventType values to 0 so tables and JSON outputs stay consistent.
    event_counter: Counter[str] = Counter(
        {event_type.value: 0 for event_type in EventType}
    )
    ip_failures: Counter[str] = Counter()
    user_failures: Counter[str] = Counter()
    hourly_failures: Counter[int] = Counter()

    total_failures = 0
    invalid_user_failures = 0

    for entry in entries:
        event_key = (
            entry.event_type.value
            if isinstance(entry.event_type, EventType)
            else str(entry.event_type)
        )
        event_counter[event_key] += 1

        if entry.event_type in FAILED_EVENTS:
            total_failures += 1

            # Track invalid-user failures explicitly so percentage calculations match exact counts.
            if entry.event_type == EventType.FAILED_INVALID_USER:
                invalid_user_failures += 1

            if entry.ip:
                ip_failures[entry.ip] += 1

            if entry.username:
                user_failures[entry.username] += 1

            if entry.timestamp is not None:
                hourly_failures[int(entry.timestamp.hour)] += 1

    # Express invalid_user_failure_ratio as a percentage (e.g., 5 / 10 -> 50.0).
    invalid_ratio = (
        (invalid_user_failures / total_failures) * 100.0
        if total_failures > 0
        else 0.0
    )

    return AnalyticsSummary(
        total_failures=total_failures,
        invalid_user_failures=invalid_user_failures,
        invalid_user_failure_ratio=round(invalid_ratio, 1),
        event_counts=dict(event_counter),
        top_failing_ips=ip_failures.most_common(limit),
        top_targeted_users=user_failures.most_common(limit),
        hourly_failures={hour: int(hourly_failures.get(hour, 0)) for hour in range(24)},
    )


def generate_charts(
    summary: AnalyticsSummary,
    output_dir: str | Path,
) -> Dict[str, str]:
    """Generate PNG charts for top failing IPs and hourly failure distribution."""
    out_path = Path(output_dir)
    out_path.mkdir(parents=True, exist_ok=True)
    generated_charts: Dict[str, str] = {}

    # 1. Horizontal bar chart of top failing source IP addresses.
    ip_chart_filename = "top_failing_ips.png"
    ip_chart_path = out_path / ip_chart_filename
    if summary.top_failing_ips:
        ips = [ip for ip, _ in summary.top_failing_ips]
        ip_counts = [int(count) for _, count in summary.top_failing_ips]

        fig, ax = plt.subplots(figsize=(8, 4))
        ax.barh(ips[::-1], ip_counts[::-1], color="#d9534f")
        ax.set_xlabel("Échecs d'authentification")
        ax.set_ylabel("Adresse IP")
        ax.set_title("Top adresses IP en échec SSH")
        fig.tight_layout()
        fig.savefig(ip_chart_path, dpi=150)
        plt.close(fig)
        generated_charts["top_failing_ips"] = ip_chart_filename

    # 2. Full 24-hour (0-23) bar chart of failed authentication attempts.
    hourly_chart_filename = "hourly_attempts.png"
    hourly_chart_path = out_path / hourly_chart_filename
    hours = list(range(24))
    hourly_counts = [int(summary.hourly_failures.get(hour, 0)) for hour in hours]

    fig, ax = plt.subplots(figsize=(8, 4))
    ax.bar(hours, hourly_counts, color="#337ab7")
    ax.set_xticks(hours)
    ax.set_xlabel("Heure (0-23)")
    ax.set_ylabel("Échecs d'authentification")
    ax.set_title("Répartition horaire des échecs SSH")
    fig.tight_layout()
    fig.savefig(hourly_chart_path, dpi=150)
    plt.close(fig)
    generated_charts["hourly_attempts"] = hourly_chart_filename

    return generated_charts