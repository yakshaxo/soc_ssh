from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
import hashlib
from pathlib import Path
from typing import Iterable

import matplotlib.pyplot as plt
import pandas as pd

from ssh_detector.parser import EventType, LogEntry

FAILURE_EVENT_VALUES: set[str] = {
    EventType.FAILED_EXISTING_USER.value,
    EventType.FAILED_INVALID_USER.value,
}


@dataclass(frozen=True)
class AnalyticsSummary:
    total_events: int
    total_failures: int
    invalid_user_failure_ratio: float
    top_failing_ips: pd.Series
    hourly_attempts: pd.Series
    top_targeted_users: pd.Series


def compute_sha256(file_path: Path, chunk_size: int = 65536) -> str:
    if not isinstance(file_path, Path):
        file_path = Path(file_path)
    digest = hashlib.sha256()
    with file_path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(chunk_size), b""):
            digest.update(chunk)
    return digest.hexdigest()


def entries_to_dataframe(entries: Iterable[LogEntry]) -> pd.DataFrame:
    rows = [
        {
            "timestamp": entry.timestamp,
            "ip": entry.ip,
            "username": entry.username,
            "event_type": entry.event_type.value,
        }
        for entry in entries
    ]
    if not rows:
        return pd.DataFrame(columns=["timestamp", "ip", "username", "event_type", "hour", "is_failure"])

    df = pd.DataFrame(rows)
    df["timestamp"] = pd.to_datetime(df["timestamp"])
    df["hour"] = df["timestamp"].dt.hour
    df["is_failure"] = df["event_type"].isin(FAILURE_EVENT_VALUES)
    return df


def analyze_entries(entries: Iterable[LogEntry]) -> tuple[pd.DataFrame, AnalyticsSummary]:
    df = entries_to_dataframe(entries)
    total_events = int(len(df))
    failures_df = df[df["is_failure"]] if total_events > 0 else df
    total_failures = int(len(failures_df))

    invalid_failures = int(
        (df["event_type"] == EventType.FAILED_INVALID_USER.value).sum()
    ) if total_events > 0 else 0
    invalid_ratio = (invalid_failures / total_failures) if total_failures > 0 else 0.0

    top_ips = (
        failures_df["ip"].value_counts().head(10)
        if total_failures > 0
        else pd.Series(dtype="int64")
    )
    hourly = (
        df.groupby("hour").size().reindex(range(24), fill_value=0)
        if total_events > 0
        else pd.Series(0, index=range(24), dtype="int64")
    )
    top_users = (
        failures_df["username"].value_counts().head(10)
        if total_failures > 0
        else pd.Series(dtype="int64")
    )

    summary = AnalyticsSummary(
        total_events=total_events,
        total_failures=total_failures,
        invalid_user_failure_ratio=invalid_ratio,
        top_failing_ips=top_ips,
        hourly_attempts=hourly,
        top_targeted_users=top_users,
    )
    return df, summary


def generate_charts(summary: AnalyticsSummary, output_dir: Path) -> dict[str, Path]:
    if not isinstance(output_dir, Path):
        output_dir = Path(output_dir)
    output_dir.mkdir(parents=True, exist_ok=True)

    top_ips_path = output_dir / "top_failing_ips.png"
    hourly_path = output_dir / "hourly_attempts.png"

    # Graphique 1 : Top 10 IP en échec
    fig1, ax1 = plt.subplots(figsize=(9, 4.5))
    if not summary.top_failing_ips.empty:
        summary.top_failing_ips.sort_values(ascending=True).plot(kind="barh", ax=ax1, color="#c0392b")
    ax1.set_title("Top 10 des adresses IP sources en échec SSH")
    ax1.set_xlabel("Nombre de tentatives échouées (événements)")
    ax1.set_ylabel("Adresse IP source")
    fig1.tight_layout()
    fig1.savefig(top_ips_path, dpi=150)
    plt.close(fig1)

    # Graphique 2 : Répartition horaire des tentatives
    fig2, ax2 = plt.subplots(figsize=(9, 4.5))
    summary.hourly_attempts.plot(kind="bar", ax=ax2, color="#2980b9")
    ax2.set_title("Répartition horaire des événements SSH")
    ax2.set_xlabel("Heure de la journée (h)")
    ax2.set_ylabel("Nombre d'événements")
    ax2.set_xticks(range(24))
    ax2.set_xticklabels([f"{h:02d}h" for h in range(24)], rotation=45, ha="right")
    fig2.tight_layout()
    fig2.savefig(hourly_path, dpi=150)
    plt.close(fig2)

    return {
        "top_failing_ips": top_ips_path,
        "hourly_attempts": hourly_path,
    }


def format_analysis_timestamp() -> str:
    return datetime.now().astimezone().isoformat(timespec="seconds")