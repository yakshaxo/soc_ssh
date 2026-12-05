from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Iterable

from ssh_detector.detectors import Alert
from ssh_detector.enrichment import GeoEnrichment


def _format_geo(geo: GeoEnrichment | None) -> str:
    if geo is None:
        return "N/A"
    parts = [p for p in (geo.country, geo.city, geo.asn, geo.org) if p and p != "N/A"]
    return " | ".join(parts) if parts else "N/A"


def build_markdown_report(
    *,
    log_path: Path,
    sha256_digest: str,
    analysis_timestamp: str,
    default_year: int,
    lines_read: int,
    lines_parsed: int,
    lines_ignored: int,
    event_counts: dict[str, int],
    summary: Any,
    alerts: Iterable[Alert],
    chart_paths: Iterable[Path] = (),
    geo_map: dict[str, GeoEnrichment] | None = None,
) -> str:
    alert_list = list(alerts)
    severity_counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
    for alert in alert_list:
        label = alert.severity.label
        severity_counts[label] = severity_counts.get(label, 0) + 1

    total_failures = int(getattr(summary, "total_failures", 0))
    invalid_user_ratio = float(getattr(summary, "invalid_user_failure_ratio", 0.0)) * 100.0

    lines: list[str] = [
        "# Rapport d'analyse SOC — Détection d'attaques SSH",
        "",
        "## 1. Intégrité des preuves et métadonnées",
        f"- **Fichier analysé :** `{log_path}`",
        f"- **Empreinte SHA-256 :** `{sha256_digest}`",
        f"- **Date et heure d'analyse :** `{analysis_timestamp}`",
        f"- **Année par défaut appliquée aux horodatages syslog :** `{default_year}`",
        "",
        "## 2. Résumé chiffré",
        f"- **Lignes lues :** {lines_read}",
        f"- **Lignes reconnues :** {lines_parsed}",
        f"- **Lignes ignorées :** {lines_ignored}",
        f"- **Échecs d'authentification comptabilisés :** {total_failures}",
        f"- **Part des échecs sur utilisateur invalide :** {invalid_user_ratio:.1f}%",
        (
            f"- **Alertes générées :** {len(alert_list)} "
            f"(CRITICAL: {severity_counts['CRITICAL']}, HIGH: {severity_counts['HIGH']}, "
            f"MEDIUM: {severity_counts['MEDIUM']}, LOW: {severity_counts['LOW']})"
        ),
        "",
        "### Répartition par type d'événement",
        "| Type d'événement | Nombre |",
        "| --- | ---: |",
    ]

    for event_key in (
        "failed_existing_user",
        "failed_invalid_user",
        "accepted_login",
        "invalid_user_attempt",
        "preauth_disconnect",
    ):
        lines.append(f"| `{event_key}` | {int(event_counts.get(event_key, 0))} |")

    lines.extend(
        [
            "",
            "## 3. Alertes détectées (triées par sévérité puis par date)",
            "| Sévérité | Règle | Adresse IP | Événements | Début | Fin | Description |",
            "| --- | --- | --- | ---: | --- | --- | --- |",
        ]
    )

    for alert in alert_list:
        start_str = alert.start_time.strftime("%Y-%m-%d %H:%M:%S")
        end_str = alert.end_time.strftime("%Y-%m-%d %H:%M:%S")
        desc = alert.description.replace("|", "\\|")
        lines.append(
            f"| **{alert.severity.label}** | `{alert.rule_name}` | `{alert.ip}` | "
            f"{alert.event_count} | {start_str} | {end_str} | {desc} |"
        )

    if geo_map:
        lines.extend(
            [
                "",
                "### Enrichissement géographique et réseau (GeoLite2)",
                "| Adresse IP | Pays | Ville | ASN | Organisation |",
                "| --- | --- | --- | --- | --- |",
            ]
        )
        for ip, info in geo_map.items():
            lines.append(
                f"| `{ip}` | {info.country} | {info.city} | {info.asn} | {info.org} |"
            )

    top_users = getattr(summary, "top_targeted_users", None)
    lines.extend(
        [
            "",
            "## 4. Statistiques clés et visualisations",
            "### Noms d'utilisateurs les plus ciblés (échecs)",
            "| Utilisateur | Échecs |",
            "| --- | ---: |",
        ]
    )
    if top_users is not None and hasattr(top_users, "items"):
        for username, count in top_users.items():
            lines.append(f"| `{username}` | {int(count)} |")

    lines.append("")
    charts = chart_paths.values() if isinstance(chart_paths, dict) else chart_paths
    for chart in charts:
        chart_name = Path(chart).name
        stem = Path(chart).stem
        lines.append(f"- **{stem}** : ![{stem}]({chart_name})")

    lines.extend(
        [
            "",
            "## 5. Recommandations de remédiation",
            "1. **Imposer l'authentification par clé SSH et désactiver l'authentification par mot de passe** (`PasswordAuthentication no`) : élimine la grande majorité des attaques par force brute automatisées sur les mots de passe faibles ou réutilisés.",
            "2. **Interdire la connexion SSH directe en `root`** (`PermitRootLogin no`) et exiger l'élévation de privilèges nominative (`sudo`) : réduit l'impact d'une compromission et améliore la traçabilité individuelle.",
            "3. **Déployer un blocage dynamique des IP récidivistes** (ex. `fail2ban`, pare-feu périmétrique ou rate-limiting SSH) combiné à une supervision des connexions réussies après échecs : ralentit les scans/brute-force et met en évidence les compromissions potentielles.",
        ]
    )

    return "\n".join(lines) + "\n"


def write_report(content: str, output_path: Path) -> Path:
    target = Path(output_path)
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(content, encoding="utf-8")
    return target


def write_alerts_json(
    alerts: Iterable[Alert],
    output_path: Path,
    *,
    log_path: Path,
    analysis_timestamp: str,
    sha256_digest: str | None = None,
    geo_map: dict[str, GeoEnrichment] | None = None,
) -> Path:
    target = Path(output_path)
    target.parent.mkdir(parents=True, exist_ok=True)

    serialized_alerts: list[dict[str, Any]] = []
    for alert in alerts:
        geo = geo_map.get(alert.ip) if geo_map else None
        item: dict[str, Any] = {
            "severity": alert.severity.label,
            "severity_level": int(alert.severity),
            "rule_name": alert.rule_name,
            "ip": alert.ip,
            "event_count": alert.event_count,
            "start_time": alert.start_time.isoformat(),
            "end_time": alert.end_time.isoformat(),
            "description": alert.description,
        }
        if geo is not None:
            item["geo"] = {
                "country": geo.country,
                "city": geo.city,
                "asn": geo.asn,
                "org": geo.org,
                "formatted": _format_geo(geo),
            }
        serialized_alerts.append(item)

    payload: dict[str, Any] = {
        "log_file": str(log_path),
        "analysis_timestamp": analysis_timestamp,
        "alert_count": len(serialized_alerts),
        "alerts": serialized_alerts,
    }
    if sha256_digest is not None:
        payload["sha256"] = sha256_digest

    target.write_text(
        json.dumps(payload, indent=2, ensure_ascii=False) + "\n",
        encoding="utf-8",
    )
    return target