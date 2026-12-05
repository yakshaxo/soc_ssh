from __future__ import annotations

import argparse
from pathlib import Path
import sys
import time
from typing import Any

from ssh_detector.analytics import (
    analyze_entries,
    compute_sha256,
    format_analysis_timestamp,
    generate_charts,
)
from ssh_detector.detectors import (
    Alert,
    BruteForceDetector,
    CompromiseDetector,
    DetectionEngine,
    IsolationForestDetector,
    UserEnumerationDetector,
)
from ssh_detector.enrichment import GeoEnrichment, GeoLiteEnricher
from ssh_detector.parser import LogParser
from ssh_detector.report import build_markdown_report, write_alerts_json, write_report


def positive_int(value: str) -> int:
    try:
        parsed = int(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError(f"Valeur entière attendue, reçu : '{value}'.") from exc
    if parsed < 1:
        raise argparse.ArgumentTypeError(f"La valeur doit être >= 1, reçu : {parsed}.")
    return parsed


def valid_year(value: str) -> int:
    year = positive_int(value)
    if not (1970 <= year <= 2100):
        raise argparse.ArgumentTypeError(f"L'année doit être comprise entre 1970 et 2100, reçu : {year}.")
    return year


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="ssh_soc_detector",
        description="Analyse les logs SSH et détecte les attaques par force brute.",
    )
    parser.add_argument(
        "log_file",
        type=Path,
        help="Chemin vers le fichier de logs SSH (ex. SSH_2k.log).",
    )
    parser.add_argument(
        "-threshold",
        "--threshold",
        type=positive_int,
        default=5,
        help="Seuil N d'échecs d'authentification dans la fenêtre glissante (défaut : 5).",
    )
    parser.add_argument(
        "-window",
        "--window",
        type=positive_int,
        default=10,
        help="Taille T de la fenêtre glissante en minutes (défaut : 10).",
    )
    parser.add_argument(
        "-users",
        "--users",
        type=positive_int,
        default=5,
        help="Seuil K d'utilisateurs distincts testés pour l'énumération (défaut : 5).",
    )
    parser.add_argument(
        "--year",
        type=valid_year,
        default=2024,
        help="Année explicite associée aux horodatages syslog (défaut : 2024).",
    )
    parser.add_argument(
        "--output-dir",
        type=Path,
        default=Path("outputs"),
        help="Répertoire de sortie pour le rapport et les graphiques (défaut : outputs).",
    )
    parser.add_argument(
        "--json-out",
        type=Path,
        default=None,
        help="Chemin optionnel pour exporter les alertes au format JSON (ex. outputs/alerts.json).",
    )
    parser.add_argument(
        "--follow",
        action="store_true",
        help="Surveille le fichier de log en continu (équivalent tail -f) et affiche les nouvelles alertes.",
    )
    parser.add_argument(
        "--geolite-city",
        type=Path,
        default=None,
        help="Chemin optionnel vers GeoLite2-City.mmdb pour enrichir les IP (pays/ville).",
    )
    parser.add_argument(
        "--geolite-asn",
        type=Path,
        default=None,
        help="Chemin optionnel vers GeoLite2-ASN.mmdb pour enrichir les IP (ASN/organisation).",
    )
    parser.add_argument(
        "--anomaly-forest",
        action="store_true",
        help="Active le détecteur d'anomalies optionnel basé sur IsolationForest.",
    )
    return parser


def _parse_single_line(log_parser: LogParser, line: str) -> Any:
    if hasattr(log_parser, "parse_line"):
        return log_parser.parse_line(line)
    import io

    buf = io.StringIO(line if line.endswith("\n") else f"{line}\n")
    if hasattr(log_parser, "parse_stream"):
        return next(iter(log_parser.parse_stream(buf)), None)
    return None


def _alert_key(alert: Alert) -> tuple[str, str, str, int, str]:
    return (
        alert.severity.label,
        alert.rule_name,
        alert.ip,
        alert.event_count,
        alert.end_time.isoformat(),
    )


def _follow_log(
    log_path: Path,
    log_parser: LogParser,
    engine: DetectionEngine,
    entries: list[Any],
    seen_alerts: set[tuple[str, str, str, int, str]],
    json_out: Path | None,
    enricher: GeoLiteEnricher | None = None,
    poll_interval: float = 0.5,
) -> int:
    print(f"Mode --follow actif sur {log_path} (Ctrl+C pour arrêter)...")
    try:
        with log_path.open("r", encoding="utf-8", errors="replace") as handle:
            handle.seek(0, 2)
            while True:
                line = handle.readline()
                if not line:
                    time.sleep(poll_interval)
                    continue

                parsed = _parse_single_line(log_parser, line)
                if parsed is None:
                    continue

                entries.append(parsed)
                current_alerts = engine.run(entries)
                new_alerts = [a for a in current_alerts if _alert_key(a) not in seen_alerts]

                for alert in new_alerts:
                    seen_alerts.add(_alert_key(alert))
                    print(
                        f"[{alert.severity.label}] {alert.rule_name} | IP={alert.ip} | "
                        f"Events={alert.event_count} | {alert.description}"
                    )

                if new_alerts and json_out is not None:
                    geo_map = (
                        enricher.enrich_ips([a.ip for a in current_alerts])
                        if enricher is not None and enricher.enabled
                        else None
                    )
                    write_alerts_json(
                        current_alerts,
                        json_out,
                        log_path=log_path,
                        analysis_timestamp=format_analysis_timestamp(),
                        geo_map=geo_map,
                    )
    except KeyboardInterrupt:
        print("\nArrêt du mode --follow.")
    return 0


def main(argv: list[str] | None = None) -> int:
    args_parser = build_parser()
    args = args_parser.parse_args(argv)

    log_path: Path = args.log_file
    if not log_path.exists() or not log_path.is_file():
        print(f"Erreur : fichier de log introuvable : {log_path}", file=sys.stderr)
        return 1

    sha256_digest = compute_sha256(log_path)
    analysis_ts = format_analysis_timestamp()

    log_parser = LogParser(default_year=args.year)
    entries = list(log_parser.parse_file(log_path))

    _, summary = analyze_entries(entries)

    detectors: list[Any] = [
        BruteForceDetector(threshold=args.threshold, window_minutes=args.window),
        UserEnumerationDetector(min_users=args.users, window_minutes=args.window),
        CompromiseDetector(window_minutes=args.window, min_prior_failures=args.threshold),
    ]
    if args.anomaly_forest:
        detectors.append(IsolationForestDetector())
    engine = DetectionEngine(detectors)
    alerts = engine.run(entries)

    enricher = GeoLiteEnricher(city_db_path=args.geolite_city, asn_db_path=args.geolite_asn)
    geo_map: dict[str, GeoEnrichment] | None = None
    try:
        if enricher.enabled:
            candidate_ips = list(dict.fromkeys(
                [a.ip for a in alerts] + list(getattr(summary.top_failing_ips, "index", []))
            ))
            geo_map = enricher.enrich_ips(candidate_ips)

        chart_paths = generate_charts(summary, args.output_dir)
        report_markdown = build_markdown_report(
            log_path=log_path,
            sha256_digest=sha256_digest,
            analysis_timestamp=analysis_ts,
            default_year=args.year,
            lines_read=log_parser.lines_read,
            lines_parsed=log_parser.lines_parsed,
            lines_ignored=log_parser.lines_ignored,
            event_counts=log_parser.event_counts,
            summary=summary,
            alerts=alerts,
            chart_paths=chart_paths,
            geo_map=geo_map,
        )
        report_path = write_report(report_markdown, args.output_dir / "rapport_soc.md")

        if args.json_out is not None:
            json_path = write_alerts_json(
                alerts,
                args.json_out,
                log_path=log_path,
                sha256_digest=sha256_digest,
                analysis_timestamp=analysis_ts,
                geo_map=geo_map,
            )
            print(f"Export JSON généré : {json_path}")

        print(f"Analyse terminée : {len(alerts)} alerte(s). Rapport généré : {report_path}")

        if args.follow:
            seen = {_alert_key(a) for a in alerts}
            return _follow_log(
                log_path=log_path,
                log_parser=log_parser,
                engine=engine,
                entries=entries,
                seen_alerts=seen,
                json_out=args.json_out,
                enricher=enricher,
            )
    finally:
        enricher.close()

    return 0


if __name__ == "__main__":
    raise SystemExit(main())