from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass
from pathlib import Path

import geoip2.database
import geoip2.errors

DEFAULT_DATA_DIR = Path(r"C:\Users\lenovo\Desktop\ssh_soc_detector\outputs\data\data")
DEFAULT_CITY_DB = DEFAULT_DATA_DIR / "GeoLite2-City_20261204" / "GeoLite2-City.mmdb"
DEFAULT_ASN_DB = DEFAULT_DATA_DIR / "GeoLite2-ASN_20261205" / "GeoLite2-ASN.mmdb"


@dataclass
class GeoEnrichment:
    country: str = "N/A"
    city: str = "N/A"
    asn: str = "N/A"
    org: str = "N/A"


class GeoLiteEnricher:
    def __init__(
        self,
        city_db_path: Path | str | None = None,
        asn_db_path: Path | str | None = None,
    ) -> None:
        resolved_city = Path(city_db_path) if city_db_path is not None else DEFAULT_CITY_DB
        resolved_asn = Path(asn_db_path) if asn_db_path is not None else DEFAULT_ASN_DB

        self._city_reader = (
            geoip2.database.Reader(str(resolved_city))
            if resolved_city and resolved_city.exists()
            else None
        )
        self._asn_reader = (
            geoip2.database.Reader(str(resolved_asn))
            if resolved_asn and resolved_asn.exists()
            else None
        )

    @property
    def enabled(self) -> bool:
        return self._city_reader is not None or self._asn_reader is not None

    def lookup(self, ip: str) -> GeoEnrichment:
        country = "N/A"
        city = "N/A"
        asn = "N/A"
        org = "N/A"

        if self._city_reader is not None:
            try:
                city_res = self._city_reader.city(ip)
                if city_res.country.name:
                    country = city_res.country.name
                elif city_res.country.iso_code:
                    country = city_res.country.iso_code
                if city_res.city.name:
                    city = city_res.city.name
            except (geoip2.errors.AddressNotFoundError, ValueError):
                pass

        if self._asn_reader is not None:
            try:
                asn_res = self._asn_reader.asn(ip)
                if asn_res.autonomous_system_number is not None:
                    asn = f"AS{asn_res.autonomous_system_number}"
                if asn_res.autonomous_system_organization:
                    org = asn_res.autonomous_system_organization
            except (geoip2.errors.AddressNotFoundError, ValueError):
                pass

        return GeoEnrichment(country=country, city=city, asn=asn, org=org)

    def enrich_ips(self, ips: Iterable[str]) -> dict[str, GeoEnrichment]:
        result: dict[str, GeoEnrichment] = {}
        for ip in dict.fromkeys(ips):
            if ip:
                result[ip] = self.lookup(ip)
        return result

    def close(self) -> None:
        if self._city_reader is not None:
            self._city_reader.close()
            self._city_reader = None
        if self._asn_reader is not None:
            self._asn_reader.close()
            self._asn_reader = None

    def __enter__(self) -> GeoLiteEnricher:
        return self

    def __exit__(self, exc_type, exc_val, exc_tb) -> None:
        self.close()