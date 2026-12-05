import re
from pathlib import Path
import geoip2.database
import geoip2.errors

LOG_PATH = Path("sample_ssh.log")
BASE_DATA = Path(r"C:\Users\lenovo\Desktop\ssh_soc_detector\outputs\data\data")
CITY_DB = BASE_DATA / "GeoLite2-City_20261204" / "GeoLite2-City.mmdb"
ASN_DB = BASE_DATA / "GeoLite2-ASN_20261205" / "GeoLite2-ASN.mmdb"

IP_RE = re.compile(r"\b(?:[0-9]{1,3}\.){3}[0-9]{1,3}\b")

with geoip2.database.Reader(str(CITY_DB)) as city_r, geoip2.database.Reader(str(ASN_DB)) as asn_r:
    for line in LOG_PATH.read_text(encoding="utf-8").splitlines():
        match = IP_RE.search(line)
        if not match:
            continue
        ip = match.group(0)

        try:
            c = city_r.city(ip)
            country, city = c.country.iso_code, c.city.name
        except (geoip2.errors.AddressNotFoundError, ValueError):
            country, city = None, None

        try:
            a = asn_r.asn(ip)
            asn, org = a.autonomous_system_number, a.autonomous_system_organization
        except (geoip2.errors.AddressNotFoundError, ValueError):
            asn, org = None, None

        print(f"IP={ip:<15} | Country={str(country):<4} | City={str(city):<12} | ASN={str(asn):<7} | Org={org}")