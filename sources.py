"""Declarative IP intelligence sources; no scan submissions or paid endpoints."""
from dataclasses import dataclass
from urllib.parse import quote, urlencode


@dataclass(frozen=True)
class Source:
    name: str
    url: str
    category: str
    docs: str
    key_env: str = ""
    key_header: str = ""
    optional_key: bool = False
    ipv4_only: bool = False
    note: str = ""


def registry(ip):
    value = quote(str(ip), safe="")
    sources = [
        Source("internetdb", f"https://internetdb.shodan.io/{value}", "services",
               "https://internetdb.shodan.io/docs", ipv4_only=True,
               note="Historical ports, hostnames, CPE and unverified CVE references."),
        Source("google-ptr", "https://dns.google/resolve?" + urlencode(
            {"name": ip.reverse_pointer, "type": "PTR"}), "dns",
               "https://developers.google.com/speed/public-dns/docs/doh/json"),
        Source("ipwhois", f"https://ipwho.is/{value}", "geolocation",
               "https://ipwhois.io/documentation", note="Free endpoint: non-commercial use; approximate location."),
        Source("greynoise", f"https://api.greynoise.io/v3/community/{value}", "reputation",
               "https://docs.greynoise.io/docs/using-the-greynoise-community-api",
               "GREYNOISE_API_KEY", "key", True, True,
               "Anonymous quota; free account API eligibility varies."),
        Source("urlscan", "https://urlscan.io/api/v1/search/?" + urlencode(
            {"q": f"ip:{ip}", "size": 100}), "web-history",
               "https://docs.urlscan.io/pages/api-intro", "URLSCAN_API_KEY", "API-Key", True,
               note="First 100 historical search hits; no new scan submitted."),
        Source("abuseipdb", "https://api.abuseipdb.com/api/v2/check?" + urlencode(
            {"ipAddress": str(ip), "maxAgeInDays": 90}), "reputation",
               "https://docs.abuseipdb.com/", "ABUSEIPDB_API_KEY", "Key"),
        Source("virustotal", f"https://www.virustotal.com/api/v3/ip_addresses/{value}", "reputation",
               "https://docs.virustotal.com/reference/ip-info", "VIRUSTOTAL_API_KEY", "x-apikey",
               note="Public API use restrictions apply; queried indicators may enter the dataset."),
    ]
    for endpoint in ("network-info", "whois", "reverse-dns-ip", "routing-status", "abuse-contact-finder"):
        sources.append(Source("ripe-" + endpoint,
            f"https://stat.ripe.net/data/{endpoint}/data.json?" + urlencode({"resource": str(ip)}),
            "network", f"https://stat.ripe.net/docs/data-api/api-endpoints/{endpoint}"))
    for section in ("general", "passive_dns", "url_list"):
        sources.append(Source("otx-" + section,
            f"https://otx.alienvault.com/api/v1/indicators/IPv{ip.version}/{value}/{section}",
            "threat-intelligence", "https://otx.alienvault.com/api",
            "OTX_API_KEY", "X-OTX-API-KEY", note="First response page only; historical associations."))
    for name, rt in (("whois", 1), ("pdns", 2), ("certificates", 3)):
        sources.append(Source("threatminer-" + name,
            "https://api.threatminer.org/v2/host.php?" + urlencode({"q": str(ip), "rt": rt}),
            "history", "https://www.threatminer.org/api.php", ipv4_only=True,
            note="Historical records; availability is not guaranteed."))
    return sources
