"""Single-IP evidence collection with bounded requests and explicit coverage."""
from datetime import datetime, timezone
from concurrent.futures import ThreadPoolExecutor, as_completed
import hashlib
import http.client
import ipaddress
import json
import os
from pathlib import Path
import re
import socket
import ssl
import tempfile
import time
from urllib.error import HTTPError, URLError
from urllib.request import HTTPRedirectHandler, Request, build_opener

from sources import registry
from service_scan import scan_services
import nginx_fingerprint

MAX_BODY = 2 * 1024 * 1024
DEFAULT_PORTS = "21,22,25,53,80,110,143,443,465,587,993,995,1433,1521,2375,2376,3000,3306,3389,5432,5900,6379,8000,8080,8443,9000,9200,11211,27017"
HTTP_PORTS = {80, 3000, 5000, 8000, 8008, 8080, 8081, 8888, 9000, 9090, 9200}
HTTPS_PORTS = {443, 8443, 9443}


def now():
    return datetime.now(timezone.utc).isoformat()


def normalize_ip(value):
    value = value.strip()
    if "%" in value:
        raise ValueError("IPv6 zone ID не підтримується.")
    try:
        return ipaddress.ip_address(value)
    except ValueError:
        raise ValueError("Потрібна одна IPv4 або IPv6 адреса, без URL, порту чи CIDR.") from None


def normalize_hostname(value):
    name = value.rstrip(".").encode("idna").decode("ascii").lower()
    if len(name) > 253 or not all(re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", p)
                                  for p in name.split(".")):
        raise ValueError("Некоректне ім’я для Host/SNI.")
    return name


def parse_ports(value):
    ports = set()
    try:
        for part in value.split(","):
            bounds = part.split("-")
            if len(bounds) not in (1, 2):
                raise ValueError
            start, end = int(bounds[0]), int(bounds[-1])
            if not 1 <= start <= end <= 65535:
                raise ValueError
            ports.update(range(start, end + 1))
    except ValueError:
        raise ValueError("Порти: 80,443,8000-8010; діапазон 1–65535.") from None
    return sorted(ports)


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


class Pace:
    def __init__(self, rate):
        self.interval = 1 / rate
        self.last = 0.0

    def wait(self):
        time.sleep(max(0, self.last + self.interval - time.monotonic()))
        self.last = time.monotonic()


def collect_source(source, ip, timeout, pace):
    result = {"source": source.name, "category": source.category, "url": source.url,
              "collected_at": now(), "status": "pending", "note": source.note}
    if not ip.is_global:
        return dict(result, status="skipped", reason="non_public_ip")
    if source.ipv4_only and ip.version != 4:
        return dict(result, status="skipped", reason="ipv4_only")
    key = os.environ.get(source.key_env, "") if source.key_env else ""
    if source.key_env and not source.optional_key and not key:
        return dict(result, status="skipped", reason="missing_key", key_env=source.key_env)
    headers = {"User-Agent": "OriginIP-Inventory/2.0", "Accept": "application/json"}
    if key:
        headers[source.key_header] = key
    pace.wait()
    try:
        with build_opener(NoRedirect()).open(Request(source.url, headers=headers), timeout=timeout) as response:
            raw = response.read(MAX_BODY + 1)
        if len(raw) > MAX_BODY:
            return dict(result, status="error", reason="response_too_large")
        data = json.loads(raw)
        if not isinstance(data, dict):
            return dict(result, status="error", reason="unexpected_schema")
        if (data.get("success") is False or data.get("status") == "error"
                or data.get("error") or data.get("Status", 0) not in (0, 3)):
            return dict(result, status="error", reason="provider_error", data=data)
        if source.name.startswith("threatminer-") and str(data.get("status_code")) not in ("200", "404"):
            return dict(result, status="error", reason="provider_error", data=data)
        empty = data.get("Status") == 3 or str(data.get("status_code")) == "404"
        return dict(result, status="no_data" if empty else "ok", data=data)
    except HTTPError as error:
        status = ("rate_limited" if error.code == 429 else "unauthorized" if error.code in (401, 403)
                  else "no_data" if error.code == 404 and source.name in ("internetdb", "greynoise") else "error")
        retry = error.headers.get("Retry-After")
        error.close()
        return dict(result, status=status, http_status=error.code, retry_after=retry)
    except (OSError, URLError, ValueError, http.client.HTTPException):
        return dict(result, status="error", reason="transport_or_json_error")


def observations(record):
    """Known fields only; raw evidence and attribution remain available."""
    if record["status"] != "ok":
        return []
    name, data = record["source"], record["data"]
    out = []

    def add(kind, value):
        if value is not None and value != "":
            out.append({"kind": kind, "value": value, "source": name,
                        "collected_at": record["collected_at"], "verified": False})

    if name == "internetdb":
        for key, kind in (("ports", "reported_port"), ("hostnames", "hostname"),
                          ("cpes", "cpe"), ("vulns", "cve_reference"), ("tags", "tag")):
            for value in data.get(key, []):
                add(kind, value)
    elif name == "google-ptr":
        for answer in data.get("Answer", []):
            if answer.get("type") == 12:
                add("hostname", answer.get("data", "").rstrip("."))
    elif name == "ripe-network-info":
        for value in data.get("data", {}).get("asns", []):
            add("asn", value)
        add("prefix", data.get("data", {}).get("prefix"))
    elif name == "otx-passive_dns":
        for item in data.get("passive_dns", []):
            add("historical_dns", item)
    elif name == "urlscan":
        for item in data.get("results", []):
            page = item.get("page", {})
            add("historical_web", {"url": page.get("url"), "domain": page.get("domain"),
                                    "ip": page.get("ip"), "time": item.get("task", {}).get("time")})
    elif name == "ipwhois":
        add("geolocation", {k: data.get(k) for k in ("country", "city", "latitude", "longitude", "connection")})
    else:
        add(record["category"], data)
    return out


def tcp_probe(ip, port, timeout):
    result = {"port": port, "transport": "tcp", "collected_at": now()}
    try:
        with socket.create_connection((str(ip), port), timeout=timeout):
            return dict(result, state="open")
    except ConnectionRefusedError:
        return dict(result, state="closed")
    except OSError:
        return dict(result, state="unknown")


def tcp_scan(ip, ports, timeout, pace, workers=16):
    # Bounded batches avoid queuing 65,535 futures and bound cancellation latency.
    with ThreadPoolExecutor(max_workers=workers) as pool:
        for offset in range(0, len(ports), workers):
            pending = []
            for port in ports[offset:offset + workers]:
                pace.wait()
                pending.append(pool.submit(tcp_probe, ip, port, timeout))
            for future in as_completed(pending):
                yield future.result()


def web_probe(ip, port, hostname, timeout, tls=False, *, method="GET", path="/", include_body=False):
    """Numeric destination only; Host/SNI never changes the TCP destination."""
    result = {"port": port, "scheme": "https" if tls else "http", "host": hostname or str(ip),
              "destination_ip": str(ip), "collected_at": now(), "method": method, "path": path}
    connection = http.client.HTTPConnection(str(ip), port, timeout=timeout)
    try:
        connection.connect()
        if tls:
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            context.check_hostname = False
            context.verify_mode = ssl.CERT_NONE
            connection.sock = context.wrap_socket(connection.sock, server_hostname=hostname or str(ip))
            cert = connection.sock.getpeercert(binary_form=True)
            result["tls"] = {"version": connection.sock.version(), "cipher": connection.sock.cipher(),
                             "certificate_sha256": hashlib.sha256(cert).hexdigest(),
                             "certificate_pem": ssl.DER_cert_to_PEM_cert(cert), "trust_validated": False}
        authority = hostname or (f"[{ip}]" if ip.version == 6 else str(ip))
        if port != (443 if tls else 80):
            authority += f":{port}"
        connection.request(method, path, headers={"Host": authority, "User-Agent": "OriginIP-Inventory/2.0",
                                               "Connection": "close"})
        response = connection.getresponse()
        body = response.read(65537)
        text = body[:65536].decode("utf-8", errors="replace")
        title = re.search(r"<title[^>]*>(.*?)</title>", text, re.I | re.S)
        result.update(status="ok", http_status=response.status,
                      headers=response.getheaders(), title=title.group(1).strip()[:500] if title else None,
                      body_sha256=hashlib.sha256(body[:65536]).hexdigest(), body_truncated=len(body) > 65536)
        if include_body:
            result.update(body_sample=text[:16384], body_sample_truncated=len(text) > 16384)
    except (OSError, ValueError, http.client.HTTPException):
        result.update(status="error", reason="connection_tls_or_http_error")
    finally:
        connection.close()
    return result


def atomic_json(path, value):
    temp = path.with_suffix(path.suffix + ".tmp")
    temp.write_text(json.dumps(value, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    temp.replace(path)


def save_report(folder, report):
    atomic_json(folder / "inventory.json", report)
    lines = [f"Origin IP: {report['ip']} (IPv{report['ip_version']})", f"Status: {report['status']}",
             "Historical associations/CVEs are unverified; IP input does not prove origin ownership.", "", "Sources:"]
    for source in report["sources"]:
        lines.append(f"- {source['source']}: {source['status']} {source.get('reason', '')}")
    if report["coverage"].get("automatic"):
        lines += ["", "Automatic coverage:", json.dumps(report["coverage"], ensure_ascii=True),
                  "", "Domain candidates (association unverified):"]
        for candidate in report.get("domain_candidates", []):
            lines.append(json.dumps(candidate, ensure_ascii=True))
        lines.append("Certificate wildcards: " + json.dumps(report.get("certificate_wildcards", []), ensure_ascii=True))
    lines += ["", "Observations:"]
    for item in report["observations"]:
        value = json.dumps(item["value"], ensure_ascii=True)
        lines.append(f"- {item['kind']} [{item['source']}]: {value[:2000]}")
    lines += ["", "Direct TCP checks:"]
    for item in report["tcp"]:
        lines.append(f"- {item['port']}/tcp: {item['state']}")
    lines += ["", "HTTP/TLS:"]
    for item in report["web"]:
        lines.append(json.dumps(item, ensure_ascii=True))
    if report.get("service_scan"):
        lines += ["", "Nmap service detection:", json.dumps(report["service_scan"], ensure_ascii=True)]
    if report.get("nginx_fingerprints"):
        lines += ["", "nginx fingerprints:"]
        for fingerprint in report["nginx_fingerprints"]:
            lines.append(json.dumps({k: v for k, v in fingerprint.items() if k != "probes"}, ensure_ascii=True))
    (folder / "inventory.txt").write_text("\n".join(lines) + "\n", encoding="utf-8")


def run(ip, results, source_names=None, active=False, ports=None, hostname=None,
        timeout=10, rate=2, http_ports=None, https_ports=None, services=False, fingerprint_nginx=False,
        automatic=False):
    selected = registry(ip)
    if source_names is not None:
        unknown = set(source_names) - {s.name for s in selected}
        if unknown:
            raise ValueError("Невідомі джерела: " + ", ".join(sorted(unknown)))
        selected = [s for s in selected if s.name in source_names]
    results = Path(results)
    results.mkdir(parents=True, exist_ok=True)
    folder = Path(tempfile.mkdtemp(prefix=datetime.now().strftime("%Y%m%d-%H%M%S-"), dir=results))
    pace = Pace(min(rate, 2) if automatic else rate)
    report = {"schema_version": 2, "ip": str(ip), "ip_version": ip.version, "started_at": now(),
              "status": "running", "mode": "active" if active else "passive", "hostname": hostname,
              "origin_verified": False, "sources": [], "observations": [], "tcp": [], "web": [],
              "coverage": {"selected_sources": [s.name for s in selected], "requested_ports": ports or [],
                           "pagination": "first_page_only", "udp": False,
                           "nginx_fingerprint_requested": fingerprint_nginx},
              "service_scan": None, "nginx_fingerprints": []}
    save_report(folder, report)
    print(f"IP: {ip}\nЗвіти: {folder}", flush=True)
    code = 0
    auto_incomplete = False
    try:
        with (folder / "evidence.jsonl").open("a", encoding="utf-8") as evidence:
            def record(kind, item):
                evidence.write(json.dumps({"type": kind, **item}, ensure_ascii=False) + "\n")
                evidence.flush()

            for source in selected:
                item = collect_source(source, ip, timeout, pace)
                try:
                    report["observations"].extend(observations(item))
                except (TypeError, KeyError, AttributeError, ValueError):
                    item = dict(item, status="error", reason="unexpected_schema")
                record("source", item)
                report["sources"].append({k: v for k, v in item.items() if k != "data"})
                save_report(folder, report)
                print(f"{source.name}: {item['status']}", flush=True)
            if active and automatic:
                from auto_scan import scan as auto_scan
                auto_incomplete = auto_scan(ip, report, folder, ports or [], hostname, timeout, rate,
                                            record, lambda: save_report(folder, report))
            elif active:
                for count, item in enumerate(tcp_scan(ip, ports or [], timeout, pace), 1):
                    port = item["port"]
                    report["tcp"].append(item)
                    record("tcp", item)
                    if count % 50 == 0:
                        save_report(folder, report)
                    if item["state"] != "open":
                        continue
                    print(f"{port}/tcp: open", flush=True)
                    for tls, candidates in ((False, http_ports if http_ports is not None else HTTP_PORTS),
                                             (True, https_ports if https_ports is not None else HTTPS_PORTS)):
                        if port in candidates:
                            pace.wait()
                            web = web_probe(ip, port, hostname, timeout, tls, include_body=fingerprint_nginx)
                            report["web"].append(web)
                            record("web", web)
                            save_report(folder, report)
                            if fingerprint_nginx:
                                probe_records = [dict(web, probe_id="get-root")]
                                fingerprint = {"port": port, "scheme": web["scheme"],
                                               "host": web["host"], "probes": probe_records,
                                               **nginx_fingerprint.analyze(probe_records)}
                                report["nginx_fingerprints"].append(fingerprint)
                                save_report(folder, report)
                                if web.get("http_status") != 429:
                                    for probe in nginx_fingerprint.probes(ip, port, hostname, timeout, tls, pace, web_probe):
                                        probe_records.append(probe)
                                        record("nginx_probe", probe)
                                        fingerprint.update(nginx_fingerprint.analyze(probe_records))
                                        save_report(folder, report)
                                record("nginx_fingerprint", {k: v for k, v in fingerprint.items() if k != "probes"})
                                print(f"nginx {port}: {fingerprint['product']} / version {fingerprint['version_status']}", flush=True)
                if services:
                    print("Nmap: визначення сервісів на відкритих портах…", flush=True)
                    report["service_scan"] = scan_services(ip,
                        [p["port"] for p in report["tcp"] if p["state"] == "open"], folder, rate)
                    record("service_scan", report["service_scan"])
            incomplete = any(s["status"] not in ("ok", "no_data") for s in report["sources"])
            incomplete |= any(p["state"] == "unknown" for p in report["tcp"])
            incomplete |= auto_incomplete if automatic else any(w["status"] != "ok" for w in report["web"])
            incomplete |= report["service_scan"] is not None and report["service_scan"]["status"] not in ("ok", "no_data")
            incomplete |= not automatic and fingerprint_nginx and (not report["nginx_fingerprints"] or
                any(f["status"] == "partial" for f in report["nginx_fingerprints"]))
            report["status"] = "partial" if incomplete else "completed"
            code = 3 if incomplete else 0
    except KeyboardInterrupt:
        report["status"], code = "cancelled", 130
    except Exception:
        report["status"], code = "failed", 1
        raise
    finally:
        report.update(finished_at=now(), exit_code=code)
        save_report(folder, report)
    print(f"Статус: {report['status']}. Звіт: {folder / 'inventory.txt'}", flush=True)
    return code
