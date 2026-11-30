"""Automatic single-IP TCP, virtual-host and web inventory."""
from collections import deque
import ipaddress
import shutil
import subprocess

import nginx_fingerprint
from service_scan import scan_services

MAX_HOSTS = 32


def domain_candidates(observations):
    """Only documented association fields, never URL query strings or arbitrary text."""
    for item in observations:
        value, source = item.get('value'), item.get('source', 'unknown')
        if item.get('kind') == 'hostname' and isinstance(value, str):
            yield value, source
        elif item.get('kind') == 'historical_web' and isinstance(value, dict):
            if value.get('domain'):
                yield value['domain'], source
        elif item.get('kind') == 'historical_dns' and isinstance(value, dict):
            if value.get('hostname'):
                yield value['hostname'], source


def certificate_names(pem):
    """Decode saved peer certificate locally. Wildcards remain evidence, not guesses."""
    binary = shutil.which('openssl')
    if not binary:
        return [], 'openssl_not_installed'
    try:
        result = subprocess.run([binary, 'x509', '-noout', '-ext', 'subjectAltName'],
                                input=pem, text=True, capture_output=True, timeout=5)
        if result.returncode:
            return [], 'certificate_parse_failed'
        import re
        return re.findall(r'DNS:([^,\s]+)', result.stdout), None
    except (OSError, subprocess.TimeoutExpired):
        return [], 'certificate_parse_failed'


def scan(ip, report, folder, ports, hostname, timeout, rate, record, save):
    # Local import keeps the legacy/manual engine callable without a circular import.
    from ip_recon import DEFAULT_PORTS, Pace, tcp_scan, web_probe, normalize_hostname, parse_ports
    pace = Pace(rate)
    selected_ports = set(ports)
    priority = parse_ports(DEFAULT_PORTS) + [o['value'] for o in report['observations']
        if o.get('kind') == 'reported_port' and isinstance(o.get('value'), int)]
    priority = list(dict.fromkeys(p for p in priority if p in selected_ports))
    ports = priority + sorted(selected_ports - set(priority))
    coverage = report['coverage']
    coverage.update(automatic=True, domain_limit=MAX_HOSTS, domain_limit_reached=False,
                    tcp_ports_completed=0, web_protocols=['http', 'https'],
                    unclassified_endpoints=[], certificate_errors=[], web_phase='pending')
    report['domain_candidates'] = []
    report['certificate_wildcards'] = []
    hosts, known = [], {}

    def add_host(value, source):
        try:
            if not isinstance(value, str) or '*' in value:
                if isinstance(value, str) and value.startswith('*.'):
                    if value not in report['certificate_wildcards']:
                        report['certificate_wildcards'].append(value)
                return
            host = normalize_hostname(value)
            try:
                ipaddress.ip_address(host)
                return
            except ValueError:
                pass
        except (ValueError, UnicodeError):
            return
        if host in known:
            if source not in known[host]['sources']:
                known[host]['sources'].append(source)
            return
        selected = len(hosts) < MAX_HOSTS
        item = {'hostname': host, 'sources': [source], 'selected': selected,
                'association_verified': False}
        known[host] = item
        report['domain_candidates'].append(item)
        if selected:
            hosts.append(host)
        else:
            coverage['domain_limit_reached'] = True

    if hostname:
        add_host(hostname, 'explicit')
    for name, source in domain_candidates(report['observations']):
        add_host(name, source)
    print(f"Автоматично: {len(ports)} TCP-портів, {len(hosts)} доменних кандидатів; ціль {ip}.", flush=True)
    save()
    for count, item in enumerate(tcp_scan(ip, ports, timeout, pace, workers=64), 1):
        report['tcp'].append(item)
        coverage['tcp_ports_completed'] = count
        record('tcp', item)
        if item['state'] == 'open':
            print(f"{item['port']}/tcp: open", flush=True)
        if count % 256 == 0:
            print(f"TCP: {count}/{len(ports)}", flush=True)
            save()
    save()
    open_ports = sorted(p['port'] for p in report['tcp'] if p['state'] == 'open')
    print(f"TCP завершено. Відкрито {len(open_ports)}; перевірка сервісів і вебвідповідей…", flush=True)
    report['service_scan'] = scan_services(ip, open_ports, folder, rate)
    record('service_scan', report['service_scan'])
    save()

    # Every open port is tried with both protocols and all selected host candidates.
    # Certificate names can add work on earlier ports too; each tuple is visited once.
    pending, scheduled = deque(), set()
    def schedule():
        for port in open_ports:
            for host in [None, *hosts]:
                for tls in (False, True):
                    key = (port, host, tls)
                    if key not in scheduled:
                        scheduled.add(key)
                        pending.append(key)
    schedule()
    coverage['web_phase'] = 'running'
    blocked, successful, certificates = set(), set(), set()
    while pending:
        port, host, tls = pending.popleft()
        if (port, tls) in blocked:
            coverage.setdefault('rate_limited_skips', 0)
            coverage['rate_limited_skips'] += 1
            continue
        pace.wait()
        web = web_probe(ip, port, host, timeout, tls, include_body=True)
        report['web'].append(web)
        record('web', web)
        pem = web.get('tls', {}).get('certificate_pem')
        if pem and pem not in certificates:
            certificates.add(pem)
            names, error = certificate_names(pem)
            if error:
                coverage['certificate_errors'].append({'port': port, 'reason': error})
            for name in names:
                add_host(name, f'tls:{port}')
            schedule()
        if web.get('status') == 'ok':
            successful.add(port)
            initial = dict(web, probe_id='get-root')
            analysis = nginx_fingerprint.analyze([initial])
            if web.get('http_status') != 429:
                samples = [initial]
                fp = {'port': port, 'scheme': web['scheme'], 'host': web['host'],
                      'probes': samples, **analysis}
                report['nginx_fingerprints'].append(fp)
                save()
                if web.get('http_status') != 429:
                    for probe in nginx_fingerprint.probes(ip, port, host, timeout, tls, pace, web_probe):
                        samples.append(probe)
                        record('nginx_probe', probe)
                        fp.update(nginx_fingerprint.analyze(samples))
                        save()
                if fp['rate_limited']:
                    blocked.add((port, tls))
                record('nginx_fingerprint', {k: v for k, v in fp.items() if k != 'probes'})
            if web.get('http_status') == 429:
                blocked.add((port, tls))
        save()
    coverage.update(web_phase='completed', web_attempts=len(report['web']),
                    unclassified_endpoints=[p for p in open_ports if p not in successful],
                    rate_limited_endpoints=[{'port': p, 'tls': t} for p, t in sorted(blocked)])
    # Failed HTTP on a non-HTTP service is expected, not a scan failure.
    return (bool(blocked) or coverage['domain_limit_reached'] or bool(coverage['certificate_errors'])
            or report['service_scan']['status'] not in ('ok', 'no_data')
            or any(f['status'] == 'partial' for f in report['nginx_fingerprints']))
