"""Evidence-based nginx hints, never an assertion of a vulnerable build.

HTTP signatures identify self-reported software. The ALPN bound is conditional
on an unmodified upstream nginx terminating TLS itself, not a proxy or fork.
"""
import re
import socket
import ssl
import uuid
from datetime import datetime, timezone

TOKENS_DOC = 'https://nginx.org/en/docs/http/ngx_http_core_module.html#server_tokens'
HTTP2_DOC = 'https://nginx.org/en/docs/http/ngx_http_v2_module.html'
ERROR_SOURCE = 'https://github.com/nginx/nginx/blob/master/src/http/ngx_http_special_response.c'
VERSION = r'(?P<version>\d+\.\d+\.\d+)(?![\d.])'
PATTERNS = (
    {'id': 'server-version', 'field': 'server', 'regex': r'^nginx/' + VERSION + r'(?:\s|$)',
     'confidence': 'medium', 'reference': TOKENS_DOC},
    {'id': 'server-product', 'field': 'server', 'regex': r'^nginx(?:/|\s|$)',
     'confidence': 'medium', 'reference': TOKENS_DOC},
    {'id': 'error-footer-version', 'field': 'error_body',
     'regex': r'<hr>\s*<center>nginx/' + VERSION + r'(?:\s+[^<]*)?</center>',
     'confidence': 'medium', 'reference': ERROR_SOURCE},
    {'id': 'error-footer-product', 'field': 'error_body',
     'regex': r'<hr>\s*<center>nginx(?:/[\d.]+(?:\s+[^<]*)?)?</center>',
     'confidence': 'medium', 'reference': ERROR_SOURCE},
)


def alpn_probe(ip, port, hostname, timeout):
    result = {'probe_id': 'tls-alpn', 'destination_ip': str(ip), 'port': port,
              'host': hostname or str(ip), 'scheme': 'https',
              'collected_at': datetime.now(timezone.utc).isoformat(), 'trust_validated': False}
    try:
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
        context.set_alpn_protocols(['h2', 'http/1.1'])
        with socket.create_connection((str(ip), port), timeout=timeout) as raw:
            with context.wrap_socket(raw, server_hostname=hostname or str(ip)) as sock:
                result.update(status='ok', alpn=sock.selected_alpn_protocol())
    except (OSError, ValueError, NotImplementedError):
        result.update(status='error', reason='tls_alpn_error')
    return result


def probes(ip, port, hostname, timeout, tls, pace, request):
    """Four extra HTTP requests and one TLS handshake at most; no redirects."""
    missing = '/.origin-ip-fingerprint-' + uuid.uuid4().hex
    for name, method, path in (('head-root', 'HEAD', '/'), ('options-root', 'OPTIONS', '/'),
                               ('missing-path', 'GET', missing), ('repeat-root', 'GET', '/')):
        pace.wait()
        item = request(ip, port, hostname, timeout, tls, method=method, path=path, include_body=True)
        yield dict(item, probe_id=name)
        if item.get('http_status') == 429:
            return
    if tls:
        pace.wait()
        yield alpn_probe(ip, port, hostname, timeout)


def analyze(records):
    matches, candidates, frontends, server_values = [], {}, set(), set()
    good = [r for r in records if r.get('status') == 'ok']
    for record in good:
        fields = {'server': [], 'error_body': []}
        for key, value in record.get('headers', []):
            if key.lower() == 'server':
                fields['server'].append(value)
                server_values.add(value)
            if key.lower() in ('x-odoo-frontend', 'x-served-by', 'x-backend-server'):
                frontends.add((key.lower(), value))
        if 400 <= record.get('http_status', 0) < 600:
            fields['error_body'].append(record.get('body_sample', ''))
        for pattern in PATTERNS:
            for value in fields[pattern['field']]:
                match = re.search(pattern['regex'], value, re.I)
                if not match:
                    continue
                version = match.groupdict().get('version')
                evidence = {'pattern': pattern['id'], 'probe_id': record['probe_id'],
                            'excerpt': match.group(0)[:250], 'confidence': pattern['confidence'],
                            'reference': pattern['reference']}
                matches.append(evidence)
                if version:
                    candidates.setdefault(version, []).append(evidence)
    bounds = []
    if matches and any(r.get('alpn') == 'h2' for r in good):
        bounds.append({'pattern': 'nginx-with-h2-alpn', 'min_version': '1.9.5',
                       'confidence': 'low', 'reference': HTTP2_DOC,
                       'assumption': 'Unmodified upstream nginx itself terminates TLS; no separate proxy or fork.',
                       'evidence': ['tls-alpn']})
    conflicts = []
    if len(candidates) > 1:
        conflicts.append('multiple_reported_versions')
    if len(frontends) > 1:
        conflicts.append('varying_backend_identifiers')
    if len(server_values) > 1:
        conflicts.append('varying_server_headers')
    if bounds and any(tuple(map(int, v.split('.'))) < (1, 9, 5) for v in candidates):
        conflicts.append('banner_conflicts_with_conditional_http2_bound')
    limited = any(r.get('http_status') == 429 for r in records)
    partial = limited or any(r.get('status') != 'ok' for r in records)
    return {'pattern_set_version': 1, 'status': 'partial' if partial else 'completed',
            'product': 'nginx' if matches else 'unknown',
            'product_confidence': 'medium' if matches else 'unknown',
            'version_status': 'conflicting' if len(candidates) > 1 else 'reported' if candidates else 'unknown',
            'version_candidates': [{'version': v, 'basis': 'self_reported', 'confidence': 'medium',
                                    'evidence': e} for v, e in sorted(candidates.items())],
            'conditional_bounds': bounds, 'matches': matches, 'conflicts': conflicts,
            'backend_identifiers': [list(x) for x in sorted(frontends)],
            'rate_limited': limited, 'completed_probes': len(records),
            'limitations': ['Headers and HTML may be rewritten or spoofed.',
                           'No exact behavioral version classifier has been calibrated against reference builds.',
                           'ALPN describes the TLS endpoint, which may differ from the HTTP server.',
                           'No CVE applicability or patch status is established.']}
