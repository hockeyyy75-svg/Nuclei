"""Compact offline report rendering. Raw headers, bodies and cookies stay in JSON."""
from collections import Counter
from datetime import datetime
import json
from pathlib import Path
import re
import sys
from urllib.parse import urlsplit


def clean(value, limit=140):
    # Strip control sequences and line breaks from untrusted server strings.
    text = re.sub(r'\x1b\[[0-?]*[ -/]*[@-~]', '', str(value))
    text = ''.join(c if c.isprintable() else ' ' for c in text)
    return text[:limit] + ('…' if len(text) > limit else '')


def render(report):
    coverage = report.get('coverage', {})
    tcp = report.get('tcp', [])
    counts = Counter(x.get('state', 'unknown') for x in tcp)
    opened = sorted({x['port'] for x in tcp if x.get('state') == 'open'})
    planned = len(coverage.get('requested_ports', []))
    status = {'partial': 'частково', 'completed': 'завершено', 'running': 'виконується',
              'cancelled': 'перервано', 'failed': 'помилка'}.get(report.get('status'), report.get('status'))
    duration = ''
    try:
        seconds = int((datetime.fromisoformat(report['finished_at']) - datetime.fromisoformat(report['started_at'])).total_seconds())
        duration = f' | {seconds // 60} хв {seconds % 60:02} с'
    except (KeyError, ValueError, TypeError):
        pass
    lines = [f"IP {clean(report.get('ip'))} | {status}{duration}",
             f"TCP: {len(tcp)}/{planned} перевірено · відкриті {counts['open']} · закриті {counts['closed']} · невизначені {counts['unknown']}",
             'Відкриті: ' + (', '.join(map(str, opened)) if opened else 'не виявлено')]
    if len(opened) > 30:
        lines[-1] = 'Відкриті: ' + ', '.join(map(str, opened[:30])) + f' … ще {len(opened)-30} (JSON)'
    if planned and planned < 65535:
        lines.append(f'Охоплення: вибірка {planned} портів; решта не перевірялася.')
    candidates = report.get('domain_candidates', [])
    names = [x['hostname'] for x in candidates if x.get('selected')]
    if names:
        lines.append('Host/SNI кандидати: ' + ', '.join(clean(x, 80) for x in names[:8]) +
                     (f' … ще {len(names)-8}' if len(names) > 8 else ''))

    versions = set()
    pages = list(report.get('web', []))
    for fp in report.get('nginx_fingerprints', []):
        pages.extend(fp.get('probes', []))
    for page in pages:
        body = page.get('body_sample', '')
        if 'odoo.__session_info__' in body:
            match = re.search(r'"server_version"\s*:\s*"([^"\r\n]{1,80})"', body)
            if match:
                versions.add((page.get('host', '?'), match.group(1)))
    lines += ['', 'ЗНАХІДКИ']
    for host, version in sorted(versions):
        lines.append(f'- Odoo {clean(version)} — {clean(host)}; версія заявлена в HTML, стан патчів невідомий.')
    fps = report.get('nginx_fingerprints', [])
    nginx = [f for f in fps if f.get('product') == 'nginx']
    if nginx:
        reported = sorted({c['version'] for f in nginx for c in f.get('version_candidates', [])})
        lines.append('- nginx: ' + ('заявлені версії ' + ', '.join(reported) if reported else 'номер версії не визначено') + '.')
        if any(f.get('conditional_bounds') for f in nginx):
            lines.append('- ALPN h2; умовна межа nginx ≥1.9.5 слабка і не встановлює точний реліз.')
        backends = sorted({value for f in nginx for _, value in f.get('backend_identifiers', [])})
        if backends:
            lines.append(f"- Ідентифікатори фронтендів ({len(backends)}): " + ', '.join(clean(v, 40) for v in backends[:12]))
        if any(f.get('version_status') == 'conflicting' for f in nginx):
            lines.append('- Увага: відповіді містять суперечливі номери версій.')
    if not versions and not nginx:
        lines.append('- Нових версій застосунків або ознак nginx не визначено.')
    services = (report.get('service_scan') or {}).get('services', [])
    identified = [s for s in services if s.get('product') or s.get('version')]
    for service in identified[:12]:
        lines.append(f"- {service.get('port')}/tcp: " + clean(' '.join(str(service.get(k, '')) for k in ('name', 'product', 'version'))))

    lines += ['', 'ВЕБВІДПОВІДІ']
    seen, rows = set(), []
    for web in report.get('web', []):
        if web.get('status') != 'ok':
            continue
        headers = {k.lower(): v for k, v in web.get('headers', [])}
        endpoint = f"{web.get('scheme')}://{web.get('host')}:{web.get('port')}"
        key = (endpoint, web.get('http_status'), headers.get('location'), web.get('title'))
        if key in seen:
            continue
        seen.add(key)
        detail = ('→ ' + clean(headers['location'], 90)) if headers.get('location') else clean(web.get('title') or 'без заголовка', 90)
        rows.append(f"  {clean(endpoint, 90)}  {web.get('http_status')}  {detail}")
    lines += rows[:20] or ['  HTTP-відповідей немає.']
    if len(rows) > 20:
        lines.append(f'  … ще {len(rows)-20} у JSON.')
    failures = sum(x.get('status') != 'ok' for x in report.get('web', []))
    if failures:
        lines.append(f'  Невдалі HTTP/TLS-спроби: {failures}; зокрема можливі невідповідності протоколу.')

    issues = []
    if counts['unknown']:
        issues.append(f"{counts['unknown']} TCP-результатів невизначені; це не підтвердження закритих портів.")
    groups = {}
    for source in report.get('sources', []):
        if source.get('status') not in ('ok', 'no_data'):
            reason = source.get('reason') or source.get('status')
            groups.setdefault(reason, []).append(source['source'])
    labels = {'missing_key': 'Немає ключів', 'transport_or_json_error': 'Помилки джерел',
              'non_public_ip': 'Пропущено для непублічного IP'}
    for reason, sources in groups.items():
        issues.append(f"{labels.get(reason, clean(reason))}: " + ', '.join(clean(s) for s in sources))
    if coverage.get('domain_limit_reached'):
        issues.append('Досягнуто ліміт доменних кандидатів; частину не перевірено.')
    if coverage.get('certificate_errors'):
        issues.append(f"Помилок читання сертифікатів: {len(coverage['certificate_errors'])}.")
    if coverage.get('rate_limited_endpoints'):
        issues.append(f"HTTP 429: {len(coverage['rate_limited_endpoints'])} endpoint; перевірки обмежено.")
    if coverage.get('unclassified_endpoints'):
        issues.append('Порти без розпізнаного HTTP: ' + clean(coverage['unclassified_endpoints']))
    history = [o for o in report.get('observations', []) if o.get('kind') == 'historical_web']
    if history:
        paths = Counter(urlsplit(o['value'].get('url') or '').path for o in history)
        lines += ['', f"Історія вебу: {len(history)} записів; " + ', '.join(f'{clean(path, 40)} ×{count}' for path, count in paths.most_common(3))]
    service = report.get('service_scan') or {}
    if service.get('status') not in (None, 'ok', 'no_data'):
        issues.append('Nmap: ' + clean(service.get('reason', service['status'])))
    elif service.get('services') and not any(s.get('version') for s in service['services']):
        issues.append('Nmap не визначив версій сервісів.')
    lines += ['', 'ПРОГАЛИНИ']
    lines += ['- ' + x for x in issues] or ['- Явних помилок не зафіксовано; повнота виявлення не гарантується.']
    states = Counter(s.get('status') for s in report.get('sources', []))
    lines += ['', f"Джерела: {states['ok']} успішних, {states['no_data']} без даних, {states['skipped']} пропущених, {sum(n for k,n in states.items() if k not in ('ok','no_data','skipped'))} помилок.",
              'Деталі: inventory.json · evidence.jsonl · nmap.xml/nmap.log (якщо створені).',
              'Історичні зв’язки, банери та номери версій не підтверджують вразливість.']
    return '\n'.join(lines) + '\n'


def rewrite(folder):
    folder = Path(folder)
    report = json.loads((folder / 'inventory.json').read_text(encoding='utf-8'))
    output = render(report)
    (folder / 'inventory.txt').write_text(output, encoding='utf-8')
    return output


if __name__ == '__main__':
    print(rewrite(sys.argv[1]), end='')
