import contextlib
import io
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import MagicMock, patch

import app
import auto_scan
import ip_recon


class AutoTests(unittest.TestCase):
    def test_ip_only_enables_all_phases_and_all_tcp_ports(self):
        with patch('app.run', return_value=0) as run:
            self.assertEqual(app.main(['127.0.0.1']), 0)
        args = run.call_args.args
        self.assertTrue(args[3])
        self.assertEqual(args[4], list(range(1, 65536)))
        self.assertTrue(args[10])
        self.assertTrue(args[11])
        self.assertTrue(run.call_args.kwargs['automatic'])

    def test_passive_stays_passive(self):
        with patch('app.run', return_value=0) as run:
            app.main(['127.0.0.1', '--passive'])
        self.assertFalse(run.call_args.args[3])
        self.assertFalse(run.call_args.kwargs['automatic'])

    def test_custom_port_scope_is_kept(self):
        with patch('app.run', return_value=0) as run:
            app.main(['127.0.0.1', '--ports', '8181'])
        self.assertEqual(run.call_args.args[4], [8181])

    def test_domain_extraction_ignores_query_parameters(self):
        values = list(auto_scan.domain_candidates([
            {'kind': 'historical_web', 'value': {'domain': 'example.test', 'url': 'https://example.test/?domain=other.test'}, 'source': 'urlscan'},
            {'kind': 'historical_dns', 'value': {'hostname': 'old.test'}, 'source': 'otx'},
            {'kind': 'hostname', 'value': 'direct.test', 'source': 'ptr'}]))
        self.assertEqual([v[0] for v in values], ['example.test', 'old.test', 'direct.test'])

    def run_auto(self, tmp, request, observations=None):
        # Integration through the real report writer; only network/tool execution mocked.
        sources = [{'source': 'internetdb', 'status': 'ok', 'collected_at': 'now',
                    'data': {'hostnames': ['first.test'], 'ports': [8181]}, 'category': 'services'}]
        with patch('ip_recon.collect_source', return_value=sources[0]), \
             patch('ip_recon.tcp_scan', return_value=iter([{'port': 8181, 'state': 'open'}])), \
             patch('ip_recon.web_probe', side_effect=request), \
             patch('auto_scan.scan_services', return_value={'status': 'ok', 'services': []}), \
             patch('auto_scan.certificate_names', return_value=(['second.test', '*.example.test'], None)), \
             patch('nginx_fingerprint.probes', return_value=iter(())), \
             patch('ip_recon.Pace.wait'), contextlib.redirect_stdout(io.StringIO()):
            result = ip_recon.run(ip_recon.normalize_ip('127.0.0.1'), tmp, ['internetdb'], True,
                                  [8181], automatic=True)
        folder = next(Path(tmp).iterdir())
        return result, json.loads((folder / 'inventory.json').read_text())

    def test_unknown_port_both_protocols_and_certificate_hosts(self):
        seen = []
        def request(ip, port, host, timeout, tls, **kwargs):
            seen.append((str(ip), port, host, tls))
            result = {'status': 'ok' if tls else 'error', 'port': port,
                      'host': host or str(ip), 'scheme': 'https' if tls else 'http',
                      'headers': [('Server', 'nginx/1.24.0')], 'http_status': 200}
            if tls:
                result['tls'] = {'certificate_pem': 'fake-local-cert'}
            return result
        with tempfile.TemporaryDirectory() as tmp:
            code, report = self.run_auto(tmp, request)
        self.assertEqual(code, 0)  # Failed plaintext on TLS is expected.
        self.assertEqual(len(seen), 6)
        self.assertTrue(all(ip == '127.0.0.1' and port == 8181 for ip, port, _, _ in seen))
        self.assertEqual({host for _, _, host, _ in seen}, {None, 'first.test', 'second.test'})
        self.assertEqual(report['certificate_wildcards'], ['*.example.test'])
        self.assertEqual(len(report['nginx_fingerprints']), 3)

    def test_quota_stops_other_hosts_on_same_endpoint(self):
        seen = []
        def request(ip, port, host, timeout, tls, **kwargs):
            seen.append((host, tls))
            return {'status': 'ok', 'http_status': 429, 'headers': [],
                    'host': host or str(ip), 'scheme': 'https' if tls else 'http'}
        with tempfile.TemporaryDirectory() as tmp:
            code, report = self.run_auto(tmp, request)
        self.assertEqual(code, 3)
        self.assertEqual(seen, [(None, False), (None, True)])
        self.assertEqual(report['coverage']['rate_limited_skips'], 2)

    def test_domain_limit_is_visible(self):
        def request(ip, port, host, timeout, tls, **kwargs):
            return {'status': 'error', 'host': host or str(ip), 'scheme': 'https' if tls else 'http',
                    'tls': {'certificate_pem': 'fake'}}
        with tempfile.TemporaryDirectory() as tmp, patch.object(auto_scan, 'MAX_HOSTS', 1):
            code, report = self.run_auto(tmp, request)
        self.assertEqual(code, 3)
        self.assertTrue(report['coverage']['domain_limit_reached'])
        self.assertFalse(next(c for c in report['domain_candidates'] if c['hostname'] == 'second.test')['selected'])

    def test_openssl_missing_is_recordable(self):
        with patch('auto_scan.shutil.which', return_value=None):
            self.assertEqual(auto_scan.certificate_names('fake'), ([], 'openssl_not_installed'))
