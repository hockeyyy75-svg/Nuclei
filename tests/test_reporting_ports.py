import contextlib
import io
import tempfile
from pathlib import Path
import threading
import unittest
from unittest.mock import MagicMock, patch

import app
import ip_recon
import port_plan
from reporting import render


class PlanningTests(unittest.TestCase):
    def test_ranked_tcp_ports_and_reported_hints(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / 'services'
            path.write_text('a 4567/tcp 0.5\nb 4568/tcp 0.1\nc 9999/udp 0.9\nx bad/tcp nan\n')
            ports, source = port_plan.default_ports([path])
        self.assertEqual(ports[:2], [4567, 4568])
        self.assertNotIn(9999, ports)
        self.assertIn(443, ports)
        with patch('port_plan.default_ports', return_value=(ports, source)):
            selected, _ = port_plan.plan([{'kind': 'reported_port', 'value': 54321},
                                         {'kind': 'reported_port', 'value': 65536}])
        self.assertEqual(selected[0], 54321)
        self.assertNotIn(65536, selected)
        self.assertLess(len(selected), 65535)

    def test_fallback_and_explicit_scope(self):
        ports, source = port_plan.default_ports([])
        self.assertEqual(source, 'built_in_common_ports')
        self.assertIn(443, ports)
        self.assertEqual(port_plan.plan([{'kind': 'reported_port', 'value': 9000}], [80]), ([80], 'explicit'))

    def test_full_requires_explicit_flag(self):
        with patch('app.run', return_value=0) as run:
            app.main(['127.0.0.1', '--full'])
        self.assertEqual(run.call_args.args[4], list(range(1, 65536)))
        with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
            app.main(['127.0.0.1', '--full', '--ports', '80'])

    def test_rolling_queue_does_not_wait_for_slowest_port(self):
        release, third = threading.Event(), threading.Event()
        results, errors = [], []
        def probe(ip, port, timeout):
            if port == 1:
                release.wait(5)
            if port == 3:
                third.set()
            return {'port': port, 'state': 'open'}
        def consume():
            try:
                results.extend(ip_recon.tcp_scan('127.0.0.1', [1,2,3,4], 1, MagicMock(), workers=2))
            except Exception as exc:
                errors.append(exc)
        with patch('ip_recon.tcp_probe', side_effect=probe):
            thread = threading.Thread(target=consume)
            thread.start()
            try:
                self.assertTrue(third.wait(2), 'port 3 must start while port 1 is still waiting')
            finally:
                release.set()
                thread.join(5)
        self.assertFalse(errors)
        self.assertEqual({r['port'] for r in results}, {1,2,3,4})


class ReportingTests(unittest.TestCase):
    def test_compact_report_keeps_findings_not_raw_secrets(self):
        report = {'ip': '127.0.0.1', 'status': 'partial',
                  'coverage': {'requested_ports': list(range(1,65536))},
                  'tcp': [{'port': p, 'state': 'unknown'} for p in range(1,65536)],
                  'sources': [{'source': 'test', 'status': 'skipped', 'reason': 'missing_key'}],
                  'web': [{'port': 443, 'scheme': 'https', 'host': 'test.local', 'status': 'ok',
                           'http_status': 200, 'title': 'Site\n\x1b[31mTitle',
                           'headers': [('Set-Cookie', 'SECRET_COOKIE')],
                           'body_sample': 'odoo.__session_info__ = {"server_version":"19.3"}; SECRET_BODY',
                           'tls': {'certificate_pem': 'SECRET_CERT'}}]}
        text = render(report)
        self.assertIn('65535', text)
        self.assertIn('Odoo 19.3', text)
        self.assertIn('невизначені', text)
        self.assertNotIn('SECRET', text)
        self.assertNotIn('\x1b', text)
        self.assertLess(len(text.splitlines()), 35)

    def test_running_and_partial_scope(self):
        text = render({'ip':'::1', 'status':'running', 'coverage': {'requested_ports': [80,443]},
                       'tcp': [], 'sources': [], 'web': []})
        self.assertIn('вибірка 2 портів', text)
        self.assertIn('виконується', text)
