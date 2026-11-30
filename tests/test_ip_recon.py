import contextlib
import io
import json
import os
from pathlib import Path
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from unittest.mock import MagicMock, patch
from urllib.error import HTTPError

import app
import ip_recon as recon
from sources import registry


class InputTests(unittest.TestCase):
    def test_ipv4_and_ipv6(self):
        self.assertEqual(str(recon.normalize_ip('2001:0db8::1')), '2001:db8::1')
        self.assertEqual(str(recon.normalize_ip(' 127.0.0.1 ')), '127.0.0.1')
        for value in ('example.com', 'https://1.1.1.1', '1.1.1.1:80', '1.1.1.0/24', '::1%lo', ''):
            with self.subTest(value=value), self.assertRaises(ValueError):
                recon.normalize_ip(value)

    def test_ports_and_hostname(self):
        self.assertEqual(recon.parse_ports('80,443,80,8000-8002'), [80,443,8000,8001,8002])
        for value in ('0', '65536', '80-1', '1-2-3', '', '-1'):
            with self.subTest(value=value), self.assertRaises(ValueError):
                recon.parse_ports(value)
        for value in ('example.com\r\nX: foo', 'host:80', 'https://host'):
            with self.assertRaises(ValueError):
                recon.normalize_hostname(value)

    def test_cli_rejects_ignored_flags_and_bad_limits(self):
        for args in (['127.0.0.1', '--passive', '--ports', '80'], ['127.0.0.1', '--rate', 'nan'],
                     ['127.0.0.1', '--passive', '--sources', 'none'], ['127.0.0.1', '--timeout', 'inf']):
            with self.subTest(args=args), contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit) as cm:
                app.main(args)
            self.assertEqual(cm.exception.code, 2)


class ProviderTests(unittest.TestCase):
    def setUp(self):
        self.ip = recon.normalize_ip('8.8.8.8')
        self.source = registry(self.ip)[0]
        self.pace = MagicMock()

    def collect(self, data):
        response = MagicMock()
        response.__enter__.return_value.read.return_value = json.dumps(data).encode()
        with patch('ip_recon.build_opener') as build:
            build.return_value.open.return_value = response
            return recon.collect_source(self.source, self.ip, 1, self.pace)

    def test_no_key_and_nonpublic_do_not_request(self):
        keyed = next(s for s in registry(self.ip) if s.name == 'virustotal')
        with patch.dict(os.environ, {}, clear=True), patch('ip_recon.build_opener') as build:
            self.assertEqual(recon.collect_source(keyed, self.ip, 1, self.pace)['reason'], 'missing_key')
            self.assertEqual(recon.collect_source(self.source, recon.normalize_ip('127.0.0.1'), 1, self.pace)['reason'], 'non_public_ip')
            build.assert_not_called()

    def test_http_failures_and_quota(self):
        for code, expected in ((404, 'no_data'), (429, 'rate_limited'), (403, 'unauthorized'), (500, 'error')):
            with patch('ip_recon.build_opener') as build:
                build.return_value.open.side_effect = HTTPError(self.source.url, code, '', {'Retry-After': '60'}, None)
                value = recon.collect_source(self.source, self.ip, 1, self.pace)
                self.assertEqual(value['status'], expected)
                self.assertEqual(build.return_value.open.call_count, 1)

    def test_bad_json_and_body_limit(self):
        for raw, reason in ((b'<html>', 'transport_or_json_error'), (b'x' * (recon.MAX_BODY + 1), 'response_too_large')):
            with patch('ip_recon.build_opener') as build:
                build.return_value.open.return_value.__enter__.return_value.read.return_value = raw
                self.assertEqual(recon.collect_source(self.source, self.ip, 1, self.pace)['reason'], reason)

    def test_evidence_is_not_a_verified_vulnerability(self):
        record = self.collect({'ports': [443], 'vulns': ['CVE-2020-0000']})
        items = recon.observations(record)
        self.assertEqual([x['kind'] for x in items], ['reported_port', 'cve_reference'])
        self.assertTrue(all(x['verified'] is False for x in items))

    def test_ipv6_skips_ipv4_provider(self):
        self.assertEqual(recon.collect_source(self.source, recon.normalize_ip('2606:4700::1111'), 1, self.pace)['reason'], 'ipv4_only')

    def test_auth_headers_not_in_evidence(self):
        keyed = next(s for s in registry(self.ip) if s.name == 'virustotal')
        with patch.dict(os.environ, {'VIRUSTOTAL_API_KEY': 'secret-token'}), patch('ip_recon.build_opener') as build:
            build.return_value.open.return_value.__enter__.return_value.read.return_value = b'{"data":{}}'
            result = recon.collect_source(keyed, self.ip, 1, self.pace)
            request = build.return_value.open.call_args.args[0]
            self.assertEqual(request.get_header('X-apikey'), 'secret-token')
            self.assertNotIn('secret-token', json.dumps(result))


class ReportTests(unittest.TestCase):
    def test_partial_and_interrupted_reports(self):
        for effect, status, code in (({'source': 'internetdb', 'status': 'rate_limited'}, 'partial', 3),
                                     (KeyboardInterrupt(), 'cancelled', 130)):
            with tempfile.TemporaryDirectory() as tmp, patch('ip_recon.collect_source') as collect, contextlib.redirect_stdout(io.StringIO()):
                if isinstance(effect, dict):
                    collect.return_value = effect
                else:
                    collect.side_effect = effect
                actual = recon.run(recon.normalize_ip('8.8.8.8'), tmp, ['internetdb'])
                self.assertEqual(actual, code)
                report = json.loads(next(Path(tmp).glob('*/inventory.json')).read_text())
                self.assertEqual(report['status'], status)
                self.assertIn('finished_at', report)

    def test_unknown_source_fails_before_creating_files(self):
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaises(ValueError):
                recon.run(recon.normalize_ip('8.8.8.8'), tmp, ['typo'])
            self.assertEqual(list(Path(tmp).iterdir()), [])


class DirectTests(unittest.TestCase):
    def test_http_pinned_to_ip_and_redirect_not_followed(self):
        seen = []
        class Handler(BaseHTTPRequestHandler):
            def do_GET(self):
                seen.append((self.path, self.headers['Host']))
                self.send_response(302)
                self.send_header('Location', 'http://outside.invalid/')
                self.end_headers()
                self.wfile.write(b'<title>Local test</title>')
            def log_message(self, *args):
                pass
        server = ThreadingHTTPServer(('127.0.0.1', 0), Handler)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            ip = recon.normalize_ip('127.0.0.1')
            port = server.server_port
            self.assertEqual(recon.tcp_probe(ip, port, 1)['state'], 'open')
            result = recon.web_probe(ip, port, 'unresolvable.invalid', 1)
            self.assertEqual(result['http_status'], 302)
            self.assertEqual(result['title'], 'Local test')
            self.assertEqual(seen, [('/', f'unresolvable.invalid:{port}')])
        finally:
            server.shutdown()
            server.server_close()
            thread.join()

    def test_tls_uses_supplied_sni_and_numeric_destination(self):
        with patch('ip_recon.http.client.HTTPConnection') as connect, patch('ip_recon.ssl.SSLContext') as context:
            tls = context.return_value.wrap_socket.return_value
            tls.getpeercert.return_value = b'certificate'
            response = connect.return_value.getresponse.return_value
            response.read.return_value = b''
            result = recon.web_probe(recon.normalize_ip('127.0.0.1'), 443, 'example.test', 1, True)
            self.assertEqual(connect.call_args.args[:2], ('127.0.0.1', 443))
            self.assertEqual(context.return_value.wrap_socket.call_args.kwargs['server_hostname'], 'example.test')
            self.assertFalse(result['tls']['trust_validated'])


if __name__ == '__main__':
    unittest.main()
