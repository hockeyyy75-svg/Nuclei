import contextlib
import io
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import MagicMock, patch

import app
import ip_recon
import nginx_fingerprint as nf


def response(name='get-root', server='nginx', code=200, body='', **extra):
    return {'probe_id': name, 'status': 'ok', 'http_status': code,
            'headers': [('Server', server)], 'body_sample': body, **extra}


class PatternsTests(unittest.TestCase):
    def test_hidden_version_does_not_invent_release(self):
        result = nf.analyze([response()])
        self.assertEqual(result['product'], 'nginx')
        self.assertEqual(result['version_status'], 'unknown')
        self.assertEqual(result['version_candidates'], [])

    def test_banner_and_error_footer_versions(self):
        result = nf.analyze([response(server='nginx/1.24.0 (Ubuntu)'),
            response('missing-path', code=404, body='<hr><center>nginx/1.24.0</center>')])
        self.assertEqual(len(result['version_candidates']), 1)
        candidate = result['version_candidates'][0]
        self.assertEqual(candidate['version'], '1.24.0')
        self.assertEqual(candidate['basis'], 'self_reported')
        self.assertEqual(len(candidate['evidence']), 2)

    def test_page_mentions_and_unrelated_servers_are_not_signatures(self):
        for server in ('notnginx', 'Apache', 'openresty/1.25.3.1'):
            result = nf.analyze([response(server=server, body='Blog: nginx/1.24.0')])
            self.assertEqual(result['product'], 'unknown')
            self.assertEqual(result['version_candidates'], [])

    def test_http2_bound_is_conditional_and_needs_nginx_evidence(self):
        alpn = {'probe_id': 'tls-alpn', 'status': 'ok', 'alpn': 'h2'}
        self.assertEqual(nf.analyze([alpn])['conditional_bounds'], [])
        result = nf.analyze([response(), alpn])
        self.assertEqual(result['conditional_bounds'][0]['min_version'], '1.9.5')
        self.assertEqual(result['version_status'], 'unknown')
        self.assertEqual(nf.analyze([response(), dict(alpn, alpn='http/1.1')])['conditional_bounds'], [])

    def test_conflicting_versions_and_backends(self):
        first = response(server='nginx/1.24.0')
        first['headers'].append(('X-Odoo-Frontend', 'of35'))
        second = response('repeat-root', server='nginx/1.26.0')
        second['headers'].append(('X-Odoo-Frontend', 'of45'))
        result = nf.analyze([first, second])
        self.assertEqual(result['version_status'], 'conflicting')
        self.assertIn('varying_backend_identifiers', result['conflicts'])
        self.assertEqual(len(result['version_candidates']), 2)

    def test_error_and_quota_are_partial(self):
        for record in ({'status': 'error'}, response(code=429)):
            self.assertEqual(nf.analyze([record])['status'], 'partial')


class ProbesTests(unittest.TestCase):
    def test_bounded_requests_and_rate_limiting(self):
        request, pace = MagicMock(return_value=response()), MagicMock()
        items = list(nf.probes(ip_recon.normalize_ip('127.0.0.1'), 80, 'example.test', 1, False, pace, request))
        self.assertEqual(len(items), 4)
        self.assertEqual(pace.wait.call_count, 4)
        self.assertEqual([c.kwargs['method'] for c in request.call_args_list], ['HEAD', 'OPTIONS', 'GET', 'GET'])
        self.assertTrue(request.call_args_list[2].kwargs['path'].startswith('/.origin-ip-fingerprint-'))
        request.reset_mock()
        request.return_value = response(code=429)
        with patch.object(nf, 'alpn_probe') as alpn:
            self.assertEqual(len(list(nf.probes(ip_recon.normalize_ip('127.0.0.1'), 443, None, 1, True, pace, request))), 1)
            alpn.assert_not_called()

    def test_alpn_stays_on_numeric_ip(self):
        with patch.object(nf.socket, 'create_connection') as connect, patch.object(nf.ssl, 'SSLContext') as context:
            sock = context.return_value.wrap_socket.return_value.__enter__.return_value
            sock.selected_alpn_protocol.return_value = 'h2'
            result = nf.alpn_probe(ip_recon.normalize_ip('::1'), 443, 'example.test', 1)
            self.assertEqual(result['alpn'], 'h2')
            self.assertEqual(connect.call_args.args[0], ('::1', 443))
            self.assertEqual(context.return_value.wrap_socket.call_args.kwargs['server_hostname'], 'example.test')

    def test_cli_rejects_passive_fingerprint(self):
        with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit) as error:
            app.main(['127.0.0.1', '--passive', '--nginx-fingerprint'])
        self.assertEqual(error.exception.code, 2)

    def test_full_run_persists_patterns_and_raw_evidence(self):
        root = response(server='nginx/1.24.0', scheme='http', host='example.test', port=80)
        with tempfile.TemporaryDirectory() as tmp, contextlib.redirect_stdout(io.StringIO()), \
                patch.object(ip_recon, 'tcp_scan', return_value=iter([{'port': 80, 'state': 'open'}])), \
                patch.object(ip_recon, 'web_probe', return_value=root), patch.object(ip_recon.Pace, 'wait'):
            code = ip_recon.run(ip_recon.normalize_ip('127.0.0.1'), tmp, [], True, [80],
                                'example.test', fingerprint_nginx=True)
            self.assertEqual(code, 0)
            folder = next(Path(tmp).iterdir())
            data = json.loads((folder / 'inventory.json').read_text())
            result = data['nginx_fingerprints'][0]
            self.assertEqual(result['completed_probes'], 5)
            self.assertEqual(result['version_candidates'][0]['version'], '1.24.0')
            evidence = [json.loads(x) for x in (folder / 'evidence.jsonl').read_text().splitlines()]
            self.assertEqual(sum(x['type'] == 'nginx_probe' for x in evidence), 4)
            self.assertIn('nginx fingerprints:', (folder / 'inventory.txt').read_text())

    def test_root_429_stops_extra_probes(self):
        with tempfile.TemporaryDirectory() as tmp, contextlib.redirect_stdout(io.StringIO()), \
                patch.object(ip_recon, 'tcp_scan', return_value=iter([{'port': 80, 'state': 'open'}])), \
                patch.object(ip_recon, 'web_probe', return_value=response(code=429, scheme='http', host='127.0.0.1')), \
                patch.object(ip_recon.Pace, 'wait'), patch.object(nf, 'probes') as probes:
            code = ip_recon.run(ip_recon.normalize_ip('127.0.0.1'), tmp, [], True, [80], fingerprint_nginx=True)
            self.assertEqual(code, 3)
            probes.assert_not_called()
