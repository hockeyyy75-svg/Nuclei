from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
import subprocess

from ip_recon import normalize_ip
from service_scan import scan_services


class ServicesTests(unittest.TestCase):
    def test_parse_and_fixed_target(self):
        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp)
            (folder / 'nmap.xml').write_text('''<nmaprun><host><address addr="::1"/>
                <ports><port protocol="tcp" portid="22"><state state="open"/>
                <service name="ssh" product="OpenSSH" version="9.0" method="probed" conf="10">
                <cpe>cpe:/a:openbsd:openssh:9.0</cpe></service></port></ports></host>
                <runstats><finished exit="success"/></runstats></nmaprun>''')
            with patch('service_scan.shutil.which', return_value='/usr/bin/nmap'), patch('service_scan.subprocess.run') as run:
                run.return_value.returncode = 0
                result = scan_services(normalize_ip('::1'), [22], folder, 2)
                self.assertEqual(result['status'], 'ok')
                self.assertEqual(result['services'][0]['product'], 'OpenSSH')
                command = run.call_args.args[0]
                self.assertEqual(command[-1], '::1')
                self.assertIn('-6', command)
                self.assertNotIn('--script', command)
                self.assertFalse(run.call_args.kwargs.get('shell', False))

    def test_missing_binary_and_deadline(self):
        with tempfile.TemporaryDirectory() as tmp:
            with patch('service_scan.shutil.which', return_value=None):
                self.assertEqual(scan_services(normalize_ip('127.0.0.1'), [80], Path(tmp), 2)['reason'], 'nmap_not_installed')
            with patch('service_scan.shutil.which', return_value='nmap'), patch('service_scan.subprocess.run', side_effect=subprocess.TimeoutExpired('nmap', 305)):
                self.assertEqual(scan_services(normalize_ip('127.0.0.1'), [80], Path(tmp), 2)['reason'], 'deadline_exceeded')

    def test_failed_or_empty_xml_not_success(self):
        with tempfile.TemporaryDirectory() as tmp, patch('service_scan.shutil.which', return_value='nmap'), patch('service_scan.subprocess.run') as run:
            run.return_value.returncode = 0
            folder = Path(tmp)
            for content in ('broken', '<nmaprun><runstats><finished exit="success"/></runstats></nmaprun>'):
                (folder / 'nmap.xml').write_text(content)
                self.assertNotEqual(scan_services(normalize_ip('127.0.0.1'), [80], folder, 2)['status'], 'ok')
