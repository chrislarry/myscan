"""Real, limited loopback scans verifying the persisted report."""
from pathlib import Path
import subprocess
import tempfile
import unittest
from test_tcp_scan import ROOT, SCRATCH, local_ports
import test_tcp_scan as tcp

class ReportTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix='myscan-report-test-', dir=SCRATCH)
        self.work = Path(self.tmp.name)
        self.app = self.work / 'app'
        self.cwd = self.work / 'elsewhere'
        self.app.mkdir()
        self.cwd.mkdir()
        self.binary = self.app / 'myscan'

    def tearDown(self):
        self.tmp.cleanup()

    def build(self, base):
        subprocess.run(tcp.TcpTests.compile_command('main.c', self.binary,
            [f'-DTCP_SCAN_FIRST_PORT={base}', f'-DTCP_SCAN_LAST_PORT={base + 1}']), check=True)

    def run_scan(self):
        return subprocess.run([str(self.binary), '127.0.0', '1', '1'], cwd=self.cwd,
                              capture_output=True, text=True, timeout=10)

    def test_report_next_to_executable_and_append(self):
        with local_ports() as (base, _):
            self.build(base)
            first = self.run_scan()
            self.assertEqual(first.returncode, 0, first.stderr)
            report = self.app / 'Scan.txt'
            self.assertTrue(report.is_file(), 'Scan.txt must be saved beside executable')
            text = report.read_text()
            self.assertIn('127.0.0.1', text)
            self.assertIn(f'{base}/tcp open', text)
            self.assertIn('closed=1', text)
            self.assertIn('timeout=0', text)
            self.assertIn('Hostname:', text)
            self.assertIn('Scan started:', text)
            self.assertIn('Ping errors:', text)
            self.assertFalse((self.cwd / 'Scan.txt').exists())
            second = self.run_scan()
            self.assertEqual(second.returncode, 0, second.stderr)
            combined = report.read_text()
            self.assertTrue(combined.startswith(text), 'Previous report must be preserved')
            self.assertEqual(combined.count('Scan started:'), 2)

    def test_report_write_failure_is_not_success(self):
        with local_ports() as (base, _):
            self.build(base)
            (self.app / 'Scan.txt').mkdir()
            result = self.run_scan()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('Scan.txt', result.stderr)

if __name__ == '__main__':
    unittest.main(verbosity=2)
