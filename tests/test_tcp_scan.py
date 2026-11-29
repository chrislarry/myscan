"""Custom C TCP scanner: real loopback integration, never LAN/full-range scans."""
from contextlib import contextmanager
from pathlib import Path
import socket
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
SCRATCH = Path(tempfile.gettempdir())

@contextmanager
def local_ports(count=2):
    for _ in range(100):
        sockets = []
        try:
            first = socket.socket()
            sockets.append(first)
            first.bind(('127.0.0.1', 0))
            base = first.getsockname()[1]
            if base + count - 1 > 65535:
                continue
            for offset in range(1, count):
                item = socket.socket()
                sockets.append(item)
                item.bind(('127.0.0.1', base + offset))
            first.listen()
            try:
                yield base, sockets
            finally:
                for item in sockets:
                    item.close()
            return
        except OSError:
            pass
        finally:
            for item in sockets:
                item.close()
    raise RuntimeError('Unable to reserve adjacent loopback TCP ports')

class TcpTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory(prefix='myscan-tcp-test-', dir=SCRATCH)
        cls.work = Path(cls.tmp.name)
        cls.binary = cls.work / 'tcp-harness'
        result = subprocess.run(cls.compile_command('tests/tcp_harness.c', cls.binary),
                                text=True, capture_output=True)
        if result.returncode:
            raise AssertionError('Custom socket scanner API must compile:\n' + result.stderr)

    @classmethod
    def compile_command(cls, source, binary, extra=()):
        return ['gcc', '-D_POSIX_C_SOURCE=200809L', '-std=c17', '-Wall', '-Wextra',
                '-Wpedantic', '-Werror', '-g', '-I', str(ROOT), *extra,
                str(ROOT / source), '-o', str(binary)]

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def scan(self, first, last, targets=('127.0.0.1',), names=False, timeout=300):
        return subprocess.run([str(self.binary), str(first), str(last), str(timeout),
                               str(int(names)), *targets],
                              text=True, capture_output=True, timeout=10)

    def test_labeled_fault_injection_and_descriptor_cleanup(self):
        binary = self.work / 'tcp-faults'
        subprocess.run(self.compile_command('tests/tcp_faults.c', binary), check=True)
        for mode in ['socket', 'timeout', 'eintr', 'poll', 'calloc', 'realloc']:
            with self.subTest(mode=mode):
                result = subprocess.run([str(binary), mode], text=True, capture_output=True, timeout=5)
                self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
                self.assertIn('no descriptor leak', result.stdout)

    def test_empty_targets(self):
        result = self.scan(1, 2, targets=())
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn('Custom TCP hosts: 0', result.stdout)

    def test_invalid_targets_and_options(self):
        for targets in [('not-an-ip',), ('127.0.0.1', '127.0.0.1')]:
            with self.subTest(targets=targets):
                self.assertNotEqual(self.scan(1, 2, targets=targets).returncode, 0)
        for first, last, timeout in [(0, 2, 300), (2, 1, 300), (1, 65536, 300), (1, 2, 0)]:
            with self.subTest(options=(first, last, timeout)):
                self.assertNotEqual(self.scan(first, last, timeout=timeout).returncode, 0)

    def test_multiple_open_ports(self):
        with local_ports(3) as (base, sockets):
            sockets[2].listen()
            result = self.scan(base, base + 2)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn(f'{base}/tcp open', result.stdout)
        self.assertIn(f'{base + 2}/tcp open', result.stdout)
        self.assertIn('open=2 closed=1 timeout=0 errors=0 attempted=3 unscanned=0', result.stdout)

    def test_multiple_hosts(self):
        with local_ports() as (base, _):
            result = self.scan(base, base, targets=('127.0.0.1', '127.0.0.2'))
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn('Custom TCP hosts: 2', result.stdout)
        self.assertIn('COUNTS 127.0.0.1 open=1', result.stdout)
        self.assertIn('COUNTS 127.0.0.2 open=0 closed=1', result.stdout)

    def test_reverse_dns_uses_real_getnameinfo(self):
        expected = socket.getnameinfo(('127.0.0.1', 0), socket.NI_NAMEREQD)[0]
        with local_ports() as (base, _):
            result = self.scan(base, base, names=True)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn(f'127.0.0.1 ({expected})', result.stdout)

    def test_real_main_end_to_end(self):
        with local_ports() as (base, _):
            binary = self.work / 'myscan-limited-test'
            command = self.compile_command('main.c', binary,
                       [f'-DTCP_SCAN_FIRST_PORT={base}', f'-DTCP_SCAN_LAST_PORT={base + 1}'])
            subprocess.run(command, check=True)
            result = subprocess.run([str(binary), '127.0.0', '1', '1'],
                                    text=True, capture_output=True, timeout=10)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn('Live IPs: 1', result.stdout)
        self.assertIn('Custom TCP hosts: 1', result.stdout)
        self.assertIn(f'{base}/tcp open', result.stdout)
        self.assertIn('open=1 closed=1 timeout=0 errors=0 unscanned=0', result.stdout)
        print('\nREAL SOCKET end-to-end output:\n' + result.stdout)

    def test_real_open_and_closed_ports(self):
        with local_ports() as (base, _):
            result = self.scan(base, base + 1)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn(f'{base}/tcp open', result.stdout)
        self.assertNotIn(f'{base + 1}/tcp open', result.stdout)
        self.assertIn('open=1 closed=1 timeout=0 errors=0 attempted=2 unscanned=0', result.stdout)
        self.assertIn('127.0.0.1 (unknown)', result.stdout)

if __name__ == '__main__':
    unittest.main(verbosity=2)
