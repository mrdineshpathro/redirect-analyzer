import ipaddress
import json
import subprocess
import sys
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from unittest.mock import patch

import redirect_analyzer as ra


class Handler(BaseHTTPRequestHandler):
    requests = []

    def do_GET(self):
        self.requests.append((self.path, self.headers.get('Cookie')))
        if self.path == '/start':
            self.send_response(302)
            self.send_header('Location', '/end')
        elif self.path == '/loop':
            self.send_response(302)
            self.send_header('Location', '/loop')
        else:
            self.send_response(200)
        self.end_headers()

    def log_message(self, *args):
        pass


class AnalysisTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = ThreadingHTTPServer(('127.0.0.1', 0), Handler)
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()
        cls.base = 'http://127.0.0.1:%d' % cls.server.server_port

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()
        cls.thread.join()

    def setUp(self):
        Handler.requests.clear()

    def test_private_blocked_before_request(self):
        result = ra.analyze(self.base + '/start', ra.Options())
        self.assertFalse(result.completed)
        self.assertIn('BLOCKED_DESTINATION', [f.code for f in result.findings])
        self.assertEqual(Handler.requests, [])

    def test_redirect_and_no_cookie(self):
        result = ra.analyze(self.base + '/start', ra.Options(allow_private=True))
        self.assertTrue(result.completed)
        self.assertEqual(result.redirect_count, 1)
        self.assertEqual(Handler.requests, [('/start', None), ('/end', None)])

    def test_loop_stops(self):
        result = ra.analyze(self.base + '/loop', ra.Options(allow_private=True))
        self.assertFalse(result.completed)
        self.assertIn('REDIRECT_LOOP', [f.code for f in result.findings])
        self.assertEqual(len(Handler.requests), 1)

    def test_redirect_limit(self):
        result = ra.analyze(self.base + '/start', ra.Options(allow_private=True, max_redirects=0))
        self.assertFalse(result.completed)
        self.assertEqual(len(Handler.requests), 1)

    def test_cli_fail_on_and_json(self):
        command = [sys.executable, 'redirect_analyzer.py', '--allow-private', '--json',
                   '--no-banner', '--fail-on', 'low', self.base + '/end']
        proc = subprocess.run(command, text=True, capture_output=True, timeout=10)
        self.assertEqual(proc.returncode, 3, proc.stderr)
        self.assertTrue(json.loads(proc.stdout)['completed'])
        self.assertIn('WARNING', proc.stderr)
        self.assertNotIn('GitHub:', proc.stderr)

    def test_stopped_takes_precedence(self):
        proc = subprocess.run([sys.executable, 'redirect_analyzer.py', '--json', '--no-banner',
                               '--fail-on', 'info', self.base], capture_output=True, text=True, timeout=10)
        self.assertEqual(proc.returncode, 1)
        self.assertFalse(json.loads(proc.stdout)['completed'])

    def test_shortener_exact_host(self):
        findings = []
        ra._inspect_destination(ra.build_target('https://bit.ly/a'), None, findings)
        self.assertIn('LINK_SHORTENER', [f.code for f in findings])
        findings = []
        ra._inspect_destination(ra.build_target('https://bit.ly.example.com/a'), None, findings)
        self.assertNotIn('LINK_SHORTENER', [f.code for f in findings])

    def test_explain_does_not_require_url(self):
        proc = subprocess.run([sys.executable, 'redirect_analyzer.py', '--explain', 'HTTPS_DOWNGRADE'],
                              capture_output=True, text=True, timeout=10)
        self.assertEqual(proc.returncode, 0)
        self.assertIn('HTTPS_DOWNGRADE', proc.stdout)

    def test_machine_formats(self):
        import csv
        import io
        for fmt in ('json', 'jsonl', 'csv', 'table'):
            with self.subTest(fmt=fmt):
                proc = subprocess.run([sys.executable, 'redirect_analyzer.py', '--allow-private',
                    '--no-banner', '--format', fmt, self.base + '/end'],
                    capture_output=True, text=True, timeout=10)
                self.assertEqual(proc.returncode, 0, proc.stderr)
                if fmt in ('json', 'jsonl'):
                    self.assertTrue(json.loads(proc.stdout)['completed'])
                elif fmt == 'csv':
                    self.assertEqual(list(csv.reader(io.StringIO(proc.stdout)))[1][0], 'hop')
                else:
                    self.assertIn('Findings:', proc.stdout)

    def test_possible_open_redirect_is_heuristic(self):
        # Do not contact the destination: it is rejected by address policy.
        class RedirectHandler(BaseHTTPRequestHandler):
            def do_GET(self):
                self.send_response(302)
                self.send_header('Location', 'http://127.0.0.1:1/end')
                self.end_headers()
            def log_message(self, *args):
                pass
        server = ThreadingHTTPServer(('127.0.0.1', 0), RedirectHandler)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            url = 'http://localhost:%d/?next=http%%3A%%2F%%2F127.0.0.1%%3A1%%2Fend' % server.server_port
            result = ra.analyze(url, ra.Options(allow_private=True, max_redirects=0))
            self.assertIn('POSSIBLE_OPEN_REDIRECT', [f.code for f in result.findings])
        finally:
            server.shutdown()
            server.server_close()
            thread.join()

    def test_invalid_credentials(self):
        with self.assertRaises(ra.URLRejected):
            ra.build_target('https://user:pass@example.com/')

    def test_blocked_ranges(self):
        for address in ('127.0.0.1', '10.1.2.3', '169.254.169.254', '::1', '::ffff:127.0.0.1'):
            with self.subTest(address=address):
                self.assertIsNotNone(ra.blocked_reason(ipaddress.ip_address(address)))

    def test_mixed_dns_answers_blocked(self):
        addresses = [ra.ResolvedAddress(ipaddress.ip_address(ip), 2, (ip, 80))
                     for ip in ('8.8.8.8', '127.0.0.1')]
        with patch.object(ra, 'resolve_addresses', return_value=addresses), \
             patch.object(ra, 'fetch_headers') as fetch:
            result = ra.analyze('http://example.com/', ra.Options())
        self.assertFalse(result.completed)
        fetch.assert_not_called()


if __name__ == '__main__':
    unittest.main()
