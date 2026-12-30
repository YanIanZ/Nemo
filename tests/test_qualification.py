"""Isolated soak regressions. No live accounts or external services."""
from contextlib import redirect_stdout
from http.server import BaseHTTPRequestHandler, HTTPServer
from io import StringIO
import json
from pathlib import Path
import ssl
import tempfile
import threading
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from tools import qualify_0_9_1 as qa


class SoakTests(unittest.TestCase):
    def setUp(self):
        self.args = SimpleNamespace(
            target_listen="127.0.0.1:8443",
            login_host="qa.invalid",
            ca=None,
            concurrency=1,
            duration_secs=1,
            pid=None,
            think_ms=50,
            simulate_trusted_proxy=False,
        )

    def test_target_scope(self):
        for host in ("0.0.0.0", "172.32.0.1", "192.0.2.1", "169.254.0.1", "100.64.0.1"):
            with self.subTest(host=host), self.assertRaises(SystemExit):
                qa.soak_target(host + ":443")
        for host in ("127.0.0.1", "10.1.2.3", "172.31.1.2", "192.168.0.1"):
            self.assertEqual(qa.soak_target(host + ":443"), (host, 443))

    def test_reconnect_pins_target_but_verifies_tls_name(self):
        hosts, names = [], []

        class Handler(BaseHTTPRequestHandler):
            def do_POST(self):
                hosts.append(self.headers["Host"])
                self.send_response(200)
                self.end_headers()

            def log_message(self, *args):
                pass

        with tempfile.TemporaryDirectory() as tmp, HTTPServer(("127.0.0.1", 0), Handler) as server:
            cert, key = qa.make_cert(Path(tmp), self.args.login_host)
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            ctx.load_cert_chain(cert, key)
            ctx.set_servername_callback(lambda sock, name, context: names.append(name))
            server.socket = ctx.wrap_socket(server.socket, server_side=True)
            self.args.ca = str(cert)
            self.args.target_listen = f"local.test:{server.server_port}"
            thread = threading.Thread(target=server.serve_forever, args=(0.05,))
            thread.start()
            try:
                with patch.object(qa.socket, "gethostbyname", return_value="127.0.0.1") as dns:
                    with redirect_stdout(StringIO()) as output:
                        qa.run_soak(self.args)
                    dns.assert_called_once_with("local.test")
            finally:
                server.shutdown()
                thread.join()
            self.assertGreater(len(hosts), 1)
            self.assertEqual(set(hosts), {f"qa.invalid:{server.server_port}"})
            self.assertEqual(set(names), {"qa.invalid"})
            self.assertEqual(json.loads(output.getvalue())["requests_total"], len(hosts))

    def test_transport_failure_is_not_success(self):
        with patch.object(qa, "SoakConnection", side_effect=OSError("offline")):
            with redirect_stdout(StringIO()) as output, self.assertRaises(SystemExit):
                qa.run_soak(self.args)
        report = json.loads(output.getvalue())
        self.assertEqual(report["requests_total"], 0)
        self.assertEqual(report["worker_transport_errors"], 1)

    def test_rejections_and_server_errors_fail(self):
        for status in (429, 503):
            with self.subTest(status=status), patch.object(qa, "SoakConnection") as conn:
                conn.return_value.getresponse.return_value.__enter__.return_value.status = status
                with patch.object(qa.time, "monotonic", side_effect=[0, 0, 2]):
                    with redirect_stdout(StringIO()) as output, self.assertRaises(SystemExit):
                        qa.run_soak(self.args)
                self.assertEqual(json.loads(output.getvalue())["status_counts"], {str(status): 1})

    def test_empty_worker_fails(self):
        with patch.object(qa, "SoakConnection") as conn:
            with patch.object(qa.time, "monotonic", side_effect=[0, 2]):
                with redirect_stdout(StringIO()) as output, self.assertRaises(SystemExit):
                    qa.run_soak(self.args)
            conn.return_value.request.assert_not_called()
            self.assertEqual(json.loads(output.getvalue())["empty_workers"], 1)

    def test_descriptor_leak_fails_despite_successful_response(self):
        self.args.pid = 123
        with patch.object(qa, "sample_open_fds", side_effect=[10, 15]), \
                patch.object(qa, "sample_rss_kib", return_value=1024), \
                patch.object(qa, "SoakConnection") as conn:
            conn.return_value.getresponse.return_value.__enter__.return_value.status = 200
            with patch.object(qa.time, "monotonic", side_effect=[0, 0, 2]):
                with redirect_stdout(StringIO()) as output, self.assertRaises(SystemExit):
                    qa.run_soak(self.args)
            self.assertEqual(json.loads(output.getvalue())["status_counts"], {"200": 1})

    def test_histogram_memory_depends_on_range(self):
        h = qa.Latencies()
        for iteration in range(100):
            for us in range(1, 1001):
                h.record(us)
            if iteration == 0:
                initial_buckets = len(h.buckets)
        self.assertEqual(h.count, 100000)
        self.assertEqual(len(h.buckets), initial_buckets)
        self.assertLessEqual(initial_buckets, 128 + 3 * 64)
        self.assertTrue(0.95 <= h.percentile_ms(95) <= 0.965)
        self.assertEqual(h.max_us, 1000)
