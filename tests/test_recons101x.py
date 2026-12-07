import contextlib
import gzip
import http.client
import io
import json
import multiprocessing
import multiprocessing.connection
import os
import signal
import ssl
import sys
import tempfile
import threading
import time
import unittest
import urllib.error
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

import recons101x


class FakeTTY(io.StringIO):
    def isatty(self):
        return True


# Spawn must import these targets by name; neither child can access the network.
def slow_scan_process(args, domains):
    def slow_scan(args, domains):
        if os.name != "nt":
            signal.signal(signal.SIGTERM, signal.SIG_IGN)
        args.ready.set()
        time.sleep(5)
        return 0

    with mock.patch.object(recons101x, "scan_domains", side_effect=slow_scan):
        recons101x._scan_process(args, domains)


def quick_scan_process(args, domains):
    raise SystemExit(7)


class DomainTests(unittest.TestCase):
    def test_version(self):
        self.assertEqual(recons101x.__version__, "1.2.0")

    def test_normalizes_domain(self):
        self.assertEqual(recons101x.normalize_domain(" Example.COM. "), "example.com")

    def test_supports_idn(self):
        self.assertEqual(recons101x.normalize_domain("caf\u00e9.com"), "xn--caf-dma.com")

    def test_rejects_urls_and_invalid_labels(self):
        for value in ("https://example.com", "localhost", "-bad.example"):
            with self.subTest(value=value), self.assertRaises(ValueError):
                recons101x.normalize_domain(value)

    def test_reads_unique_domains_and_ignores_comments(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "domains.txt"
            path.write_text("# comment\nexample.com\nEXAMPLE.COM\nexample.org\n", encoding="utf-8")
            self.assertEqual(
                recons101x.read_domains([], path), ["example.com", "example.org"]
            )

    @mock.patch("recons101x.urllib.request.urlopen")
    def test_fetches_sorted_unique_hostnames(self, urlopen):
        response = mock.MagicMock()
        response.__enter__.return_value = response
        response.read.return_value = json.dumps(
            ["www.example.com", "example.com", "www.example.com"]
        ).encode()
        urlopen.return_value = response

        self.assertEqual(
            recons101x.fetch_hostnames("example.com", timeout=1, retries=0),
            ["example.com", "www.example.com"],
        )

    @mock.patch("recons101x.urllib.request.urlopen")
    def test_skips_invalid_and_out_of_scope_hostnames_and_normalizes_wildcards(self, urlopen):
        response = mock.MagicMock()
        response.__enter__.return_value = response
        response.headers = {}
        response.read.return_value = json.dumps(
            [
                "www.example.com",
                "*.api.example.com",
                "_dmarc.example.com",
                "notexample.com",
                "*.*.example.com",
            ]
        ).encode()
        urlopen.return_value = response
        skipped: list[int] = []
        self.assertEqual(
            recons101x.fetch_hostnames("example.com", timeout=1, retries=0, skipped=skipped),
            ["api.example.com", "www.example.com"],
        )
        self.assertEqual(skipped, [3])

    def test_normalize_hostname_rejects_out_of_scope_directly(self):
        with self.assertRaisesRegex(ValueError, "outside example.com"):
            recons101x.normalize_hostname("notexample.com", "example.com")
        self.assertEqual(
            recons101x.normalize_hostname("*.sub.example.com", "example.com"),
            "sub.example.com",
        )

    @mock.patch("recons101x.urllib.request.urlopen")
    def test_fetch_json_decompresses_gzip_and_reports_empty_body_clearly(self, urlopen):
        gz_response = mock.MagicMock()
        gz_response.__enter__.return_value = gz_response
        gz_response.headers = {"Content-Encoding": "gzip"}
        gz_response.read.return_value = gzip.compress(b'["www.example.com"]')
        urlopen.return_value = gz_response
        self.assertEqual(
            recons101x.fetch_json("https://ctl.shodan.io/test", timeout=1, retries=0),
            ["www.example.com"],
        )

        empty_response = mock.MagicMock()
        empty_response.__enter__.return_value = empty_response
        empty_response.headers = {}
        empty_response.status = 200
        empty_response.read.return_value = b""
        urlopen.return_value = empty_response
        with self.assertRaisesRegex(RuntimeError, "empty response body"):
            recons101x.fetch_json("https://ctl.shodan.io/test", timeout=1, retries=0)

    def test_atomic_output_preserves_old_file_if_replacement_fails(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "results.json"
            path.write_text("old", encoding="utf-8")
            with mock.patch("recons101x.os.replace", side_effect=OSError("disk error")):
                with self.assertRaisesRegex(OSError, "disk error"):
                    recons101x.write_output_atomic(path, "new")
            self.assertEqual(path.read_text(encoding="utf-8"), "old")
            self.assertEqual(list(Path(directory).glob("*.tmp")), [])

    def test_formats_text_with_ips(self):
        results = [
            {
                "domain": "example.com",
                "hostnames": [{"hostname": "www.example.com", "ips": ["1.2.3.4"]}],
            }
        ]
        self.assertEqual(
            recons101x.format_text(results, include_ips=True),
            "example.com\twww.example.com\t1.2.3.4\n",
        )

    @mock.patch("recons101x.fetch_json")
    def test_fetches_certificate_hashes_from_domain_endpoint(self, fetch_json):
        fetch_json.return_value = [
            "A" * 64,
            {"sha256": "b" * 64},
            "not-a-sha256",
            "A" * 64,
        ]
        self.assertEqual(
            recons101x.fetch_certificate_hashes("example.com", timeout=1, retries=0),
            ["a" * 64, "b" * 64],
        )

    def test_formats_active_status_and_keeps_green_for_active_nodes(self):
        results = [
            {
                "domain": "example.com",
                "hostnames": [
                    {"hostname": "online.example.com", "ips": ["1.2.3.4"], "active": True},
                    {"hostname": "offline.example.com", "ips": [], "active": False},
                ],
            }
        ]
        output = recons101x.format_text(results, include_ips=True, include_status=True, color=True)
        self.assertIn("\033[1;32mACTIVE\033[0m", output)
        self.assertIn("INACTIVE", output)

    def test_pretty_output_fits_narrow_widths_and_displays_ports(self):
        results = [
            {
                "domain": "example-corp.co.uk",
                "hostnames": [
                    {
                        "hostname": "very-long-hostname-" + "x" * 100 + ".example-corp.co.uk",
                        "ips": ["2001:db8::1", "2001:db8::2"],
                        "ports": [443, 80],
                        "state": "HTTP_REACHABLE",
                        "active": True,
                    },
                    {
                        "hostname": "stale.example-corp.co.uk",
                        "ips": [],
                        "ports": [],
                        "state": "STALE",
                        "active": False,
                    },
                ],
            }
        ]
        for width in (60, 80):
            with self.subTest(width=width):
                output = recons101x.format_text(
                    results, include_ips=True, include_status=True, pretty=True, width=width
                )
                self.assertLessEqual(max(map(len, output.rstrip().splitlines())), width)
        wide = recons101x.format_text(
            results, include_ips=True, include_status=True, pretty=True, width=120
        )
        self.assertIn("2001:db8::1,...:443,80", wide)
        probe_only = recons101x.format_text(
            results, include_ips=False, include_status=True, pretty=True, width=100
        )
        self.assertIn("443,80", probe_only)

    @mock.patch("recons101x.socket.create_connection")
    def test_probe_hostname_reuses_resolved_ips_without_extra_dns(self, create_connection):
        connection = mock.MagicMock()
        connection.__enter__.return_value = connection
        create_connection.side_effect = [OSError("v4 refused"), connection, OSError("closed"), OSError("closed")]

        self.assertEqual(
            recons101x.probe_hostname("online.example.com", timeout=1, ips=["192.0.2.1", "192.0.2.2"]),
            [443],
        )
        self.assertEqual(
            [call.args for call in create_connection.call_args_list],
            [
                (("192.0.2.1", 443),),
                (("192.0.2.2", 443),),
                (("192.0.2.1", 80),),
                (("192.0.2.2", 80),),
            ],
        )

    def test_classifies_reachability_and_builds_summary(self):
        entries = [
            recons101x.build_hostname_entry("stale.example.com", [], [], {}, False, True, True),
            recons101x.build_hostname_entry("dns.example.com", ["1.2.3.4"], [], {}, True, True, True),
            recons101x.build_hostname_entry("tcp.example.com", ["1.2.3.5"], [443], {}, True, True, True),
            recons101x.build_hostname_entry(
                "http.example.com", ["1.2.3.6"], [443], {"https": 200}, True, True, True
            ),
        ]
        self.assertEqual(
            [entry["state"] for entry in entries],
            ["STALE", "DNS_ONLY", "TCP_REACHABLE", "HTTP_REACHABLE"],
        )
        self.assertEqual(
            recons101x.summarize_entries(entries),
            {"total": 4, "dns": 3, "tcp": 2, "http": 1, "stale": 1},
        )

    @mock.patch("recons101x.socket.create_connection")
    def test_probe_hostname_reports_reachable_web_ports(self, create_connection):
        connection = mock.MagicMock()
        connection.__enter__.return_value = connection
        create_connection.side_effect = [connection, OSError("closed")]

        self.assertEqual(recons101x.probe_hostname("online.example.com", timeout=1), [443])
        self.assertEqual(
            [call.args for call in create_connection.call_args_list],
            [(('online.example.com', 443),), (('online.example.com', 80),)],
        )

    def test_live_mode_is_a_single_high_level_switch(self):
        args = recons101x.apply_mode(
            recons101x.build_parser().parse_args(["example.com", "--live"])
        )
        self.assertTrue(args.resolve)
        self.assertTrue(args.probe)
        self.assertTrue(args.active_only)
        self.assertTrue(args.status)


class NetworkIsolatedTests(unittest.TestCase):
    def setUp(self):
        self.stack = contextlib.ExitStack()
        self.addCleanup(self.stack.close)
        for target in (
            "recons101x.urllib.request.urlopen",
            "recons101x.urllib.request.build_opener",
            "recons101x.socket.getaddrinfo",
            "recons101x.socket.create_connection",
        ):
            self.stack.enter_context(
                mock.patch(target, side_effect=AssertionError("unexpected network access"))
            )


class ReliabilityTests(NetworkIsolatedTests):
    def test_fetch_json_retries_transport_and_decode_errors(self):
        for error in (
            http.client.IncompleteRead(b'{"partial"', 10),
            http.client.HTTPException("bad response"),
            OSError("connection reset"),
            ValueError("invalid JSON"),
        ):
            with self.subTest(error=type(error).__name__):
                response = mock.MagicMock()
                response.__enter__.return_value = response
                response.read.side_effect = [error, b'{"ok": true}']
                with mock.patch("recons101x.urllib.request.urlopen", return_value=response) as open_url, \
                        mock.patch("recons101x.time.sleep") as sleep, \
                        mock.patch("recons101x.random.uniform", return_value=0):
                    self.assertEqual(
                        recons101x.fetch_json("https://example.com/", timeout=1, retries=1),
                        {"ok": True},
                    )
                self.assertEqual(open_url.call_count, 2)
                self.assertEqual(open_url.call_args.kwargs["timeout"], 1)
                sleep.assert_called_once_with(1)

    def test_fetch_json_wraps_final_failure_and_preserves_retry_backoff(self):
        for error in (
            http.client.IncompleteRead(b"partial", 10),
            http.client.HTTPException("bad response"),
            OSError("connection reset"),
            ValueError("invalid JSON"),
        ):
            for retries in (0, 2):
                with self.subTest(error=type(error).__name__, retries=retries), \
                        mock.patch("recons101x.urllib.request.urlopen", side_effect=error) as open_url, \
                        mock.patch("recons101x.time.sleep") as sleep, \
                        mock.patch("recons101x.random.uniform", return_value=0):
                    with self.assertRaisesRegex(RuntimeError, "could not query"):
                        recons101x.fetch_json("https://example.com/", timeout=1, retries=retries)
                    self.assertEqual(open_url.call_count, retries + 1)
                    self.assertEqual(sleep.call_args_list, [mock.call(2**i) for i in range(retries)])

    def test_http_protocol_failures_are_ignored_but_http_error_status_is_kept(self):
        for error in (http.client.HTTPException("bad response"), http.client.IncompleteRead(b"", 1)):
            opener = mock.Mock()
            opener.open.side_effect = [
                error,
                urllib.error.HTTPError("http://example.com/", 503, "busy", {}, None),
            ]
            with self.subTest(error=type(error).__name__), mock.patch(
                "recons101x.urllib.request.build_opener", return_value=opener
            ) as build_opener:
                self.assertEqual(
                    recons101x.probe_http_services("example.com", [443, 80], timeout=1),
                    {"http": 503},
                )
                self.assertEqual(build_opener.call_count, 1)
                self.assertEqual(opener.open.call_count, 2)

    def test_probe_http_records_tls_error_and_supports_insecure_opt_in(self):
        opener = mock.Mock()
        opener.open.side_effect = urllib.error.URLError(ssl.SSLCertVerificationError(1, "self signed"))
        tls_errors: dict[str, str] = {}
        with mock.patch("recons101x.urllib.request.build_opener", return_value=opener):
            self.assertEqual(
                recons101x.probe_http_services("example.com", [443], timeout=1, tls_errors=tls_errors),
                {},
            )
        self.assertIn("https", tls_errors)
        self.assertIn("self signed", tls_errors["https"])

        ok_response = mock.MagicMock()
        ok_response.__enter__.return_value = ok_response
        ok_response.status = 200
        insecure_opener = mock.Mock()
        insecure_opener.open.return_value = ok_response
        with mock.patch("recons101x.urllib.request.build_opener", return_value=insecure_opener) as build_opener:
            self.assertEqual(
                recons101x.probe_http_services("example.com", [443], timeout=1, insecure=True),
                {"https": 200},
            )
        self.assertEqual(len(build_opener.call_args.args), 2)
        self.assertIs(build_opener.call_args.args[0], recons101x.NoRedirectHandler)
        self.assertIsInstance(build_opener.call_args.args[1], recons101x.urllib.request.HTTPSHandler)

    def test_probe_http_does_not_follow_redirects(self):
        opener = mock.Mock()
        opener.open.side_effect = urllib.error.HTTPError(
            "https://example.com/", 302, "Found", {"Location": "http://127.0.0.1/"}, None
        )
        with mock.patch("recons101x.urllib.request.build_opener", return_value=opener) as build_opener:
            self.assertEqual(
                recons101x.probe_http_services("example.com", [443], timeout=1),
                {"https": 302},
            )
        build_opener.assert_called_once_with(recons101x.NoRedirectHandler)
        opener.open.assert_called_once()

    def test_http_404_is_not_retried_but_503_is(self):
        not_found = urllib.error.HTTPError("https://ctl.shodan.io/", 404, "missing", {}, None)
        with mock.patch("recons101x.urllib.request.urlopen", side_effect=not_found) as open_url, \
                mock.patch("recons101x.time.sleep") as sleep:
            with self.assertRaisesRegex(RuntimeError, "could not query"):
                recons101x.fetch_json("https://ctl.shodan.io/", timeout=1, retries=3)
        open_url.assert_called_once()
        sleep.assert_not_called()

        response = mock.MagicMock()
        response.__enter__.return_value = response
        response.read.return_value = b'{"ok": true}'
        busy = urllib.error.HTTPError("https://ctl.shodan.io/", 503, "busy", {}, None)
        with mock.patch("recons101x.urllib.request.urlopen", side_effect=[busy, response]) as open_url, \
                mock.patch("recons101x.time.sleep") as sleep, \
                mock.patch("recons101x.random.uniform", return_value=0):
            self.assertEqual(recons101x.fetch_json("https://ctl.shodan.io/", timeout=1, retries=1), {"ok": True})
        self.assertEqual(open_url.call_count, 2)
        sleep.assert_called_once_with(1.0)

    def test_retry_after_is_honored_for_rate_limit(self):
        rate_limited = urllib.error.HTTPError(
            "https://ctl.shodan.io/", 429, "rate limited", {"Retry-After": "3"}, None
        )
        response = mock.MagicMock()
        response.__enter__.return_value = response
        response.read.return_value = b'{"ok": true}'
        with mock.patch("recons101x.urllib.request.urlopen", side_effect=[rate_limited, response]), \
                mock.patch("recons101x.time.sleep") as sleep:
            self.assertEqual(recons101x.fetch_json("https://ctl.shodan.io/", timeout=1, retries=1), {"ok": True})
        sleep.assert_called_once_with(3.0)

    def test_retry_after_ignores_nonfinite_values_and_parses_http_date(self):
        for bad in ("nan", "inf", "-inf"):
            err = urllib.error.HTTPError("https://ctl.shodan.io/", 429, "rl", {"Retry-After": bad}, None)
            with self.subTest(bad=bad), mock.patch("recons101x.random.uniform", return_value=0.0):
                self.assertEqual(recons101x.retry_delay(err, 0), 1.0)
        future_err = urllib.error.HTTPError(
            "https://ctl.shodan.io/", 429, "rl", {"Retry-After": "Mon, 21 Oct 2030 00:00:00 GMT"}, None
        )
        self.assertEqual(recons101x.retry_delay(future_err, 0), 60.0)

    def test_check_hostname_runs_only_applicable_stages_in_order(self):
        cases = (
            (False, False, [], [], {}),
            (True, False, ["192.0.2.1"], [], {}),
            (False, True, [], [], {}),
            (True, True, [], [], {}),
            (True, True, ["192.0.2.1"], [], {}),
            (False, True, ["192.0.2.1"], [443], {}),
            (True, True, ["192.0.2.1"], [443], {"https": 200}),
        )
        for resolve, probe, ips, ports, http in cases:
            with self.subTest(resolve=resolve, probe=probe, ips=ips, ports=ports, http=http):
                stages = mock.Mock()
                stages.resolve.return_value = ips
                stages.probe.return_value = ports
                stages.http.return_value = http
                with mock.patch.multiple(
                    recons101x,
                    resolve_hostname=stages.resolve,
                    probe_hostname=stages.probe,
                    probe_http_services=stages.http,
                ):
                    entry = recons101x.check_hostname("example.com", resolve, probe, 0.5)
                expected_calls = []
                if resolve or probe:
                    expected_calls.append(mock.call.resolve("example.com"))
                if probe and ips:
                    expected_calls.append(mock.call.probe("example.com", 0.5, ips=ips))
                if probe and ports:
                    expected_calls.append(mock.call.http("example.com", ports, 0.5, tls_errors={}))
                self.assertEqual(stages.mock_calls, expected_calls)
                self.assertEqual(
                    entry,
                    recons101x.build_hostname_entry(
                        "example.com", ips, ports, http, resolve, resolve, probe
                    ),
                )


class ScanTests(NetworkIsolatedTests):
    def setUp(self):
        super().setUp()
        self.stdout = self.stack.enter_context(contextlib.redirect_stdout(io.StringIO()))
        self.stderr = self.stack.enter_context(contextlib.redirect_stderr(io.StringIO()))
        self.stack.enter_context(mock.patch("recons101x._enable_windows_ansi"))
        self.stack.enter_context(mock.patch.dict(os.environ))
        os.environ.pop("NO_COLOR", None)
        self.hostnames = ["z.example.com", "a.example.com", "m.example.com"]
        self.hashes = ["c" * 64, "a" * 64, "b" * 64]
        for name, value in (
            ("fetch_hostnames", self.hostnames),
            ("fetch_certificate_hashes", self.hashes),
            ("fetch_certificate", {"subject": "example.com"}),
            ("resolve_hostname", ["192.0.2.1"]),
            ("probe_hostname", [443]),
            ("probe_http_services", {"https": 200}),
        ):
            setattr(self, name, self.stack.enter_context(mock.patch.object(recons101x, name, return_value=value)))

    def test_new_options_default_to_unlimited_and_progress_off(self):
        args = recons101x.build_parser().parse_args(["example.com"])
        self.assertIsNone(args.max_hosts)
        self.assertIsNone(args.max_certificates)
        self.assertIsNone(args.max_time)
        self.assertFalse(args.progress)
        self.assertEqual(args.certificate_workers, 4)

    def test_invalid_timeouts_are_rejected_before_network(self):
        for option in ("--timeout", "--probe-timeout", "--max-time"):
            for value in ("nan", "inf", "-inf", "0", "-1"):
                with self.subTest(option=option, value=value), mock.patch(
                    "multiprocessing.get_context", side_effect=AssertionError("invalid timeout spawned a child")
                ):
                    self.fetch_hostnames.reset_mock()
                    self.assertEqual(recons101x.main(["example.com", f"{option}={value}"]), 2)
                    self.fetch_hostnames.assert_not_called()
                    self.fetch_certificate_hashes.assert_not_called()
                    self.resolve_hostname.assert_not_called()
                    self.probe_hostname.assert_not_called()

    def test_nonpositive_caps_are_rejected_before_network(self):
        for option in ("--max-hosts", "--max-certificates"):
            for value in ("0", "-1"):
                with self.subTest(option=option, value=value):
                    self.fetch_hostnames.reset_mock()
                    self.assertEqual(recons101x.main(["example.com", option, value]), 2)
                    self.fetch_hostnames.assert_not_called()
                    self.fetch_certificate_hashes.assert_not_called()

    def test_nonpositive_worker_counts_are_rejected_before_network(self):
        for option in ("--workers", "--certificate-workers"):
            with self.subTest(option=option):
                self.fetch_hostnames.reset_mock()
                self.assertEqual(recons101x.main(["example.com", option, "0"]), 2)
                self.fetch_hostnames.assert_not_called()

    def test_help_and_version_exit_without_banner(self):
        for option in ("--help", "--version"):
            with self.subTest(option=option), mock.patch.object(recons101x, "print_banner") as banner:
                with self.assertRaises(SystemExit) as raised:
                    recons101x.main([option])
                self.assertEqual(raised.exception.code, 0)
                banner.assert_not_called()
                self.fetch_hostnames.assert_not_called()
        self.assertIn("1.2.0", self.stdout.getvalue())

    def test_insecure_requires_probe_and_invalid_output_path_rejected_before_network(self):
        self.assertEqual(recons101x.main(["example.com", "--insecure"]), 2)
        self.fetch_hostnames.assert_not_called()

        with tempfile.TemporaryDirectory() as directory:
            missing_dir_file = Path(directory) / "does_not_exist" / "out.json"
            self.assertEqual(recons101x.main(["example.com", "-o", str(missing_dir_file)]), 2)
            self.assertEqual(recons101x.main(["example.com", "-o", directory]), 2)
            self.fetch_hostnames.assert_not_called()

    def test_no_color_suppresses_all_ansi_on_ttys(self):
        for options, env in ((["--no-color"], {}), (["--color"], {"NO_COLOR": ""})):
            with self.subTest(options=options), mock.patch.dict(os.environ, env), \
                    contextlib.redirect_stdout(FakeTTY()) as stdout, \
                    contextlib.redirect_stderr(FakeTTY()) as stderr:
                self.assertEqual(recons101x.main(["example.com", "--live", *options]), 0)
                self.assertIn("HTTP_REACHABLE", stdout.getvalue())
                self.assertIn("Summary:", stderr.getvalue())
                self.assertNotIn("\033[", stdout.getvalue())
                self.assertNotIn("\033[", stderr.getvalue())

    def test_color_enabled_uses_current_stdout_and_honors_no_color(self):
        with contextlib.redirect_stdout(FakeTTY()):
            self.assertTrue(recons101x.color_enabled())
            with mock.patch.dict(os.environ, {"NO_COLOR": ""}):
                self.assertFalse(recons101x.color_enabled(force=True))
        self.assertFalse(recons101x.color_enabled())

    def test_pipeline_does_not_wait_for_all_dns_and_keeps_input_order(self):
        self.fetch_hostnames.return_value = self.hostnames[:2]
        second_probed = threading.Event()

        def resolve(hostname):
            if hostname == self.hostnames[0]:
                self.assertTrue(second_probed.wait(2), "HTTP must not wait for every DNS lookup")
            return ["192.0.2.1"]

        def http(hostname, ports, timeout, **kwargs):
            if hostname == self.hostnames[1]:
                second_probed.set()
            return {"https": 200}

        self.resolve_hostname.side_effect = resolve
        self.probe_http_services.side_effect = http
        with mock.patch(
            "recons101x.concurrent.futures.ThreadPoolExecutor",
            wraps=recons101x.concurrent.futures.ThreadPoolExecutor,
        ) as executor:
            self.assertEqual(recons101x.main(["example.com", "--live", "--workers", "2", "--format", "json"]), 0)
        self.assertEqual(executor.call_count, 1)
        result = json.loads(self.stdout.getvalue())[0]
        self.assertEqual([entry["hostname"] for entry in result["hostnames"]], self.hostnames[:2])

    def test_live_filters_dns_only_hosts_but_summary_counts_all_selected_hosts(self):
        self.resolve_hostname.side_effect = lambda hostname: [] if hostname == self.hostnames[0] else ["192.0.2.1"]
        self.probe_hostname.side_effect = lambda hostname, timeout, ips=None: [443] if hostname == self.hostnames[2] else []
        self.assertEqual(recons101x.main(["example.com", "--live", "--format", "json"]), 0)
        result = json.loads(self.stdout.getvalue())[0]
        self.assertEqual([entry["hostname"] for entry in result["hostnames"]], self.hostnames[2:])
        self.assertEqual(result["summary"], {"total": 3, "dns": 2, "tcp": 1, "http": 1, "stale": 1})
        self.assertEqual({call.args[0] for call in self.probe_hostname.call_args_list}, set(self.hostnames[1:]))
        self.probe_http_services.assert_called_once()

    def test_max_hosts_limits_active_work_and_summary(self):
        self.assertEqual(recons101x.main(["example.com", "--live", "--max-hosts", "2", "--format", "json"]), 0)
        result = json.loads(self.stdout.getvalue())[0]
        self.assertEqual([entry["hostname"] for entry in result["hostnames"]], self.hostnames[:2])
        self.assertEqual(result["discovered_hostnames"], 3)
        self.assertTrue(result["truncated"])
        self.assertEqual(result["summary"], {"total": 2, "dns": 2, "tcp": 2, "http": 2, "stale": 0})
        for stage in (self.resolve_hostname, self.probe_hostname, self.probe_http_services):
            self.assertCountEqual([call.args[0] for call in stage.call_args_list], self.hostnames[:2])
        self.assertRegex(self.stderr.getvalue().lower(), r"(?m).*host.*(?:limit|truncat)|.*(?:limit|truncat).*host")

    def test_max_hosts_limits_passive_text_without_enabling_active_work(self):
        self.assertEqual(recons101x.main(["example.com", "--max-hosts", "1"]), 0)
        self.assertEqual(self.stdout.getvalue(), "example.com\tz.example.com\n")
        self.resolve_hostname.assert_not_called()
        self.probe_hostname.assert_not_called()
        self.probe_http_services.assert_not_called()
        self.fetch_certificate_hashes.assert_not_called()

    def test_default_scan_is_unlimited_passive_and_does_not_spawn(self):
        with mock.patch("multiprocessing.get_context") as context:
            self.assertEqual(recons101x.main(["example.com", "--format", "json"]), 0)
        result = json.loads(self.stdout.getvalue())[0]
        self.assertEqual([entry["hostname"] for entry in result["hostnames"]], self.hostnames)
        self.assertNotIn("certificates", result)
        self.resolve_hostname.assert_not_called()
        self.probe_hostname.assert_not_called()
        self.fetch_certificate_hashes.assert_not_called()
        context.assert_not_called()
        self.assertNotRegex(self.stderr.getvalue(), r": \d+/\d+")

    def test_certificate_cap_limits_detail_requests_in_input_order(self):
        self.assertEqual(recons101x.main([
            "example.com", "--certificates", "--max-certificates", "2", "--format", "json",
        ]), 0)
        result = json.loads(self.stdout.getvalue())[0]
        self.assertEqual([item["sha256"] for item in result["certificates"]], self.hashes[:2])
        self.assertEqual(result["discovered_certificates"], 3)
        self.assertTrue(result["certificates_truncated"])
        self.assertCountEqual([call.args[0] for call in self.fetch_certificate.call_args_list], self.hashes[:2])
        self.assertRegex(self.stderr.getvalue().lower(), r"(?m).*cert.*(?:limit|truncat)|.*(?:limit|truncat).*cert")

    def test_certificates_remain_unlimited_and_txt_behavior_warns_on_stderr(self):
        self.assertEqual(recons101x.main(["example.com", "--certificates", "--format", "txt"]), 0)
        self.assertCountEqual([call.args[0] for call in self.fetch_certificate.call_args_list], self.hashes)
        self.assertEqual(self.stdout.getvalue(), "".join(f"example.com\t{host}\n" for host in self.hostnames))
        self.assertIn("--format json", self.stderr.getvalue())

    def test_certificate_cap_does_not_enable_certificate_queries(self):
        self.assertEqual(recons101x.main(["example.com", "--max-certificates", "1"]), 0)
        self.fetch_certificate_hashes.assert_not_called()
        self.fetch_certificate.assert_not_called()

    def test_json_records_provenance_timings_and_partial_certificate_errors(self):
        self.fetch_certificate_hashes.side_effect = RuntimeError("read timed out")
        result_code = recons101x.main([
            "example.com", "--certificates", "--progress", "--format", "json",
        ])
        self.assertEqual(result_code, 1)
        result = json.loads(self.stdout.getvalue())[0]
        self.assertEqual(result["source"], "Shodan CTL")
        self.assertTrue(result["queried_at"].endswith("Z"))
        self.assertFalse(result["complete"])
        self.assertEqual(result["certificates"], [])
        self.assertIn("certificate index: read timed out", result["errors"][0])
        self.assertIn("hostname_index_seconds", result["timings"])
        self.assertIn("certificate_stage_seconds", result["timings"])
        self.assertIn("CTL certificate index: requesting", self.stderr.getvalue())

    def test_progress_reports_first_every_tenth_and_final_completion_only_on_stderr(self):
        self.fetch_hostnames.return_value = [f"h{i}.example.com" for i in range(12)]
        self.fetch_certificate_hashes.return_value = [f"{i:064x}" for i in range(12)]
        self.assertEqual(recons101x.main([
            "example.com", "--resolve", "--certificates", "--progress", "--format", "json",
        ]), 0)
        result = json.loads(self.stdout.getvalue())[0]
        self.assertEqual(len(result["hostnames"]), 12)
        self.assertEqual(len(result["certificates"]), 12)
        progress = [line for line in self.stderr.getvalue().splitlines() if line.endswith("/12")]
        self.assertEqual(len(progress), 6)
        for offset in (0, 3):
            group = progress[offset:offset + 3]
            self.assertEqual([line.rsplit(": ", 1)[1] for line in group], ["1/12", "10/12", "12/12"])
            self.assertEqual(len({line.rsplit(": ", 1)[0] for line in group}), 1)
            self.assertTrue(all(line.startswith("[+] ") for line in group))

    def test_progress_text_is_parseable_and_single_completion_is_not_duplicated(self):
        self.assertEqual(recons101x.main(["example.com", "--resolve", "--max-hosts", "1", "--progress"]), 0)
        self.assertEqual(self.stdout.getvalue(), "example.com\tz.example.com\t192.0.2.1\n")
        self.assertEqual(sum(line.endswith(": 1/1") for line in self.stderr.getvalue().splitlines()), 1)

    def test_keyboard_interrupt_returns_130(self):
        self.fetch_hostnames.side_effect = KeyboardInterrupt
        try:
            self.assertEqual(recons101x.main(["example.com"]), 130)
        except KeyboardInterrupt:
            self.fail("main must return 130 rather than propagate KeyboardInterrupt")

    def test_scan_process_starts_parent_watcher_before_scan_and_forwards_return_code(self):
        args = recons101x.build_parser().parse_args(["example.com"])
        steps = mock.Mock()
        steps.scan.return_value = 7
        with mock.patch.object(recons101x, "scan_domains", steps.scan), \
                mock.patch("recons101x.threading.Thread", steps.thread):
            with self.assertRaises(SystemExit) as raised:
                recons101x._scan_process(args, ["example.com"])
        self.assertEqual(raised.exception.code, 7)
        self.assertEqual(steps.mock_calls, [
            mock.call.thread(target=recons101x._watch_parent, daemon=True),
            mock.call.thread().start(),
            mock.call.scan(args, ["example.com"]),
        ])

    def test_parent_watcher_exits_only_after_parent_sentinel_is_ready(self):
        for parent in (None, mock.Mock()):
            with self.subTest(has_parent=parent is not None):
                steps = mock.Mock()
                steps.parent.return_value = parent
                with mock.patch("multiprocessing.parent_process", steps.parent), \
                        mock.patch("multiprocessing.connection.wait", steps.wait), \
                        mock.patch("recons101x.os._exit", steps.exit):
                    recons101x._watch_parent()
                expected = [mock.call.parent()]
                if parent is not None:
                    expected += [mock.call.wait([parent.sentinel]), mock.call.exit(1)]
                self.assertEqual(steps.mock_calls, expected)

    def test_timeout_uses_spawn_and_kills_then_joins_child(self):
        with mock.patch("multiprocessing.get_context") as context, \
                mock.patch("recons101x.time.monotonic", side_effect=[0, 1]):
            process = context.return_value.Process.return_value
            process.is_alive.return_value = True
            self.assertEqual(recons101x.main(["example.com", "--max-time", "0.1"]), 1)
        context.assert_called_once_with("spawn")
        process_factory = context.return_value.Process
        self.assertIs(process_factory.call_args.kwargs["target"], recons101x._scan_process)
        args, domains = process_factory.call_args.kwargs["args"]
        self.assertEqual(args.max_time, 0.1)
        self.assertEqual(domains, ["example.com"])
        process.start.assert_called_once_with()
        self.assertEqual(process.join.call_args_list, [mock.call(timeout=0.1), mock.call()])
        process.kill.assert_called_once_with()
        process.terminate.assert_not_called()
        self.assertEqual(process.mock_calls[-2:], [mock.call.kill(), mock.call.join()])
        self.assertIn("error", self.stderr.getvalue().lower())
        self.fetch_hostnames.assert_not_called()

    def test_large_deadline_chunks_joins_and_forwards_exit_code(self):
        with mock.patch("multiprocessing.get_context") as context, \
                mock.patch("recons101x.time.monotonic", side_effect=[0, 3600, 2147483]):
            process = context.return_value.Process.return_value
            process.is_alive.side_effect = [True, True, False, False]
            process.exitcode = 7
            self.assertEqual(recons101x.main(["example.com", "--max-time", "2147484"]), 7)
        self.assertEqual(process.join.call_args_list, [
            mock.call(timeout=3600), mock.call(timeout=3600), mock.call(timeout=1),
        ])
        process.kill.assert_not_called()
        process.terminate.assert_not_called()
        self.fetch_hostnames.assert_not_called()

    def test_keyboard_interrupt_kills_and_reaps_child(self):
        with mock.patch("multiprocessing.get_context") as context:
            process = context.return_value.Process.return_value
            process.is_alive.return_value = True
            process.join.side_effect = [KeyboardInterrupt, None]
            try:
                self.assertEqual(recons101x.main(["example.com", "--max-time", "5"]), 130)
            except KeyboardInterrupt:
                self.fail("main must return 130 rather than propagate KeyboardInterrupt")
        process.kill.assert_called_once_with()
        process.terminate.assert_not_called()
        self.assertEqual(process.join.call_count, 2)

    def test_real_spawn_timeout_kills_ready_worker_and_leaves_no_child(self):
        context = multiprocessing.get_context("spawn")
        ready = context.Event()
        parser = recons101x.build_parser()
        parser.set_defaults(ready=ready)
        original_start = context.Process.start
        original_children = {child.pid for child in multiprocessing.active_children()}
        started = None

        def start_ready(process):
            nonlocal started
            original_start(process)
            self.addCleanup(process.join, 5)
            self.addCleanup(lambda: process.kill() if process.is_alive() else None)
            self.assertTrue(ready.wait(5), "worker did not reach the synthetic scan")
            started = time.monotonic()

        # Exclude spawn startup from the short deadline, but exercise the real worker entry point.
        with mock.patch.object(recons101x, "_scan_process", slow_scan_process), \
                mock.patch.object(recons101x, "build_parser", return_value=parser), \
                mock.patch.object(context.Process, "start", start_ready):
            self.assertEqual(recons101x.main(["example.com", "--max-time", "0.1"]), 1)
        self.assertTrue(ready.is_set())
        self.assertIsNotNone(started)
        self.assertLess(time.monotonic() - started, 4)
        self.assertFalse({child.pid for child in multiprocessing.active_children()} - original_children)
        self.fetch_hostnames.assert_not_called()

    def test_real_spawn_forwards_nonzero_exit_code(self):
        with mock.patch.object(recons101x, "_scan_process", quick_scan_process):
            self.assertEqual(recons101x.main(["example.com", "--max-time", "5"]), 7)
        self.fetch_hostnames.assert_not_called()


class FallbackSourceTests(NetworkIsolatedTests):
    def _mock_response(self, payload: bytes, headers: dict[str, str] | None = None, status: int = 200):
        response = mock.MagicMock()
        response.__enter__.return_value = response
        response.headers = headers or {}
        response.status = status
        response.read.return_value = payload
        return response

    def test_cached_empty_cloudflare_response_is_not_retried(self):
        empty_cached = self._mock_response(b"", headers={"cf-cache-status": "HIT"}, status=200)
        with mock.patch("recons101x.urllib.request.urlopen", return_value=empty_cached) as open_url, \
                mock.patch("recons101x.time.sleep") as sleep:
            with self.assertRaisesRegex(RuntimeError, "cf-cache-status: HIT"):
                recons101x.fetch_json("https://ctl.shodan.io/test", timeout=5, retries=3)
        open_url.assert_called_once()
        sleep.assert_not_called()

    def test_auto_falls_back_from_shodan_to_certspotter(self):
        shodan_empty = self._mock_response(b"", headers={"cf-cache-status": "HIT"})
        certspotter_ok = self._mock_response(
            json.dumps([
                {"dns_names": ["*.api.example.com", "www.example.com", "other.org"]},
            ]).encode("utf-8")
        )
        used: list[str] = []
        errors: list[tuple[str, str]] = []
        with mock.patch(
            "recons101x.urllib.request.urlopen", side_effect=[shodan_empty, certspotter_ok]
        ) as open_url:
            hostnames = recons101x.fetch_hostnames(
                "example.com",
                timeout=15,
                retries=2,
                source="auto",
                used_source=used,
                fallback_errors=errors,
            )
        self.assertEqual(hostnames, ["api.example.com", "www.example.com"])
        self.assertEqual(used, ["certspotter"])
        self.assertEqual(len(errors), 1)
        self.assertEqual(errors[0][0], "shodan")
        self.assertEqual(open_url.call_count, 2)

    def test_auto_falls_back_through_certspotter_403_to_anubis(self):
        shodan_timeout = TimeoutError("timed out")
        certspotter_403 = urllib.error.HTTPError(
            "https://api.certspotter.com/", 403, "Forbidden", {}, None
        )
        anubis_ok = self._mock_response(
            json.dumps(["sub.example.com", "www.example.com"]).encode("utf-8")
        )
        used: list[str] = []
        with mock.patch(
            "recons101x.urllib.request.urlopen",
            side_effect=[shodan_timeout, certspotter_403, anubis_ok],
        ):
            hostnames = recons101x.fetch_hostnames(
                "example.com", timeout=15, retries=2, source="auto", used_source=used
            )
        self.assertEqual(hostnames, ["sub.example.com", "www.example.com"])
        self.assertEqual(used, ["anubis"])

    def test_hackertarget_error_falls_back_to_crtsh(self):
        ht_error = self._mock_response(b"API count exceeded - Increase Quota with Membership")
        crtsh_ok = self._mock_response(
            json.dumps([
                {"name_value": "a.example.com\n*.b.example.com", "common_name": "example.com"}
            ]).encode("utf-8")
        )
        used: list[str] = []
        with mock.patch(
            "recons101x.urllib.request.urlopen",
            side_effect=[
                TimeoutError("shodan down"),
                TimeoutError("cs down"),
                TimeoutError("anubis down"),
                ht_error,
                crtsh_ok,
            ],
        ):
            hostnames = recons101x.fetch_hostnames(
                "example.com", timeout=5, retries=0, source="auto", used_source=used
            )
        self.assertEqual(hostnames, ["a.example.com", "b.example.com", "example.com"])
        self.assertEqual(used, ["crtsh"])

    def test_explicit_shodan_source_does_not_fallback(self):
        with mock.patch(
            "recons101x.urllib.request.urlopen", side_effect=TimeoutError("shodan down")
        ) as open_url:
            with self.assertRaisesRegex(RuntimeError, "shodan down"):
                recons101x.fetch_hostnames("example.com", timeout=5, retries=0, source="shodan")
        open_url.assert_called_once()

    def test_scan_records_fallback_source_and_demotes_failed_source(self):
        stdout = io.StringIO()
        stderr = io.StringIO()
        shodan_empty = self._mock_response(b"", headers={"cf-cache-status": "HIT"})
        cs_first = self._mock_response(
            json.dumps([{"dns_names": ["a.example.com"]}]).encode("utf-8")
        )
        cs_second = self._mock_response(
            json.dumps([{"dns_names": ["b.example.org"]}]).encode("utf-8")
        )
        with mock.patch("recons101x._enable_windows_ansi"), \
                mock.patch(
                    "recons101x.urllib.request.urlopen",
                    side_effect=[shodan_empty, cs_first, cs_second],
                ) as open_url, \
                contextlib.redirect_stdout(stdout), \
                contextlib.redirect_stderr(stderr):
            code = recons101x.main(["example.com", "example.org", "--format", "json"])
        self.assertEqual(code, 0)
        # Second domain should go straight to CertSpotter without hitting Shodan again.
        self.assertEqual(open_url.call_count, 3)
        payload = json.loads(stdout.getvalue())
        self.assertEqual(payload[0]["source"], "CertSpotter")
        self.assertEqual(payload[1]["source"], "CertSpotter")
        self.assertIn("Shodan CTL unavailable for example.com; using CertSpotter", stderr.getvalue())


if __name__ == "__main__":
    unittest.main()
