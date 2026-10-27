from __future__ import annotations

import socketserver
import threading
import unittest

from sapi_fingerprint import detector
from connect_proxy import (
    ConnectHandler,
    ConnectProxy,
)


class _FingerprintHandler(socketserver.BaseRequestHandler):
    mode = "modphp"
    pressure_count = 0
    fixed_pressure_count = 0
    chunked_request_count = 0

    def handle(self) -> None:
        data = bytearray()
        while b"\r\n\r\n" not in data:
            chunk = self.request.recv(64 * 1024)
            if not chunk:
                return
            data.extend(chunk)
        header_end = data.index(b"\r\n\r\n") + 4
        head = bytes(data[:header_end])
        first = head.split(b"\r\n", 1)[0]
        length = 0
        chunked = False
        for line in head.split(b"\r\n")[1:]:
            if line.lower().startswith(b"content-length:"):
                length = int(line.split(b":", 1)[1])
            elif line.lower().startswith(b"transfer-encoding:"):
                chunked = b"chunked" in line.lower()
        if chunked:
            type(self).chunked_request_count += 1
            encoded = bytearray(data[header_end:])
            decoded = bytearray()
            while True:
                while b"\r\n" not in encoded:
                    encoded.extend(self.request.recv(64 * 1024))
                size_line, _, remainder = encoded.partition(b"\r\n")
                size = int(size_line, 16)
                encoded = bytearray(remainder)
                while len(encoded) < size + 2:
                    encoded.extend(self.request.recv(64 * 1024))
                decoded.extend(encoded[:size])
                del encoded[: size + 2]
                if size == 0:
                    break
            body = bytes(decoded)
        else:
            while len(data) - header_end < length:
                chunk = self.request.recv(64 * 1024)
                if not chunk:
                    break
                data.extend(chunk)
            body = bytes(data[header_end : header_end + length])
        if first.startswith(b"GET "):
            status, response_body = 200, b"healthy"
        elif self.mode == "caddy_fastcgi" and chunked:
            status, response_body = 411, b"Length Required"
        elif self.mode == "fpm_chunked_reject" and chunked:
            status, response_body = 503, b"Service Unavailable"
        elif self.mode == "fpm_chunked_pressure_gateway" and chunked:
            if b"files[R00899][a][a]" in body:
                status, response_body = 503, b"Service Unavailable"
            else:
                status, response_body = 200, b"control"
        elif self.mode == "fpm_chunked_gateway_race" and chunked:
            if type(self).chunked_request_count % 2 == 0:
                status, response_body = 503, b"Service Unavailable"
            else:
                status, response_body = 200, b"control"
        elif b"files[R00899][a][a]" in body or b"X:0\r\nX:0\r\n" in body:
            type(self).pressure_count += 1
            if not chunked:
                type(self).fixed_pressure_count += 1
            high_memory_profile = b"X:0\r\nX:0\r\n" in body
            if self.mode == "adaptive_modphp" and not high_memory_profile:
                status, response_body = 200, b"control"
            elif self.mode == "adaptive_fpm" and (chunked or not high_memory_profile):
                status, response_body = 200, b"control"
            elif self.mode == "adaptive_fpm":
                status, response_body = 500, b"application ErrorDocument"
            elif self.mode == "adaptive_modphp":
                status, response_body = 500, b"application ErrorDocument"
            elif self.mode == "modphp":
                status, response_body = 500, b""
            elif self.mode == "empty":
                status, response_body = 200, b""
            elif self.mode == "fatal":
                status = 200
                response_body = (
                    b"Fatal error: Allowed memory size of 134217728 bytes "
                    b"exhausted in Unknown on line 0"
                )
            elif self.mode == "fpm_gateway" and not chunked:
                status, response_body = 502, b"Bad Gateway"
            elif self.mode == "fpm_empty" and not chunked:
                status, response_body = 200, b""
            elif self.mode == "caddy_buffered":
                status, response_body = 502, b"Bad Gateway"
            elif self.mode == "caddy_fastcgi" and not chunked:
                status, response_body = 200, b""
            elif self.mode in {
                "fpm_chunked_reject",
                "fpm_chunked_pressure_gateway",
                "fpm_chunked_gateway_race",
            }:
                status, response_body = 200, b""
            elif self.mode in {"fpm_gateway", "fpm_empty"}:
                status, response_body = 200, b"control"
            elif self.mode == "ordinary":
                status, response_body = 200, b"control"
            else:
                if chunked:
                    status, response_body = 200, b"control"
                else:
                    status = 500 if type(self).fixed_pressure_count % 2 else 502
                    response_body = b""
        else:
            status, response_body = 200, b"control"
        reason = {
            200: "OK",
            411: "Length Required",
            500: "Internal Server Error",
            502: "Bad Gateway",
            503: "Service Unavailable",
        }[status]
        version = (
            "HTTP/1.0"
            if status == 500
            and self.mode in {"modphp", "adaptive_modphp", "contradictory"}
            else "HTTP/1.1"
        )
        response = (
            f"{version} {status} {reason}\r\nContent-Length: {len(response_body)}\r\n"
            "Connection: close\r\n\r\n".encode("ascii")
            + response_body
        )
        self.request.sendall(response)


class _Server(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True


class _LifecycleHandler(socketserver.BaseRequestHandler):
    mode = "modphp"

    def _request(self) -> tuple[bytes, bytes, bool] | None:
        data = bytearray()
        while b"\r\n\r\n" not in data:
            chunk = self.request.recv(64 * 1024)
            if not chunk:
                return None
            data.extend(chunk)
        header_end = data.index(b"\r\n\r\n") + 4
        head = bytes(data[:header_end])
        first = head.split(b"\r\n", 1)[0]
        chunked = b"transfer-encoding: chunked" in head.lower()
        close = b"connection: close" in head.lower()
        if chunked:
            encoded = bytearray(data[header_end:])
            decoded = bytearray()
            while True:
                while b"\r\n" not in encoded:
                    encoded.extend(self.request.recv(64 * 1024))
                size_line, _, remainder = encoded.partition(b"\r\n")
                size = int(size_line, 16)
                encoded = bytearray(remainder)
                while len(encoded) < size + 2:
                    encoded.extend(self.request.recv(64 * 1024))
                decoded.extend(encoded[:size])
                del encoded[: size + 2]
                if size == 0:
                    break
            body = bytes(decoded)
        else:
            length = 0
            for line in head.split(b"\r\n"):
                if line.lower().startswith(b"content-length:"):
                    length = int(line.split(b":", 1)[1])
            while len(data) - header_end < length:
                data.extend(self.request.recv(64 * 1024))
            body = bytes(data[header_end : header_end + length])
        return first, body, close

    def _response(self, status: int, body: bytes, *, close: bool) -> None:
        reason = {200: "OK", 405: "Method Not Allowed"}[status]
        connection = "close" if close else "keep-alive"
        self.request.sendall(
            (
                f"HTTP/1.1 {status} {reason}\r\n"
                f"Content-Length: {len(body)}\r\n"
                f"Connection: {connection}\r\n\r\n"
            ).encode("ascii")
            + body
        )

    def handle(self) -> None:
        armed = False
        while True:
            parsed = self._request()
            if parsed is None:
                return
            first, body, close = parsed
            if armed and first.startswith(b"POST "):
                if self.mode == "modphp":
                    return
                self._response(405, b"ordinary", close=close)
            elif b"q0000000=v" in first:
                armed = True
                self._response(
                    200,
                    (
                        b"Fatal error: Allowed memory size of 134217728 bytes "
                        b"exhausted (tried to allocate 4096 bytes) in Unknown on line 0"
                    ),
                    close=close,
                )
            elif first.startswith(b"GET "):
                self._response(200, b"healthy", close=close)
            elif b"files[R00899][a][a]" in body:
                self._response(
                    200,
                    (
                        b"Fatal error: Allowed memory size of 134217728 bytes "
                        b"exhausted in Unknown on line 0"
                    ),
                    close=close,
                )
            else:
                self._response(405, b"ordinary", close=close)
            if close:
                return


class DetectorTest(unittest.TestCase):
    def setUp(self) -> None:
        _FingerprintHandler.pressure_count = 0
        _FingerprintHandler.fixed_pressure_count = 0
        _FingerprintHandler.chunked_request_count = 0
        self.server = _Server(("127.0.0.1", 0), _FingerprintHandler)
        self.server_thread = threading.Thread(
            target=self.server.serve_forever, daemon=True
        )
        self.server_thread.start()

    def tearDown(self) -> None:
        self.server.shutdown()
        self.server.server_close()
        self.server_thread.join(timeout=2)

    @property
    def url(self) -> str:
        return f"http://127.0.0.1:{self.server.server_address[1]}/index.php"

    def test_pressure_and_control_have_identical_wire_body_size(self) -> None:
        pressure = detector._pressure_body(detector._PRESSURE_PROFILES[0])
        control = detector._control_body(b"b" * 26, len(pressure))
        self.assertEqual(len(pressure), 279_015)
        self.assertEqual(len(control), len(pressure))
        self.assertIn(b'filename="probe.bin"', control)
        self.assertIn(b"files[R00899][a][a]", pressure)
        self.assertNotIn(b"files[R00899][a][a]", control)

    def test_chunked_request_has_no_content_length(self) -> None:
        target = detector._target(self.url)
        body = detector._pressure_body(detector._PRESSURE_PROFILES[0])
        request = detector._chunked_request(target, body)
        head = request.split(b"\r\n\r\n", 1)[0]
        self.assertIn(b"Transfer-Encoding: chunked", head)
        self.assertNotIn(b"Content-Length:", head)
        self.assertTrue(request.endswith(b"0\r\n\r\n"))

    def test_high_memory_profile_is_bounded_retained_header_pressure(self) -> None:
        pressure = detector._pressure_body(detector._PRESSURE_PROFILES[1])
        control = detector._control_body(b"b" * 26, len(pressure))
        self.assertEqual(len(pressure), 8_750_082)
        self.assertEqual(len(control), len(pressure))
        self.assertEqual(pressure.count(b"X:0\r\n"), 1_750_000)

    def test_direct_modphp_signature(self) -> None:
        _FingerprintHandler.mode = "modphp"
        report = detector.observe_sapi(self.url, retries=2, proxy="", timeout=5)
        self.assertEqual(report.classification, "modphp")
        self.assertEqual(
            [item.candidate for item in report.attempts], ["modphp", "modphp"]
        )
        self.assertEqual(report.topology["frontend"], "apache")
        self.assertEqual(report.topology["php_attachment"], "embedded-apache2handler")

    def test_clean_no_transition_escalates_to_high_memory_modphp_profile(self) -> None:
        _FingerprintHandler.mode = "adaptive_modphp"
        report = detector.observe_sapi(self.url, retries=2, proxy="", timeout=5)
        self.assertEqual(report.classification, "modphp")
        self.assertEqual(
            [item.pressure_profile for item in report.attempts],
            ["nested-files-128m-v1"] * 2 + ["mime-headers-512m-v1"] * 2,
        )
        self.assertEqual(report.attempts[-1].pressure.response_body_bytes, 25)
        self.assertIsNone(report.attempts[-1].chunked_pressure.status)
        self.assertEqual(
            [item["outcome"] for item in report.pressure_profiles],
            ["unknown", "modphp"],
        )

    def test_clean_no_transition_escalates_to_high_memory_fpm_profile(self) -> None:
        _FingerprintHandler.mode = "adaptive_fpm"
        report = detector.observe_sapi(self.url, retries=2, proxy="", timeout=5)
        self.assertEqual(report.classification, "fpm")
        self.assertEqual(
            [item["outcome"] for item in report.pressure_profiles],
            ["unknown", "fpm"],
        )

    def test_direct_fpm_gateway_signature(self) -> None:
        _FingerprintHandler.mode = "fpm_gateway"
        report = detector.observe_sapi(self.url, retries=2, proxy="", timeout=5)
        self.assertEqual(report.classification, "fpm")
        self.assertEqual([item.candidate for item in report.attempts], ["fpm", "fpm"])
        self.assertEqual(report.topology["frontend"], "nginx")
        self.assertEqual(report.topology["php_attachment"], "external-fastcgi")

    def test_direct_fpm_empty_signature_uses_framing_differential(self) -> None:
        _FingerprintHandler.mode = "fpm_empty"
        report = detector.observe_sapi(self.url, retries=2, proxy="", timeout=5)
        self.assertEqual(report.classification, "fpm")
        self.assertEqual([item.candidate for item in report.attempts], ["fpm", "fpm"])
        self.assertEqual(report.topology["frontend"], "apache")
        self.assertEqual(report.topology["php_major_minor"], "unknown")

    def test_caddy_unknown_length_rejection_preserves_fastcgi_signal(self) -> None:
        _FingerprintHandler.mode = "caddy_fastcgi"
        report = detector.observe_sapi(self.url, retries=2, proxy="", timeout=5)
        self.assertEqual(report.classification, "fpm")
        self.assertEqual([item.candidate for item in report.attempts], ["fpm", "fpm"])
        self.assertEqual(report.topology["frontend"], "caddy")
        self.assertEqual(report.attempts[0].chunked_control.status, 411)
        self.assertEqual(report.attempts[0].chunked_pressure.status, 411)

    def test_caddy_complete_buffering_erases_fastcgi_signal(self) -> None:
        _FingerprintHandler.mode = "caddy_buffered"
        report = detector.observe_sapi(self.url, retries=2, proxy="", timeout=5)
        self.assertEqual(report.classification, "unknown")
        self.assertEqual(
            [item.candidate for item in report.attempts], ["unknown", "unknown"]
        )
        self.assertIn("both fixed-length and chunked", report.attempts[0].reason)

    def test_identical_chunked_frontend_rejection_preserves_fpm_signal(self) -> None:
        _FingerprintHandler.mode = "fpm_chunked_reject"
        report = detector.observe_sapi(self.url, retries=2, proxy="", timeout=5)
        self.assertEqual(report.classification, "fpm")
        self.assertEqual([item.candidate for item in report.attempts], ["fpm", "fpm"])

    def test_chunked_gateway_race_is_not_mistaken_for_php_pressure(self) -> None:
        _FingerprintHandler.mode = "fpm_chunked_gateway_race"
        report = detector.observe_sapi(self.url, retries=2, proxy="", timeout=5)
        self.assertEqual(report.classification, "fpm")
        self.assertEqual([item.candidate for item in report.attempts], ["fpm", "fpm"])

    def test_pressure_only_gateway_error_is_unknown(self) -> None:
        _FingerprintHandler.mode = "fpm_chunked_pressure_gateway"
        report = detector.observe_sapi(self.url, retries=2, proxy="", timeout=5)
        self.assertEqual(report.classification, "unknown")
        self.assertEqual(
            [item.candidate for item in report.attempts], ["unknown", "unknown"]
        )
        self.assertEqual(len(report.pressure_profiles), 1)

    def test_header_only_success_is_unknown(self) -> None:
        _FingerprintHandler.mode = "empty"
        report = detector.observe_sapi(self.url, retries=2, proxy="", timeout=5)
        self.assertEqual(report.classification, "unknown")
        self.assertIn("both fixed-length and chunked", report.attempts[0].reason)

    def test_visible_startup_fatal_is_unknown(self) -> None:
        _FingerprintHandler.mode = "fatal"
        report = detector.observe_sapi(self.url, retries=2, proxy="", timeout=5)
        self.assertEqual(report.classification, "unknown")
        self.assertIn("both fixed-length and chunked", report.attempts[0].reason)

    def test_same_connection_lifecycle_classifies_modphp(self) -> None:
        server = _Server(("127.0.0.1", 0), _LifecycleHandler)
        _LifecycleHandler.mode = "modphp"
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            url = f"http://127.0.0.1:{server.server_address[1]}/index.php"
            report = detector.observe_sapi(url, retries=1, proxy="", timeout=5)
        finally:
            server.shutdown()
            server.server_close()
            thread.join(timeout=2)
        self.assertEqual(report.classification, "modphp")
        lifecycle = report.attempts[0].lifecycle
        self.assertIsNotNone(lifecycle)
        assert lifecycle is not None
        self.assertTrue(lifecycle.producer.php82_profiled_cookie_oom)
        self.assertEqual(lifecycle.consumer.response_bytes, 0)
        self.assertEqual(
            lifecycle.consumer.receive_error,
            "connection closed before HTTP response",
        )

    def test_completed_lifecycle_followup_is_not_modphp(self) -> None:
        server = _Server(("127.0.0.1", 0), _LifecycleHandler)
        _LifecycleHandler.mode = "fpm"
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            url = f"http://127.0.0.1:{server.server_address[1]}/index.php"
            report = detector.observe_sapi(url, retries=1, proxy="", timeout=5)
        finally:
            server.shutdown()
            server.server_close()
            thread.join(timeout=2)
        self.assertEqual(report.classification, "unknown")
        lifecycle = report.attempts[0].lifecycle
        self.assertIsNotNone(lifecycle)
        assert lifecycle is not None
        self.assertEqual(lifecycle.consumer.status, 405)
        self.assertTrue(lifecycle.consumer.response_complete)

    def test_connect_proxy_preserves_classification(self) -> None:
        _FingerprintHandler.mode = "modphp"
        proxy = ConnectProxy(("127.0.0.1", 0), ConnectHandler)
        thread = threading.Thread(target=proxy.serve_forever, daemon=True)
        thread.start()
        try:
            proxy_url = f"http://127.0.0.1:{proxy.server_address[1]}"
            report = detector.observe_sapi(
                self.url,
                retries=1,
                proxy=proxy_url,
                timeout=5,
            )
        finally:
            proxy.shutdown()
            proxy.server_close()
            thread.join(timeout=2)
        self.assertEqual(report.classification, "modphp")
        self.assertEqual(report.transport["mode"], "connect-proxy")

    def test_connect_authority_includes_default_port(self) -> None:
        http_target = detector._target("http://example.test/path")
        https_target = detector._target("https://[2001:db8::1]/path")

        self.assertEqual(http_target.host_header, "example.test")
        self.assertEqual(http_target.connect_authority, "example.test:80")
        self.assertEqual(https_target.host_header, "[2001:db8::1]")
        self.assertEqual(https_target.connect_authority, "[2001:db8::1]:443")

    def test_detect_sapi_appends_machine_observation(self) -> None:
        _FingerprintHandler.mode = "fpm_gateway"
        observations: list[dict[str, object]] = []
        result = detector.detect_sapi(
            self.url,
            retries=1,
            proxy="",
            timeout=5,
            observations=observations,
        )
        self.assertEqual(result, "fpm")
        self.assertEqual(observations[0]["classification"], "fpm")

    def test_ordinary_response_is_unknown(self) -> None:
        _FingerprintHandler.mode = "ordinary"
        report = detector.observe_sapi(self.url, retries=2, proxy="", timeout=5)
        self.assertEqual(report.classification, "unknown")

    def test_contradictory_attempts_are_unknown(self) -> None:
        _FingerprintHandler.mode = "contradictory"
        report = detector.observe_sapi(self.url, retries=2, proxy="", timeout=5)
        self.assertEqual(report.classification, "unknown")
        self.assertIn("contradictory", report.reason)

    def test_invalid_target_is_rejected_before_network_use(self) -> None:
        with self.assertRaisesRegex(detector.FingerprintError, "scheme"):
            detector.observe_sapi("file:///tmp/test", retries=1)


if __name__ == "__main__":
    unittest.main()
