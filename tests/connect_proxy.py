"""Test-only HTTP CONNECT relay for exact transport validation."""

from __future__ import annotations

import argparse
import select
import socket
import socketserver


class ConnectProxyError(RuntimeError):
    """A CONNECT request was malformed or could not be relayed."""


def _headers(sock: socket.socket) -> bytes:
    data = bytearray()
    while b"\r\n\r\n" not in data:
        chunk = sock.recv(4096)
        if not chunk:
            break
        data.extend(chunk)
        if len(data) > 64 * 1024:
            raise ConnectProxyError("CONNECT headers exceed 64 KiB")
    return bytes(data)


def _authority(value: bytes) -> tuple[str, int]:
    text = value.decode("ascii")
    if text.startswith("["):
        closing = text.find("]")
        if closing < 0 or closing + 1 >= len(text) or text[closing + 1] != ":":
            raise ConnectProxyError("invalid bracketed CONNECT authority")
        return text[1:closing], int(text[closing + 2 :])
    host, separator, port = text.rpartition(":")
    if not separator or not host:
        raise ConnectProxyError("CONNECT authority lacks a port")
    return host, int(port)


class ConnectHandler(socketserver.BaseRequestHandler):
    """Relay one CONNECT tunnel without modifying tunneled bytes."""

    def handle(self) -> None:
        upstream: socket.socket | None = None
        try:
            request = _headers(self.request)
            first = request.split(b"\r\n", 1)[0].split(b" ")
            if len(first) != 3 or first[0] != b"CONNECT" or first[2] != b"HTTP/1.1":
                raise ConnectProxyError("only HTTP/1.1 CONNECT is accepted")
            host, port = _authority(first[1])
            upstream = socket.create_connection((host, port), timeout=10)
            upstream.settimeout(None)
            self.request.sendall(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            peers = (self.request, upstream)
            while True:
                readable, _, _ = select.select(peers, (), (), 30)
                if not readable:
                    break
                for source in readable:
                    data = source.recv(64 * 1024)
                    if not data:
                        return
                    destination = upstream if source is self.request else self.request
                    destination.sendall(data)
        except (ConnectProxyError, OSError, ValueError):
            try:
                self.request.sendall(
                    b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n"
                )
            except OSError:
                pass
        finally:
            if upstream is not None:
                upstream.close()


class ConnectProxy(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=19490)
    args = parser.parse_args(argv)
    with ConnectProxy((args.host, args.port), ConnectHandler) as server:
        print(f"http://{args.host}:{server.server_address[1]}", flush=True)
        server.serve_forever()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
