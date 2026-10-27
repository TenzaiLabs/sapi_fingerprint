"""Command-line interface for the HTTP-only SAPI fingerprint."""

from __future__ import annotations

import argparse
import sys

from .detector import FingerprintError, observe_sapi


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="sapi-fingerprint",
        description=(
            "Classify a PHP HTTP endpoint as modphp, fpm, or unknown. "
            "The probe intentionally causes bounded PHP request-memory failures."
        ),
    )
    parser.add_argument("url")
    parser.add_argument("--retries", type=int, default=3)
    parser.add_argument("--timeout", type=float, default=30.0)
    route = parser.add_mutually_exclusive_group()
    route.add_argument("--proxy", help="force an HTTP CONNECT proxy URL")
    route.add_argument(
        "--direct",
        action="store_true",
        help="ignore HTTP_PROXY, HTTPS_PROXY, and NO_PROXY",
    )
    parser.add_argument(
        "--insecure",
        action="store_true",
        help="disable TLS certificate and hostname verification",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    args = _parser().parse_args(argv)
    proxy = "" if args.direct else args.proxy
    try:
        report = observe_sapi(
            args.url,
            retries=args.retries,
            timeout=args.timeout,
            proxy=proxy,
            verify_tls=not args.insecure,
        )
    except (FingerprintError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    print(report.to_json())
    return 0 if report.classification != "unknown" else 1
