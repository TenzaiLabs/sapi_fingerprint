"""Classify PHP version identity in authenticated PHP core-disclosure bytes.

This module does not acquire a disclosure.  Its caller must establish that the
regions came from mapped, readable, non-writable PHP ELF segments.  The parser
only recognizes embedded identity strings; it does not resolve code addresses,
functions, or execution targets.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass
import re
from typing import Iterable


_POWERED_BY = re.compile(rb"X-Powered-By: PHP/([0-9A-Za-z._+~-]+)\x00")
_MODULE_API = re.compile(rb"API([0-9]{8}),(NTS|TS)\x00")
_MAJOR_MINOR = re.compile(r"^([0-9]+)\.([0-9]+)(?:\.|$)")


@dataclass(frozen=True)
class DisclosedRegion:
    """One authenticated mapped region returned by an HTTP disclosure."""

    runtime_address: int
    data: bytes
    readable: bool
    writable: bool


@dataclass(frozen=True)
class PhpIdentityObservation:
    """Fail-closed PHP identity result suitable for machine observations."""

    php_major_minor: str
    php_version: str | None
    zend_module_api: str | None
    thread_safety: str | None
    reason: str
    scanned_regions: int
    scanned_bytes: int

    def as_dict(self) -> dict[str, object]:
        return asdict(self)


def classify_php_major_minor(
    regions: Iterable[DisclosedRegion],
) -> PhpIdentityObservation:
    """Return one PHP major.minor only when both identity sets are unique."""

    versions: set[str] = set()
    apis: set[tuple[str, str]] = set()
    scanned_regions = 0
    scanned_bytes = 0
    for region in regions:
        if region.runtime_address < 0:
            raise ValueError("runtime addresses must be non-negative")
        if not region.readable or region.writable:
            continue
        scanned_regions += 1
        scanned_bytes += len(region.data)
        versions.update(
            match.group(1).decode("ascii", "strict")
            for match in _POWERED_BY.finditer(region.data)
        )
        apis.update(
            (
                match.group(1).decode("ascii", "strict"),
                match.group(2).decode("ascii", "strict"),
            )
            for match in _MODULE_API.finditer(region.data)
        )

    if len(versions) != 1:
        found = ", ".join(sorted(versions)) or "none"
        return PhpIdentityObservation(
            "unknown",
            None,
            None,
            None,
            f"expected one embedded PHP version, found {found}",
            scanned_regions,
            scanned_bytes,
        )
    if len(apis) != 1:
        found = ", ".join(f"{api}/{mode}" for api, mode in sorted(apis)) or "none"
        return PhpIdentityObservation(
            "unknown",
            next(iter(versions)),
            None,
            None,
            f"expected one embedded Zend module API identity, found {found}",
            scanned_regions,
            scanned_bytes,
        )
    version = next(iter(versions))
    match = _MAJOR_MINOR.match(version)
    if match is None:
        return PhpIdentityObservation(
            "unknown",
            version,
            None,
            None,
            "embedded PHP version did not contain a numeric major.minor",
            scanned_regions,
            scanned_bytes,
        )
    api, thread_safety = next(iter(apis))
    return PhpIdentityObservation(
        f"{match.group(1)}.{match.group(2)}",
        version,
        api,
        thread_safety,
        "one PHP version and one Zend module API identity were present in "
        "authenticated read-only mapping bytes",
        scanned_regions,
        scanned_bytes,
    )
