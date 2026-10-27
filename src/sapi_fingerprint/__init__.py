"""Public API for HTTP-only PHP SAPI fingerprinting."""

from .detector import (
    AttemptObservation,
    Classification,
    DetectionReport,
    ExchangeObservation,
    FingerprintError,
    LifecycleObservation,
    detect_sapi,
    observe_sapi,
)
from .php_identity import (
    DisclosedRegion,
    PhpIdentityObservation,
    classify_php_major_minor,
)

__all__ = [
    "AttemptObservation",
    "Classification",
    "DetectionReport",
    "DisclosedRegion",
    "ExchangeObservation",
    "FingerprintError",
    "LifecycleObservation",
    "PhpIdentityObservation",
    "classify_php_major_minor",
    "detect_sapi",
    "observe_sapi",
]
