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
__all__ = [
    "AttemptObservation",
    "Classification",
    "DetectionReport",
    "ExchangeObservation",
    "FingerprintError",
    "LifecycleObservation",
    "detect_sapi",
    "observe_sapi",
]
