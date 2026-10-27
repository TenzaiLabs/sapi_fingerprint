from __future__ import annotations

import unittest

from sapi_fingerprint.php_identity import (
    DisclosedRegion,
    classify_php_major_minor,
)


def _region(data: bytes, *, writable: bool = False) -> DisclosedRegion:
    return DisclosedRegion(0x70000000, data, readable=True, writable=writable)


class PhpIdentityTest(unittest.TestCase):
    def test_unique_read_only_identity_returns_major_minor(self) -> None:
        result = classify_php_major_minor(
            [
                _region(b"prefix X-Powered-By: PHP/8.5.11\x00 suffix"),
                _region(b"prefix API20250925,NTS\x00 suffix"),
            ]
        )
        self.assertEqual(result.php_major_minor, "8.5")
        self.assertEqual(result.php_version, "8.5.11")
        self.assertEqual(result.zend_module_api, "20250925")
        self.assertEqual(result.thread_safety, "NTS")

    def test_distribution_suffix_preserves_major_minor(self) -> None:
        result = classify_php_major_minor(
            [_region(b"X-Powered-By: PHP/8.1.2-1ubuntu2.27\x00API20210902,NTS\x00")]
        )
        self.assertEqual(result.php_major_minor, "8.1")

    def test_conflicting_versions_are_unknown(self) -> None:
        result = classify_php_major_minor(
            [
                _region(
                    b"X-Powered-By: PHP/8.2.34\x00"
                    b"X-Powered-By: PHP/8.5.11\x00"
                    b"API20220829,NTS\x00"
                )
            ]
        )
        self.assertEqual(result.php_major_minor, "unknown")
        self.assertIn("expected one", result.reason)

    def test_writable_or_unattributed_bytes_do_not_count(self) -> None:
        result = classify_php_major_minor(
            [
                _region(
                    b"X-Powered-By: PHP/8.5.11\x00API20250925,NTS\x00",
                    writable=True,
                )
            ]
        )
        self.assertEqual(result.php_major_minor, "unknown")
        self.assertEqual(result.scanned_regions, 0)

    def test_non_ascii_version_bytes_are_unknown(self) -> None:
        result = classify_php_major_minor(
            [_region(b"X-Powered-By: PHP/8.5.\xff\x00API20250925,NTS\x00")]
        )
        self.assertEqual(result.php_major_minor, "unknown")


if __name__ == "__main__":
    unittest.main()
