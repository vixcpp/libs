"""Check supported CTest success summaries across host platforms."""

import unittest

from qualify import ctest_passed_count


class CTestSummaryTests(unittest.TestCase):
    def test_linux_and_windows_summary(self):
        self.assertEqual(ctest_passed_count("100% tests passed, 0 tests failed out of 62"), 62)

    def test_macos_summary(self):
        self.assertEqual(ctest_passed_count("100% tests passed out of 63"), 63)

    def test_zero_or_failing_suite_is_rejected(self):
        for summary in ("100% tests passed out of 0", "98% tests passed, 1 tests failed out of 63"):
            with self.subTest(summary=summary), self.assertRaises(RuntimeError):
                ctest_passed_count(summary)


if __name__ == "__main__":
    unittest.main()
