"""The built-image validator surfaces the scanner's output whenever a command exits unexpectedly."""
import contextlib
import importlib.util
import io
from pathlib import Path
import sys
import unittest


SPEC = importlib.util.spec_from_file_location(
    "image_scan_validation", Path(__file__).resolve().parents[1] / "scripts/validate_image_scan.py")
validator = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(validator)

FAKE_SCAN = (
    "import sys\n"
    "sys.stdout.write('scanner stdout marker\\n')\n"
    "sys.stderr.write('scanner stderr marker\\n')\n"
    "sys.exit(int(sys.argv[1]))\n")


class ImageScanCommandTests(unittest.TestCase):
    def run_fake(self, exit_code, expected):
        stderr = io.StringIO()
        with contextlib.redirect_stderr(stderr):
            try:
                result = validator.command([sys.executable, "-c", FAKE_SCAN, str(exit_code)], expected=expected)
            except RuntimeError as error:
                return None, str(error), stderr.getvalue()
        return result, None, stderr.getvalue()

    def test_unexpected_exit_prints_and_raises_with_stdout_and_stderr(self):
        for exit_code, expected in ((2, 1), (0, 1), (1, 0)):
            with self.subTest(exit_code=exit_code, expected=expected):
                result, error, log = self.run_fake(exit_code, expected)
                self.assertIsNone(result)
                for text in (error, log):
                    self.assertIn("exit %d, expected %d" % (exit_code, expected), text)
                    self.assertIn("scanner stdout marker", text)
                    self.assertIn("scanner stderr marker", text)
                    self.assertIn("argv: " + sys.executable, text)

    def test_timeout_prints_partial_output(self):
        slow = "import sys, time\nprint('partial stdout marker', flush=True)\ntime.sleep(30)\n"
        stderr = io.StringIO()
        with contextlib.redirect_stderr(stderr), self.assertRaises(RuntimeError) as caught:
            validator.command([sys.executable, "-c", slow], timeout=2)
        self.assertIn("timed out after 2s", str(caught.exception))
        self.assertIn("partial stdout marker", stderr.getvalue())

    def test_expected_exit_is_returned_silently(self):
        for exit_code in (0, 1):
            with self.subTest(exit_code=exit_code):
                result, error, log = self.run_fake(exit_code, exit_code)
                self.assertIsNone(error)
                self.assertEqual(result.returncode, exit_code)
                self.assertEqual(result.stdout, "scanner stdout marker\n")
                self.assertEqual(log, "")


if __name__ == "__main__":
    unittest.main()
