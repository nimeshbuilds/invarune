"""The built-image validator surfaces the scanner's output whenever a command exits unexpectedly.

The child builds its markers at runtime, so the literal marker text never appears in the argv that the
wrapper echoes. Each marker must show up in its own stream section and not in the argv line.
"""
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

# What the child prints; the child source below only ever contains the prefixes.
STDOUT_MARKER = "SCANOUT-MARK-%d" % (6 * 7)
STDERR_MARKER = "SCANERR-MARK-%d" % (6 * 7)
CHILD_PRELUDE = (
    "import sys, time\n"
    "sys.stdout.write('SCANOUT-MARK-' + str(6 * 7) + '\\n'); sys.stdout.flush()\n"
    "sys.stderr.write('SCANERR-MARK-' + str(6 * 7) + '\\n'); sys.stderr.flush()\n")
EXITING_CHILD = CHILD_PRELUDE + "sys.exit(int(sys.argv[1]))\n"
HANGING_CHILD = CHILD_PRELUDE + "time.sleep(30)\n"


def sections(text):
    """Split a failure report into its argv line, stdout section and stderr section."""
    lines = text.splitlines()
    try:
        argv = next(line for line in lines if line.startswith("argv: "))
        start, middle, end = (lines.index(marker) for marker in
                              ("--- stdout ---", "--- stderr ---", "--- end of command output ---"))
    except (StopIteration, ValueError):
        raise AssertionError("failure report lacks argv/stdout/stderr sections:\n" + text)
    return argv, "\n".join(lines[start + 1:middle]), "\n".join(lines[middle + 1:end])


class ImageScanCommandTests(unittest.TestCase):
    def call(self, arguments, **options):
        log = io.StringIO()
        with contextlib.redirect_stderr(log):
            try:
                return validator.command(arguments, **options), None, log.getvalue()
            except RuntimeError as error:
                return None, str(error), log.getvalue()

    def assert_streams_in_their_sections(self, text):
        argv, stdout, stderr = sections(text)
        self.assertIn(sys.executable, argv)
        self.assertNotIn(STDOUT_MARKER, argv)
        self.assertNotIn(STDERR_MARKER, argv)
        self.assertIn(STDOUT_MARKER, stdout)
        self.assertNotIn(STDERR_MARKER, stdout)
        self.assertIn(STDERR_MARKER, stderr)
        self.assertNotIn(STDOUT_MARKER, stderr)

    def test_unexpected_exit_reports_each_stream_in_its_own_section(self):
        self.assertNotIn(STDOUT_MARKER, EXITING_CHILD)
        self.assertNotIn(STDERR_MARKER, EXITING_CHILD)
        for exit_code, expected in ((2, 1), (0, 1), (1, 0)):
            with self.subTest(exit_code=exit_code, expected=expected):
                result, error, log = self.call([sys.executable, "-c", EXITING_CHILD, str(exit_code)], expected=expected)
                self.assertIsNone(result)
                self.assertIsNotNone(error)
                for text in (error, log):
                    self.assertIn("exit %d, expected %d" % (exit_code, expected), text)
                    self.assert_streams_in_their_sections(text)

    def test_timeout_reports_partial_output_in_its_sections(self):
        self.assertNotIn(STDOUT_MARKER, HANGING_CHILD)
        self.assertNotIn(STDERR_MARKER, HANGING_CHILD)
        result, error, log = self.call([sys.executable, "-c", HANGING_CHILD], timeout=2)
        self.assertIsNone(result)
        self.assertIsNotNone(error, "a timed-out command must raise RuntimeError")
        for text in (error, log):
            self.assertIn("timed out after 2s", text)
            self.assert_streams_in_their_sections(text)

    def test_output_is_reported_only_when_the_exit_is_unexpected(self):
        arguments = [sys.executable, "-c", EXITING_CHILD, "1"]
        result, error, log = self.call(arguments, expected=1)
        self.assertIsNone(error)
        self.assertEqual(log, "")
        self.assertEqual(result.returncode, 1)
        self.assertEqual(result.stdout, STDOUT_MARKER + "\n")
        self.assertEqual(result.stderr, STDERR_MARKER + "\n")
        # The same child judged against a different expected code must be reported in full.
        result, error, log = self.call(arguments, expected=0)
        self.assertIsNone(result)
        self.assert_streams_in_their_sections(log)


if __name__ == "__main__":
    unittest.main()
