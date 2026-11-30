"""The built-image validator surfaces the scanner's output whenever a command exits unexpectedly.

The child builds its markers at runtime, so the literal marker text never appears in the argv that the
wrapper echoes. Each marker must show up in its own stream section and not in the argv line.
"""
import contextlib
import importlib.util
import io
import json
import os
from pathlib import Path
import sys
import unittest
from unittest.mock import patch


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

    def test_scan_invocations_select_an_explicit_linux_platform(self):
        with patch.dict(os.environ, {}, clear=False):
            os.environ.pop("INVARUNE_IMAGE_PLATFORM", None)
            with patch.object(validator.host_platform, "machine", return_value="x86_64"):
                arguments = validator.scan_command("--image", "fixture:latest", "--summary-json")
        self.assertEqual(arguments[0], sys.executable)
        self.assertTrue(str(arguments[1]).endswith("scan.py"))
        self.assertIn("--image-platform", arguments)
        self.assertEqual(arguments[arguments.index("--image-platform") + 1], "linux/amd64")
        self.assertNotIn("linux/amd64", arguments[:arguments.index("--image-platform")])

    def _without_override(self):
        environ = os.environ.copy()
        environ.pop("INVARUNE_IMAGE_PLATFORM", None)
        return patch.dict(os.environ, environ, clear=True)

    def test_image_platform_maps_known_architectures(self):
        for machine, expected in (
            ("x86_64", "linux/amd64"),
            ("AMD64", "linux/amd64"),
            ("aarch64", "linux/arm64"),
            ("arm64", "linux/arm64"),
        ):
            with self.subTest(machine=machine):
                with self._without_override(), patch.object(validator.host_platform, "machine", return_value=machine):
                    self.assertEqual(validator.image_platform(), expected)

    def test_image_platform_rejects_unknown_architectures(self):
        for machine in ("armv7l", "ppc64le", "s390x", "riscv64", "i686", ""):
            with self.subTest(machine=machine):
                with self._without_override(), patch.object(validator.host_platform, "machine", return_value=machine):
                    with self.assertRaisesRegex(RuntimeError, r"Unrecognized image host architecture %s" % (repr(machine))):
                        validator.image_platform()

    def test_image_platform_override_is_validated_and_honored(self):
        with patch.object(validator.host_platform, "machine", return_value="x86_64"):
            with patch.dict(os.environ, {"INVARUNE_IMAGE_PLATFORM": "linux/arm64/v8"}):
                self.assertEqual(validator.image_platform(), "linux/arm64/v8")
            with patch.dict(os.environ, {"INVARUNE_IMAGE_PLATFORM": "linux/amd64"}):
                self.assertEqual(validator.image_platform(), "linux/amd64")
            for invalid in ("", "amd64", "windows/amd64", "linux/", "linux/amd64/v1/extra", "LINUX/amd64"):
                with self.subTest(override=invalid):
                    with patch.dict(os.environ, {"INVARUNE_IMAGE_PLATFORM": invalid}):
                        with self.assertRaisesRegex(RuntimeError, "INVARUNE_IMAGE_PLATFORM"):
                            validator.image_platform()

    def test_engine_version_gate_with_stand_in_docker_versions(self):
        self.assertEqual(validator.parse_engine_version("28.0.0"), (28, 0, 0))
        self.assertEqual(validator.parse_engine_version("29.4.2"), (29, 4, 2))
        self.assertEqual(validator.parse_engine_version("27.5.1"), (27, 5, 1))
        self.assertEqual(validator.parse_engine_version("28.0.0-ce"), (28, 0, 0))
        self.assertTrue(validator.engine_supports_save_platform("28.0.0"))
        self.assertTrue(validator.engine_supports_save_platform("29.4.2"))
        self.assertFalse(validator.engine_supports_save_platform("27.5.1"))
        self.assertFalse(validator.engine_supports_save_platform("25.0.8"))
        self.assertEqual(validator.image_scan_mode("29.4.2"), "runtime")
        self.assertEqual(validator.image_scan_mode("28.0.0"), "runtime")
        self.assertEqual(validator.image_scan_mode("27.5.1"), "archive")
        listing = (
            "Client: Docker Engine - Community\n"
            " Version:           27.5.1\n"
            "Server: Docker Engine - Community\n"
            " Engine:\n"
            "  Version:          27.5.1\n"
        )
        self.assertEqual(validator.parse_docker_version_output(listing), "27.5.1")
        self.assertFalse(validator.engine_supports_save_platform(
            validator.parse_docker_version_output(listing)))
        self.assertEqual(validator.parse_docker_version_output("29.4.2\n"), "29.4.2")
        with self.assertRaisesRegex(RuntimeError, r"Unrecognized Docker Engine version 'not-a-version'"):
            validator.parse_engine_version("not-a-version")
        with self.assertRaisesRegex(RuntimeError, "missing or empty"):
            validator.parse_engine_version("")

    def _run_validator_main(self, *, machine, engine_version, expected_platform):
        """Drive main() with a fake docker and scan.py; return every scan.py argv."""
        scans = []
        digest = "sha256:" + "a" * 64
        findings = [
            {"id": "f1", "rule_id": "AI003", "path": "rootfs/app/dist/worker.py", "image_context": "final_filesystem"},
            {"id": "f2", "rule_id": "AI010", "path": "rootfs/cfg", "image_context": "runtime_configuration"},
            {"id": "f3", "rule_id": "AI010", "path": "rootfs/old", "image_context": "retained_layer"},
        ]

        def write_report(directory, *, reviewed=False, binary=False):
            directory = Path(directory)
            directory.mkdir(parents=True, exist_ok=True)
            if reviewed:
                report = {
                    "summary": {"coverage_gaps": 0, "open_findings": 0, "justified_findings": len(findings)},
                    "coverage": {"errors": []},
                    "findings": findings,
                    "image": {"container_started": False, "binary_logic_analyzed": False,
                              "identity": {"platform": expected_platform, "config_digest": digest}},
                }
            else:
                report = {
                    "summary": {"coverage_gaps": 0, "open_findings": len(findings), "justified_findings": 0,
                                "packaged_source_files_inspected": 0},
                    "coverage": {"errors": []},
                    "findings": findings,
                    "image": {"container_started": False, "binary_logic_analyzed": False,
                              "analysis_scope": "metadata_only" if binary else "packaged_source_and_metadata",
                              "identity": {"platform": expected_platform, "config_digest": digest}},
                }
            (directory / "report.json").write_text(json.dumps(report), encoding="utf-8")
            return report

        def fake_command(arguments, *, timeout=120, expected=0):
            arguments = list(arguments)
            if any(str(item).endswith("scan.py") for item in arguments):
                scans.append(arguments)
                output = Path(arguments[arguments.index("--output") + 1])
                reviewed = "--review-config" in arguments
                binary = output.name == "binary-report"
                write_report(output, reviewed=reviewed, binary=binary)
                if binary:
                    stdout = json.dumps({
                        "image": {"analysis_scope": "metadata_only", "binary_logic_analyzed": False,
                                  "container_started": False},
                        "summary": {"packaged_source_files_inspected": 0},
                    })
                else:
                    stdout = json.dumps({"image": {"container_started": False}})
                result = type("R", (), {})()
                result.returncode = expected
                result.stdout = stdout
                result.stderr = ""
                return result
            result = type("R", (), {})()
            result.returncode = 0
            result.stderr = ""
            if len(arguments) >= 2 and arguments[1] == "version":
                result.stdout = engine_version + "\n"
            else:
                result.stdout = ""
            if "save" in arguments and "--output" in arguments:
                import tarfile
                archive = Path(arguments[arguments.index("--output") + 1])
                buf = io.BytesIO()
                with tarfile.open(fileobj=buf, mode="w"):
                    pass
                archive.write_bytes(buf.getvalue())
            if expected not in (0, result.returncode):
                raise AssertionError("unexpected expected=%s for %s" % (expected, arguments))
            return result

        missing = {os.path.normpath(path) for path in ("/bin/true", "/usr/bin/true")}
        real_isfile = validator.os.path.isfile
        real_copyfile = validator.shutil.copyfile

        def hidden_isfile(path):
            if os.path.normpath(str(path)) in missing:
                return False
            return real_isfile(path)

        def hidden_copyfile(src, dst, *args, **kwargs):
            if os.path.normpath(str(src)) in missing:
                raise FileNotFoundError(src)
            return real_copyfile(src, dst, *args, **kwargs)

        with self._without_override(), \
                patch.object(validator.host_platform, "machine", return_value=machine), \
                patch.object(validator.shutil, "which", return_value="/usr/bin/docker"), \
                patch.object(validator, "command", side_effect=fake_command), \
                patch.object(validator.subprocess, "run", return_value=type("R", (), {"returncode": 0, "stdout": "", "stderr": ""})()), \
                patch.object(validator.os.path, "isfile", hidden_isfile), \
                patch.object(validator.shutil, "copyfile", hidden_copyfile):
            exit_code = validator.main()
        self.assertEqual(exit_code, 0)
        return scans

    def test_every_scan_invocation_carries_literal_platform_under_faked_aarch64(self):
        scans = self._run_validator_main(machine="aarch64", engine_version="29.4.2", expected_platform="linux/arm64")
        self.assertEqual(len(scans), 4)
        for arguments in scans:
            self.assertTrue(str(arguments[1]).endswith("scan.py"))
            self.assertIn("--image-platform", arguments)
            self.assertEqual(arguments[arguments.index("--image-platform") + 1], "linux/arm64")
        kinds = []
        for arguments in scans:
            if "--image-archive" in arguments:
                kinds.append("archive")
            elif "--image" in arguments:
                kinds.append("image")
            else:
                kinds.append("unknown")
        self.assertEqual(kinds, ["image", "archive", "image", "image"])

    def test_old_engine_falls_back_to_archive_reader_without_save_platform(self):
        scans = self._run_validator_main(machine="aarch64", engine_version="27.5.1", expected_platform="linux/arm64")
        self.assertEqual(len(scans), 4)
        for arguments in scans:
            self.assertTrue(str(arguments[1]).endswith("scan.py"))
            self.assertIn("--image-platform", arguments)
            self.assertEqual(arguments[arguments.index("--image-platform") + 1], "linux/arm64")
            self.assertIn("--image-archive", arguments)
            self.assertNotIn("--image", arguments)


if __name__ == "__main__":
    unittest.main()
