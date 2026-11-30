#!/usr/bin/env python3
"""Exercise actual Docker-built artifacts without running the fixture container."""
import json
import os
from pathlib import Path
import platform as host_platform
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
import uuid

PROJECT = Path(__file__).resolve().parents[1]
_ARCH = {
    'x86_64': 'amd64',
    'amd64': 'amd64',
    'aarch64': 'arm64',
    'arm64': 'arm64',
}
_PLATFORM = re.compile(r'^linux/[A-Za-z0-9_.-]+(?:/[A-Za-z0-9_.-]+)?$')
# docker image save --platform was added in Engine 28.0.0 (API 1.48).
# https://docs.docker.com/engine/release-notes/28/
_MIN_SAVE_PLATFORM_ENGINE = (28, 0, 0)


def image_platform():
    """Return linux/<arch> for the host, or INVARUNE_IMAGE_PLATFORM when set."""
    override = os.environ.get('INVARUNE_IMAGE_PLATFORM')
    if override is not None:
        if not _PLATFORM.fullmatch(override):
            raise RuntimeError(
                'INVARUNE_IMAGE_PLATFORM must be linux/<arch>[/variant], got %r' % override)
        return override
    machine = host_platform.machine()
    mapped = _ARCH.get((machine or '').lower())
    if mapped is None:
        raise RuntimeError(
            'Unrecognized image host architecture %r; set INVARUNE_IMAGE_PLATFORM to linux/<arch>[/variant]'
            % machine)
    return 'linux/' + mapped


def scan_command(*arguments):
    """Invoke scan.py with an explicit platform so a multi-manifest archive is unambiguous."""
    return [sys.executable, str(PROJECT / 'scan.py'), *arguments, '--image-platform', image_platform()]


def parse_engine_version(value):
    """Parse a Docker Engine version such as 28.0.0 or 29.4.2-ce into (major, minor, patch)."""
    if not isinstance(value, str) or not value.strip():
        raise RuntimeError('Docker Engine version is missing or empty: %r' % value)
    match = re.match(r'^(\d+)\.(\d+)(?:\.(\d+))?', value.strip())
    if not match:
        raise RuntimeError('Unrecognized Docker Engine version %r' % value)
    return (int(match.group(1)), int(match.group(2)), int(match.group(3) or 0))


def parse_docker_version_output(text):
    """Extract the Server Engine version from `docker version` or `--format` output."""
    if not isinstance(text, str) or not text.strip():
        raise RuntimeError('Docker version output is empty')
    stripped = text.strip()
    if '\n' not in stripped and re.match(r'^\d+\.\d+', stripped):
        return stripped.split()[0]
    parts = re.split(r'(?im)^Server:\s*', text, maxsplit=1)
    if len(parts) > 1:
        match = re.search(r'(?im)^\s*Version:\s+(\S+)', parts[1])
        if match:
            return match.group(1)
    raise RuntimeError('Could not parse Docker Engine version from docker version output')


def engine_supports_save_platform(version):
    """True when Engine is 28.0.0 or later and `docker image save --platform` exists."""
    if isinstance(version, str):
        version = parse_engine_version(version)
    return version >= _MIN_SAVE_PLATFORM_ENGINE


def image_scan_mode(engine_version):
    """runtime: scan.py --image (save --platform). archive: save without --platform, reader selects."""
    if engine_supports_save_platform(engine_version):
        return 'runtime'
    return 'archive'


def read_docker_engine_version(docker):
    formatted = command([docker, 'version', '--format', '{{.Server.Version}}'])
    version = (formatted.stdout or '').strip()
    if version:
        parse_engine_version(version)
        return version.split()[0]
    listing = command([docker, 'version'])
    version = parse_docker_version_output(listing.stdout or '')
    parse_engine_version(version)
    return version


def _text(stream):
    if stream is None:
        return ''
    return stream.decode('utf-8', 'replace') if isinstance(stream, bytes) else stream


def _report_unexpected(arguments, outcome, stdout, stderr):
    """Print the sanitized argv, the outcome and the full captured output, and return the error message."""
    # The argv holds only executables, image tags and temporary paths; no environment values are passed on it.
    message = '\n'.join([
        'Validation command failed: %s (%s)' % (arguments[0], outcome),
        'argv: ' + ' '.join(str(argument) for argument in arguments),
        '--- stdout ---', _text(stdout).rstrip('\n'),
        '--- stderr ---', _text(stderr).rstrip('\n'),
        '--- end of command output ---'])
    print(message, file=sys.stderr, flush=True)
    return message


def _print_archive_summary(archive):
    """Print a bounded index.json/manifest.json summary; never layer or config blobs."""
    try:
        archive = Path(archive)
        print('Saved image archive: %s (%d bytes)' % (archive, archive.stat().st_size), flush=True)
        with tarfile.open(archive, 'r:*') as tf:
            names = tf.getnames()
            preview = names[:40]
            suffix = ' ...' if len(names) > 40 else ''
            print('Archive members (%d): %s%s' % (len(names), ', '.join(preview), suffix), flush=True)
            for member in ('index.json', 'manifest.json'):
                try:
                    info = tf.getmember(member)
                except KeyError:
                    print('%s: not present' % member, flush=True)
                    continue
                reader = tf.extractfile(info)
                if reader is None:
                    print('%s: not a regular file' % member, flush=True)
                    continue
                limit = 65536
                data = reader.read(limit + 1)
                truncated = len(data) > limit
                data = data[:limit]
                heading = '--- %s (%d bytes%s) ---' % (member, info.size, ', truncated' if truncated else '')
                print(heading, flush=True)
                if not truncated:
                    try:
                        print(json.dumps(json.loads(data.decode('utf-8')), indent=2, sort_keys=True), flush=True)
                        continue
                    except (UnicodeDecodeError, json.JSONDecodeError, ValueError):
                        pass
                print(data.decode('utf-8', 'replace') + (' ... [truncated]' if truncated else ''), flush=True)
    except (OSError, tarfile.TarError, ValueError) as error:
        print('Could not summarize image archive: %s' % error, file=sys.stderr, flush=True)


def command(arguments, *, timeout=120, expected=0):
    try:
        result = subprocess.run(arguments, capture_output=True, text=True, timeout=timeout)
    except subprocess.TimeoutExpired as error:
        raise RuntimeError(_report_unexpected(arguments, 'timed out after %ss' % timeout, error.stdout, error.stderr)) from error
    if result.returncode != expected:
        raise RuntimeError(_report_unexpected(
            arguments, 'exit %s, expected %s' % (result.returncode, expected), result.stdout, result.stderr))
    return result


def _package_fixture_executable(destination):
    """Copy a host executable into the image context; it is never run by this validator.

    /bin/true is used when present. Otherwise the current Python executable is
    packaged, so the validator can run on hosts that have no /bin/true.
    """
    for candidate in ('/bin/true', '/usr/bin/true', sys.executable):
        if candidate and os.path.isfile(candidate):
            shutil.copyfile(candidate, destination)
            return
    raise RuntimeError('No host executable is available to package as the image fixture binary')


def _scan_built(docker, tag, archive, mode, *scan_args, resave=False):
    """Build a scan.py argv: --image when save --platform is available, otherwise --image-archive."""
    if mode == 'runtime':
        return scan_command('--image', tag, *scan_args)
    if resave or not Path(archive).exists():
        command([docker, 'image', 'save', '--output', str(archive), tag])
    return scan_command('--image-archive', str(archive), *scan_args)


def main():
    docker = shutil.which('docker')
    if not docker:
        raise RuntimeError('Docker is required for this integration validation')
    engine_version = read_docker_engine_version(docker)
    mode = image_scan_mode(engine_version)
    if mode == 'archive':
        print('Docker Engine %s is older than 28.0.0; docker image save --platform is unavailable. '
              'Saving without --platform and selecting one image with --image-platform.' % engine_version,
              flush=True)
    tag = 'nimeshbuild-image-scan-test:' + uuid.uuid4().hex
    built = False
    with tempfile.TemporaryDirectory(prefix='image-cli-validation-') as temporary:
        root = Path(temporary)
        context = root / 'context'
        context.mkdir()
        (context / 'Dockerfile').write_text('''FROM scratch
COPY worker.py /app/dist/worker.py
COPY old.env /app/.env
COPY replacement.env /app/.env
COPY worker-binary /app/worker-binary
ENV SERVICE_API_KEY=syntheticImageConfigCredential0123456789
USER 1000
ENTRYPOINT ["/app/worker-binary"]
''', encoding='utf-8')
        (context / 'worker.py').write_text('import os\nos.system(user_input)\n', encoding='utf-8')
        (context / 'old.env').write_text('API_KEY=syntheticRetainedLayerCredential987654321\n', encoding='utf-8')
        (context / 'replacement.env').write_text('LOG_LEVEL=info\n', encoding='utf-8')
        # A real native executable is packaged, but never executed by this test.
        _package_fixture_executable(context / 'worker-binary')
        try:
            command([docker, 'build', '--network=none', '--pull=false', '--tag', tag, str(context)], timeout=180)
            built = True
            # Save before the first scan so CI still records the archive layout if the scan exits 2.
            archive = root / 'built-image.tar'
            command([docker, 'image', 'save', '--output', str(archive), tag])
            _print_archive_summary(archive)
            output = root / 'reference-report'
            invocation = _scan_built(docker, tag, archive, mode, '--output', str(output), '--summary-json')
            result = command(invocation, expected=1)
            summary = json.loads(result.stdout)
            report = json.loads((output / 'report.json').read_text(encoding='utf-8'))
            selected_platform = report['image']['identity']['platform']
            assert selected_platform == image_platform() or selected_platform.startswith(image_platform() + '/')
            print('Selected image platform: %s' % selected_platform, flush=True)
            assert summary['image']['container_started'] is False
            assert report['summary']['coverage_gaps'] == 0, report['coverage']['errors']
            assert any(item['rule_id'] == 'AI003' and item['path'] == 'rootfs/app/dist/worker.py' for item in report['findings'])
            assert any(item['rule_id'] == 'AI010' and item['image_context'] == 'runtime_configuration' for item in report['findings'])
            assert any(item['rule_id'] == 'AI010' and item['image_context'] == 'retained_layer' for item in report['findings'])
            assert report['image']['binary_logic_analyzed'] is False
            archive_output = root / 'archive-report'
            command(scan_command('--image-archive', str(archive), '--output', str(archive_output)), expected=1)
            archive_report = json.loads((archive_output / 'report.json').read_text(encoding='utf-8'))
            assert report['image']['identity']['config_digest'] == archive_report['image']['identity']['config_digest']
            assert report['findings'] == archive_report['findings']
            # Apply user policy after the same actual runtime image has been read.
            review_config = root / 'trusted-review.json'
            review_config.write_text(json.dumps({'schema_version': '1.0', 'rules': {
                item['rule_id']: {'status': 'justified', 'reason': 'Synthetic built-image review fixture only.'}
                for item in report['findings']}}), encoding='utf-8')
            reviewed_output = root / 'reviewed-reference-report'
            command(_scan_built(docker, tag, archive, mode, '--output', str(reviewed_output),
                                '--review-config', str(review_config)))
            reviewed = json.loads((reviewed_output / 'report.json').read_text(encoding='utf-8'))
            assert reviewed['summary']['open_findings'] == 0
            assert reviewed['summary']['justified_findings'] == len(report['findings'])
            assert {f['id'] for f in reviewed['findings']} == {f['id'] for f in report['findings']}
            assert reviewed['image']['container_started'] is False
            for directory in (output, archive_output, reviewed_output):
                for path in directory.glob('report.*'):
                    content = path.read_text(encoding='utf-8')
                    assert 'syntheticImageConfigCredential0123456789' not in content
                    assert 'syntheticRetainedLayerCredential987654321' not in content
            # Verify the source-free, metadata-only path on an actual built image.
            (context / 'Dockerfile').write_text('FROM scratch\nCOPY worker-binary /app/worker\nUSER 1000\nENTRYPOINT ["/app/worker"]\n', encoding='utf-8')
            command([docker, 'build', '--network=none', '--pull=false', '--tag', tag, str(context)], timeout=180)
            result = command(_scan_built(docker, tag, archive, mode, '--output', str(root / 'binary-report'), '--summary-json',
                                         resave=True))
            binary = json.loads(result.stdout)
            assert binary['image']['analysis_scope'] == 'metadata_only'
            assert binary['summary']['packaged_source_files_inspected'] == 0
            assert binary['image']['binary_logic_analyzed'] is False
            print('Actual Docker validation passed: local reference, saved archive, retained secrets, packaged source, review dispositions, binary-only scope, no container execution.')
        finally:
            if built:
                subprocess.run([docker, 'image', 'rm', '--force', tag], capture_output=True, timeout=30)
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
