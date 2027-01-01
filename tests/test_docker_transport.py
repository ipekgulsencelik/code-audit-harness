"""Transport and preflight tests use mocks, not a Docker daemon."""
import json
import stat
import subprocess
import sys
from pathlib import Path
from typing import Any
import unittest
from unittest.mock import Mock, patch

from codeaudit.domain.sandbox import SandboxPolicy
from codeaudit.infrastructure.docker_preflight import inspect_prerequisites, validate_daemon_info
from codeaudit.infrastructure.docker_transport import DockerTransportError, LocalDockerInspector, _decode, _failure_category, _invoke_local, _read_bounded, _run_readonly


IMAGE = "docker.io/library/python@sha256:" + "a" * 64
IDENTITY = "sha256:" + "b" * 64
INFO = {"OSType": "linux", "Architecture": "x86_64", "ServerVersion": "28.0.1",
        "KernelVersion": "6.8.0", "MemoryLimit": True, "SwapLimit": True,
        "CpuCfsQuota": True, "PidsLimit": True, "CgroupVersion": "2",
        "SecurityOptions": ["name=seccomp,profile=builtin"]}


class DockerTransportTest(unittest.TestCase):
    def test_info_uses_fixed_readonly_command(self):
        with patch("codeaudit.infrastructure.docker_transport._run_readonly",
                   return_value=json.dumps(INFO).encode()) as run:
            self.assertEqual(LocalDockerInspector().info(), INFO)
        run.assert_called_once_with(("info", "--format", "{{json .}}"))

    def test_image_inspect_uses_approved_reference(self):
        document = [{"Id": IDENTITY, "RepoDigests": [IMAGE], "Os": "linux",
                     "Architecture": "amd64", "Config": {"Volumes": None}}]
        with patch("codeaudit.infrastructure.docker_transport._run_readonly",
                   return_value=json.dumps(document).encode()) as run:
            self.assertEqual(LocalDockerInspector().image_identity(SandboxPolicy(IMAGE)), IDENTITY)
        run.assert_called_once_with(("image", "inspect", IMAGE))

    def test_invalid_json_rejected(self):
        with self.assertRaises(DockerTransportError):
            _decode(b"not json")

    def test_prerequisites_do_not_claim_runtime(self):
        inspector = Mock()
        inspector.info.return_value = INFO
        inspector.image_identity.return_value = IDENTITY
        result = inspect_prerequisites(SandboxPolicy(IMAGE), inspector)
        self.assertEqual(result["status"], "prerequisites-reported")
        self.assertFalse(result["runtime_verified"])
        self.assertFalse(result["execution_performed"])
        self.assertFalse(result["quality_gate_passed"])

    def test_reject_unsupported_daemon(self):
        overrides: tuple[dict[str, object], ...] = (
            {"OSType": "windows"}, {"Architecture": "arm64"},
            {"ServerVersion": "24.0"}, {"KernelVersion": "5.11"},
            {"MemoryLimit": False}, {"SwapLimit": False},
            {"CpuCfsQuota": False}, {"PidsLimit": False},
            {"CgroupVersion": "1"}, {"SecurityOptions": []},
            {"SecurityOptions": ["name=seccomp,profile=unconfined"]},
        )
        for override in overrides:
            with self.subTest(override=override), self.assertRaises(DockerTransportError):
                validate_daemon_info({**INFO, **override})

    def test_preflight_minimum_versions_and_kernel_suffixes(self):
        for server, kernel in (("25.0", "5.12"), ("25.0.1", "5.12.0"),
                               ("25.1", "5.12-custom"), ("26.0", "6.0")):
            with self.subTest(server=server, kernel=kernel):
                inspector = Mock()
                inspector.info.return_value = {**INFO, "ServerVersion": server, "KernelVersion": kernel}
                inspector.image_identity.return_value = IDENTITY
                result = inspect_prerequisites(SandboxPolicy(IMAGE), inspector)
                self.assertEqual(result["status"], "prerequisites-reported")
        for server, kernel in (("24.99", "5.12"), ("25.0", "5.11.99"),
                               ("25", "5.12"), ("25.0", "5.12bad"),
                               ("10000.0", "5.12"), ("25.0", "5.10000")):
            with self.subTest(server=server, kernel=kernel), self.assertRaisesRegex(
                    DockerTransportError, "Required Docker or kernel version unavailable"):
                validate_daemon_info({**INFO, "ServerVersion": server, "KernelVersion": kernel})

    def test_preflight_failure_order(self):
        cases: tuple[tuple[dict[str, object], str], ...] = (
            ({"OSType": "windows", "ServerVersion": "bad", "MemoryLimit": False},
             "Linux amd64 daemon required"),
            ({"ServerVersion": "bad", "MemoryLimit": False, "CgroupVersion": "1"},
             "Required Docker or kernel version unavailable"),
            ({"MemoryLimit": False, "CgroupVersion": "1", "SecurityOptions": []},
             "Required resource limit support unavailable"),
            ({"CgroupVersion": "1", "SecurityOptions": []}, "Cgroup v2 required"),
            ({"SecurityOptions": [1]}, "Security options unavailable"),
            ({"SecurityOptions": []}, "Seccomp evidence unavailable"),
        )
        for override, message in cases:
            with self.subTest(override=override), self.assertRaisesRegex(DockerTransportError, message):
                validate_daemon_info({**INFO, **override})

    def test_preflight_resource_flags_require_exact_booleans(self):
        for flag in ("MemoryLimit", "SwapLimit", "CpuCfsQuota", "PidsLimit"):
            with self.subTest(flag=flag), self.assertRaisesRegex(
                    DockerTransportError, "Required resource limit support unavailable"):
                validate_daemon_info({**INFO, flag: 1})

    def test_failed_preflight_does_not_inspect_image(self):
        inspector = Mock()
        inspector.info.return_value = {}
        with self.assertRaises(DockerTransportError):
            inspect_prerequisites(SandboxPolicy(IMAGE), inspector)
        inspector.image_identity.assert_not_called()

    def test_invalid_image_id_rejected(self):
        inspector = Mock()
        inspector.info.return_value = INFO
        inspector.image_identity.return_value = "bad"
        with self.assertRaises(DockerTransportError):
            inspect_prerequisites(SandboxPolicy(IMAGE), inspector)

    def test_non_linux_never_invokes_docker(self):
        with patch("codeaudit.infrastructure.docker_transport.sys.platform", "win32"):
            with patch("subprocess.Popen") as popen:
                with self.assertRaises(DockerTransportError):
                    LocalDockerInspector().info()
                popen.assert_not_called()

    def test_missing_socket_never_invokes_docker(self):
        with patch("codeaudit.infrastructure.docker_transport.sys.platform", "linux"):
            with patch.object(Path, "stat", side_effect=FileNotFoundError):
                with patch("subprocess.Popen") as popen:
                    with self.assertRaises(DockerTransportError):
                        LocalDockerInspector().info()
                    popen.assert_not_called()


    def test_transport_rejects_mutating_commands(self):
        for args in (("start", "container"), ("run", IMAGE), ("pull", IMAGE),
                     ("image", "inspect", "python:latest"), ("container", "rm", "id")):
            with self.subTest(args=args), patch("subprocess.Popen") as popen:
                with self.assertRaises(DockerTransportError):
                    _run_readonly(args)
                popen.assert_not_called()

    @unittest.skipUnless(sys.platform == "linux", "Linux pipe selector required")
    def test_bounded_read_with_trusted_fixture(self):
        with subprocess.Popen([sys.executable, "-I", "-c", "print('fixture')"],
                              stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, shell=False) as process:
            self.assertEqual(_read_bounded(process, 5, 32), b"fixture\n")

    @unittest.skipUnless(sys.platform == "linux", "Linux pipe selector required")
    def test_oversized_response_rejected(self):
        with subprocess.Popen([sys.executable, "-I", "-c", "print('x' * 64)"],
                              stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, shell=False) as process:
            try:
                with self.assertRaises(DockerTransportError):
                    _read_bounded(process, 5, 16)
            finally:
                if process.poll() is None:
                    process.kill()

    def test_api_pin_applies_only_to_image_inspection(self):
        transport = "codeaudit.infrastructure.docker_transport"
        for args in (("info", "--format", "{{json .}}"), ("image", "inspect", IMAGE)):
            with self.subTest(args=args), patch(transport + ".sys.platform", "linux"), patch(
                    transport + ".Path.stat", return_value=Mock(st_mode=stat.S_IFSOCK)), patch(
                    transport + ".tempfile.TemporaryDirectory") as temp, patch(
                    transport + ".subprocess.Popen") as popen, patch(
                    transport + "._read_bounded", return_value=b"fixture"):
                temp.return_value.__enter__.return_value = "/fixture"
                popen.return_value.__enter__.return_value.poll.return_value = 0
                self.assertEqual(_run_readonly(args), b"fixture")
                env = popen.call_args.kwargs["env"]
                if args[0] == "image":
                    self.assertEqual(env["DOCKER_API_VERSION"], "1.44")
                else:
                    self.assertNotIn("DOCKER_API_VERSION", env)

    def test_invocation_preserves_private_process_configuration(self):
        transport = "codeaudit.infrastructure.docker_transport"
        args = ("image", "inspect", IMAGE)
        with patch(transport + ".sys.platform", "linux"), patch(
                transport + ".Path.stat", return_value=Mock(st_mode=stat.S_IFSOCK)), patch(
                transport + ".tempfile.TemporaryDirectory") as temp, patch(
                transport + ".subprocess.Popen") as popen, patch(
                transport + "._read_bounded", return_value=b"fixture") as reader:
            temp.return_value.__enter__.return_value = "/fixture"
            process = popen.return_value.__enter__.return_value
            process.poll.return_value = 0
            self.assertEqual(_invoke_local(args, timeout=3), b"fixture")
            temp.assert_called_once_with(prefix="codeaudit-docker-")
            popen.assert_called_once_with(
                ["/usr/bin/docker", "--config", "/fixture", "--host", "unix:///var/run/docker.sock", *args],
                cwd="/fixture", env={"PATH": "/usr/bin:/bin", "HOME": "/fixture", "LANG": "C",
                                      "DOCKER_API_VERSION": "1.44"},
                stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE, shell=False,
            )
            reader.assert_called_once_with(process, 3, 1_048_576)
            process.kill.assert_not_called()
            popen.return_value.__exit__.assert_called_once_with(None, None, None)
            temp.return_value.__exit__.assert_called_once_with(None, None, None)

    def test_read_failure_kills_running_process_before_context_cleanup(self):
        transport = "codeaudit.infrastructure.docker_transport"
        cases = (
            (DockerTransportError("fixture", "output-limit"), "output-limit"),
            (subprocess.TimeoutExpired("fixture", 3), "timeout"),
            (OSError("fixture"), "transport-failure"),
        )
        for original, category in cases:
            with self.subTest(category=category), patch(transport + ".sys.platform", "linux"), patch(
                    transport + ".Path.stat", return_value=Mock(st_mode=stat.S_IFSOCK)), patch(
                    transport + ".tempfile.TemporaryDirectory") as temp, patch(
                    transport + ".subprocess.Popen") as popen, patch(
                    transport + "._read_bounded", side_effect=original):
                temp.return_value.__enter__.return_value = "/fixture"
                process = popen.return_value.__enter__.return_value
                process.poll.return_value = None
                cleanup = Mock()
                cleanup.attach_mock(process.kill, "kill")
                cleanup.attach_mock(popen.return_value.__exit__, "process_exit")
                cleanup.attach_mock(temp.return_value.__exit__, "config_exit")
                with self.assertRaises(DockerTransportError) as failure:
                    _invoke_local(("info", "--format", "{{json .}}"), timeout=3)
                self.assertEqual(failure.exception.category, category)
                if isinstance(original, DockerTransportError):
                    self.assertIs(failure.exception, original)
                else:
                    self.assertIs(failure.exception.__cause__, original)
                self.assertEqual([call[0] for call in cleanup.mock_calls],
                                 ["kill", "process_exit", "config_exit"])

    def test_image_inspect_reports_fixed_validation_reason(self):
        document = [{"Id": IDENTITY, "RepoDigests": [IMAGE], "Os": "linux",
                     "Architecture": "amd64", "Config": {}}]
        with patch("codeaudit.infrastructure.docker_transport._run_readonly",
                   return_value=json.dumps(document).encode()):
            with self.assertRaisesRegex(DockerTransportError, "volume evidence absent"):
                LocalDockerInspector().image_identity(SandboxPolicy(IMAGE))

    @unittest.skipUnless(sys.platform == "linux", "Linux pipe selector required")
    def test_stderr_is_classified_without_raw_text(self):
        code = "import sys; sys.stderr.write('invalid mount config: private fixture'); sys.exit(1)"
        with subprocess.Popen([sys.executable, "-I", "-c", code], stdout=subprocess.PIPE,
                              stderr=subprocess.PIPE, shell=False) as process:
            with self.assertRaises(DockerTransportError) as failure:
                _read_bounded(process, 5, 128)
            self.assertEqual(failure.exception.category, "mount-rejected")
            self.assertNotIn("private fixture", str(failure.exception))

    @unittest.skipUnless(sys.platform == "linux", "Linux pipe selector required")
    def test_combined_docker_stream_limit(self):
        code = "import sys; sys.stdout.write('a' * 24); sys.stderr.write('b' * 24)"
        with subprocess.Popen([sys.executable, "-I", "-c", code], stdout=subprocess.PIPE,
                              stderr=subprocess.PIPE, shell=False) as process:
            try:
                with self.assertRaises(DockerTransportError) as failure:
                    _read_bounded(process, 5, 32)
                self.assertEqual(failure.exception.category, "output-limit")
            finally:
                if process.poll() is None:
                    process.kill()

    @unittest.skipUnless(sys.platform == "linux", "Linux pipe selector required")
    def test_successful_stdout_does_not_include_stderr(self):
        code = "import sys; sys.stderr.write('fixture warning'); print('fixture')"
        with subprocess.Popen([sys.executable, "-I", "-c", code], stdout=subprocess.PIPE,
                              stderr=subprocess.PIPE, shell=False) as process:
            self.assertEqual(_read_bounded(process, 5, 128), b"fixture\n")

    def test_mount_failure_categories_are_specific(self):
        cases = (
            (b"invalid mount config: bind source path does not exist: fixture", "mount-source-missing"),
            (b"invalid mount config: bind-recursive=readonly requires bind-propagation=rprivate", "mount-propagation-rejected"),
            (b"invalid mount config: recursively read-only unsupported", "mount-recursive-readonly-rejected"),
            (b"invalid mount config: other", "mount-rejected"),
        )
        for message, category in cases:
            with self.subTest(category=category):
                self.assertEqual(_failure_category(message), category)

    def test_invalid_command_deadlines_rejected_before_process(self):
        values: tuple[Any, ...] = (True, 0, -1, 11, "3", None)
        for value in values:
            with self.subTest(value=value), patch("subprocess.Popen") as popen:
                with self.assertRaises(DockerTransportError):
                    _invoke_local(("container", "wait", "a" * 64), timeout=value)
                popen.assert_not_called()
