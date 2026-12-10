"""Sandbox runner tests use fake Docker operations; no daemon is contacted."""
import contextlib
import io
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import Mock, patch

from codeaudit import sandbox_cli
from codeaudit.domain.sandbox import SandboxPolicy
from codeaudit.infrastructure.docker_plan import TEST_COMMANDS, TMPFS
from codeaudit.infrastructure.docker_runtime import (
    LocalDockerContainers, _prepare_workspace, run_tests_in_sandbox, verify_container_config)
from codeaudit.infrastructure.docker_transport import (
    DockerOutputLimitError, DockerTimeoutError, DockerTransportError)


IMAGE = "docker.io/library/python@sha256:" + "a" * 64
IMAGE_ID = "sha256:" + "b" * 64
CID = "c" * 64
INFO = {"OSType": "linux", "Architecture": "x86_64", "ServerVersion": "28.0",
        "KernelVersion": "6.8.0", "MemoryLimit": True, "SwapLimit": True,
        "CpuCfsQuota": True, "PidsLimit": True, "CgroupVersion": "2",
        "SecurityOptions": ["name=seccomp,profile=builtin"]}


def container_document(policy, name, source, exit_code=0, oom=False):
    memory = policy.memory_mib * 1024 * 1024
    return {
        "Image": IMAGE_ID, "Name": "/" + name,
        "Config": {"User": "65532:65532"},
        "HostConfig": {
            "NetworkMode": "none", "ReadonlyRootfs": True, "Privileged": False,
            "CapDrop": ["ALL"], "CapAdd": None,
            "SecurityOpt": ["no-new-privileges=true"],
            "Memory": memory, "MemorySwap": memory,
            "NanoCpus": policy.cpu_millis * 1_000_000, "PidsLimit": policy.pids,
            "IpcMode": "private", "PidMode": "", "UTSMode": "", "UsernsMode": "",
            "Binds": None, "Devices": [], "VolumesFrom": None, "PortBindings": {},
            "PublishAllPorts": False, "RestartPolicy": {"Name": "no"},
            "Tmpfs": {"/tmp": TMPFS},
        },
        "Mounts": [{"Type": "bind", "Source": source, "Destination": "/workspace", "RW": False}],
        "State": {"Status": "exited", "ExitCode": exit_code, "OOMKilled": oom},
    }


class FakeContainers:
    def __init__(self, policy):
        self.policy = policy
        self.calls = []
        self.output = b"....\nRan 4 tests in 0.01s\n\nOK\n"
        self.exit_code = 0
        self.oom = False
        self.overrides = {}
        self.create_error = None
        self.start_error = None
        self.cleanup_ok = True
        self.container_id = CID

    def create(self, args):
        self.calls.append(("create", args))
        self.name = args[2]
        self.source = args[args.index("--mount") + 1].split(",")[1][len("src="):]
        if self.create_error:
            raise self.create_error
        return self.container_id

    def inspect(self, ref):
        self.calls.append(("inspect", ref))
        document = container_document(self.policy, self.name, self.source, self.exit_code, self.oom)
        document["HostConfig"].update(self.overrides)
        return document

    def start_attached(self, container_id, timeout, limit):
        self.calls.append(("start", container_id, timeout, limit))
        if self.start_error:
            raise self.start_error
        return self.output

    def remove(self, ref):
        self.calls.append(("remove", ref))

    def absent(self, name):
        self.calls.append(("absent", name))
        return self.cleanup_ok

    def called(self, kind):
        return [call for call in self.calls if call[0] == kind]


class DockerRuntimeTest(unittest.TestCase):
    def setUp(self):
        self.policy = SandboxPolicy(IMAGE, timeout_seconds=30)
        self.inspector = Mock()
        self.inspector.info.return_value = dict(INFO)
        self.inspector.image_identity.return_value = IMAGE_ID
        self.containers = FakeContainers(self.policy)
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        (self.root / "test_sample.py").write_text("import unittest\n", encoding="utf-8")

    def run_sandbox(self, runner="unittest"):
        return run_tests_in_sandbox(self.policy, self.root, runner, self.inspector, self.containers)

    def assert_incomplete(self, result):
        self.assertEqual(result["status"], "incomplete")
        self.assertTrue(result["reason"])
        self.assertFalse(result["quality_gate_passed"])

    def test_passing_tests(self):
        result = self.run_sandbox()
        self.assertEqual(result["status"], "passed")
        self.assertEqual(result["tests_ran"], 4)
        self.assertEqual(result["files"], 1)
        self.assertTrue(result["container_config_verified"])
        self.assertTrue(result["execution_performed"])
        self.assertTrue(result["cleanup_verified"])
        self.assertFalse(result["quality_gate_passed"])
        self.assertFalse(result["raw_output_retained"])
        self.assertNotIn("output", result)

    def test_container_uses_verified_image_and_fixed_command(self):
        self.run_sandbox()
        (_, args), = self.containers.called("create")
        self.assertIn(IMAGE_ID, args)
        self.assertNotIn(IMAGE, args)
        self.assertEqual(args[args.index(IMAGE_ID) + 1:], TEST_COMMANDS["unittest"])
        self.assertIn("--network=none", args)
        self.assertEqual(self.containers.called("start"), [("start", CID, 30, 1_048_576)])

    def test_failing_tests(self):
        self.containers.exit_code = 1
        self.containers.output = b"F\nRan 1 test in 0.01s\n\nFAILED (failures=1)\n"
        result = self.run_sandbox()
        self.assertEqual(result["status"], "failed")
        self.assertEqual(result["exit_code"], 1)

    def test_missing_docker_is_incomplete(self):
        self.inspector.info.side_effect = DockerTransportError("Docker transport unavailable.")
        result = self.run_sandbox()
        self.assert_incomplete(result)
        self.assertFalse(result["execution_performed"])
        self.assertEqual(self.containers.calls, [])

    def test_unsupported_daemon_is_incomplete(self):
        self.inspector.info.return_value = {**INFO, "CgroupVersion": "1"}
        self.assert_incomplete(self.run_sandbox())
        self.assertEqual(self.containers.calls, [])

    def test_no_python_files_never_creates(self):
        (self.root / "test_sample.py").unlink()
        self.assert_incomplete(self.run_sandbox())
        self.assertEqual(self.containers.calls, [])

    def test_ambiguous_create_still_cleans_by_name(self):
        self.containers.create_error = DockerTimeoutError("timed out")
        result = self.run_sandbox()
        self.assert_incomplete(result)
        name = self.containers.name
        self.assertEqual(self.containers.called("remove"), [("remove", name)])
        self.assertEqual(self.containers.called("absent"), [("absent", name)])
        self.assertFalse(self.containers.called("start"))

    def test_invalid_container_id(self):
        self.containers.container_id = "--privileged"
        self.assert_incomplete(self.run_sandbox())
        self.assertFalse(self.containers.called("start"))

    def test_unverified_controls_never_start(self):
        for override in ({"NetworkMode": "bridge"}, {"ReadonlyRootfs": False},
                         {"Privileged": True}, {"CapAdd": ["NET_ADMIN"]},
                         {"SecurityOpt": ["seccomp=unconfined", "no-new-privileges=true"]},
                         {"Memory": 0}, {"MemorySwap": -1}, {"PidsLimit": None},
                         {"NanoCpus": 0}, {"Binds": ["/:/host"]}, {"PidMode": "host"},
                         {"Tmpfs": {"/tmp": "rw,exec"}}):
            with self.subTest(override=override):
                self.containers = FakeContainers(self.policy)
                self.containers.overrides = override
                result = self.run_sandbox()
                self.assert_incomplete(result)
                self.assertFalse(result["container_config_verified"])
                self.assertFalse(result["execution_performed"])
                self.assertFalse(self.containers.called("start"))
                self.assertTrue(result["cleanup_verified"])

    def test_timeout_is_incomplete(self):
        self.containers.start_error = DockerTimeoutError("timed out")
        result = self.run_sandbox()
        self.assert_incomplete(result)
        self.assertTrue(result["timed_out"])
        self.assertEqual(self.containers.called("remove"), [("remove", self.containers.name)])

    def test_output_limit_is_incomplete(self):
        self.containers.start_error = DockerOutputLimitError("too much")
        result = self.run_sandbox()
        self.assert_incomplete(result)
        self.assertTrue(result["output_truncated"])

    def test_oom_is_incomplete(self):
        self.containers.exit_code = 137
        self.containers.oom = True
        result = self.run_sandbox()
        self.assert_incomplete(result)
        self.assertTrue(result["oom_killed"])

    def test_no_tests_is_incomplete(self):
        for exit_code, output in ((5, b"Ran 0 tests in 0s\n\nNO TESTS RAN\n"),
                                  (0, b"Ran 0 tests in 0s\n\nOK\n"),
                                  (0, b"no summary")):
            with self.subTest(exit_code=exit_code, output=output):
                self.containers = FakeContainers(self.policy)
                self.containers.exit_code = exit_code
                self.containers.output = output
                self.assert_incomplete(self.run_sandbox())

    def test_abnormal_exit_is_incomplete(self):
        self.containers.exit_code = 2
        self.assert_incomplete(self.run_sandbox())

    def test_cleanup_failure_overrides_pass(self):
        self.containers.cleanup_ok = False
        result = self.run_sandbox()
        self.assert_incomplete(result)
        self.assertFalse(result["cleanup_verified"])
        self.assertIn("discard this worker", result["reason"])

    def test_pytest_summary(self):
        self.containers.output = b"...\n3 passed, 1 failed in 0.1s\n"
        self.containers.exit_code = 1
        result = self.run_sandbox("pytest")
        self.assertEqual(result["status"], "failed")
        self.assertEqual(result["tests_ran"], 4)

    def test_oversized_counts_in_output_are_incomplete(self):
        digits = b"9" * 5000
        for runner, output in (("unittest", b"Ran " + digits + b" tests in 0s\n"),
                               ("pytest", digits + b" passed in 0s\n")):
            with self.subTest(runner=runner):
                self.containers = FakeContainers(self.policy)
                self.containers.output = output
                result = self.run_sandbox(runner)
                self.assert_incomplete(result)
                self.assertTrue(result["cleanup_verified"])

    def test_unexpected_error_is_incomplete(self):
        self.containers.inspect = Mock(side_effect=KeyError("boom"))
        result = self.run_sandbox()
        self.assert_incomplete(result)
        self.assertTrue(result["cleanup_verified"])

    def test_pytest_makes_snapshot_root_importable(self):
        self.run_sandbox("pytest")
        (_, args), = self.containers.called("create")
        self.assertIn("pythonpath=/workspace", args)
        self.assertIn("-I", args)

    def test_unknown_runner_rejected(self):
        with self.assertRaises(ValueError):
            self.run_sandbox("tox")

    def test_workspace_is_readable_by_container_user(self):
        (self.root / "pkg").mkdir()
        (self.root / "pkg" / "mod.py").write_text("x = 1\n", encoding="utf-8")
        with tempfile.TemporaryDirectory() as temp:
            destination = Path(temp) / "workspace"
            destination.mkdir(mode=0o700)
            old = os.umask(0o077)
            try:
                self.assertEqual(_prepare_workspace(self.root, destination), 2)
            finally:
                os.umask(old)
            self.assertEqual(destination.stat().st_mode & 0o777, 0o755)
            self.assertEqual((destination / "pkg").stat().st_mode & 0o777, 0o755)
            self.assertEqual((destination / "pkg" / "mod.py").stat().st_mode & 0o777, 0o644)

    def test_verify_requires_single_readonly_mount(self):
        document = container_document(self.policy, "codeaudit-" + "d" * 32, "/tmp/w")
        document["Mounts"][0]["RW"] = True
        with self.assertRaises(ValueError):
            verify_container_config(document, self.policy, IMAGE_ID, "codeaudit-" + "d" * 32, "/tmp/w")
        document["Mounts"] = []
        with self.assertRaises(ValueError):
            verify_container_config(document, self.policy, IMAGE_ID, "codeaudit-" + "d" * 32, "/tmp/w")


class LocalDockerContainersTest(unittest.TestCase):
    def test_rejects_unexpected_references(self):
        containers = LocalDockerContainers()
        with patch("subprocess.Popen") as popen:
            for call in (lambda: containers.inspect("--format"),
                         lambda: containers.remove("other-container"),
                         lambda: containers.start_attached("codeaudit-" + "a" * 32, 5, 10),
                         lambda: containers.absent("x"),
                         lambda: containers.create(("run", "--name", "codeaudit-" + "a" * 32))):
                with self.assertRaises(DockerTransportError):
                    call()
            popen.assert_not_called()

    def test_cleanup_uses_exact_name(self):
        name = "codeaudit-" + "a" * 32
        with patch("codeaudit.infrastructure.docker_runtime.invoke", return_value=(0, b"")) as invoke:
            LocalDockerContainers().remove(name)
            self.assertTrue(LocalDockerContainers().absent(name))
        self.assertEqual(invoke.call_args_list[0].args[0], ("rm", "--force", name))
        self.assertIn(f"name=^{name}$", invoke.call_args_list[1].args[0])

    def test_absent_requires_empty_successful_listing(self):
        name = "codeaudit-" + "a" * 32
        for response in ((0, CID.encode()), (1, b"")):
            with self.subTest(response=response), patch(
                    "codeaudit.infrastructure.docker_runtime.invoke", return_value=response):
                self.assertFalse(LocalDockerContainers().absent(name))


class SandboxRunCliTest(unittest.TestCase):
    def run_cli(self, status, argv=None):
        stdout = io.StringIO()
        with patch("codeaudit.infrastructure.docker_runtime.run_tests_in_sandbox",
                   return_value={"status": status}) as run, contextlib.redirect_stdout(stdout):
            code = sandbox_cli.run_main(argv or [".", "--image", IMAGE])
        return code, run

    def test_exit_codes(self):
        for status, expected in (("passed", 0), ("failed", 1), ("incomplete", 2)):
            with self.subTest(status=status):
                self.assertEqual(self.run_cli(status)[0], expected)

    def test_invalid_policy_exits_2_without_running(self):
        with patch("codeaudit.infrastructure.docker_runtime.run_tests_in_sandbox") as run, \
                contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit) as exit_:
            sandbox_cli.run_main([".", "--image", "python:latest"])
        self.assertEqual(exit_.exception.code, 2)
        run.assert_not_called()
