"""Docker argv contract; tests never contact a daemon."""
from pathlib import Path, PurePosixPath
import unittest
from unittest.mock import patch

from codeaudit.domain.sandbox import SandboxPolicy
from codeaudit.infrastructure.docker_plan import build_create_args


IMAGE = "docker.io/library/python@sha256:" + "a" * 64
NAME = "codeaudit-" + "b" * 32
SNAPSHOT = PurePosixPath("/tmp/codeaudit-snapshot/source")


class DockerPlanTest(unittest.TestCase):
    def args(self, policy=None, snapshot=SNAPSHOT, name=NAME):
        return build_create_args(policy or SandboxPolicy(IMAGE), snapshot, name)

    def test_no_execution(self):
        with patch("subprocess.run") as run, patch("subprocess.Popen") as popen:
            argv = self.args()
            run.assert_not_called()
            popen.assert_not_called()
        self.assertEqual(argv[0], "create")

    def test_isolation_flags(self):
        argv = self.args()
        for flag in ("--pull=never", "--network=none", "--ipc=private",
                     "--cgroupns=private", "--user=65532:65532", "--read-only",
                     "--cap-drop=ALL", "--security-opt=no-new-privileges=true",
                     "--restart=no", "--log-driver=none"):
            self.assertIn(flag, argv)

    def test_resource_flags(self):
        argv = self.args(SandboxPolicy(IMAGE, 500, 256, 32, 15))
        for key, value in (("--cpus", "0.500"), ("--memory", "256m"),
                           ("--memory-swap", "256m"), ("--pids-limit", "32")):
            self.assertEqual(argv[argv.index(key) + 1], value)

    def test_only_readonly_snapshot_mount(self):
        argv = self.args()
        self.assertEqual(argv.count("--mount"), 1)
        self.assertEqual(argv[argv.index("--mount") + 1],
                         f"type=bind,src={SNAPSHOT},dst=/workspace,readonly,bind-recursive=readonly")
        self.assertIn("/tmp:rw,nosuid,nodev,noexec,size=64m,mode=1777", argv)

    def test_no_host_escape_flags(self):
        argv = self.args()
        for flag in ("--privileged", "--network=host", "--pid=host",
                     "--ipc=host", "--volume", "--env-file", "--device", "--publish"):
            self.assertNotIn(flag, argv)

    def test_fixed_probe_entrypoint(self):
        argv = self.args()
        self.assertIn("--entrypoint=/usr/local/bin/python", argv)
        self.assertEqual(argv[argv.index(IMAGE) + 1:],
                         ("-I", "-B", "-c", "print('codeaudit-probe')"))

    def test_reject_invalid_names(self):
        for name in ("--privileged", "codeaudit-short", NAME + "\n", "other-" + "b" * 32):
            with self.subTest(name=name), self.assertRaises(ValueError):
                self.args(name=name)

    def test_reject_ambiguous_paths(self):
        for path in ("relative/path", "/", "/tmp/a,readonly=false", "/tmp/a\n",
                     '/tmp/a"b', "/tmp/a\\b", "/tmp/a/../b", "//server/share"):
            with self.subTest(path=path), self.assertRaises(ValueError):
                self.args(snapshot=PurePosixPath(path))

    def test_spaces_remain_one_argument(self):
        argv = self.args(snapshot=PurePosixPath("/tmp/snapshot with spaces"))
        self.assertIn("type=bind,src=/tmp/snapshot with spaces,dst=/workspace,readonly,bind-recursive=readonly", argv)
