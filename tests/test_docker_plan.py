"""Docker argv contract; tests never contact a daemon."""
from pathlib import PurePosixPath
import unittest
from unittest.mock import patch

from codeaudit.domain.sandbox import SandboxPolicy
from codeaudit.infrastructure.docker_plan import TEST_COMMANDS, build_create_args, validate_image_evidence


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
                     "--restart=no", "--log-driver=none", "--no-healthcheck", "--shm-size=16m"):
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
                         f"type=bind,src={SNAPSHOT},dst=/workspace,readonly,bind-propagation=rprivate,bind-recursive=readonly")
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
        self.assertIn("type=bind,src=/tmp/snapshot with spaces,dst=/workspace,readonly,bind-propagation=rprivate,bind-recursive=readonly", argv)


    def test_image_evidence_matches_digest_and_platform(self):
        identity = "sha256:" + "c" * 64
        evidence = [{"Id": identity, "RepoDigests": [IMAGE], "Os": "linux",
                     "Architecture": "amd64", "Config": {"Volumes": None}}]
        self.assertEqual(validate_image_evidence(SandboxPolicy(IMAGE), evidence), identity)

    def test_reject_unverified_image_evidence(self):
        valid = {"Id": "sha256:" + "c" * 64, "RepoDigests": [IMAGE], "Os": "linux",
                 "Architecture": "amd64", "Config": {"Volumes": None}}
        for override in ({"RepoDigests": []}, {"Os": "windows"}, {"Architecture": "arm64"},
                         {"Config": {"Volumes": {"/data": {}}}}, {"Config": None},
                         {"RepoDigests": ["python@sha256:" + "f" * 64]},
                         {"RepoDigests": ["evil.example/library/python@sha256:" + "a" * 64]},
                         {"Id": "bad"}):
            with self.subTest(override=override), self.assertRaises(ValueError):
                validate_image_evidence(SandboxPolicy(IMAGE), [{**valid, **override}])

    def test_docker_hub_short_digest_and_omitted_volumes(self):
        # Docker 25+ reports Hub images as "python@sha256:..." and omits empty Volumes.
        identity = "sha256:" + "c" * 64
        evidence = [{"Id": identity, "RepoDigests": ["python@sha256:" + "a" * 64],
                     "Os": "linux", "Architecture": "amd64", "Config": {"Env": []}}]
        self.assertEqual(validate_image_evidence(SandboxPolicy(IMAGE), evidence), identity)

    def test_test_commands_are_fixed(self):
        for runner, command in TEST_COMMANDS.items():
            with self.subTest(runner=runner):
                argv = build_create_args(SandboxPolicy(IMAGE), SNAPSHOT, NAME, command=command)
                self.assertEqual(argv[argv.index(IMAGE) + 1:], command)
        with self.assertRaises(ValueError):
            build_create_args(SandboxPolicy(IMAGE), SNAPSHOT, NAME,
                              command=("-c", "import os; os.system('id')"))

    def test_image_must_be_reference_or_verified_id(self):
        identity = "sha256:" + "c" * 64
        argv = build_create_args(SandboxPolicy(IMAGE), SNAPSHOT, NAME, image=identity)
        self.assertIn(identity, argv)
        self.assertNotIn(IMAGE, argv)
        for image in ("python:latest", "--privileged", "sha256:short"):
            with self.subTest(image=image), self.assertRaises(ValueError):
                build_create_args(SandboxPolicy(IMAGE), SNAPSHOT, NAME, image=image)
