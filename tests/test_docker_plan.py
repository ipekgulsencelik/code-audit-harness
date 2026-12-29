"""Docker argv contract; tests never contact a daemon."""
from pathlib import PurePosixPath
import unittest
from unittest.mock import patch

from codeaudit.domain.sandbox import SandboxPolicy
from codeaudit.infrastructure.docker_plan import build_create_args, validate_image_evidence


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
        overrides: tuple[dict[str, object], ...] = (
            {"RepoDigests": []}, {"Os": "windows"}, {"Architecture": "arm64"},
            {"Config": {"Volumes": {"/data": {}}}}, {"Config": {}}, {"Id": "bad"},
        )
        for override in overrides:
            with self.subTest(override=override), self.assertRaises(ValueError):
                validate_image_evidence(SandboxPolicy(IMAGE), [{**valid, **override}])

    def test_official_image_digest_familiar_names(self):
        identity = "sha256:" + "c" * 64
        for reference in (IMAGE, IMAGE.removeprefix("docker.io/library/"),
                          IMAGE.removeprefix("docker.io/")):
            with self.subTest(reference=reference):
                evidence = [{"Id": identity, "RepoDigests": [reference], "Os": "linux",
                             "Architecture": "amd64", "Config": {"Volumes": {}}}]
                self.assertEqual(validate_image_evidence(SandboxPolicy(IMAGE), evidence), identity)

    def test_official_name_does_not_relax_digest_or_registry(self):
        identity = "sha256:" + "c" * 64
        for reference in ("python@sha256:" + "d" * 64,
                          IMAGE.replace("docker.io", "example.com"),
                          IMAGE.replace("library/python", "other/python")):
            with self.subTest(reference=reference), self.assertRaisesRegex(ValueError, "repository digest"):
                evidence = [{"Id": identity, "RepoDigests": [reference], "Os": "linux",
                             "Architecture": "amd64", "Config": {"Volumes": None}}]
                validate_image_evidence(SandboxPolicy(IMAGE), evidence)

    def test_custom_registry_requires_exact_reference(self):
        reference = IMAGE.replace("docker.io", "example.com")
        evidence = [{"Id": "sha256:" + "c" * 64, "RepoDigests": [IMAGE], "Os": "linux",
                     "Architecture": "amd64", "Config": {"Volumes": None}}]
        with self.assertRaisesRegex(ValueError, "repository digest"):
            validate_image_evidence(SandboxPolicy(reference), evidence)

    def test_missing_volume_field_remains_rejected(self):
        evidence = [{"Id": "sha256:" + "c" * 64, "RepoDigests": [IMAGE], "Os": "linux",
                     "Architecture": "amd64", "Config": {}}]
        with self.assertRaisesRegex(ValueError, "volume evidence absent"):
            validate_image_evidence(SandboxPolicy(IMAGE), evidence)

    def test_bind_propagation_and_recursive_readonly_are_explicit(self):
        mount = self.args()[self.args().index("--mount") + 1].split(",")
        self.assertIn("readonly", mount)
        self.assertIn("bind-propagation=rprivate", mount)
        self.assertIn("bind-recursive=readonly", mount)
        self.assertNotIn("bind-recursive=writable", mount)
        self.assertNotIn("bind-propagation=shared", mount)

    def test_snapshot_rejects_ascii_control_boundaries(self):
        for code in (0, 31, 127):
            with self.subTest(code=code), self.assertRaisesRegex(ValueError, "snapshot path"):
                self.args(snapshot=SNAPSHOT / ("part" + chr(code)))

    def test_snapshot_preserves_unicode_and_spaces(self):
        path = SNAPSHOT / "örnek proje"
        argv = self.args(snapshot=path)
        self.assertIn(f"src={path}", argv[argv.index("--mount") + 1].split(","))

    def test_matching_digest_does_not_hide_invalid_entry(self):
        evidence = [{"Id": "sha256:" + "c" * 64, "RepoDigests": [IMAGE, None],
                     "Os": "linux", "Architecture": "amd64", "Config": {"Volumes": None}}]
        with self.assertRaisesRegex(ValueError, "repository digest"):
            validate_image_evidence(SandboxPolicy(IMAGE), evidence)

    def test_falsy_non_mapping_volumes_rejected(self):
        values: tuple[object, ...] = (False, 0, "", [])
        for value in values:
            evidence = [{"Id": "sha256:" + "c" * 64, "RepoDigests": [IMAGE],
                         "Os": "linux", "Architecture": "amd64", "Config": {"Volumes": value}}]
            with self.subTest(value=value), self.assertRaisesRegex(ValueError, "invalid volume evidence"):
                validate_image_evidence(SandboxPolicy(IMAGE), evidence)
