"""depbee update (preview): npm is always mocked; no test runs npm, Node.js or the registry."""

import base64
import contextlib
import hashlib
import io
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

from test_workflow import FakePredictor, Fixture

from depbee.cli import main
from depbee.contracts import GuardError
from depbee.inputs import git as git_input
from depbee.inputs import npm_cli
from depbee.service import NPMRC_NOTICE, PREVIEW_NOTICE, preview_update, scan_project

NPMRC_SECRET = "//registry.example.invalid/:_authToken=synthetic-token-not-real"
ERROR_SECRET = b"https://user:synthetic-token@registry.example.invalid/"


def without_times(report):
    report = {k: v for k, v in report.items() if k != "elapsed_seconds"}
    report["results"] = [
        {k: v for k, v in row.items() if k != "elapsed_seconds"} for row in report["results"]
    ]
    return report


def sri(text, algorithm="sha512"):
    return (
        f"{algorithm}-" + base64.b64encode(hashlib.new(algorithm, text.encode()).digest()).decode()
    )


class UpdateFixture(Fixture):
    def setUp(self):
        super().setUp()
        # The project to preview: old lock; the fake npm writes the fixture's new lock.
        self.upd = self.root / "upd"
        self.upd.mkdir()
        self.package = {"name": "app", "dependencies": {"example": "^1.0.0"}}
        self.write(self.upd / "package.json", self.package)
        # apply install needs a well-formed SRI (npm_cli.valid_sri); not the digest of any tarball.
        for lock in (self.old, self.new):
            for entry in lock["packages"].values():
                entry["integrity"] = sri(entry["version"])
        self.save_locks()
        (self.upd / "package-lock.json").write_bytes(self.base.read_bytes())
        # A fake Node.js install; nothing in it is executed because _run is mocked.
        if os.name == "nt":
            self.node = self.root / "nodejs" / "node.exe"
            self.npm_js = self.node.parent / "node_modules" / "npm" / "bin" / "npm-cli.js"
        else:
            self.node = self.root / "nodejs" / "bin" / "node"
            self.npm_js = (
                self.root / "nodejs" / "lib" / "node_modules" / "npm" / "bin" / "npm-cli.js"
            )
        self.npm_js.parent.mkdir(parents=True)
        self.npm_js.write_text("// never run\n", encoding="utf-8")
        self.which = self.patch("depbee.inputs.npm_cli.shutil.which", return_value=str(self.node))
        self.calls = []
        self.npm_update = self.write_new_lock
        self.run = self.patch("depbee.inputs.npm_cli._run", side_effect=self.fake_run)
        extractor = self.patch("depbee.analysis.extractor.ExtractorAnalyzer")
        extractor.return_value.analyze.side_effect = lambda request: self.artifact()
        extractor.return_value.measurements = {}
        self.patch("depbee.service.LightGBMPredictor", return_value=FakePredictor())

    def patch(self, target, **kwargs):
        patcher = mock.patch(target, **kwargs)
        self.addCleanup(patcher.stop)
        return patcher.start()

    def fake_run(self, argv, cwd, limit, env=None, **kwargs):
        self.calls.append({"argv": argv, "cwd": Path(cwd), "env": env, "kwargs": kwargs})
        # The work folder holds only the copies when npm starts.
        self.work_files = sorted(p.name for p in Path(cwd).iterdir())
        self.work_files_have_git = os.path.lexists(Path(cwd) / ".depbee-no-git")
        if argv[2] == "--version":
            return 0, b"11.6.1\n", b""
        return self.npm_update(Path(cwd))

    def assert_npm_not_run(self):
        # Only the count: a mock's own message would print the calls, environment included.
        self.assertEqual(self.run.call_count, 0, "npm ran")

    def write_new_lock(self, work):
        (work / "package-lock.json").write_bytes(self.head.read_bytes())
        return 0, b"changed 1 package\n", b""

    def project_state(self):
        return {
            p.name: hashlib.sha256(p.read_bytes()).hexdigest()
            for p in self.upd.iterdir()
            if p.is_file()
        }

    def preview(self, packages=None):
        return preview_update(self.upd, packages, model_dir=self.root)

    def cli(self, *args):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = main(["update", "--project", str(self.upd), "--model-dir", str(self.root),
                         *args])  # fmt: skip
        return code, out.getvalue(), err.getvalue()


class PreviewTests(UpdateFixture):
    def test_live_preview_identifies_original_project_and_lock_calculation(self):
        code, out, err = self.cli()
        self.assertEqual(code, 1)
        self.assertIn(f"--- 프로젝트: {self.upd} ---", out)
        self.assertIn("[요약] 바뀐 의존성 1개", out)
        self.assertIn("npm으로 새 lockfile 계산", err)
        self.assertIn("모델 점수 계산 중", err)
        self.assertNotIn("depbee_preview_", out + err)

    def test_argv_runs_node_with_npm_cli_and_fixed_options_before_double_dash(self):
        self.preview(["example"])
        version, update = (call["argv"] for call in self.calls)
        work = self.calls[1]["cwd"]
        self.assertTrue(work.is_absolute())
        # npm searches for a workspace root even for --version, so both calls pin the folder.
        pinned = [
            f"--prefix={work}",
            "--workspaces=false",
            f"--git={work / '.depbee-no-git' / 'git'}",
        ]
        self.assertEqual(version, [str(self.node), str(self.npm_js), "--version", *pinned])
        self.assertEqual(update, [
            str(self.node), str(self.npm_js), "update", "--package-lock-only", "--ignore-scripts",
            "--no-audit", "--no-fund", "--no-update-notifier", "--no-progress", "--color=false",
            "--loglevel=warn", "--dry-run=false", "--package-lock=true", *pinned, "--", "example",
        ])  # fmt: skip
        self.assertEqual(update.index("--"), len(update) - 2)  # names only after "--"
        self.assertFalse(self.work_files_have_git)  # the git setting names a missing file
        for call in self.calls:
            self.assertEqual(
                call["kwargs"],
                {"timeout": 120, "stderr_limit": 65536, "name": "npm", "tree": True},
            )
            self.assertNotEqual(call["cwd"], self.upd)
        self.assertEqual(self.run.call_args.args[2], 1024 * 1024)
        self.assertEqual(self.which.call_args.args[0], "node.exe" if os.name == "nt" else "node")

    def test_no_names_updates_everything(self):
        result = self.preview()
        self.assertEqual(self.calls[1]["argv"][-1], "--")
        self.assertIsNone(result["preview"]["targets"])

    def test_environment_drops_npm_config_and_node_options(self):
        os.environ.update({
            "npm_config_registry": "https://registry.example.invalid/",
            "NPM_CONFIG_USERCONFIG": str(self.root / "other-npmrc"),
            "Npm_Config_Ignore_Scripts": "false",
            "NODE_OPTIONS": "--require ./x.js",
            "DEPBEE_KEEP": "1",
        })  # fmt: skip
        self.preview()
        for call in self.calls:
            env = call["env"]
            self.assertFalse([k for k in env if k.lower().startswith("npm_config_")
                              and k != "npm_config_ignore_scripts"])  # fmt: skip
            self.assertNotIn("NODE_OPTIONS", {k.upper() for k in env})
            self.assertEqual(env["npm_config_ignore_scripts"], "true")
            self.assertEqual(env["DEPBEE_KEEP"], "1")
        self.assertEqual(os.environ["NODE_OPTIONS"], "--require ./x.js")  # parent unchanged

    def test_preview_hashes_and_report_equal_scan_project(self):
        before = self.project_state()
        result = self.preview(["example"])
        preview = result["preview"]
        self.assertEqual(list(result), ["preview", "report"])
        self.assertEqual(preview, {
            "targets": ["example"],
            "npm_version": "11.6.1",
            "package_json_sha256": before["package.json"],
            "package_lock_sha256": before["package-lock.json"],
            "new_package_lock_sha256": hashlib.sha256(self.head.read_bytes()).hexdigest(),
            "package_json_changed": False,
            "changed_count": 1,
            "project_npmrc_ignored": False,
            "notices": [PREVIEW_NOTICE],
        })  # fmt: skip
        expected = scan_project(self.project, self.base, extract=True, model_dir=self.root)
        self.assertEqual(without_times(result["report"]), without_times(expected))
        self.assertEqual(result["report"]["exit_code"], 1)  # FakePredictor scores 0.9
        self.assertEqual(self.project_state(), before)
        self.assertEqual(self.work_files, ["package-lock.json", "package.json"])
        # The temporary folder is removed.
        self.assertFalse([p for p in self.root.iterdir() if p.name.startswith("depbee_preview_")])

    def test_nothing_to_update_exits_0(self):
        self.npm_update = lambda work: (0, b"", b"")
        result = self.preview()
        self.assertEqual(result["report"]["results"], [])
        self.assertEqual(result["report"]["exit_code"], 0)
        self.assertEqual(result["preview"]["changed_count"], 0)
        self.assertEqual(
            result["preview"]["new_package_lock_sha256"], result["preview"]["package_lock_sha256"]
        )
        code, _, err = self.cli("--format", "json")
        self.assertEqual((code, err), (0, ""))

    def test_changed_package_json_is_reported(self):
        def update(work):
            (work / "package.json").write_text('{"name": "changed"}', encoding="utf-8")
            return self.write_new_lock(work)

        self.npm_update = update
        before = self.project_state()
        self.assertTrue(self.preview()["preview"]["package_json_changed"])
        self.assertEqual(self.project_state(), before)

    def test_npmrc_is_not_copied_and_a_notice_is_shown(self):
        (self.upd / ".npmrc").write_text(NPMRC_SECRET + "\n", encoding="utf-8")
        before = self.project_state()
        result = self.preview()
        self.assertNotIn(".npmrc", self.work_files)
        self.assertTrue(result["preview"]["project_npmrc_ignored"])
        self.assertEqual(result["preview"]["notices"], [NPMRC_NOTICE, PREVIEW_NOTICE])
        for fmt in ("text", "markdown", "json"):
            with self.subTest(format=fmt):
                code, out, err = self.cli("--format", fmt)
                self.assertEqual(code, 1)
                self.assertNotIn("synthetic-token", out + err)
                if fmt != "json":
                    self.assertIn(NPMRC_NOTICE, out)
                    self.assertIn(PREVIEW_NOTICE, out)
        self.assertEqual(self.project_state(), before)


class RefusalTests(UpdateFixture):
    def assert_refused(self, *packages, message=None):
        self.run.reset_mock()
        before = self.project_state()
        with self.assertRaisesRegex(GuardError, message or ""):
            self.preview(list(packages))
        self.assert_npm_not_run()
        self.assertEqual(self.project_state(), before)

    def test_names_other_than_bare_declared_names_are_refused(self):
        bad = ["--save", "-x", ".hidden", "_private", "@scope/_x", "@-x/y", "lodash é", "é",
               "a b", "a:b", "a\\b", "a%b", "a&b", "a|b", "a^b", "a<b", "a>b", 'a"b', "",
               "x" * 215, "example@1.1.0", "example@^1.0.0", "../example", "example\n"]  # fmt: skip
        for name in bad:
            with self.subTest(name=name):
                self.assert_refused(name, message="패키지 이름만")
        self.assert_refused("left-pad", message="package.json에 선언되지 않은")

    def test_declared_names_in_each_dependency_field_are_accepted(self):
        self.write(self.upd / "package.json", {
            "dependencies": {"example": "^1.0.0"},
            "devDependencies": {"@types/node": "^20.0.0"},
            "optionalDependencies": {"fsevents": "~2.3.0"},
        })  # fmt: skip
        self.preview(["example", "@types/node", "fsevents"])
        self.assertEqual(self.calls[1]["argv"][-3:], ["example", "@types/node", "fsevents"])

    def test_unsupported_projects_are_refused_before_npm(self):
        lock = json.loads(self.base.read_text(encoding="utf-8"))
        entry = lock["packages"]["node_modules/example"]
        cases = {
            "git": {**entry, "resolved": "git+ssh://git@github.com/x/example.git#abc"},
            "file": {**entry, "resolved": "file:../example"},
            "http": {**entry, "resolved": "http://registry.npmjs.org/example/-/example-1.0.0.tgz"},
            "other registry": {**entry, "resolved": "https://registry.example.invalid/e.tgz"},
            "link": {"resolved": "../example", "link": True},
            "no resolved": {"version": "1.0.0"},
        }
        for name, record in cases.items():
            with self.subTest(lock=name):
                changed = json.loads(json.dumps(lock))
                changed["packages"]["node_modules/example"] = record
                self.write(self.upd / "package-lock.json", changed)
                self.assert_refused(message="lockfile|링크 또는 워크스페이스")
        self.write(self.upd / "package-lock.json", lock)
        workspace = json.loads(json.dumps(lock))
        workspace["packages"]["packages/a"] = {"version": "1.0.0"}
        self.write(self.upd / "package-lock.json", workspace)
        self.assert_refused(message="링크 또는 워크스페이스")
        self.write(self.upd / "package-lock.json", lock)
        for spec in ("github:x/example", "x/example", "file:../example", "npm:other@1"):
            with self.subTest(spec=spec):
                self.write(self.upd / "package.json", {"dependencies": {"example": spec}})
                self.assert_refused(message="레지스트리의 버전 범위")
        self.write(self.upd / "package.json", {**self.package, "workspaces": ["packages/*"]})
        self.assert_refused(message="workspaces")
        self.write(self.upd / "package.json", self.package)
        (self.upd / "npm-shrinkwrap.json").write_text("{}", encoding="utf-8")
        self.assert_refused(message="npm-shrinkwrap.json")
        (self.upd / "npm-shrinkwrap.json").unlink()
        (self.upd / "package.json").unlink()
        self.assert_refused(message="일반 파일")

    def test_file_specs_without_a_slash_are_refused(self):
        # npm-package-arg isFileType is /[.](?:tgz|tar.gz|tar)$/i: its middle "." is any character.
        files = ("..", ".", "./x", "example.tgz", "x.TAR.GZ", "x.tar", "~/x", "C:x", "x.tarXgz",
                 "x.TGZ", "x.tar-gz", "1.0.0.Tar")  # fmt: skip
        controls = ("x\n.tgz", "x.tgz\n", "1.0.0\x00", "latest\x7f", "^1.0.0\t", "1\r")
        for spec in files + controls:
            with self.subTest(spec=spec):
                self.write(self.upd / "package.json", {"dependencies": {"example": spec}})
                self.assert_refused(message="레지스트리의 버전 범위")
        for spec in ("tgz", "1.0.0-tar", "x.tgzx", "x.targz", ">=1 <2", "latest", "*"):
            with self.subTest(spec=spec):
                self.assertTrue(npm_cli._registry_spec(spec))
        # One check covers the dependency fields, overrides and lock entries.
        self.write(self.upd / "package.json", {**self.package, "overrides": {"x": "x.tarXgz"}})
        self.assert_refused(message="레지스트리 버전을 지정한 overrides")
        self.write(self.upd / "package.json", self.package)
        lock = json.loads(self.base.read_text(encoding="utf-8"))
        lock["packages"]["node_modules/example"]["dependencies"] = {"inner": "a\x01"}
        self.write(self.upd / "package-lock.json", lock)
        self.assert_refused(message="lockfile에는 레지스트리의 버전 범위")

    def test_overrides_must_be_registry_specs_or_root_references(self):
        bad = {
            "git": {"inner": "git+https://example.invalid/inner.git"},
            "hosted": {"inner": "github:x/inner"},
            "owner/repo": {"inner": "x/inner"},
            "url": {"inner": "https://example.invalid/inner.tgz"},
            "file": {"inner": "file:../inner"},
            "directory": {"inner": ".."},
            "tarball": {"inner": "inner.tgz"},
            "link": {"inner": "link:../inner"},
            "alias": {"inner": "npm:other@1.0.0"},
            "nested": {"example": {"inner": "git+ssh://git@example.invalid/x.git"}},
            "nested dot": {"example": {".": "file:../example"}},
            "deep": {"example": {"a": {"b": {"inner": "github:x/y"}}}},
            "key range": {"inner@github:x/y": "1.0.0"},
            "scoped key range": {"@s/inner@file:../x": "1.0.0"},
            "key name": {"../inner": "1.0.0"},
            "unknown reference": {"inner": "$left-pad"},
            "number": {"inner": 1},
            "null": {"inner": None},
            "list": {"inner": ["1.0.0"]},
            "dot object": {"example": {".": {"x": "1"}}},
        }
        for case, overrides in bad.items():
            with self.subTest(case=case):
                self.write(self.upd / "package.json", {**self.package, "overrides": overrides})
                self.assert_refused(message="레지스트리 버전을 지정한 overrides|객체여야")
        self.write(self.upd / "package.json", {**self.package, "overrides": ["x"]})
        self.assert_refused(message="overrides 값은 객체여야")
        good = {
            "inner": "1.2.3",
            "other": "^2.0.0 || ~3.1",
            "tagged": "latest",
            "ref": "$example",
            "@s/inner@^1.0.0": "1.0.1",
            "example@1": {".": "1.0.1", "inner": "$example", "deeper": {"x": ">=1 <2"}},
        }
        self.write(self.upd / "package.json", {**self.package, "overrides": good})
        self.preview()
        self.assertEqual(len(self.calls), 2)

    def test_lock_entry_dependency_specs_must_be_registry_ranges(self):
        lock = json.loads(self.base.read_text(encoding="utf-8"))
        cases = {
            "dependencies": {"inner": "git+https://example.invalid/inner.git"},
            "optionalDependencies": {"inner": "file:../inner"},
            "peerDependencies": {"inner": "x/inner"},
        }
        for field, specs in cases.items():
            for location in ("node_modules/example", ""):
                with self.subTest(field=field, location=location):
                    changed = json.loads(json.dumps(lock))
                    changed["packages"].setdefault(location, {})[field] = specs
                    self.write(self.upd / "package-lock.json", changed)
                    self.assert_refused(message="lockfile에는 레지스트리의 버전 범위")
        changed = json.loads(json.dumps(lock))
        changed["packages"]["node_modules/example"]["dependencies"] = ["inner"]
        self.write(self.upd / "package-lock.json", changed)
        self.assert_refused(message="lockfile에는 레지스트리의 버전 범위")
        changed["packages"]["node_modules/example"]["dependencies"] = {"inner": "^1.0.0"}
        self.write(self.upd / "package-lock.json", changed)
        npm_cli.read_project(self.upd)

    def test_bundled_entries_without_resolved_are_allowed(self):
        lock = json.loads(self.base.read_text(encoding="utf-8"))
        lock["packages"]["node_modules/example/node_modules/inner"] = {
            "version": "1.0.0",
            "inBundle": True,
        }
        self.write(self.upd / "package-lock.json", lock)
        npm_cli.read_project(self.upd)

    def test_cli_refusals_end_with_exit_2(self):
        for args in (["--", "--save"], ["example@1.1.0"], ["left-pad"]):
            with self.subTest(args=args):
                code, out, err = self.cli(*args)
                self.assertEqual((code, out), (2, ""))
                self.assertEqual(json.loads(err)["exit_code"], 2)
        self.assert_npm_not_run()


class NpmFailureTests(UpdateFixture):
    def assert_error(self, message):
        before = self.project_state()
        code, out, err = self.cli("--format", "json")
        self.assertEqual((code, out), (2, ""))
        error = json.loads(err)["error"]
        self.assertRegex(error, message)
        self.assertNotIn("synthetic-token", error)
        self.assertNotIn("depbee_preview_", error)  # no temporary path in any error
        self.assertEqual(self.project_state(), before)
        self.assertFalse([p for p in self.root.iterdir() if p.name.startswith("depbee_preview_")])

    def test_npm_exit_code_is_an_error_without_npm_output(self):
        self.npm_update = lambda work: (1, ERROR_SECRET, ERROR_SECRET)
        self.assert_error("npm update가 종료 코드 1로 실패했습니다")

    def test_timeout_and_os_errors(self):
        def timeout(work):
            raise GuardError("npm did not finish within 120 seconds")

        self.npm_update = timeout
        self.assert_error("did not finish")

        def missing(work):
            raise FileNotFoundError(2, "No such file or directory", str(ERROR_SECRET))

        self.npm_update = missing
        self.assert_error("Unable to run npm: No such file or directory")

    def test_node_modules_created_is_an_error(self):
        def update(work):
            (work / "node_modules").mkdir()
            return self.write_new_lock(work)

        self.npm_update = update
        self.assert_error("node_modules")

    def test_invalid_new_lockfile_is_an_error(self):
        def update(work):
            (work / "package-lock.json").write_text("{", encoding="utf-8")
            return 0, b"", b""

        self.npm_update = update
        self.assert_error("preview folder could not be written, read or checked \\(GuardError\\)")
        for fmt in ("json", "text", "markdown"):
            with self.subTest(format=fmt):
                code, out, err = self.cli("--format", fmt)
                self.assertEqual((code, out), (2, ""))
                self.assertNotIn("depbee_preview_", err)
                diagnostic = json.loads(err.splitlines()[-1])
                self.assertNotIn(str(self.root), diagnostic["error"])

    def test_unreadable_new_lockfile_hides_the_temporary_path(self):
        def update(work):
            (work / "package-lock.json").unlink()
            return 0, b"", b""

        self.npm_update = update
        self.assert_error("could not be written, read or checked \\(FileNotFoundError\\)")

    def test_copy_errors_hide_the_temporary_path(self):
        def refuse(path, data):
            raise PermissionError(13, "Permission denied", str(path))

        with mock.patch.object(Path, "write_bytes", autospec=True, side_effect=refuse):
            self.assert_error("could not be written, read or checked \\(PermissionError\\)")
        self.assert_npm_not_run()

    def test_errors_about_other_paths_are_kept(self):
        model = self.root / "no-model"
        self.patch("depbee.service.scan_project", side_effect=GuardError(f"No model in {model}"))
        self.assert_error("No model in .*no-model")

    def test_a_temporary_folder_that_cannot_be_created_hides_its_path(self):
        planned = self.root / "depbee_preview_planned"
        error = OSError(28, "No space left on device", str(planned))
        with mock.patch("depbee.service.tempfile.TemporaryDirectory", side_effect=error):
            self.assert_error("^The temporary preview folder could not be created \\(OSError\\)$")
            for fmt in ("json", "text", "markdown"):
                with self.subTest(format=fmt):
                    code, out, err = self.cli("--format", fmt)
                    self.assertEqual((code, out), (2, ""))
                    self.assertIn("could not be created", err)
                    self.assertNotIn("depbee_preview_", err)
                    self.assertNotIn(str(self.root), err.replace("\\\\", "\\"))
        self.assert_npm_not_run()

    def test_a_temporary_folder_that_cannot_be_removed_is_an_error(self):
        with (
            mock.patch("tempfile.TemporaryDirectory.cleanup", side_effect=PermissionError),
            self.assertRaisesRegex(
                GuardError, "^The temporary preview folder could not be removed$"
            ),
        ):
            self.preview()
        for left in self.root.glob("depbee_preview_*"):  # if the finalizer has not removed it
            shutil.rmtree(left)

    def test_bad_npm_version_output_is_an_error(self):
        self.run.side_effect = lambda argv, *a, **k: (0, ERROR_SECRET, b"")
        self.assert_error("npm 버전을 확인하지 못했습니다")

    def test_node_lookup_refuses_non_exe_relative_and_missing_cli(self):
        cases = [str(self.root / "nodejs" / "node.cmd"), "node.exe"] if os.name == "nt" else []
        cases += [None, "node"]
        for found in cases:
            with self.subTest(found=found):
                self.which.return_value = found
                self.assert_error("not found on PATH")
        self.which.return_value = str(self.node)
        self.npm_js.unlink()
        self.assert_error("npm-cli.js not found")
        self.assert_npm_not_run()


# A synthetic grandchild: it appends to the file in argv[1] until it is killed (or for 30 s, so
# a failing test leaves nothing running for long).
HEARTBEAT = (
    "import sys, time\nend = time.monotonic() + 30\nwhile time.monotonic() < end:\n"
    "    open(sys.argv[1], 'a').write('.')\n    time.sleep(0.05)\n"
)
# A synthetic parent: starts the grandchild, waits for its first beat, then sleeps or exits.
PARENT = (
    "import os, subprocess, sys, time\n"
    "out = subprocess.DEVNULL if sys.argv[3] == 'exit' else None\n"
    "subprocess.Popen([sys.executable, '-I', '-c', sys.argv[1], sys.argv[2]], stdout=out, stderr=out)\n"
    "while not os.path.exists(sys.argv[2]):\n    time.sleep(0.05)\n"
    "if sys.argv[3] == 'exit':\n    print('ok')\nelse:\n    time.sleep(60)\n"
)


class ProcessTreeTests(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()  # no ignore_cleanup_errors: leftovers fail
        self.addCleanup(folder.cleanup)
        self.tmp = Path(folder.name)
        self.beat = self.tmp / "beat"

    # A venv python.exe on Windows is a native wrapper that starts the real interpreter at once.
    PYTHONS = dict.fromkeys([sys.executable, getattr(sys, "_base_executable", sys.executable)])

    def parent(self, python, mode):
        self.beat.unlink(missing_ok=True)
        return [python, "-I", "-c", PARENT, HEARTBEAT, str(self.beat), mode]

    def assert_stopped(self):
        self.assertTrue(self.beat.exists())  # the grandchild did run
        size = self.beat.stat().st_size
        time.sleep(0.5)
        self.assertEqual(self.beat.stat().st_size, size)

    def test_timeout_kills_the_child_and_its_grandchild(self):
        for python in self.PYTHONS:
            with self.subTest(python=python):
                # A loaded machine may start the four processes (two with a venv wrapper) only
                # after a short limit; such a run shows nothing, so a longer limit is tried. The
                # last bound (15 + 12 s) stays under the grandchild's 30 s, so a grandchild that
                # outlives the limit and then ends by itself still fails a check.
                for timeout in (3, 10, 15):
                    began = time.monotonic()
                    message = f"npm did not finish within {timeout} seconds"
                    with self.assertRaisesRegex(GuardError, message):
                        git_input._run(self.parent(python, "sleep"), self.tmp, 100,
                                       timeout=timeout, name="npm", tree=True)  # fmt: skip
                    self.assertLess(time.monotonic() - began, timeout + 12)
                    if self.beat.exists():
                        break
                self.assert_stopped()

    def test_a_grandchild_left_after_a_normal_exit_is_killed(self):
        for python in self.PYTHONS:
            with self.subTest(python=python):
                code, out, _ = git_input._run(self.parent(python, "exit"), self.tmp, 100,
                                              timeout=30, tree=True)  # fmt: skip
                self.assertEqual((code, out.strip()), (0, b"ok"))
                self.assert_stopped()

    def test_a_child_cannot_start_processes_before_it_is_in_the_tree(self):
        real = git_input._ProcessTree.start

        def slow(tree, proc):
            time.sleep(1)  # the parent starts its grandchild well within this second if it runs
            real(tree, proc)

        with mock.patch.object(git_input._ProcessTree, "start", slow):
            self.test_a_grandchild_left_after_a_normal_exit_is_killed()

    def test_processes_that_do_not_stop_are_an_error(self):
        with (
            mock.patch.object(git_input, "STOP_SECONDS", 0.2),
            mock.patch.object(git_input._ProcessTree, "alive", return_value=True),
            self.assertRaisesRegex(GuardError, "npm processes did not stop"),
        ):
            git_input._run(
                [sys.executable, "-I", "-c", "pass"], self.tmp, 100, name="npm", tree=True
            )

    @unittest.skipUnless(os.name == "nt", "Windows Job Object")
    def test_the_job_kills_everything_when_its_handle_closes(self):
        import ctypes

        self.assertEqual(
            ctypes.sizeof(git_input._ExtendedLimits), 144 if sys.maxsize > 2**32 else 112
        )
        self.assertEqual(git_input._BasicLimits.LimitFlags.offset, 16)
        for python in self.PYTHONS:
            with self.subTest(python=python):
                self.beat.unlink(missing_ok=True)
                argv = [python, "-I", "-c", HEARTBEAT, str(self.beat)]
                flags = git_input._CREATE_SUSPENDED
                proc = subprocess.Popen(argv, stdout=subprocess.DEVNULL, creationflags=flags)
                self.addCleanup(proc.wait)
                self.addCleanup(proc.kill)  # runs first; a no-op once the process has ended
                tree = git_input._ProcessTree()
                tree.start(proc)
                limits = git_input._ExtendedLimits()
                size = ctypes.sizeof(limits)
                self.assertTrue(tree.kernel32.QueryInformationJobObject(
                    tree.job, 9, ctypes.byref(limits), size, None
                ))  # fmt: skip
                self.assertEqual(limits.BasicLimitInformation.LimitFlags, 0x2000)
                deadline = time.monotonic() + 20
                while not self.beat.exists() and time.monotonic() < deadline:
                    time.sleep(0.05)
                # As if depbee were killed: no TerminateJobObject, only the handle closes.
                tree.kernel32.CloseHandle(tree.job)
                tree.job = None
                proc.wait(10)
                self.assert_stopped()

    @unittest.skipUnless(os.name == "nt", "Windows Job Object")
    def test_a_job_that_cannot_be_set_up_is_an_error_and_the_child_never_runs(self):
        import ctypes

        real = ctypes.WinDLL
        refuse = mock.Mock(return_value=0)

        class Kernel32:
            def __init__(self, lib):
                self.lib, self.SetInformationJobObject = lib, refuse

            def __getattr__(self, name):
                return getattr(self.lib, name)

        def load(name, *args, **kwargs):
            lib = real(name, *args, **kwargs)
            return Kernel32(lib) if name == "kernel32" else lib

        marker = self.tmp / "ran"
        code = f"open({str(marker)!r}, 'w').close()"
        with (
            mock.patch.object(ctypes, "WinDLL", load),
            self.assertRaisesRegex(GuardError, "Unable to set up a Windows job"),
        ):
            git_input._run([sys.executable, "-I", "-c", code], self.tmp, 100, tree=True)
        self.assertEqual(refuse.call_count, 1)
        time.sleep(0.5)
        self.assertFalse(marker.exists())

    def test_npm_runs_with_the_tree(self):
        with mock.patch.object(npm_cli, "_run", return_value=(0, b"", b"")) as run:
            npm_cli._call(["node"], self.tmp, {})
        self.assertIs(run.call_args.kwargs["tree"], True)


class GenericRunTests(unittest.TestCase):
    def test_run_takes_a_timeout_and_a_name(self):
        began = time.monotonic()
        with self.assertRaisesRegex(GuardError, "npm did not finish within 0.5 seconds"):
            git_input._run([sys.executable, "-I", "-c", "import time; time.sleep(60)"],
                           Path.cwd(), 100, timeout=0.5, name="npm")  # fmt: skip
        self.assertLess(time.monotonic() - began, 10)
        code = "import sys; sys.stderr.buffer.write(b'x' * 200)"
        with self.assertRaisesRegex(GuardError, "npm output exceeds 100 bytes \\(stderr 50\\)"):
            git_input._run([sys.executable, "-I", "-c", code], Path.cwd(), 100,
                           stderr_limit=50, name="npm")  # fmt: skip
