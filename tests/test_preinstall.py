"""Branch-scoped dashboard inspections, with local Git and synthetic package data."""

import re
import shutil
import subprocess
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

from test_dashboard import BASE, CSRF, DashboardFixture
from test_detectors import ADVISORY, KnownList
from test_workflow import FakePredictor, package

from depbee import history, preinstall, service
from depbee.pipeline import scan


@unittest.skipUnless(shutil.which("git"), "local Git required")
class PreinstallTests(DashboardFixture):
    def git(self, *args):
        return subprocess.run(
            [
                "git",
                "-c",
                "user.name=Depbee Test",
                "-c",
                "user.email=test@example.invalid",
                "-c",
                "commit.gpgsign=false",
                "-c",
                f"core.hooksPath={self.root}/no-hooks",
                *args,
            ],
            cwd=self.project,
            check=True,
            capture_output=True,
        ).stdout

    def setUp(self):
        super().setUp()
        # TemporaryDirectory handles the read-only Git objects on Windows.
        git_dir = self.enterContext(tempfile.TemporaryDirectory(dir=self.root))
        self.git("init", "--separate-git-dir", str(Path(git_dir) / "repo"), "-b", "main")
        self.git("add", "package-lock.json")
        self.git("commit", "-m", "baseline")
        self.project_id = history.register_project(self.project)
        self.url = f"/projects/{self.project_id}"
        self.known = KnownList()

    def synthetic_scan(self, request, **options):
        self.assertTrue(options["strict_sources"])
        artifact = {
            "schema_version": 1,
            "request_id": request["request_id"],
            "feature_schema": "test-v1",
            "analyzer_version": "test-only",
            "results": [
                {
                    "change_id": row["change_id"],
                    "status": "complete",
                    "features": {"signal": 0.1},
                    "evidence": [],
                }
                for row in request["changes"]
                if row["analyzable"]
            ],
        }
        return scan(request, self.adapter(artifact), FakePredictor(), known_malicious=self.known)

    def token(self):
        return re.search(r'name="snapshot" value="([a-f0-9]+)"', self.page(self.url))[1]

    def post(self, token):
        return self.client.post(
            self.url + "/preinstall",
            data={"csrf": CSRF, "snapshot": token},
            headers={"origin": BASE},
            follow_redirects=False,
        )

    def inspect(self):
        response = self.post(self.token())
        self.assertEqual(response.status_code, 303, response.text)
        deadline = time.monotonic() + 15
        while time.monotonic() < deadline:
            result = self.client.get(response.headers["location"], follow_redirects=False)
            if result.status_code == 303:
                return self.page(result.headers["location"])
            self.assertIn('id="check-progress"', result.text)
            time.sleep(0.02)
        self.fail("Scan did not finish")

    def test_clean_pull_branch_isolation_and_risky_changes_stay_pending(self):
        with mock.patch.object(service, "scan_changes", side_effect=self.synthetic_scan):
            self.assertIn("첫 검사 전", self.page(self.url))
            self.assertIn("검사 통과", self.inspect())
            self.assertEqual(history.list_runs(self.project_id)[0]["kind"], "preinstall")
            self.assertIn("바뀐 의존성이 없습니다", self.page(self.url))
            self.git("switch", "-c", "incoming")
            self.new["packages"]["node_modules/example"] = package("1.2.0")
            self.save_locks()
            self.git("add", "package-lock.json")
            self.git("commit", "-m", "update")
            self.assertIn("첫 검사 전", self.page(self.url))
            other_token = self.token()
            self.git("switch", "main")
            self.git("pull", "--ff-only", ".", "incoming")
            self.assertEqual(self.git("diff", "HEAD", "--", "package-lock.json"), b"")
            self.assertEqual(self.post(other_token).status_code, 409)
            self.assertRegex(self.page(self.url), r"<td>1\.1\.0</td>\s*<td>1\.2\.0</td>")
            self.known = KnownList((ADVISORY,))
            self.assertIn("설치 거부", self.inspect())
            pending = self.page(self.url)
            self.assertIn("추가 0 · 변경 1 · 삭제 0", pending)
            self.assertIn("통과 결과</a>", pending)
            self.known = KnownList()
            self.assertIn("검사 통과", self.inspect())
            self.assertIn("바뀐 의존성이 없습니다", self.page(self.url))
            self.assertFalse((self.project / "node_modules").exists())

    def test_dirty_baseline_source_changes_and_detached_head(self):
        self.new["packages"]["node_modules/example"] = package("1.3.0")
        self.save_locks()
        with mock.patch.object(service, "scan_changes", side_effect=self.synthetic_scan):
            self.inspect()
        self.assertIn("바뀐 의존성이 없습니다", self.page(self.url))
        self.new["packages"]["node_modules/example"]["integrity"] = "sha512-other"
        self.save_locks()
        (found,) = history.list_projects()
        (change,) = preinstall.plan(found)["request"]["changes"]
        self.assertEqual(change["reason"], "same_version_artifact_changed")
        self.assertNotIn(b"registry.npmjs.org", self.db.read_bytes())
        token = self.token()
        self.git("switch", "--detach")
        self.assertNotIn('name="snapshot"', self.page(self.url))
        self.assertEqual(self.post(token).status_code, 409)

    def test_real_pipeline_keeps_an_unanalyzable_addition_pending(self):
        self.write(self.head, {"lockfileVersion": 3, "packages": {}})
        self.assertIn("설치할 변경 없음", self.inspect())
        self.write(
            self.head,
            {
                "lockfileVersion": 3,
                "packages": {
                    "node_modules/example": {
                        "version": "1.0.0",
                        "resolved": "file:../local-example",
                    },
                },
            },
        )
        self.assertIn("설치 전 검토 필요", self.inspect())
        self.assertIn("추가 1 · 변경 0 · 삭제 0", self.page(self.url))
        self.assertFalse((self.project / "node_modules").exists())
