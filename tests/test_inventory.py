"""Installed-version check against the known malicious index (service.check_installed), its
history and dashboard pages, and the words for reports without an incoming version or with
risks that are not all known malicious matches.

Synthetic only: made-up names and MAL-EXAMPLE-* records built into a local index, fake
detectors and predictor; no network, npm, Git or package code.
"""

import contextlib
import io
import json
import sqlite3
import unittest
from unittest import mock

import test_dashboard  # the module: its test classes, imported by name, would run again here
from test_detectors import ADVISORY, KnownList, Rules, rule
from test_known_malicious import record
from test_known_malicious_wiring import IndexMixin
from test_workflow import package

from depbee import history, service
from depbee.cli import main
from depbee.contracts import GuardError
from depbee.inputs.npm import read_lock_entries
from depbee.pipeline import INVENTORY_KEPT, inventory

RECORDS = [
    record("MAL-EXAMPLE-0101", "example", ["1.1.0"]),
    record("MAL-EXAMPLE-0102", "example-real", ["2.0.0"]),
    # The alias's own name: never looked up, the lockfile names the real package.
    record("MAL-EXAMPLE-0103", "alias", ["2.0.0"]),
]


def from_source(name, version, resolved, **extra):
    return {"name": name, "version": version, "resolved": resolved,
            "integrity": "sha512-test-only", **extra}  # fmt: skip


def installed():
    """example 1.1.0 twice (top level and nested), the alias "alias" of example-real 2.0.0,
    other 1.0.0, and three entries that are no exact npm registry version: the same name and
    version from another host, a workspace link and a Git dependency."""
    return {"lockfileVersion": 3, "packages": {
        "": {"dependencies": {"example": "^1.0.0", "alias": "npm:example-real@^2.0.0"}},
        "node_modules/example": package("1.1.0"),
        "node_modules/other": package("1.0.0"),
        "node_modules/other/node_modules/example": package("1.1.0"),
        "node_modules/alias": from_source(
            "example-real", "2.0.0",
            "https://registry.npmjs.org/example-real/-/example-real-2.0.0.tgz"),
        "node_modules/mirror": from_source(
            "example", "1.1.0", "https://mirror.example.test/example-1.1.0.tgz"),
        "node_modules/linked": {"resolved": "packages/linked", "link": True},
        "node_modules/gitdep": from_source("gitdep", "1.0.0", "git+ssh://git@example.test/g.git"),
    }}  # fmt: skip


class InventoryTests(IndexMixin, test_dashboard.DashboardFixture):
    def setUp(self):
        super().setUp()
        self.folder, _ = self.index(RECORDS)
        self.write(self.head, installed())

    def check(self, **options):
        return service.check_installed(self.project, known_malicious_dir=self.folder, **options)

    def test_every_location_is_counted_by_exact_source_name_and_version(self):
        summary = self.check()
        self.assertEqual(summary["status"], "hit")
        self.assertEqual(summary["counts"], {
            "locations": 7, "checked": 4, "hit": 3, "not_hit": 1, "unchecked": 3, "failed": 0,
            "versions": 3, "hit_versions": 2,
        })  # fmt: skip
        hits = {(hit["location"], hit["name"], hit["version"]): [m["advisory_id"]
                for m in hit["matches"]] for hit in summary["hits"]}  # fmt: skip
        self.assertEqual(hits, {
            ("node_modules/alias", "example-real", "2.0.0"): ["MAL-EXAMPLE-0102"],
            ("node_modules/example", "example", "1.1.0"): ["MAL-EXAMPLE-0101"],
            ("node_modules/other/node_modules/example", "example", "1.1.0"): ["MAL-EXAMPLE-0101"],
        })  # fmt: skip
        # The same name and version from another host is not that registry version: unchecked.
        self.assertEqual(summary["unchecked_reasons"], {
            "unsupported_registry_source": 2, "workspace_or_non_registry_version": 1})  # fmt: skip
        self.assertEqual(summary["detector"]["list_as_of"], "2026-11-01T00:00:00Z")
        self.assertNotIn("registry.npmjs.org", json.dumps(summary))  # no resolved URL is kept
        self.assertRegex(summary["lock_sha256"], r"\A[0-9a-f]{64}\Z")

    def test_no_target_no_hit_and_failed_lookups_are_told_apart(self):
        only_other = {"lockfileVersion": 3, "packages": {"node_modules/other": package()}}
        unlookable = installed()
        unlookable["packages"] = {key: value for key, value in unlookable["packages"].items()
                                  if key in ("node_modules/mirror", "node_modules/linked")}  # fmt: skip
        empty = {"lockfileVersion": 3, "packages": {"": {}}}
        for lock, status, checked in ((only_other, "not_hit", 1), (unlookable, "no_targets", 0),
                                      (empty, "no_targets", 0)):  # fmt: skip
            with self.subTest(status=status, locations=len(lock["packages"])):
                self.write(self.head, lock)
                summary = self.check()
                self.assertEqual((summary["status"], summary["counts"]["checked"]),
                                 (status, checked))  # fmt: skip
        # A miss beside locations it could not look up is not drawn as a clean miss.
        partly = {"lockfileVersion": 3, "packages": {
            "node_modules/other": package(), "node_modules/linked": {"link": True}}}
        self.write(self.head, partly)
        view = self.app._inventory_view(self.check())
        self.assertEqual((view["outcome"], view["cell"], view["label"]),
                         ("not_hit", "hold", "일치 없음, 확인 못 한 위치 1개"))  # fmt: skip
        self.write(self.head, only_other)
        self.assertEqual(self.app._inventory_view(self.check())["cell"], "none")
        entries, _ = read_lock_entries(self.project)
        broken = inventory(entries, KnownList(error=RuntimeError("synthetic lookup failure")))
        self.assertEqual((broken["status"], broken["counts"]["failed"], broken["counts"]["not_hit"]),
                         ("incomplete", 1, 0))  # fmt: skip
        # An undated list cannot say not_hit; a hit still stands beside a failure.
        undated = type("Undated", (KnownList,), {"list_as_of": "2026-11-01"})
        self.assertEqual(inventory(entries, undated())["status"], "incomplete")
        self.write(self.head, installed())
        entries, _ = read_lock_entries(self.project)

        class Partly(KnownList):
            def match(self, name, version):
                if name == "other":
                    raise RuntimeError("synthetic lookup failure")
                return [ADVISORY] if name == "example" else []

        self.assertEqual(inventory(entries, Partly())["status"], "hit")

    def test_absent_or_corrupt_inputs_fail_and_nothing_else_is_used(self):
        guard = (
            mock.patch("subprocess.run", side_effect=AssertionError("no process")),
            mock.patch("subprocess.Popen", side_effect=AssertionError("no process")),
            mock.patch("urllib.request.urlopen", side_effect=AssertionError("no network")),
            mock.patch.object(service, "LightGBMPredictor", side_effect=AssertionError("no ML")),
        )
        with contextlib.ExitStack() as stack:
            for patcher in guard:
                stack.enter_context(patcher)
            self.assertEqual(self.check()["status"], "hit")
            # No index at all: nothing shipped in tests, none given or saved.
            with self.assertRaisesRegex(GuardError, "No known malicious index"):
                service.check_installed(self.project)
            (self.folder / "index.json").write_bytes(b"{}\n")
            with self.assertRaises(GuardError):
                self.check()
            self.head.write_text("{not json", encoding="utf-8")
            with self.assertRaises(ValueError):
                self.check()
            self.head.unlink()
            with self.assertRaises(OSError):
                self.check()

    def test_the_summary_keeps_counts_not_one_row_per_version(self):
        lock = {"lockfileVersion": 3, "packages": {
            f"node_modules/p{n}": {**package(), "name": f"p{n}"} for n in range(300)}}
        lock["packages"].update({f"node_modules/l{n}": {"link": True} for n in range(80)})
        self.write(self.head, lock)
        summary = self.check()
        self.assertEqual((summary["counts"]["not_hit"], summary["counts"]["unchecked"]), (300, 80))
        self.assertEqual(len(summary["unchecked"]), INVENTORY_KEPT)
        self.assertNotIn("p299", json.dumps(summary))

    def test_history_keeps_checks_of_registered_projects_without_a_new_file_version(self):
        summary = self.check()
        self.assertIsNone(history.record_inventory(self.project, summary))  # no database yet
        project_id = history.register_project(self.project)
        first = history.record_inventory(self.project, summary)
        second = history.record_inventory(self.project, self.check())
        self.assertEqual([row["id"] for row in history.list_inventories(project_id)],
                         [second, first])  # fmt: skip
        stored = history.get_inventory(first)
        self.assertEqual((stored["status"], stored["list_as_of"], stored["summary"]),
                         ("hit", "2026-11-01T00:00:00Z", summary))  # fmt: skip
        with contextlib.closing(sqlite3.connect(self.db)) as connection:
            self.assertEqual(connection.execute("PRAGMA user_version").fetchone()[0],
                             history.USER_VERSION)  # fmt: skip
        history.unregister_project(project_id)
        self.assertIsNone(history.get_inventory(first))
        self.assertIsNone(history.record_inventory(self.project, summary))

    def test_a_file_without_the_table_has_no_checks(self):
        project_id = history.register_project(self.project)
        self.assertEqual(history.list_inventories(project_id), [])
        self.assertIsNone(history.get_inventory(1))

    def post(self, project_id, csrf=test_dashboard.CSRF, client=None):
        return (client or self.client).post(
            f"/projects/{project_id}/inventories", data={"csrf": csrf},
            headers={"origin": test_dashboard.BASE}, follow_redirects=False)  # fmt: skip

    def client_with(self, folder):
        from starlette.testclient import TestClient

        client = TestClient(self.app.build_app(test_dashboard.PORT, test_dashboard.CSRF,
                                               known_malicious_dir=folder),
                            base_url=test_dashboard.BASE)  # fmt: skip
        self.addCleanup(client.close)
        return client

    def test_the_dashboard_action_records_and_reopens_its_result_after_a_restart(self):
        project_id = history.register_project(self.project)
        head = self.page(f"/projects/{project_id}")
        self.assertIn(f'action="/projects/{project_id}/inventories"', head)
        self.assertIn(">lockfile 전체 버전 기지 악성 확인</button>", head)
        self.assertEqual(self.post(project_id, csrf="other").status_code, 403)
        response = self.post(project_id, client=self.client_with(self.folder))
        self.assertEqual(response.status_code, 303)
        address = response.headers["location"]
        self.assertRegex(address, r"\A/inventories/[0-9]+\Z")
        # Another start of the dashboard (a new app and csrf) finds it in the project history.
        restarted = self.client_with(None)
        listed = restarted.get(f"/projects/{project_id}/history").text
        self.assertIn(f'href="{address}"', listed)
        html = restarted.get(address).text
        for shown in ("기지 악성 일치 있음", "MAL-EXAMPLE-0101", "MAL-EXAMPLE-0102",
                      "node_modules/other/node_modules/example", "설치 위치 <b>7</b>",
                      "서로 다른 버전 3개", "npm 공식 registry가 아닌 출처: 2개",
                      "2026-11-01 00:00 UTC"):  # fmt: skip
            self.assertIn(shown, html)
        self.assertNotIn("MAL-EXAMPLE-0103", html)
        self.page(address)  # the page rules: one script, own links only

    def test_a_missing_index_is_an_error_page_and_records_nothing(self):
        project_id = history.register_project(self.project)
        response = self.post(project_id)  # this app has no index, and none is shipped in tests
        self.assertEqual(response.status_code, 400)
        self.assertIn("lockfile 전체 버전 기지 악성 확인 오류", response.text)
        self.assertEqual(history.list_inventories(project_id), [])
        self.assertIn("아직 확인하지 않았습니다.", self.page(f"/projects/{project_id}/history"))

    def test_an_unchanged_known_hit_is_no_change_for_a_scan_and_a_hit_for_the_check(self):
        # The lockfile is its own base: the diff has no change, the installed version is listed.
        self.write(self.base, installed())
        report = service.scan_project(self.project, self.base, known_malicious_dir=self.folder)
        self.assertEqual((report["status"], report["exit_code"], report["results"]),
                         ("passed", 0, []))  # fmt: skip
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            main(["scan", str(self.project), "--base-lock", str(self.base),
                  "--known-malicious-dir", str(self.folder)])  # fmt: skip
        self.assertIn("검사한 버전 없음", out.getvalue())
        self.assertEqual(self.check()["status"], "hit")
        project_id = history.register_project(self.project)
        run_id = history.record("scan", self.project, report)
        for url in ("/", f"/projects/{project_id}/history", f"/runs/{run_id}"):
            html = self.page(url)
            self.assertIn('<span class="cell none" aria-hidden="true"></span>검사한 버전 없음', html)
            self.assertNotIn('<span class="verdict pass">', html)
            self.assertNotIn('class="n-unknown"', html)


class NothingInspectedTextTests(test_dashboard.DashboardFixture):
    def run_cli(self, *argv):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            code = main(["scan", str(self.project), "--base-lock", str(self.base), *argv])
        return code, out.getvalue()

    def test_empty_and_removed_only_diffs_read_as_no_inspected_version(self):
        self.new = json.loads(json.dumps(self.old))
        self.save_locks()
        removed = json.loads(json.dumps(self.old))
        removed["packages"]["node_modules/gone"] = package()
        for base, summary in ((self.old, "바뀐 의존성 없음, 새로 검사한 버전 없음"),
                              (removed, "바뀐 의존성 1개(모두 삭제), 새로 검사한 버전 없음")):  # fmt: skip
            with self.subTest(summary=summary):
                self.write(self.base, base)
                code, text = self.run_cli()
                self.assertEqual(code, 0)
                self.assertTrue(text.startswith("depbee 검사 결과: 검사한 버전 없음 (종료 코드 0)\n"))
                self.assertIn(summary, text)
                self.assertNotIn("결과: 통과", text)
                code, markdown = self.run_cli("--format", "markdown")
                self.assertIn("## depbee 검사 결과: 검사한 버전 없음 (종료 코드 0)", markdown)
                code, raw = self.run_cli("--format", "json")
                report = json.loads(raw)
                self.assertEqual((code, report["status"], report["exit_code"]), (0, "passed", 0))

    def test_a_changed_version_still_reads_as_before(self):
        code, text = self.run_cli()
        self.assertNotIn("검사한 버전 없음", text)
        self.assertIn("바뀐 의존성 1개: 위험 0, 통과 0, 보류 1", text)


class RiskWordsTests(test_dashboard.DashboardFixture):
    def two_risks(self):
        """example flagged by a known malicious match at a low score, and "other" flagged by the
        ML score alone (the list said not_hit)."""
        known = self.scan_with(0.1, known_malicious=KnownList((ADVISORY,)))
        ml_only = self.scan_with(0.9, known_malicious=KnownList())
        other = {**ml_only["results"][0], "location": "node_modules/other", "package": "other"}
        return {**known, "results": [known["results"][0], other]}

    def test_risks_say_how_many_are_known_malicious_and_never_invent_a_zero(self):
        project_id = history.register_project(self.project)
        both = history.record("scan", self.project, self.two_risks())
        unlisted = history.record("scan", self.project, self.scan_with(0.9))  # no list connected
        legacy = self.scan_with(0.9, known_malicious=KnownList())
        for row in legacy["results"]:
            del row["known_malicious"]  # a report older than the detector slots
        old = history.record("scan", self.project, legacy)
        journal = self.page(f"/projects/{project_id}/history")
        self.assertIn("위험 2건 중 기지 악성 1건", journal)
        self.assertEqual(journal.count("위험 1건(기지 악성 여부는 색인으로 확인 안 됨)"), 2)
        self.assertNotIn("기지 악성 0건", journal)
        self.assertIn("위험 2건 중 기지 악성 1건", self.page(f"/runs/{both}"))
        for run_id in (unlisted, old):
            html = self.page(f"/runs/{run_id}")
            self.assertIn("위험 1건(기지 악성 여부는 색인으로 확인 안 됨)", html)
            self.assertNotIn("기지 악성 0건", html)
        self.assertIn("위험 1건(기지 악성 여부는 색인으로 확인 안 됨)", self.page("/"))


class RuleOnlyTests(test_dashboard.DashboardFixture):
    """A candidate that the update gate leaves free while a static rule hit: its row and its
    evidence say so, from the report's rules slot alone (no rule id is looked at)."""

    made_now = test_dashboard.CandidateTests.made_now

    def setUp(self):
        super().setUp()
        self.manifest = self.project / "package.json"
        self.manifest.write_text(json.dumps(test_dashboard.lock()["packages"][""]),
                                 encoding="utf-8")  # fmt: skip
        self.old, self.new = test_dashboard.lock(), test_dashboard.lock("1.2.0")
        self.save_locks()
        self.reports = {
            hit: self.scan_with(0.1, known_malicious=KnownList(),
                                rules=Rules((rule("hit" if hit else "not_hit",
                                                  rule_id="ANY-REVIEW-RULE"),)))
            for hit in (True, False)
        }  # fmt: skip
        self.write(self.head, self.old)
        self.project_id = history.register_project(self.project)

    def test_a_free_candidate_with_a_rule_hit_says_so_where_its_evidence_opens(self):
        for hit, report in self.reports.items():
            with self.subTest(rule_hit=hit):
                self.assertEqual((report["results"][0]["status"], report["exit_code"]),
                                 ("not_flagged", 0))  # fmt: skip
                history.record("update_preview", self.project, report, self.made_now())
                for url in (f"/projects/{self.project_id}", f"/projects/{self.project_id}/updates"):
                    html = self.page(url)
                    self.assertIn("반영 가능", html)
                    self.assertEqual("정적 규칙 적중 · 근거 확인" in html, hit, url)
                    self.assertEqual(self.app.RULE_FREE_WHY in html, hit, url)


if __name__ == "__main__":
    unittest.main()
