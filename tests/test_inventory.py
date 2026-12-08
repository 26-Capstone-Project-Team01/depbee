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
from collections import Counter
from datetime import UTC
from unittest import mock

import test_dashboard  # the module: its test classes, imported by name, would run again here
from test_detectors import ADVISORY, KnownList, Rules, rule
from test_history import apply_document
from test_known_malicious import record
from test_known_malicious_wiring import IndexMixin

from depbee import config, history, service
from depbee.cli import main
from depbee.contracts import GuardError
from depbee.dashboard import app as dashboard_app
from depbee.inputs.npm import PACKAGE_NAME, read_lock_entries, registry_identity_problem
from depbee.pipeline import INVENTORY_KEPT, inventory

RECORDS = [
    record("MAL-EXAMPLE-0101", "example", ["1.1.0"]),
    record("MAL-EXAMPLE-0102", "example-real", ["2.0.0"]),
    # The alias's own name: never looked up, the lockfile names the real package.
    record("MAL-EXAMPLE-0103", "alias", ["2.0.0"]),
    record("MAL-EXAMPLE-0104", "@scope/pkg", ["3.0.0"]),
]


def reg(name, version="1.0.0", **extra):
    """An npm registry row whose tarball names this package and version."""
    base = name.rsplit("/", 1)[-1]
    return {"version": version, "integrity": "sha512-test-only",
            "resolved": f"https://registry.npmjs.org/{name}/-/{base}-{version}.tgz", **extra}  # fmt: skip


def from_source(name, version, resolved, **extra):
    return {"name": name, "version": version, "resolved": resolved,
            "integrity": "sha512-test-only", **extra}  # fmt: skip


def installed():
    """example 1.1.0 twice (top level and nested), the alias "alias" of example-real 2.0.0,
    other 1.0.0, and three entries that are no exact npm registry version: the same name and
    version from another host, a workspace link and a Git dependency."""
    return {"lockfileVersion": 3, "packages": {
        "": {"dependencies": {"example": "^1.0.0", "alias": "npm:example-real@^2.0.0"}},
        "node_modules/example": reg("example", "1.1.0"),
        "node_modules/other": reg("other", "1.0.0"),
        "node_modules/other/node_modules/example": reg("example", "1.1.0"),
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

    def record_pass(self):
        """A stored scan that passed (the fixture's own change, scored low), drawn green."""
        self.save_locks()
        report = self.scan_with(0.1, known_malicious=KnownList())
        self.assertEqual(report["status"], "passed")
        history.record("scan", self.project, report)
        self.assertIn('<span class="verdict pass">', self.page("/"))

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
        only_other = {"lockfileVersion": 3, "packages": {"node_modules/other": reg("other")}}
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
            "node_modules/other": reg("other"), "node_modules/linked": {"link": True}}}
        self.write(self.head, partly)
        view = self.app._inventory_view(self.check())
        self.assertEqual((view["outcome"], view["cell"], view["label"]),
                         ("not_hit", "hold", "일치 없음, 확인 못 한 위치 1개"))  # fmt: skip
        self.write(self.head, only_other)
        self.assertEqual(self.app._inventory_view(self.check())["cell"], "none")
        entries, _ = read_lock_entries(self.project)
        broken = inventory(entries, KnownList(error=RuntimeError("synthetic lookup failure")))
        self.assertNotIn("identity_failure", broken)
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
            with self.assertRaisesRegex(GuardError, "기지 악성 색인을 사용할 수 없습니다"):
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

    def test_identity_error_evidence_survives_the_failed_location_sample_limit(self):
        self.write(self.head, {"lockfileVersion": 3, "packages": {
            "node_modules/first": reg("first"),
            "node_modules/second": {**reg("second"), "version": "2.0.0"},
        }})
        entries, _ = read_lock_entries(self.project)
        with mock.patch("depbee.pipeline.INVENTORY_KEPT", 1):
            found = inventory(entries, KnownList(error=RuntimeError("synthetic lookup failure")))
        self.assertEqual([row["reason"] for row in found["failed"]], ["detector_failed"])
        self.assertEqual(found["counts"]["failed"], 2)
        self.assertEqual(found["identity_failure"]["location"], "node_modules/second")
        self.assertEqual(found["identity_failure"]["reason"], "source_identity_mismatch")

    def test_the_summary_keeps_counts_not_one_row_per_version(self):
        lock = {"lockfileVersion": 3, "packages": {
            f"node_modules/p{n}": reg(f"p{n}") for n in range(300)}}
        lock["packages"].update({f"node_modules/l{n}": {"link": True} for n in range(80)})
        self.write(self.head, lock)
        summary = self.check()
        self.assertEqual((summary["counts"]["not_hit"], summary["counts"]["unchecked"]), (300, 80))
        self.assertEqual(len(summary["unchecked"]), INVENTORY_KEPT)
        self.assertNotIn("p299", json.dumps(summary))

    def test_history_keeps_checks_of_registered_projects_without_a_new_file_version(self):
        summary = self.check()
        self.assertIsNone(history.record_inventory(1, 0, summary))  # no database yet
        project_id = history.register_project(self.project)
        first = history.record_inventory(project_id, 0, summary)
        second = history.record_inventory(project_id, 0, self.check())
        listed = history.list_inventories(project_id)
        self.assertEqual([row["id"] for row in listed], [second, first])
        # A list reads the counts out of the file, never the stored summary.
        self.assertNotIn("summary", listed[0])
        self.assertEqual(listed[1]["counts"], summary["counts"])
        self.assertEqual(history.latest_inventories()[project_id]["id"], second)
        stored = history.get_inventory(first)
        self.assertEqual((stored["status"], stored["list_as_of"], stored["summary"]),
                         ("hit", "2026-11-01T00:00:00Z", summary))  # fmt: skip
        with contextlib.closing(sqlite3.connect(self.db)) as connection:
            self.assertEqual(connection.execute("PRAGMA user_version").fetchone()[0],
                             history.USER_VERSION)  # fmt: skip
        history.unregister_project(project_id)
        self.assertIsNone(history.get_inventory(first))
        self.assertIsNone(history.record_inventory(project_id, 0, summary))
        # Registered again: a check asked for the earlier registration is not recorded.
        history.register_project(self.project)
        generation = next(p["generation"] for p in history.list_projects())
        self.assertNotEqual(generation, 0)
        self.assertIsNone(history.record_inventory(project_id, 0, summary))
        self.assertIsNotNone(history.record_inventory(project_id, generation, summary))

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

    def test_only_stored_inventory_results_reopen_after_a_restart(self):
        project_id = history.register_project(self.project)
        with mock.patch.object(service, "check_installed") as check:
            head = self.page(f"/projects/{project_id}")
            self.assertNotIn(f'action="/projects/{project_id}/inventories"', head)
            self.assertEqual(self.post(project_id).status_code, 404)
            check.assert_not_called()
        self.assertEqual(history.list_inventories(project_id), [])
        stored = history.record_inventory(project_id, 0, self.check())
        address = f"/inventories/{stored}"
        # Another start of the dashboard (a new app and csrf) finds it in the project history.
        restarted = self.client_with(None)
        listed = restarted.get(f"/projects/{project_id}/history").text
        self.assertIn(f'href="{address}"', listed)
        self.assertIn('기록<span class="view-count">1</span>', listed)  # the check is counted
        with mock.patch.object(dashboard_app, "ZONE", UTC):  # times show in the host zone
            html = restarted.get(address).text
        for shown in ("기지 악성 일치 있음", "MAL-EXAMPLE-0101", "MAL-EXAMPLE-0102",
                      "node_modules/other/node_modules/example", "설치 위치 <b>7</b>",
                      "서로 다른 버전 3개", "npm 공식 registry가 아닌 출처: 2개",
                      "2026-11-01 00:00 +00:00"):  # fmt: skip
            self.assertIn(shown, html)
        self.assertNotIn("MAL-EXAMPLE-0103", html)
        self.page(address)  # the page rules: one script, own links only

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


    def test_names_versions_and_tarballs_must_say_one_exact_version(self):
        """Corrupt or contradictory rows fail the check (never a miss or a hit); valid scoped
        names, scoped aliases, an encoded scope and SemVer build metadata are looked up."""
        bad = {
            "node_modules/nameless": {**reg("nameless"), "name": None},
            "node_modules/spaced": {**reg("spaced"), "name": "has space"},
            "node_modules/example": reg("example", "1.1.0+."),
            "node_modules/swapped": {**reg("example-real", "2.0.0"), "name": "example",
                                     "version": "1.1.0"},
            # An alias row without its real name: its tarball names another package.
            "node_modules/alias": reg("example-real", "2.0.0"),
            "node_modules/queried": {**reg("queried"),
                                     "resolved": reg("queried")["resolved"] + "?x=1"},
        }  # fmt: skip
        good = {
            "node_modules/@scope/pkg": reg("@scope/pkg", "3.0.0"),
            "node_modules/@x/alias": {**reg("@scope/pkg", "3.0.0"), "name": "@scope/pkg",
                                      "resolved": "https://registry.npmjs.org/@scope%2Fpkg/-/pkg-3.0.0.tgz"},
            "node_modules/built": {**reg("example", "1.1.0"), "name": "example",
                                   "version": "1.1.0+build.5"},
            "node_modules/built-full": {**reg("example", "1.1.0+build.5"), "name": "example"},
        }  # fmt: skip
        self.write(self.head, {"lockfileVersion": 3, "packages": {**bad, **good}})
        summary = self.check()
        failed = {row["location"]: row["reason"] for row in summary["failed"]}
        self.assertEqual(failed, {
            "node_modules/nameless": "invalid_package_identity",
            "node_modules/spaced": "invalid_package_identity",
            "node_modules/example": "invalid_package_identity",
            "node_modules/swapped": "source_identity_mismatch",
            "node_modules/alias": "source_identity_mismatch",
            "node_modules/queried": "source_identity_mismatch",
        })  # fmt: skip
        self.assertEqual(sorted(hit["location"] for hit in summary["hits"]), sorted(good))
        self.assertEqual((summary["counts"]["not_hit"], summary["counts"]["failed"]), (0, 6))
        self.write(self.head, {"lockfileVersion": 3, "packages": bad})
        self.assertEqual(self.check()["status"], "incomplete")
        page = self.app._inventory_view(self.check())
        self.assertIn("tarball 주소가 항목의 패키지·버전과 다름",
                      {row["reason"] for row in page["failed"]})  # fmt: skip
        # The scan's own rule for a registry tarball is not this one.
        self.assertIsNone(registry_identity_problem({**reg("other"), "name": "other"}))

    def test_a_given_index_needs_no_saved_settings(self):
        settings = config.path()
        settings.parent.mkdir(parents=True, exist_ok=True)
        settings.write_text("{not json", encoding="utf-8")
        self.assertEqual(self.check()["status"], "hit")
        with self.assertRaises((GuardError, ValueError)):  # not given: the settings are read
            service.check_installed(self.project)

    def test_projects_with_checks_are_listed_by_them(self):
        project_id = history.register_project(self.project)
        # Checks alone: discoverable, counted in the history tab, never "미검사".
        self.write(self.head, {"lockfileVersion": 3, "packages": {"node_modules/other": reg("other")}})
        history.record_inventory(project_id, 0, self.check())
        overview = self.page("/")
        self.assertIn("lockfile 설치 버전 기지 악성 일치 없음", overview)
        self.assertIn('aria-hidden="true">일치 없음</span>', overview)  # the rail's word
        self.assertIn("기록<span class=\"view-count\">1</span>", self.page(f"/projects/{project_id}"))
        # An older passing scan and a newer check that matched: never drawn as a pass.
        report = self.scan_with(0.1, known_malicious=KnownList())
        history.record("scan", self.project, report)
        self.write(self.head, installed())
        check = history.record_inventory(project_id, 0, self.check())
        overview = self.page("/")
        self.assertIn("lockfile 설치 버전 기지 악성 일치", overview)
        self.assertNotIn('<span class="verdict pass">', overview)
        self.assertIn(f'href="/inventories/{check}"', test_dashboard.main_of(overview))
        self.assertIn('<span class="n-risk">기지 악성 3</span>', overview)  # the check's count
        self.assertIn("기록<span class=\"view-count\">3</span>", self.page(f"/projects/{project_id}"))
        manage = self.page("/?manage=1")
        self.assertNotIn(f'href="/inventories/{check}"', test_dashboard.main_of(manage))
        # The journal preserves the known-match count for later runs.
        history.record("scan", self.project, RiskWordsTests.two_risks(self))
        self.assertIn("위험 2건 중 기지 악성 1건", self.page(f"/projects/{project_id}/history"))
        # The check still stands over the newer run: only a newer check can clear it.
        self.assertIn("lockfile 설치 버전 기지 악성 일치", self.page("/"))

    def test_installed_hit_and_later_incomplete_check_link_to_their_own_evidence(self):
        project_id = history.register_project(self.project)
        incomplete = {"status": "incomplete", "counts": {}}
        legacy = history.record_inventory(project_id, 0, incomplete)
        hit = self.check()
        self.save_locks()
        report = self.scan_with(0.1, known_malicious=KnownList())
        self.assertEqual(report["status"], "passed")
        run = history.record("update_preview", self.project, report,
                             {**test_dashboard.PREVIEW, "installed_known": hit})
        matched = history.get_run(run)["preview"]["installed_known_id"]
        self.assertNotEqual(matched, run)

        for rechecked in (False, True):
            with self.subTest(rechecked=rechecked):
                if rechecked:
                    latest = history.record_inventory(project_id, 0, incomplete)
                overview = self.page("/")
                row = overview.split(f'id="overview-project-{project_id}"', 1)[1].split("</article>")[0]
                rail = overview.split('<nav id="project-nav"', 1)[1].split("</nav>")[0]
                self.assertIn("다음 업데이트 검사", row)
                self.assertEqual([attrs["href"] for tag, attrs in test_dashboard.Elements(rail).found
                                  if tag == "a"], [f"/projects/{project_id}"])
                self.assertIn(f'href="/projects/{project_id}"', row)
                hit_link = row.split(f'href="/inventories/{matched}"', 1)[1].split("</a>")[0]
                self.assertIn("기지 악성 일치", hit_link)
                evidence = test_dashboard.main_of(self.page(f"/inventories/{matched}"))
                self.assertIn("MAL-EXAMPLE-0101", evidence)
                self.assertIn(f'href="/runs/{run}"', evidence)
                if rechecked:
                    latest_link = row.split(f'href="/inventories/{latest}"', 1)[1].split("</a>")[0]
                    self.assertIn("대조하지 못함", latest_link)
                    standalone = test_dashboard.main_of(self.page(f"/inventories/{latest}"))
                    self.assertIn("대조하지 못했습니다.", standalone)
                    self.assertNotIn(f'href="/runs/{run}"', standalone)
                    self.assertIn(f'href="/projects/{project_id}/history"', standalone)

        journal = test_dashboard.main_of(self.page(f"/projects/{project_id}/history"))
        card = journal.split(f'class="journal-card" href="/runs/{run}"', 1)[1].split("</a>")[0]
        link = next(attrs for tag, attrs in test_dashboard.Elements(journal).found
                    if tag == "a" and attrs.get("href") == f"/runs/{run}" and attrs.get("class") == "journal-card")
        title = link["aria-labelledby"]
        candidate, snapshot = link["aria-describedby"].split()
        self.assertEqual(len({title, candidate, snapshot}), 3)
        for ref in (title, candidate, snapshot):
            self.assertEqual(journal.count(f'id="{ref}"'), 1)
        self.assertIn(f'<strong id="{title}">#{run} ', card)
        self.assertIn(f'id="{candidate}">새로 들어오는 버전 ', card)
        self.assertIn(f'id="{snapshot}">업데이트 전 lockfile (검사 당시) ', card)
        for label in ("새로 들어오는 버전", "통과", "업데이트 전 lockfile", "기지 악성 일치 있음",
                      "검사 당시"):
            self.assertIn(label, card)
        self.assertNotIn("점수 산출 항목", card)
        self.assertNotIn("journal-model", card)
        self.assertNotIn(f'class="journal-card" href="/inventories/{matched}"', journal)
        self.assertEqual(journal.count('class="journal-card"'), 3)
        self.assertIn(f'class="journal-card" href="/inventories/{legacy}"', journal)
        self.assertIn(f'href="/inventories/{matched}"', test_dashboard.main_of(self.page(f"/runs/{run}")))

    def test_preview_keeps_its_original_inventory_and_its_own_apply_outcome(self):
        project_id = history.register_project(self.project)
        self.old["packages"]["node_modules/example"] = reg("example", "1.1.0")
        self.new["packages"]["node_modules/example"] = reg("example", "1.2.0")
        self.write(self.head, self.old)
        first = self.check()
        self.save_locks()
        report = self.scan_with(0.1, known_malicious=KnownList())
        preview = {**test_dashboard.PREVIEW, "installed_known": first}
        run = history.record("update_preview", self.project, report, preview)
        inventory_id = history.get_run(run)["preview"]["installed_known_id"]
        self.write(self.head, {"lockfileVersion": 3, "packages": {}})
        second = history.record("update_preview", self.project, report,
                                {**test_dashboard.PREVIEW, "installed_known": self.check()})
        self.assertEqual(history.inventory_run_id(project_id, inventory_id), run)
        self.assertIsNone(history.inventory_run_id(project_id + 1, inventory_id))

        def summary(run_id):
            return self.page(f"/runs/{run_id}").split('aria-label="업데이트 검사 요약">')[1].split("</dl>")[0]

        snapshot = summary(run)
        for word in ("검사 당시 lockfile", "example@1.1.0", "기지 악성 일치 있음",
                     "example@1.2.0", "통과", "반영 기록 없음"):
            self.assertIn(word, snapshot)
        self.assertNotIn("기지 악성 일치 있음", summary(second))
        history.record_apply(run, preview, {**apply_document(), "confirmation_required": []})
        self.assertIn("반영함", summary(run))
        self.assertIn("설치까지", summary(run))
        self.assertIn("반영 기록 없음", summary(second))

    def test_candidate_summary_keeps_the_only_incoming_version_beside_removals(self):
        history.register_project(self.project)
        self.old["packages"]["node_modules/gone"] = reg("gone")
        self.save_locks()
        report = self.scan_with(0.1, known_malicious=KnownList())
        run = history.record("update_preview", self.project, report, test_dashboard.PREVIEW)
        card = self.page(f"/runs/{run}").split("<dt>업데이트 후보 검사</dt>")[1].split("</dd>")[0]
        self.assertIn("통과", card)
        self.assertIn("example@1.1.0", card)
        self.assertIn("삭제 1건", card)
        self.assertNotIn("gone@", card)

    def test_apply_summary_reports_replaced_lockfile_when_install_fails(self):
        history.register_project(self.project)
        self.save_locks()
        report = self.scan_with(0.1, known_malicious=KnownList())
        applied = {**apply_document(), "outcome": "failed", "reason": "install_failed",
                   "confirmation_required": []}
        for files, code, expected in (
            ([], None, "실패"),
            ([{**applied["files"][0], "path": "package.json"}], 1, "실패"),
            (applied["files"], 1, "lockfile 반영됨 · 설치 실패"),
            (applied["files"], None, "lockfile 반영됨 · 설치 실패"),
            (applied["files"], 0, "lockfile 교체 후 처리 실패"),
        ):
            with self.subTest(files=bool(files), code=code):
                run = history.record("update_preview", self.project, report, test_dashboard.PREVIEW)
                history.record_apply(run, test_dashboard.PREVIEW,
                                     {**applied, "files": files, "npm_ci_exit_code": code})
                card = self.page(f"/runs/{run}").split("<dt>이 실행의 반영 상태</dt>")[1].split("</dd>")[0]
                self.assertIn(f"<strong>{expected}</strong>", card)
                table = self.page("/projects/1/history").split('<table class="applies">')[1]
                newest = table.split("</tr>", 2)[1]
                self.assertIn(f"<td>{expected}</td>", newest)

    def test_a_match_stands_until_a_check_settles_it(self):
        """A recheck that could not look the matched location up (nothing to look up, some
        locations unchecked, a failed lookup) never brings back an older pass; a full miss and
        a lockfile that installs nothing settle it."""
        project_id = history.register_project(self.project)
        self.record_pass()
        sourceless = {**reg("example", "1.1.0"), "resolved": None}
        rechecks = {
            "no_targets": {"node_modules/example": sourceless},
            "not_hit": {"node_modules/example": sourceless, "node_modules/other": reg("other")},
            "incomplete": {"node_modules/example": {**reg("example", "1.1.0"), "name": "has space"}},
        }  # fmt: skip
        for status, packages in rechecks.items():
            with self.subTest(recheck=status):
                self.write(self.head, {"lockfileVersion": 3,
                                       "packages": {"node_modules/example": reg("example", "1.1.0")}})
                history.record_inventory(project_id, 0, self.check())
                self.write(self.head, {"lockfileVersion": 3, "packages": packages})
                summary = self.check()
                self.assertEqual(summary["status"], status)
                history.record_inventory(project_id, 0, summary)
                overview = self.page("/")
                self.assertNotIn('<span class="verdict pass">', overview)
                self.assertIn("기지 악성 일치 미해소", overview)
                self.assertIn('<span class="n-risk">기지 악성 1</span>', overview)
        for packages in ({"node_modules/other": reg("other")}, {}):
            with self.subTest(settled=len(packages)):
                self.write(self.head, {"lockfileVersion": 3,
                                       "packages": {"node_modules/example": reg("example", "1.1.0")}})
                history.record_inventory(project_id, 0, self.check())
                self.write(self.head, {"lockfileVersion": 3, "packages": packages})
                history.record_inventory(project_id, 0, self.check())
                overview = self.page("/")
                self.assertNotIn("미해소", overview)
                self.assertNotIn('class="n-risk"', overview)
                # The newer check is what the overview shows, not the older pass.
                self.assertNotIn('<span class="verdict pass">', overview)

    def test_a_check_without_matches_is_not_hidden_behind_an_older_pass(self):
        project_id = history.register_project(self.project)
        self.record_pass()
        self.write(self.head, {"lockfileVersion": 3, "packages": {
            "node_modules/linked": {"link": True}}})
        history.record_inventory(project_id, 0, self.check())
        overview = self.page("/")
        self.assertIn("lockfile 설치 버전 확인할 수 있는 버전 없음", overview)
        self.assertNotIn('<span class="verdict pass">', overview)
        # A newer run that found a risk is not hidden by a check of another scope either.
        self.save_locks()
        history.record("scan", self.project, self.scan_with(0.9, known_malicious=KnownList()))
        self.assertIn('<span class="n-risk">위험 1</span>', self.page("/"))

    def test_the_rail_counts_come_from_the_record_its_state_is(self):
        project_id = history.register_project(self.project)
        self.save_locks()
        risky = self.scan_with(0.9, known_malicious=KnownList())
        self.assertEqual(Counter(row["status"] for row in risky["results"])["flagged"], 1)
        history.record("scan", self.project, risky)
        self.assertIn('<span class="n-risk">위험 1</span>', self.page("/"))
        self.write(self.head, installed())
        history.record_inventory(project_id, 0, self.check())  # 3 matched locations
        overview = self.page("/")
        self.assertIn('<span class="n-risk">기지 악성 3</span>', overview)
        self.assertIn('<span class="n-hold">미확인 3</span>', overview)
        self.assertNotIn('<span class="n-risk">위험 1</span>', overview)

    def test_reserved_names_fail_and_a_scope_may_name_a_dash(self):
        self.write(self.head, {"lockfileVersion": 3, "packages": {
            "node_modules/favicon.ico": reg("favicon.ico"),
            "node_modules/NODE_MODULES": reg("NODE_MODULES"),
            "node_modules/@scope/-": reg("@scope/-", "3.0.0"),
        }})  # fmt: skip
        summary = self.check()
        self.assertEqual({row["location"]: row["reason"] for row in summary["failed"]}, {
            "node_modules/favicon.ico": "invalid_package_identity",
            "node_modules/NODE_MODULES": "invalid_package_identity",
        })  # fmt: skip
        self.assertEqual((summary["counts"]["checked"], summary["status"]), (1, "incomplete"))
        self.assertEqual(reg("@scope/-", "3.0.0")["resolved"],
                         "https://registry.npmjs.org/@scope/-/-/--3.0.0.tgz")  # fmt: skip
        self.assertIsNone(registry_identity_problem({**reg("@scope/-", "3.0.0"), "name": "@scope/-"}))
        # The name pattern other features check against keeps its contract.
        self.assertTrue(PACKAGE_NAME.fullmatch("favicon.ico"))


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
        removed["packages"]["node_modules/gone"] = reg("gone")
        for base, summary in ((self.old, "바뀐 의존성 없음, 새로 검사한 버전 없음"),
                              (removed, "바뀐 의존성 1개(모두 삭제), 새로 검사한 버전 없음")):  # fmt: skip
            with self.subTest(summary=summary):
                self.write(self.base, base)
                code, text = self.run_cli()
                self.assertEqual(code, 0)
                self.assertTrue(text.startswith(f"--- 프로젝트: {self.project} ---\ndepbee 검사 결과: 검사한 버전 없음\n"))
                self.assertIn(summary, text)
                self.assertNotIn("결과: 통과", text)
                code, markdown = self.run_cli("--format", "markdown")
                self.assertIn("## depbee 검사 결과: 검사한 버전 없음 (종료 코드 0)", markdown)
                code, raw = self.run_cli("--format", "json")
                report = json.loads(raw)
                self.assertEqual((code, report["status"], report["exit_code"]), (0, "passed", 0))

    def test_a_changed_version_still_reads_as_before(self):
        self.adapter()
        code, text = self.run_cli("--analysis", str(self.root / "analysis.json"))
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
        self.assertIn(f'href="/runs/{old}"', self.page("/"))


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
                run = history.record("update_preview", self.project, report, self.made_now())
                for url in (f"/projects/{self.project_id}", f"/projects/{self.project_id}/updates"):
                    html = self.page(f"{url}?item={run}.0")
                    self.assertIn("추가 확인 없음", html)
                    self.assertEqual("정적 규칙 적중 · 근거 확인" in html, hit, url)
                    self.assertEqual(self.app.RULE_FREE_WHY in html, hit, url)


if __name__ == "__main__":
    unittest.main()
