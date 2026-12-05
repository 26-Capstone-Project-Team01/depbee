"""The stages of a run as the work reports them (depbee.flow): the Flow itself, the analyzer,
the pipeline and the service calls, the bounded child's notes, and the CLI's line on an
interactive stderr. Synthetic packages only; nothing is downloaded or executed."""

import contextlib
import importlib.util
import io
import json
import os
import re
import threading
import time
import unittest
from unittest import mock

import bounded_jobs
from test_bounded import REAL_POPEN
from test_cache import CacheFixture
from test_dashboard import BASE, CSRF, ScreenFixture
from test_extract import PackagePredictor, packument
from test_registry import sri, tarball_url, tgz
from test_rules import RULE_IDS, RulesBackend, convert
from test_workflow import Fixture

from depbee import flow, history
from depbee.analysis import bounded
from depbee.analysis.extractor import ExtractorAnalyzer
from depbee.cli import main
from depbee.contracts import GuardError
from depbee.pipeline import scan
from depbee.terminal import FlowLine


class Recorder:
    """A flow listener keeping the active stage each time it changed."""

    def __init__(self):
        self.active = []

    def __call__(self, followed):
        now = followed.active()
        if now is not None and (not self.active or self.active[-1] != now):
            self.active.append(now)


def states(followed):
    return {stage["key"]: stage["state"] for stage in followed.view()}


class FlowTests(unittest.TestCase):
    def test_the_stages_are_in_the_order_the_work_runs_them(self):
        followed = flow.Flow()
        self.assertEqual([s["key"] for s in followed.view()],
                         ["lockfile", "fetch", "extract", "rules", "ml", "known", "gate"])  # fmt: skip
        self.assertEqual(followed.view()[1], {"key": "fetch", "label": "패키지 소스 확보",
                                              "state": "pending", "seconds": None, "detail": None})  # fmt: skip
        self.assertIsNone(followed.target())

    def test_begin_ends_the_active_stage_and_passes_over_earlier_ones(self):
        followed = flow.Flow()
        followed.begin("fetch")
        self.assertEqual(states(followed)["lockfile"], "skipped")  # never begun
        self.assertIsNone(followed.view()[1]["seconds"])  # no clock shown while it runs
        followed.begin("extract")
        fetch = followed.view()[1]
        self.assertEqual(fetch["state"], "done")
        self.assertIsInstance(fetch["seconds"], float)
        followed.begin("extract", "다시")  # the active stage again: only its detail
        self.assertEqual(followed.view()[2]["detail"], "다시")
        followed.begin("ml")
        self.assertEqual((states(followed)["extract"], states(followed)["rules"]),
                         ("done", "skipped"))  # fmt: skip

    def test_a_skipped_stage_has_no_duration(self):
        followed = flow.Flow()
        followed.begin("fetch")
        followed.mark("fetch", "skipped", "이유")
        self.assertEqual(followed.view()[1]["seconds"], None)
        self.assertEqual(followed.view()[1]["detail"], "이유")
        with self.assertRaises(ValueError):
            followed.mark("fetch", "active")

    def test_a_stop_fails_the_active_stage_and_leaves_the_rest_pending(self):
        followed = flow.Flow()
        followed.begin("lockfile")
        followed.begin("fetch")
        followed.fail("중단")
        self.assertEqual(list(states(followed).values()),
                         ["done", "failed", "pending", "pending", "pending", "pending", "pending"])  # fmt: skip
        self.assertEqual(followed.view()[1]["detail"], "중단")
        self.assertIsNone(followed.active())

    def test_each_package_has_its_own_source_extraction_and_rules(self):
        followed = flow.Flow()
        followed.package(1, 3, {"before": None, "after": {"name": "z", "version": "1.0.0"}})
        for key in flow.PACKAGE_KEYS:
            followed.mark(key, "cached")
        followed.package(2, 3, {"before": {"name": "a", "version": "1.0.0"},
                                "after": {"name": "a", "version": "1.1.0"}})  # fmt: skip
        self.assertEqual(states(followed)["fetch"], "pending")
        self.assertEqual(followed.target(), {"name": "a", "before_version": "1.0.0",
                                             "after_version": "1.1.0", "index": 2, "total": 3,
                                             "outcomes": {"done": 0, "cached": 1, "skipped": 0,
                                                          "failed": 0}})  # fmt: skip
        followed.package(3, 3, {"before": None, "after": {"name": "b", "version": "2.0.0"}})
        self.assertIsNone(followed.target()["before_version"])  # a new dependency

    def test_without_a_flow_the_calls_do_nothing(self):
        self.assertIsNone(flow.current())
        flow.begin("fetch")
        flow.mark("fetch", "done")
        flow.fail()
        followed = flow.Flow()
        with flow.tracking(followed):
            self.assertIs(flow.current(), followed)
        self.assertIsNone(flow.current())


class NotingBackend(RulesBackend):
    """RulesBackend whose extraction announces its stages as the real child does."""

    def __init__(self, doc, found, failure=None):
        super().__init__(doc, found)
        self.failure = failure

    def extract(self, name, old, new, doc, local):
        bounded.note("extract")
        if self.failure:
            raise self.failure
        bounded.note("rules")
        return super().extract(name, old, new, doc, local)


class Index:
    """A known malicious detector with no record."""

    source, list_as_of, list_sha256 = "test", "2026-12-01T00:00:00Z", None

    def match(self, name, version):
        return []


class AnalyzerFlowTests(Fixture):
    def setUp(self):
        super().setUp()
        self.doc = packument({"1.0.0": "2026-01-01T00:00:00Z", "1.0.1": "2026-01-02T00:00:00Z",
                              "1.1.0": "2026-01-03T00:00:00Z"})  # fmt: skip
        self.full = {"checks": [convert(rule_id) for rule_id in RULE_IDS], "cacheable": True}

    def scan(self, backend, followed=None, **detectors):
        analyzer = ExtractorAnalyzer(backend=backend)
        if followed is None:
            return scan(self.request(), analyzer, PackagePredictor(), rules=analyzer.rules, **detectors)
        with flow.tracking(followed):
            return scan(self.request(), analyzer, PackagePredictor(), rules=analyzer.rules, **detectors)

    def test_a_fresh_analysis_reports_each_stage_in_order(self):
        recorder = Recorder()
        followed = flow.Flow(recorder)
        report = self.scan(NotingBackend(self.doc, self.full), followed, known_malicious=Index())
        self.assertEqual(recorder.active, ["fetch", "extract", "rules", "ml", "known", "gate"])
        self.assertEqual(states(followed), {
            "lockfile": "skipped", "fetch": "done", "extract": "done", "rules": "done",
            "ml": "done", "known": "done", "gate": "active",
        })  # fmt: skip
        target = followed.target()
        self.assertEqual((target["name"], target["before_version"], target["after_version"],
                          target["index"], target["total"], target["outcomes"]["done"]),
                         ("example", "1.0.0", "1.1.0", 1, 1, 1))  # fmt: skip
        # The flow changes nothing of the report.
        self.assertEqual(report, self.scan(NotingBackend(self.doc, self.full), known_malicious=Index()))

    def test_a_stage_that_does_not_run_is_skipped_with_its_reason(self):
        followed = flow.Flow()
        self.scan(NotingBackend(self.doc, self.full), followed)  # no index
        view = {stage["key"]: stage for stage in followed.view()}
        self.assertEqual((view["known"]["state"], view["known"]["detail"]), ("skipped", "색인 없음"))
        self.assertIsNone(view["known"]["seconds"])
        recorder = Recorder()
        followed = flow.Flow(recorder)
        with flow.tracking(followed):
            scan(self.request(), ExtractorAnalyzer(backend=NotingBackend(self.doc, self.full)), None)
        self.assertNotIn("ml", recorder.active)  # no model: never announced as running
        self.assertEqual(followed.view()[4]["detail"], "모델 없음")

    def test_no_baseline_skips_the_package_stages(self):
        doc = packument({"1.1.0": "2026-01-03T00:00:00Z"})
        followed = flow.Flow()
        report = self.scan(NotingBackend(doc, self.full), followed)
        self.assertEqual(report["results"][0]["reason"], "no_baseline")
        fetch = followed.view()[1]  # the metadata was read, no tarball
        self.assertEqual((fetch["state"], fetch["detail"]),
                         ("done", "registry 정보만 확인함, 비교할 이전 stable 버전이 없어 tarball은 받지 않음"))  # fmt: skip
        self.assertIsInstance(fetch["seconds"], float)
        self.assertEqual(followed.target()["outcomes"]["skipped"], 1)
        self.assertEqual((states(followed)["extract"], states(followed)["rules"], states(followed)["ml"]),
                         ("skipped", "skipped", "skipped"))  # fmt: skip

    def test_a_failed_extraction_is_failed_not_done(self):
        for failure, detail in ((GuardError("synthetic"), None),
                                (bounded.TimeLimitError("synthetic"), "시간 제한 초과로 중단")):  # fmt: skip
            with self.subTest(type(failure).__name__):
                followed = flow.Flow()
                report = self.scan(NotingBackend(self.doc, self.full, failure), followed)
                self.assertEqual(report["results"][0]["reason"], "analysis_failed")
                view = {stage["key"]: stage for stage in followed.view()}
                self.assertEqual((view["fetch"]["state"], view["extract"]["state"],
                                  view["extract"]["detail"], view["rules"]["state"]),
                                 ("done", "failed", detail, "skipped"))  # fmt: skip

    def test_a_failed_rule_scan_is_a_failed_stage(self):
        followed = flow.Flow()
        self.scan(NotingBackend(self.doc, {"error": "규칙 스캔 오류(X)"}), followed)
        self.assertEqual(states(followed)["rules"], "failed")

    def test_the_latest_package_owns_the_package_stages(self):
        self.old["packages"]["node_modules/other"] = lock_entry("other", "1.0.0")
        self.new["packages"]["node_modules/other"] = lock_entry("other", "1.1.0")
        self.save_locks()
        followed = flow.Flow()
        self.scan(NotingBackend(self.doc, self.full), followed)
        target = followed.target()
        self.assertEqual((target["index"], target["total"], target["name"]), (2, 2, "other"))

    def test_an_earlier_failed_package_is_counted_beside_the_latest_one(self):
        self.old["packages"]["node_modules/other"] = lock_entry("other", "1.0.0")
        self.new["packages"]["node_modules/other"] = lock_entry("other", "1.1.0")
        self.save_locks()

        class FirstTimesOut(NotingBackend):
            def extract(self, name, old, new, doc, local):
                self.failure = bounded.TimeLimitError("synthetic") if name == "example" else None
                return super().extract(name, old, new, doc, local)

        followed = flow.Flow()
        report = self.scan(FirstTimesOut(self.doc, self.full), followed)
        self.assertEqual(report["exit_code"], 2)
        target = followed.target()
        self.assertEqual((target["name"], target["outcomes"]),
                         ("other", {"done": 1, "cached": 0, "skipped": 0, "failed": 1}))  # fmt: skip
        view = {stage["key"]: stage for stage in followed.view()}
        self.assertEqual(view["extract"]["state"], "done")  # the latest package's own
        # The report's ML path failed for the first (analysis_failed): the stage says so.
        self.assertEqual((view["ml"]["state"], view["ml"]["detail"]),
                         ("failed", "2개 중 1개 완료, 1개 실패"))  # fmt: skip


def lock_entry(name, version):
    from test_workflow import package

    entry = package(version)
    entry["resolved"] = tarball_url(name, version)
    return entry


class CachedFlowTests(CacheFixture):
    def test_a_cache_hit_is_cached_and_the_report_is_unchanged(self):
        cold = flow.Flow()
        with flow.tracking(cold):
            first = self.scan()
        self.assertEqual((states(cold)["lockfile"], states(cold)["fetch"], states(cold)["extract"]),
                         ("done", "done", "done"))  # fmt: skip
        self.assertEqual(states(cold)["rules"], "skipped")  # FakeBackend has no ruleset
        warm = flow.Flow()
        with flow.tracking(warm):
            second = self.scan()
        self.assertTrue(second["results"][0]["cache_hit"])
        self.assertEqual((states(warm)["fetch"], states(warm)["extract"]), ("cached", "cached"))
        self.assertEqual(warm.view()[1]["detail"], "registry 정보는 확인함, tarball 대신 캐시한 특징 사용")
        self.assertEqual(warm.target()["outcomes"]["cached"], 1)
        self.assertEqual(self.verdict(first), self.verdict(second))
        self.assertEqual(self.verdict(second), self.verdict(self.scan()))  # without a flow

    def test_the_cli_line_is_on_an_interactive_stderr_only(self):
        args = ["scan", str(self.project), "--base-lock", str(self.base), "--extract",
                "--model-dir", "m", "--no-cache"]  # fmt: skip

        class Terminal(io.StringIO):
            def isatty(self):
                return True

        def cli(*extra, err=None):
            out, err = io.StringIO(), err if err is not None else io.StringIO()
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                code = main([*args, *extra])
            return code, re.sub(r"[0-9.]+초", "N초", out.getvalue()), err.getvalue()

        plain = cli()
        self.assertEqual(plain[2], "분석 중 1/1: example@1.1.0\n")  # unchanged off a terminal
        size = os.terminal_size((100, 24))
        with mock.patch("shutil.get_terminal_size", return_value=size):
            code, out, err = cli(err=Terminal())
        self.assertEqual((code, out), (plain[0], plain[1]))  # stdout is the same report
        self.assertIn("lockfile 변경 확인 중", err)
        self.assertIn("[1/1] example 1.0.0 -> 1.1.0 · 패키지 소스 확보 중", err)
        self.assertNotIn("분석 중 1/1", err)
        self.assertTrue(err.endswith("\r"))  # the line is taken away before the report
        with mock.patch("shutil.get_terminal_size", return_value=size):
            code, out, err = cli("--format", "json", err=Terminal())
        self.assertEqual(err, "")  # JSON: no progress at all
        self.assertEqual(json.loads(out)["exit_code"], code)

    def test_a_stopped_cli_run_keeps_the_failed_stage_on_its_line(self):
        class Terminal(io.StringIO):
            def isatty(self):
                return True

        self.backend.extract = mock.Mock(side_effect=KeyboardInterrupt)
        err = Terminal()
        size = os.terminal_size((100, 24))
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(err), \
                mock.patch("shutil.get_terminal_size", return_value=size), \
                self.assertRaises(KeyboardInterrupt):  # fmt: skip
            main(["scan", str(self.project), "--base-lock", str(self.base), "--extract",
                  "--model-dir", "m", "--no-cache"])  # fmt: skip
        self.assertTrue(err.getvalue().endswith("패키지 소스 확보 실패\n"))


class FlowLineTests(unittest.TestCase):
    def test_the_line_names_the_package_pair_and_escapes_it(self):
        line = FlowLine(io.StringIO(), lambda text: str(text).replace("\x1b", "\\u001b"))
        followed = flow.Flow()
        followed.package(1, 2, {"before": {"version": "1.0.0"},
                                "after": {"name": "evil\x1b[2J", "version": "1.1.0"}})  # fmt: skip
        followed.begin("extract")
        self.assertEqual(line.text(followed), "[1/2] evil\\u001b[2J 1.0.0 -> 1.1.0 · 특징 추출 중")
        followed.begin("ml")  # over every change: no package
        self.assertEqual(line.text(followed), "모델 점수 중")
        followed.fail()
        self.assertEqual(line.text(followed), "모델 점수 실패")

    def test_the_line_never_wraps(self):
        stream = io.StringIO()
        line = FlowLine(stream, str)
        followed = flow.Flow()
        followed.begin("lockfile", None)
        with mock.patch("shutil.get_terminal_size", return_value=os.terminal_size((10, 24))):
            line(followed)
        self.assertEqual(stream.getvalue(), "\rlockfile ")  # 9 columns
        line.close()
        self.assertEqual(stream.getvalue()[-11:], "\r" + " " * 9 + "\r")


class ChildNoteTests(Fixture):
    """Notes from real child processes of analysis.bounded."""

    bounded_in_process = False

    def setUp(self):
        super().setUp()
        self.children = []

        def popen(*args, **kwargs):
            self.children.append(REAL_POPEN(*args, **kwargs))
            return self.children[-1]

        patcher = mock.patch("depbee.analysis.bounded.subprocess.Popen", side_effect=popen)
        patcher.start()
        self.addCleanup(patcher.stop)

    def test_notes_reach_the_flow_in_order_and_unknown_ones_are_ignored(self):
        recorder = Recorder()
        with flow.tracking(flow.Flow(recorder)):
            value = bounded.run(bounded_jobs.noted, (["extract", "bogus", "rules"], {"v": 7}))
        self.assertEqual(value, {"v": 7})
        self.assertEqual(recorder.active, ["extract", "rules"])

    def test_without_a_flow_the_child_sends_its_result_alone(self):
        self.assertEqual(bounded.run(bounded_jobs.noted, (["extract", "rules"], 3)), 3)

    def test_a_failure_after_a_note_is_the_childs_error(self):
        with flow.tracking(flow.Flow()), self.assertRaisesRegex(bounded.StepError, "synthetic"):
            bounded.run(bounded_jobs.noted_then_fail, ("extract", "synthetic"))

    def test_a_noted_child_is_killed_at_its_time_limit(self):
        started = time.monotonic()
        with mock.patch.object(bounded, "ANALYSIS_SECONDS", 1.0), \
                flow.tracking(flow.Flow()) as followed, \
                self.assertRaises(bounded.TimeLimitError):  # fmt: skip
            bounded.run(bounded_jobs.noted_then_sleep, ("extract", 30))
        self.assertLess(time.monotonic() - started, 10)
        self.assertEqual(followed.active(), "extract")  # the analyzer, not run(), fails it
        self.assertTrue(all(child.poll() is not None for child in self.children))

    @unittest.skipUnless(
        importlib.util.find_spec("depbee_analyzer"), "Install .[extract] for the pinned loader"
    )
    def test_the_pinned_extraction_announces_extraction_then_rules(self):
        doc = packument({"1.0.1": "2026-01-02T00:00:00Z", "1.1.0": "2026-01-03T00:00:00Z"})
        files = {}
        for version in ("1.0.1", "1.1.0"):
            data = tgz({"package/package.json": json.dumps({"name": "example",
                                                            "version": version}).encode(),
                        "package/index.js": b"module.exports = 1;\n"})  # fmt: skip
            doc["versions"][version]["dist"]["integrity"] = sri(data)
            files[tarball_url("example", version)] = data
        results = []
        for followed in (flow.Flow(Recorder()), None):
            work = self.root / f"work{len(results)}"
            work.mkdir()
            job = (bounded_jobs.real_extract, (files, "example", "1.0.1", "1.1.0", doc, str(work)))
            with flow.tracking(followed) if followed else contextlib.nullcontext():
                results.append(bounded.run(*job))
            if followed:
                self.assertEqual(followed._listener.active, ["extract", "rules"])
        self.assertEqual(results[0]["features"], results[1]["features"])
        self.assertEqual(len(results[0]["features"]), 35)


def _join(name):
    for thread in threading.enumerate():
        if thread.name == name:
            thread.join(60)


class DashboardFlowTests(ScreenFixture):
    """The flow context of the dashboard's jobs, through real requests (TestClient) with the
    service replaced by stand-ins that report stages as the real calls do."""

    def setUp(self):
        super().setUp()
        self.addCleanup(_join, "depbee-scan")
        self.failure = None
        self.patch_service("scan_project", self.fake_scan)
        self.rendered = []
        real = self.app.ENV.get_template

        def get_template(name, *more, **options):
            template = real(name, *more, **options)
            if more or options:  # a parent template ({% extends %}): rendered by the page's
                return template
            recorded = self.rendered

            class Recording:
                def render(self, **context):
                    recorded.append((name, context))
                    return template.render(**context)

            return Recording()

        patcher = mock.patch.object(self.app.ENV, "get_template", side_effect=get_template)
        patcher.start()
        self.addCleanup(patcher.stop)

    def stages(self, project, **options):
        flow.begin("lockfile")
        flow.package(1, 1, {"before": {"name": "example", "version": "1.0.0"},
                            "after": {"name": "example", "version": "1.1.0"}})  # fmt: skip
        flow.begin("fetch")
        if self.failure:
            raise self.failure
        flow.begin("extract")
        flow.begin("rules")
        flow.begin("ml")
        flow.begin("gate")

    def fake_scan(self, project, base_lock=None, **options):
        self.stages(project)
        return self.report

    def fake_preview(self, project, names, **options):
        self.stages(project)
        return super().fake_preview(project, names, **options)

    def context(self, name):
        return [context for rendered, context in self.rendered if rendered == name][-1]

    def live_scan(self):
        response = self.client.post(f"/projects/{self.project_id}/scans",
                                    data={"csrf": CSRF, "live": "1"}, headers={"origin": BASE},
                                    follow_redirects=False)  # fmt: skip
        self.assertEqual(response.status_code, 303, response.text)
        location = response.headers["location"]
        self.assertRegex(location, r"\A/scans/[A-Za-z0-9_-]+\Z")
        _join("depbee-scan")
        return location, self.client.get(location, follow_redirects=False)

    def test_a_live_scan_ends_on_its_run_with_the_stages_it_went_through(self):
        _, done = self.live_scan()
        self.assertEqual(done.status_code, 303)
        (run,) = history.list_runs(self.project_id)
        self.assertEqual(done.headers["location"], f"/runs/{run['id']}")
        self.page(done.headers["location"])
        context = self.context("run.html")
        self.assertEqual([stage["state"] for stage in context["flow"]],
                         ["done"] * 4 + ["done", "skipped", "done"])  # fmt: skip
        self.assertEqual(context["flow_target"]["before_version"], "1.0.0")
        # A run stored without a live job of this process has no flow.
        other = history.record("scan", self.project, self.report, None)
        self.page(f"/runs/{other}")
        self.assertIsNone(self.context("run.html")["flow"])

    def test_a_failed_live_scan_shows_where_it_stopped(self):
        self.failure = GuardError("synthetic failure")
        location, failed = self.live_scan()
        self.assertEqual(failed.status_code, 200)
        context = self.context("check.html")
        self.assertEqual((context["job_kind"], context["job_url"], context["state"]),
                         ("scan", location, "failed"))  # fmt: skip
        self.assertEqual(context["error"], "synthetic failure")
        self.assertEqual((context["analyzing"], context["current"], context["done"], context["total"]),
                         (True, "example", 0, 1))  # fmt: skip
        self.assertEqual({stage["key"]: stage["state"] for stage in context["flow"]}["fetch"],
                         "failed")  # fmt: skip
        self.assertEqual(history.list_runs(self.project_id), [])

    def test_a_scan_without_live_stays_one_request(self):
        response = self.client.post(f"/projects/{self.project_id}/scans",
                                    data={"csrf": CSRF}, headers={"origin": BASE},
                                    follow_redirects=False)  # fmt: skip
        self.assertEqual(response.status_code, 303)
        self.assertTrue(response.headers["location"].startswith("/runs/"))

    def test_an_unknown_scan_is_gone(self):
        response = self.client.get("/scans/nothing-here")
        self.assertEqual(response.status_code, 404)

    def test_an_update_check_carries_its_flow_to_its_preview(self):
        preview_id = self.preview_id()
        self.page(f"/previews/{preview_id}")
        context = self.context("preview.html")
        self.assertEqual(context["flow"][-1]["state"], "done")  # gate ends when it is kept
        self.assertEqual(context["flow_target"]["after_version"], "1.1.0")
        run_id = context["run_id"]
        self.page(f"/runs/{run_id}")
        self.assertEqual(self.context("run.html")["flow"], context["flow"])


if __name__ == "__main__":
    unittest.main()
