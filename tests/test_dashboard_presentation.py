"""Dashboard presentation for the final demo: the model's explanation drawn as signed bars from a
centre line (app._shap, templates/shap.html), the engine's stage trace drawn as one diagram
(templates/flow.html), and the first screen of a finished update check (templates/preview.html).

Synthetic only, as in test_dashboard.py: reports of pipeline.scan() with a fake predictor and hand
written report rows; no server, npm or registry. Templates are rendered with the app's own
environment, so the escaping and the strict undefined of the pages hold here too.
"""

import re
import unittest

from test_dashboard import NO_WEB, WEB, DashboardFixture, ScreenFixture, main_of
from test_detectors import ADVISORY, KnownList, Rules, rule

ROW = {
    "package": "example", "status": "not_flagged", "score": 0.04,
    "explanation": [
        {"feature": "obfChangedFileCount", "value": 1, "contribution": 0.2},
        {"feature": "installScriptAdded", "value": False, "contribution": -1.4},
        {"feature": "updateInterval", "value": 2 * 86400, "contribution": -0.9},
        {"feature": "newDependencyAdded", "value": False, "contribution": 0.05},
    ],
    "explanation_rest": {"others_sum": -0.08, "others_count": 26, "base_value": -1.0},
}  # fmt: skip
REPORT = {"threshold": 0.5}
FLOW = [
    {"key": "lockfile", "label": "lockfile 변경 확인", "state": "done", "seconds": 0.25,
     "detail": None},
    {"key": "fetch", "label": "패키지 소스 확보", "state": "cached", "seconds": None, "detail": None},
    {"key": "extract", "label": "특징 추출", "state": "active", "seconds": None, "detail": "1/2"},
    {"key": "rules", "label": "정적 규칙", "state": "skipped", "seconds": None, "detail": None},
    {"key": "ml", "label": "모델 점수", "state": "failed", "seconds": 1.5, "detail": None},
    {"key": "later", "label": "새 단계", "state": "pending", "seconds": None, "detail": None},
]  # fmt: skip
HEXAGON = "M12 3l7.8 4.5v9L12 21l-7.8-4.5v-9z"


@unittest.skipUnless(WEB, NO_WEB)
class ShapTests(unittest.TestCase):
    def setUp(self):
        from depbee.dashboard import app

        self.app = app

    def test_the_top_three_by_size_each_signed_from_the_centre_with_readable_names(self):
        shap = self.app._shap(ROW, REPORT)
        bars = [(b["feature"], b["value"], b["contribution"], b["side"], b["toward"])
                for b in shap["bars"]]  # fmt: skip
        self.assertEqual(bars, [
            ("설치 스크립트 추가", "아니오", "-1.40", "normal", "점수 하락"),
            ("이전 버전과의 배포 간격", "2.0일", "-0.90", "normal", "점수 하락"),
            ("추가·수정된 JS 파일 수", "1", "+0.20", "risk", "점수 상승"),
        ])  # fmt: skip
        # The largest fills its half, to the left of the centre; a rise starts at the centre.
        self.assertEqual([(b["x"], b["width"]) for b in shap["bars"]],
                         [(0.0, 50.0), (17.86, 32.14), (50, 7.14)])  # fmt: skip
        # The feature left out of the three joins the rest; the total is the log-odds of every
        # contribution and the base value, and stands for the stored score, as the report words it.
        self.assertEqual(shap["rest"], {"count": 27, "sum": "-0.03", "base": "-1.00",
                                        "total": "-3.13", "score": "0.040"})  # fmt: skip

    def test_without_an_explanation_nothing_is_drawn(self):
        self.assertIsNone(self.app._shap({**ROW, "explanation": []}, REPORT))
        self.assertIsNone(self.app._shap({"package": "x", "status": "removed"}, REPORT))
        html = self.app.ENV.get_template("shap.html").render(shap=None)
        self.assertEqual(html.strip(), "")

    def test_the_bars_repeat_words_and_the_base_value_is_not_the_threshold(self):
        html = self.app.ENV.get_template("shap.html").render(shap=self.app._shap(ROW, REPORT))
        self.assertIn('<svg class="shap-bar" viewBox="0 0 100 10" preserveAspectRatio="none" '
                      'aria-hidden="true" focusable="false">', html)  # fmt: skip
        self.assertIn("<b>-1.40</b> 점수 하락", html)
        self.assertIn("<b>+0.20</b> 점수 상승", html)
        self.assertIn("관찰값 2.0일", html)
        self.assertIn("가장 큰 값을 기준으로", html)  # the scale is said
        self.assertIn("<dt>모델 기준값(로그 오즈, 판정 기준 점수와 다름)</dt>", html)
        self.assertNotIn("확률", html)  # the score is not worded as a probability
        rest = self.app._shap({**ROW, "explanation_rest": None}, REPORT)
        alone = self.app.ENV.get_template("shap.html").render(shap=rest)
        self.assertIn("나머지 특징 합과 모델 기준값은 이 보고서에 없습니다.", alone)
        self.assertNotIn("shap-rest", alone)


@unittest.skipUnless(WEB, NO_WEB)
class FlowTests(unittest.TestCase):
    def setUp(self):
        from depbee.dashboard import app

        self.template = app.ENV.get_template("flow.html")

    def test_nothing_is_drawn_without_a_trace(self):
        self.assertEqual(self.template.render().strip(), "")
        self.assertEqual(self.template.render(flow=[]).strip(), "")
        # Nothing reported yet: every stage pending is no trace to show.
        waiting = [{**step, "state": "pending", "seconds": None} for step in FLOW]
        self.assertEqual(self.template.render(flow=waiting, live_flow=True).strip(), "")

    def test_each_stage_says_its_state_in_words_with_its_own_mark(self):
        html = self.template.render(flow=FLOW)
        steps = re.findall(r'<li class="flow-step is-(\w+)" data-state="\w+"( aria-current="step")?>'
                           r'.*?<path d="([^"]+)"/>.*?<span class="flow-state">'
                           r'<span class="flow-glyph" aria-hidden="true">([^<]+)</span> ([^<]+)</span>',
                           html, re.S)  # fmt: skip
        self.assertEqual([(s[0], bool(s[1]), s[3], s[4]) for s in steps], [
            ("done", False, "✓", "완료, 0.250초"), ("cached", False, "=", "캐시 사용"),
            ("active", True, "→", "진행 중"), ("skipped", False, "–", "건너뜀"),
            ("failed", False, "×", "실패, 1.500초"), ("pending", False, "…", "대기"),
        ])  # fmt: skip
        marks = [s[2] for s in steps]
        self.assertEqual(len(set(marks)), len(marks))  # a mark of its own for each known key
        self.assertTrue(marks[-1].startswith(HEXAGON))  # a key not known here: the hexagon
        self.assertIn('<span class="flow-detail">1/2</span>', html)

    def test_a_running_trace_offers_no_replay_and_a_finished_one_says_what_a_replay_is(self):
        target = {"name": "lodash", "before_version": "4.17.20", "after_version": "4.17.21",
                  "index": 1, "total": 2}  # fmt: skip
        live = self.template.render(flow=FLOW, flow_target=target, live_flow=True)
        self.assertIn('<section class="flow live"', live)
        self.assertNotIn("다시 보기", live)
        self.assertIn("지금 패키지</span> <strong>lodash</strong>", live)
        self.assertIn('4.17.20 <span aria-hidden="true">→</span>', live)
        self.assertIn("변경 2개 가운데 1번째", live)
        done = self.template.render(flow=FLOW, flow_target=target)
        self.assertIn('<h2 id="flow-title">검사 흐름 (기록)</h2>', done)
        self.assertIn("마지막 패키지", done)
        # Shown by the script only (app.js), so without it nothing offers a replay.
        self.assertIn('<div class="flow-replay" hidden>', done)
        self.assertIn('<button type="button" class="replay"', done)
        self.assertIn(">검사 기록 재생</button>", done)
        self.assertNotIn("flow-replay-note", done)

    def test_an_earlier_package_failure_stays_said_after_the_last_one_succeeds(self):
        last_ok = [{**step, "state": "done"} for step in FLOW]
        target = {"name": "b", "before_version": "1.0.0", "after_version": "1.0.1", "index": 2,
                  "total": 2, "outcomes": {"done": 1, "cached": 0, "skipped": 0, "failed": 1}}  # fmt: skip
        html = self.template.render(flow=last_ok, flow_target=target)
        self.assertIn('지금까지 패키지별 결과: <span class="is-done">완료 1개</span> '
                      '<span class="is-failed"><strong>실패 1개</strong></span>', html)  # fmt: skip
        # A target kept before outcomes existed, or one with no count in it, adds no line.
        for legacy in ({k: v for k, v in target.items() if k != "outcomes"},
                       {**target, "outcomes": None}, {**target, "outcomes": {"failed": "x"}}):
            self.assertNotIn("flow-outcomes", self.template.render(flow=last_ok, flow_target=legacy))


class ReportSignalTests(DashboardFixture):
    def test_matched_rules_describe_the_recorded_ruleset_and_preserve_partial_failure(self):
        rule_id = "R_diff_obfuscation"
        latest = "2026-12-03.6-final-review-experimental"
        for version in (latest, "older-version"):
            with self.subTest(version=version):
                checks = [
                    rule("hit", rule_id, rule_version=version, evidence=["저장된 규칙 근거"]),
                    rule("failed", "FAILED_ID", detail="일부 파일을 읽지 못했습니다."),
                    rule("not_hit", "MISSED_ID"),
                ]
                report = self.scan_with(0.1, known_malicious=KnownList((ADVISORY,)), rules=Rules(checks))
                html = self.page(f"/runs/{self.record(report)}")
                cards = html.split('<dl class="report-signals"', 1)[1].split("</dl>", 1)[0]
                self.assertEqual(re.findall(r"<dt>(.*?)</dt>\s*<dd><strong>(.*?)</strong>", cards),
                                 [("기지 악성", "일치"), ("정적 규칙", "적중, 실패 1개"), ("ML", "미적중")])
                matches = html.split('<ul class="matched-rules">', 1)[1].split("</ul>", 1)[0]
                self.assertIn(f'<summary aria-describedby="rule-0-1"><code>{rule_id}</code>', matches)
                self.assertIn("디코딩한 결과" if version == latest else "저장된 규칙 근거", matches)
                self.assertIn("일부 파일을 읽지 못했습니다.", html)
                self.assertIn("반영 거부", html)
                for omitted in ("FAILED_ID", "MISSED_ID"):
                    self.assertNotIn(omitted, html)

    def test_missing_ml_in_a_detector_report_does_not_inherit_the_index_hit(self):
        report = self.scan_with(0.1, known_malicious=KnownList((ADVISORY,)))
        del report["results"][0]["ml"]
        html = self.page(f"/runs/{self.record(report)}")
        self.assertRegex(html, r"<dt>ML</dt>\s*<dd><strong>확인 안 됨</strong>")
        self.assertIn("위험 점수 0.100", html)
        self.assertNotIn("기준 이상", html)

    def test_an_unrecorded_result_distinguishes_a_connected_and_disconnected_detector(self):
        report = self.scan_with(0.1, known_malicious=KnownList())
        report["results"][0].update(known_malicious=None, rules=None)
        html = self.page(f"/runs/{self.record(report)}")
        self.assertRegex(html, r"<dt>기지 악성</dt>\s*<dd><strong>확인 안 됨</strong>")
        self.assertRegex(html, r"<dt>정적 규칙</dt>\s*<dd><strong>연결 안 됨\(미실행\)</strong>")


@unittest.skipUnless(WEB, NO_WEB)
class PreviewFirstScreenTests(ScreenFixture):
    def test_one_change_heads_with_its_name_and_versions_and_its_evidence(self):
        row = self.report["results"][0]
        html = main_of(self.page(f"/previews/{self.preview_id()}"))
        heading = re.search(r'<h1 class="subject-title">(.*?)</h1>', html, re.S).group(1)
        self.assertIn(f'<span class="ident">{row["package"]}</span>', heading)
        self.assertIn(f'{row["before_version"]} <span aria-hidden="true">→</span>', heading)
        self.assertIn(row["after_version"], heading)
        # The time is under the heading, and the answer to the page's question comes next.
        self.assertLess(html.index("</h1>"), html.index('class="subject-when"'))
        self.assertLess(html.index('class="subject-when"'), html.index('class="answer '))
        self.assertIn("질문: 이 업데이트를 반영해도 되나요?", html)
        facts = html.split('<dl class="answer-facts">', 1)[1].split("</dl>", 1)[0]
        self.assertEqual(re.findall(r"<dt>([^<]+)</dt>", facts),
                         ["기지 악성 색인", "정적 규칙", "ML 위험 점수"])  # fmt: skip
        self.assertIn("판정 기준 약 0.5", facts)
        # One change is answered once: no list of changes and no second answer in the report.
        self.assertNotIn('class="answer-moves"', html)
        self.assertNotIn('class="quick ', html)
        self.assertLess(html.index('class="answer '), html.index('id="apply"'))

    def test_a_known_malicious_match_is_refused_in_the_first_screen(self):
        from test_dashboard import ADVISORY, KnownList

        self.report = self.scan_with(0.1, known_malicious=KnownList((ADVISORY,)))
        html = main_of(self.page(f"/previews/{self.preview_id()}"))
        answer = html.split('<section class="answer risk"', 1)[1].split("</section>", 1)[0]
        self.assertIn("<strong>반영 거부</strong>", answer)
        self.assertIn('<span class="cell risk" aria-hidden="true"></span>', answer)
