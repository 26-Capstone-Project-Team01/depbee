"""Text, Markdown and JSON of the same report (SVC-04, D-13): same verdicts, reasons, detector
states and exit code; package strings stay inert; results keep their order.

Synthetic only: fake detectors and predictor from test_detectors; nothing is rendered or executed.
"""

import argparse
import contextlib
import copy
import io
import json
import unittest
from pathlib import Path
from unittest import mock

from test_detectors import ADVISORY, DetectorFixture, KnownList, Rules, rule
from test_markdown import HOSTILE, outside_code_spans, unescaped_pipes
from test_workflow import FakePredictor, package

from depbee.cli import (
    DETECTOR_REASON_LABELS,
    KNOWN_STATUS_LABELS,
    OVERALL_LABELS,
    REASON_LABELS,
    RULE_STATUS_LABELS,
    STATUS_LABELS,
    _emit,
    _print_markdown,
    _print_text,
    main,
)
from depbee.pipeline import scan

FORMATS = ("text", "markdown", "json")
ALT = "대안(안전 보증 아님)"
EXAMPLES = Path(__file__).resolve().parents[1] / "docs" / "examples" / "result-contract"
# Plain text and Markdown have independent presentation contracts.
EXAMPLE_05_TEXT = (
    "depbee 검사 결과: 통과\n"
    "[요약] 바뀐 의존성 2개: 위험 0, 통과 1, 보류 0, 삭제 1\n"
    "모델: example-model-001, 판정 기준 점수 0.5\n"
    "기지 악성 목록: 연결 안 됨(미실행)\n"
    "규칙: 연결 안 됨(미실행)\n"
    "범위: lockfile에서 바뀐 의존성만 검사했습니다. 프로젝트 전체의 안전성 평가가 아닙니다.\n"
    "소요 시간: 1.502초\n"
    "\n"
    "[통과] demo-date-format@5.0.3  (node_modules/demo-date-format)\n"
    "  ML 위험 점수: 0.080 (기준 미만)\n"
    "  분석 시간: 1.433초\n"
    "  추출된 사실:\n"
    "    - 비교: 5.0.2 → 5.0.3 (같은 release line의 직전 stable)\n"
    "    - 추가·수정된 JS 파일 1개\n"
    "  판단에 크게 작용한 특징 (로그 오즈 기여도, + 점수 상승, - 점수 하락):\n"
    "    - 설치 스크립트 추가 = 아니오 (-1.20)\n"
    "    - 이전 버전과의 배포 간격 = 2.0일 (-0.50)\n"
    "    + 추가·수정된 JS 파일 수 = 1 (+0.15)\n"
    "    나머지 특징 26개 합 +0.11, 모델 기준값 -1.00 (합계 -2.44 → 점수 0.080)\n"
    "\n"
    "[삭제] example-old-dep@1.0.0  (node_modules/example-old-dep)\n"
    "  이유: 현재 lockfile에서 삭제됨\n"
    "\n"
    "'통과'는 이번 검사 범위에서의 판정입니다. 패키지가 안전하다는 보증이 아닙니다.\n"
)
EXAMPLE_05_MARKDOWN = (
    "## depbee 검사 결과: 통과 (종료 코드 0)\n"
    "\n"
    "- 바뀐 의존성 2개: 위험 0, 통과 1, 보류 0, 삭제 1\n"
    "- 모델: ` example-model-001 `, 판정 기준 점수 0.5\n"
    "- 기지 악성 목록: 연결 안 됨(미실행)\n"
    "- 규칙: 연결 안 됨(미실행)\n"
    "- 범위: lockfile에서 바뀐 의존성만 검사했습니다. 프로젝트 전체의 안전성 평가가 아닙니다.\n"
    "- 소요 시간: 1.502초\n"
    "\n"
    "| 판정 | 패키지 | 설치될 버전 | 비교 버전 | ML 위험 점수 | 이유 | 위치 | 분석 시간 |\n"
    "| --- | --- | --- | --- | --- | --- | --- | --- |\n"
    "| 통과 | ` demo-date-format ` | ` 5.0.3 ` | ` 5.0.2 ` | 0.080 (기준 미만) | - | "
    "` node_modules/demo-date-format ` | 1.433초 |\n"
    "| 삭제 | ` example-old-dep ` | - | - | - | 현재 lockfile에서 삭제됨 | "
    "` node_modules/example-old-dep ` | - |\n"
    "\n"
    "### 통과: ` demo-date-format@5.0.3 `\n"
    "\n"
    "- 추출된 사실:\n"
    "  - ` 비교: 5.0.2 → 5.0.3 (같은 release line의 직전 stable) `\n"
    "  - ` 추가·수정된 JS 파일 1개 `\n"
    "- 모델 설명, ML 위험 점수에 크게 작용한 특징(기여도 + 위험 쪽, - 정상 쪽):\n"
    "  - 설치 스크립트 추가 = ` 아니오 ` (-1.20)\n"
    "  - 이전 버전과의 배포 간격 = ` 2.0일 ` (-0.50)\n"
    "  - 추가·수정된 JS 파일 수 = ` 1 ` (+0.15)\n"
    "  - 나머지 특징 26개 합 +0.11, 모델 기준값 -1.00 (합계 -2.44 → 점수 0.080)\n"
    "\n"
    "> '통과'는 이번 검사 범위에서의 판정입니다. 패키지가 안전하다는 보증이 아닙니다.\n"
)


def capture(function, *args):
    out = io.StringIO()
    with contextlib.redirect_stdout(out):
        function(*args)
    return out.getvalue()


def as_json(report):
    return capture(_emit, report, argparse.Namespace(output=None, command="scan", format="json"))


def slot_text(slot, labels):
    text = labels[slot["status"]]
    return text + (f" ({DETECTOR_REASON_LABELS[slot['reason']]})" if slot["reason"] else "")


class FormatFixture(DetectorFixture):
    def mixed(self):
        """One report with known malicious hits, a D-7 failure, an input_failed slot, a removed
        and an unanalyzable change; scores chosen so that the order is not the lockfile's."""
        for name, version in (("zeta", "1.1.0"), ("high", "1.1.0"), ("low", "1.1.0"),
                              ("lower", "1.1.0"), ("broken", "1.1.0"), ("gone", None)):  # fmt: skip
            self.old["packages"][f"node_modules/{name}"] = package()
            if version:
                self.new["packages"][f"node_modules/{name}"] = package(version)
        self.old["packages"]["node_modules/x"] = {**package(), "name": "x"}
        self.new["packages"]["node_modules/x"] = {**package(), "name": "y",
                                                  "resolved": "https://[::1"}  # fmt: skip
        self.save_locks()
        scores = {"example": 0.1, "zeta": 0.9, "high": 0.95, "low": 0.3, "lower": 0.2,
                  "broken": 0.4}  # fmt: skip
        request = self.request()
        names = {c["change_id"]: c["location"].rsplit("/", 1)[-1] for c in request["changes"]}
        artifact = self.artifact()
        for row in artifact["results"]:
            row["features"] = {"signal": scores[names[row["change_id"]]]}

        class Listed(KnownList):
            def match(self, name, version):
                return list(self.result) if name in ("example", "zeta") else []

        class BrokenFor(Rules):
            def check(self, change, analysis):
                if change["location"].endswith("broken"):
                    raise RuntimeError("synthetic rule engine crash")
                return [rule("hit")] if change["location"].endswith("lower") else [rule()]

        return scan(request, self.adapter(artifact), FakePredictor(),
                    known_malicious=Listed((ADVISORY,)), rules=BrokenFor())  # fmt: skip

    def cases(self):
        hit_and_failed = Rules((rule("hit"), rule("failed", "R2", detail="timeout")))
        unsupported = {"status": "unsupported", "reason": "no_baseline", "error": "none"}
        undated = type("Undated", (KnownList,), {"list_as_of": "2026-11-01"})
        return {
            "known hit, low ML": self.scan_with(0.1, known_malicious=KnownList((ADVISORY,)),
                                               rules=Rules()),
            "D-7 rule failed": self.scan_with(0.9, known_malicious=KnownList(),
                                              rules=Rules(error=RuntimeError("crashed"))),
            "known hit over D-7": self.scan_with(0.1, known_malicious=KnownList((ADVISORY,)),
                                                 rules=Rules(error=RuntimeError("crashed"))),
            "known hit, ML not_run": self.scan_with(analyzer=False,
                                                    known_malicious=KnownList((ADVISORY,)),
                                                    rules=Rules()),
            "known hit, ML failed": self.scan_with(row={"status": "failed", "error": "mismatch"},
                                                   known_malicious=KnownList((ADVISORY,)),
                                                   rules=Rules()),
            "rule hit and failed": self.scan_with(0.1, rules=hit_and_failed),
            "rules not_run": self.scan_with(analyzer=False, known_malicious=KnownList(),
                                            rules=Rules()),
            "analysis failed": self.scan_with(row={"status": "failed", "error": "mismatch"},
                                              known_malicious=KnownList(), rules=Rules()),
            "no baseline": self.scan_with(row=unsupported, known_malicious=KnownList(),
                                          rules=Rules()),
            "undated list": self.scan_with(0.1, known_malicious=undated()),
            "not configured": self.scan_with(0.9),
            "mixed": self.mixed(),
        }  # fmt: skip


class EquivalenceTests(FormatFixture):
    def test_each_item_shows_its_report_values_in_every_format(self):
        for label, report in self.cases().items():
            with self.subTest(label):
                kept = copy.deepcopy(report)
                text, markdown = capture(_print_text, report), capture(_print_markdown, report)
                self.assertEqual(report, kept)  # rendering reads only
                self.assertEqual(json.loads(as_json(report)), report)
                overall = f"{OVERALL_LABELS[report['status']]} (종료 코드 {report['exit_code']})"
                self.assertTrue(text.startswith(f"depbee 검사 결과: {OVERALL_LABELS[report['status']]}\n"))
                self.assertTrue(markdown.startswith(f"## depbee 검사 결과: {overall}\n"))
                blocks = text.split("\n\n")
                table = [line for line in markdown.split("\n") if line.startswith("| ")]
                sections = markdown.split("\n### ")
                for item in report["results"]:
                    self.check_text(item, blocks)
                    self.check_markdown(item, table, sections, report["detectors"])
                for output in (text, markdown):
                    self.assertNotIn("확률", output)  # an ML risk score, never a probability
                    self.assertIn("패키지가 안전하다는 보증이 아닙니다.", output)

    def check_text(self, item, blocks):
        version = item["after_version"] or item["before_version"]
        head = (
            f"[{STATUS_LABELS[item['status']]}] {item['package']}@{version}  ({item['location']})"
        )
        (block,) = [b for b in blocks if b.startswith(head)]
        lines = block.strip("\n").split("\n")
        if item.get("reason"):
            self.assertIn(f"  이유: {REASON_LABELS[item['reason']]}", lines)
        km, rules = item["known_malicious"], item["rules"]
        if km["reason"] == "detector_not_configured":
            self.assertFalse([line for line in lines if line.startswith("  기지 악성")])
        else:
            self.assertTrue(any(line.startswith(f"  기지 악성: {slot_text(km, KNOWN_STATUS_LABELS)}")
                                for line in lines), lines)  # fmt: skip
        if rules["reason"] == "detector_not_configured":
            self.assertFalse([line for line in lines if line.startswith("  규칙")])
        else:
            self.assertTrue(any(line.startswith(f"  규칙: {slot_text(rules, RULE_STATUS_LABELS)}")
                                for line in lines), lines)  # fmt: skip
            for status in ("hit", "failed"):
                prefix = f"    - {RULE_STATUS_LABELS[status]} "
                self.assertEqual(sum(line.startswith(prefix) for line in lines),
                                 sum(check["status"] == status for check in rules["checks"]))  # fmt: skip
        ml = item["ml"]["status"]
        if item["score"] is not None:
            self.assertIn(f"  ML 위험 점수: {item['score']:.3f} "
                          f"({'기준 이상' if ml == 'hit' else '기준 미만'})", lines)  # fmt: skip
        elif item["status"] != "removed":
            self.assertIn(f"  ML 위험 점수: 없음({'실패' if ml == 'failed' else '미실행'})", lines)

    def check_markdown(self, item, table, sections, detectors):
        (row,) = [r for r in table if f"| ` {item['location']} ` |" in r]
        cells = row.strip("| ").split(" | ")
        self.assertEqual(cells[0], STATUS_LABELS[item["status"]])
        column = 4
        for key, labels in (
            ("known_malicious", KNOWN_STATUS_LABELS),
            ("rules", RULE_STATUS_LABELS),
        ):
            if detectors[key] is not None:
                expected = labels[item[key]["status"]]
                failed = sum(c["status"] == "failed" for c in item[key].get("checks", []))
                if failed and item[key]["status"] != "failed":  # DEC-01 n4: hit and failed
                    expected += f", 실패 {failed}개"
                hit = key == "known_malicious" and item[key]["status"] == "hit"
                self.assertEqual(cells[column], f"**{expected}**" if hit else expected)
                column += 1
        ml = item["ml"]["status"]
        if item["score"] is not None:
            score = f"{item['score']:.3f} ({'기준 이상' if ml == 'hit' else '기준 미만'})"
        else:
            score = "-" if item["status"] == "removed" else f"없음({'실패' if ml == 'failed' else '미실행'})"  # fmt: skip
        self.assertEqual(cells[column], score)
        self.assertEqual(cells[column + 1], REASON_LABELS[item["reason"]] if item.get("reason")
                         else "-")  # fmt: skip
        if detectors["known_malicious"] or detectors["rules"]:
            version = item["after_version"] or item["before_version"]
            (section,) = [s for s in sections
                          if s.startswith(f"{STATUS_LABELS[item['status']]}: ` {item['package']}@{version} `")]  # fmt: skip
            for key, name, labels in (("known_malicious", "기지 악성", KNOWN_STATUS_LABELS),
                                      ("rules", "규칙", RULE_STATUS_LABELS)):  # fmt: skip
                if detectors[key] is not None:
                    self.assertIn(f"\n- {name}: {slot_text(item[key], labels)}", section)

    def test_known_malicious_warning_and_unfinished_items_are_emphasized(self):
        report = self.cases()["mixed"]
        text, markdown = capture(_print_text, report), capture(_print_markdown, report)
        warning = "기지 악성 기록 일치 2개."
        self.assertIn(f"경고: {warning} 낮은 ML 위험 점수는 이 경고를 취소하지 않습니다.", text)
        self.assertIn(f"- **경고: {warning}** 낮은 ML 위험 점수는", markdown)
        self.assertIn("보류 2개. 검사를 끝내지 못한 항목이며 통과가 아닙니다.", text)
        self.assertIn("- **보류 2개.** 검사를 끝내지 못한 항목이며 통과가 아닙니다.", markdown)
        self.assertIn("기지 악성 목록: EXAMPLE-KNOWN-MALICIOUS-LIST, 기준 시점 2026-11-01T00:00:00Z",
                      text)  # fmt: skip
        self.assertIn("- 규칙: ` example-ruleset-0.0.0 `", markdown)
        self.assertIn("| 위험 | ` example ` | ` 1.1.0 ` | - | **일치** | 미적중 | 0.100 (기준 미만) | - |",
                      markdown)  # fmt: skip
        self.assertIn("  기지 악성: 일치\n    - EXAMPLE-ADVISORY-0001 (버전 목록에 있음, 영향 버전 1.1.0)",
                      text)  # fmt: skip
        self.assertIn("  규칙: 실패 (탐지기 실패), 상세: synthetic rule engine crash\n", text)
        self.assertIn("  기지 악성: 실패 (탐지기 입력을 얻지 못함), 상세: ", text)
        self.assertIn("  규칙/ML: 규칙만 적중(불일치). 판정에 쓰지 않는 표시입니다.", text)
        self.assertIn("    - 적중 EXAMPLE-RULE-0001 0.0.0-example, 근거: synthetic evidence, "
                      "위치: package/index.js:3", text)  # fmt: skip

    def test_not_run_and_failed_have_different_words(self):
        cases = self.cases()
        text = capture(_print_text, cases["rules not_run"])
        self.assertIn("  규칙: 미실행 (분석기 연결 안 됨)\n", text)
        self.assertIn("  ML 위험 점수: 없음(미실행)\n", text)
        text = capture(_print_text, cases["analysis failed"])
        self.assertIn("  규칙: 실패 (탐지기 입력을 얻지 못함)\n", text)
        self.assertIn("  ML 위험 점수: 없음(실패)\n", text)
        text = capture(_print_text, cases["rule hit and failed"])
        self.assertIn("  판정하지 못한 규칙:\n    - 실패 R2 0.0.0-example, 상세: timeout\n", text)
        self.assertIn("규칙/ML: 규칙만 적중(불일치). 판정에 쓰지 않는 표시입니다.", text)
        text = capture(_print_text, cases["not configured"])
        self.assertIn("기지 악성 목록: 연결 안 됨(미실행)\n규칙: 연결 안 됨(미실행)\n", text)

    def test_unknown_ml_status_is_shown_and_no_ml_field_shows_a_reference_value(self):
        # REV-SVC-04-R1 n1: an unknown ml.status is shown like other unknown states
        # (contracts.md 4), with or without a score. A report without ml (older) gets the
        # contract 4.1 value from its status and reason, marked as a reference value (contract 6).
        for score, text, markdown in (
            (0.1, "  ML 위험 점수: 0.100 (future_state)\n", "| 0.100 (` future_state `) |"),
            (None, "  ML 위험 점수: 없음(future_state)\n", "| 없음(` future_state `) |"),
        ):
            with self.subTest(score=score):
                report = self.scan_with(0.9)
                report["results"][0].update(score=score, ml={"status": "future_state"})
                self.assertIn(text, capture(_print_text, report))
                self.assertIn(markdown, capture(_print_markdown, report))
        report = self.scan_with(row={"status": "failed", "error": "mismatch"})
        del report["results"][0]["ml"]
        self.assertIn("  ML 위험 점수: 없음(실패, 참고값)\n", capture(_print_text, report))
        self.assertIn("| 없음(실패, 참고값) | 분석 실패 |", capture(_print_markdown, report))

    def test_cli_exit_code_and_json_do_not_depend_on_the_format(self):
        for label, report in self.cases().items():
            for fmt in FORMATS:
                with (
                    self.subTest(label, format=fmt),
                    mock.patch("depbee.cli.scan_project", return_value=copy.deepcopy(report)),
                ):
                    out = io.StringIO()
                    with contextlib.redirect_stdout(out):
                        code = main(["scan", str(self.project), "--format", fmt])
                    self.assertEqual(code, report["exit_code"])
                    if fmt == "json":
                        self.assertEqual(json.loads(out.getvalue()), report)


class OrderTests(FormatFixture):
    def test_risky_unfinished_passed_removed_then_score(self):
        report = self.mixed()
        expected = ["high", "zeta", "example", "broken", "x", "low", "lower", "gone"]
        text, markdown = capture(_print_text, report), capture(_print_markdown, report)
        text_order = [line.split("(node_modules/")[1].rstrip(")") for line in text.split("\n")
                      if line.startswith("[") and "(node_modules/" in line]  # fmt: skip
        table_order = [line.split("` node_modules/")[1].split(" `")[0]
                       for line in markdown.split("\n") if line.startswith("| ") and "node_modules/" in line]  # fmt: skip
        self.assertEqual(text_order, expected)
        self.assertEqual(table_order, expected)
        self.assertEqual([r["location"].rsplit("/", 1)[-1] for r in json.loads(as_json(report))
                          ["results"]], [r["location"].rsplit("/", 1)[-1] for r in report["results"]])  # fmt: skip


class AlternativeVersionTests(FormatFixture):
    """ALT-01: a risky item shows a version already in the report; the JSON report is unchanged."""

    def lines(self, report):
        text, markdown = capture(_print_text, report), capture(_print_markdown, report)
        return tuple([x for x in out.split("\n") if ALT in x] for out in (text, markdown))

    def new_dependency(self, **row):
        """example passes; a new dependency fresh@2.0.0 is flagged with row in its analysis."""
        self.new["packages"]["node_modules/fresh"] = package("2.0.0")
        self.save_locks()
        request = self.request()
        artifact = self.artifact({"signal": 0.9})
        locations = {c["change_id"]: c["location"] for c in request["changes"]}
        for item in artifact["results"]:
            if locations[item["change_id"]] == "node_modules/fresh":
                item.update(row)
            else:
                item["features"] = {"signal": 0.1}
        return scan(request, self.adapter(artifact), FakePredictor())

    def test_flagged_update_shows_the_previous_lockfile_version(self):
        report = self.cases()["known hit, ML failed"]  # flagged with a reason and a detail
        kept = as_json(report)
        text, markdown = capture(_print_text, report), capture(_print_markdown, report)
        self.assertIn(f"  이유: {REASON_LABELS['analysis_failed']}\n"
                      f"  {ALT}: 1.0.0 (lockfile의 이전 버전)\n  상세: mismatch\n", text)  # fmt: skip
        self.assertIn(f"### 위험: ` example@1.1.0 `\n\n- {ALT}: ` 1.0.0 ` (lockfile의 이전 버전, "
                      "위치 ` node_modules/example `)\n- 상세: ` mismatch `\n", markdown)  # fmt: skip
        self.assertEqual(as_json(report), kept)
        self.assertNotIn("\\ub300\\uc548", kept)  # no alternative in the JSON report

    def test_flagged_new_dependency_shows_the_compared_version(self):
        report = self.new_dependency(baseline_version="1.9.0")
        self.assertEqual(
            self.lines(report),
            (
                [f"  {ALT}: 1.9.0 (비교 기준 버전)"],
                [f"- {ALT}: ` 1.9.0 ` (비교 기준 버전, 위치 ` node_modules/fresh `)"],
            ),
        )
        # check (no lockfile): the synthetic example 3, rendered as in result-contract-draft 8.
        path = EXAMPLES / "03-known-malicious-low-ml.json"
        report = json.loads(path.read_text(encoding="utf-8"))
        self.assertIn(f"  ML 위험 점수: 0.040 (기준 미만)\n  {ALT}: 2.0.0 (비교 기준 버전)\n"
                      "  기지 악성: 일치\n", capture(_print_text, report))  # fmt: skip
        self.assertIn(f"### 위험: ` demo-config-loader@2.0.1 `\n\n- {ALT}: ` 2.0.0 ` (비교 기준 버전, "
                      "위치 ` registry.npmjs.org `)\n- 기지 악성: 일치\n",
                      capture(_print_markdown, report))  # fmt: skip

    def test_no_compared_version_shows_no_alternative(self):
        report = self.new_dependency()
        fresh = [r for r in report["results"] if r["package"] == "fresh"][0]
        self.assertEqual((fresh["status"], fresh["compared_version"]), ("flagged", None))
        self.assertEqual(self.lines(report), ([], []))
        del fresh["compared_version"]
        self.assertEqual(self.lines(report), ([], []))

    def test_same_version_or_another_package_shows_no_alternative(self):
        for reason, entry in (
            ("same_version_artifact_changed", {**package(), "integrity": "sha512-other-test-only"}),
            ("package_identity_changed", {**package("2.0.0"), "name": "other"}),
        ):
            with self.subTest(reason):
                self.new["packages"]["node_modules/example"] = entry
                self.save_locks()
                report = self.scan_with(known_malicious=KnownList((ADVISORY,)))
                item = report["results"][0]
                self.assertEqual((item["status"], item["reason"]), ("flagged", reason))
                self.assertEqual(self.lines(report), ([], []))

    def test_only_flagged_items_show_one(self):
        report = self.cases()["mixed"]
        flagged = [r for r in report["results"] if r["status"] == "flagged"]
        self.assertEqual(sorted(r["package"] for r in flagged), ["example", "high", "zeta"])
        text, markdown = self.lines(report)
        self.assertEqual(text, [f"  {ALT}: 1.0.0 (lockfile의 이전 버전)"] * 3)
        self.assertEqual(markdown, [f"- {ALT}: ` 1.0.0 ` (lockfile의 이전 버전, 위치 "
                                    f"` node_modules/{name} `)" for name in ("high", "zeta", "example")])  # fmt: skip
        # ML over the threshold but held by a failed detector (D-7): unfinished, no alternative.
        self.assertEqual(self.lines(self.cases()["D-7 rule failed"]), ([], []))
        self.assertEqual(self.lines(self.scan_with(0.1)), ([], []))  # passed

    def test_alternative_alone_makes_a_section(self):
        report = self.scan_with(0.9)  # flagged; no detail, detectors, explanation
        report["results"][0]["evidence"] = []
        self.assertTrue(capture(_print_markdown, report).endswith(
            f"\n### 위험: ` example@1.1.0 `\n\n- {ALT}: ` 1.0.0 ` (lockfile의 이전 버전, 위치 "
            "` node_modules/example `)\n\n> '통과'는 이번 검사 범위에서의 판정입니다. 패키지가 안전하다는 보증이 아닙니다.\n"))  # fmt: skip
        report["results"][0]["before_version"] = "1.1.0"  # no alternative: no section
        self.assertNotIn("### ", capture(_print_markdown, report))

    def test_each_location_of_one_package_version_shows_its_own(self):
        # Three locations of example@1.1.0, all flagged; the new one has no alternative and,
        # without evidence, no section, so the table order alone cannot tell the sections apart.
        nested = "node_modules/a/node_modules/example"
        self.old["packages"][nested] = package("0.9.0")
        self.new["packages"][nested] = package("1.1.0")
        self.new["packages"]["node_modules/b/node_modules/example"] = package("1.1.0")
        self.save_locks()
        report = self.scan_with(0.9)
        self.assertEqual([(r["package"], r["after_version"], r["status"]) for r in report["results"]],
                         [("example", "1.1.0", "flagged")] * 3)  # fmt: skip
        for item in report["results"]:
            item["evidence"] = []
        markdown = capture(_print_markdown, report)
        self.assertEqual(markdown.count("\n### 위험: ` example@1.1.0 `\n"), 2)
        self.assertEqual(sorted(self.lines(report)[1]), [
            f"- {ALT}: ` 0.9.0 ` (lockfile의 이전 버전, 위치 ` {nested} `)",
            f"- {ALT}: ` 1.0.0 ` (lockfile의 이전 버전, 위치 ` node_modules/example `)",
        ])  # fmt: skip

    def test_hostile_compared_version_stays_inert(self):
        def outputs(text):
            report = self.new_dependency(baseline_version="1.9.0")
            (fresh,) = [r for r in report["results"] if r["package"] == "fresh"]
            fresh["compared_version"] = text
            return capture(_print_text, report), capture(_print_markdown, report)

        plain_text, plain_md = outputs("plain")
        self.assertIn(f"  {ALT}: plain (비교 기준 버전)\n", plain_text)
        self.assertIn(
            f"- {ALT}: ` plain ` (비교 기준 버전, 위치 ` node_modules/fresh `)\n", plain_md
        )
        for text in HOSTILE:
            with self.subTest(text=text):
                output, markdown = outputs(text)
                self.assertEqual(output.count("\n"), plain_text.count("\n"))
                self.assertEqual(outside_code_spans(markdown), outside_code_spans(plain_md))
                table = [line for line in markdown.split("\n") if line.startswith("|")]
                self.assertEqual(len(table), 4)  # header, separator, example, fresh
                self.assertEqual({unescaped_pipes(line) for line in table}, {8})  # 7 columns
                for rendered in (output, markdown):
                    self.assertTrue(all(c.isprintable() or c == "\n" for c in rendered))

    def test_reports_without_a_risky_item_render_as_before(self):
        # Example 05 (passed and removed) rendered by d9bd4a7, before ALT-01; 01, 04, 06 have no
        # alternative either.
        report = json.loads((EXAMPLES / "05-detectors-not-configured.json").read_text("utf-8"))
        self.assertEqual(capture(_print_text, report), EXAMPLE_05_TEXT)
        self.assertEqual(capture(_print_markdown, report), EXAMPLE_05_MARKDOWN)
        for name in ("01-rule-only", "04-analysis-failed", "06-analyzer-not-configured"):
            report = json.loads((EXAMPLES / f"{name}.json").read_text("utf-8"))
            self.assertEqual(self.lines(report), ([], []))


class SubjectLineTests(unittest.TestCase):
    """A report of one change names it, package and old -> new, on the line under the verdict;
    more changes add no such line (cli._subject). Markdown and JSON stay as they were."""

    def example(self, name):
        return json.loads((EXAMPLES / f"{name}.json").read_text("utf-8"))

    def test_one_change_is_named_right_under_the_verdict(self):
        report = self.example("05-detectors-not-configured")
        report["results"] = report["results"][:1]  # demo-date-format 5.0.2 -> 5.0.3
        lines = capture(_print_text, report).split("\n")
        self.assertTrue(lines[0].startswith("depbee 검사 결과: "))
        self.assertEqual(lines[1], "대상: demo-date-format 5.0.2 → 5.0.3")
        self.assertNotIn("대상:", capture(_print_markdown, report))

    def test_a_package_check_a_removal_and_hostile_names(self):
        report = self.example("03-known-malicious-low-ml")  # a package check, compared 2.0.0
        self.assertEqual(capture(_print_text, report).split("\n")[1],
                         "대상: demo-config-loader 2.0.0 → 2.0.1")  # fmt: skip
        report["results"][0]["compared_version"] = None
        self.assertEqual(capture(_print_text, report).split("\n")[1],
                         "대상: demo-config-loader 2.0.1")  # fmt: skip
        removed = self.example("05-detectors-not-configured")
        removed["results"] = removed["results"][1:]  # example-old-dep removed
        self.assertEqual(capture(_print_text, removed).split("\n")[1],
                         "대상: example-old-dep 1.0.0 → 삭제")  # fmt: skip
        hostile = copy.deepcopy(removed)
        hostile["results"][0]["package"] = "evil\x1b[2J‮name"
        line = capture(_print_text, hostile).split("\n")[1]
        self.assertTrue(line.isprintable(), line)
        self.assertIn("\\u001b", line)

    def test_more_changes_add_no_line(self):
        text = capture(_print_text, self.example("05-detectors-not-configured"))
        self.assertNotIn("대상:", text)


def older(report):
    """The report as a depbee older than the detector fields wrote it (contract 6)."""
    report = copy.deepcopy(report)
    for key in ("detectors", "provenance"):
        del report[key]
    for row in report["results"]:
        for key in ("known_malicious", "rules", "ml", "rule_ml_agreement"):
            del row[key]
    return report


class OlderReportTests(FormatFixture):
    def test_missing_detector_fields_are_not_checked_and_ml_is_a_reference_value(self):
        unsupported = {"status": "unsupported", "reason": "no_baseline", "error": "none"}
        cases = {
            "flagged": (self.scan_with(0.9), "0.900 (기준 이상, 참고값)"),
            "passed": (self.scan_with(0.1), "0.100 (기준 미만, 참고값)"),
            "analyzer not connected": (self.scan_with(analyzer=False), "없음(미실행, 참고값)"),
            "analysis failed": (self.scan_with(row={"status": "failed", "error": "x"}),
                                "없음(실패, 참고값)"),
            "no baseline": (self.scan_with(row=unsupported), "없음(미실행, 참고값)"),
        }  # fmt: skip
        for label, (report, score) in cases.items():
            with self.subTest(label):
                report = older(report)
                text, markdown = capture(_print_text, report), capture(_print_markdown, report)
                self.assertIn("기지 악성 목록: 확인 안 됨\n규칙: 확인 안 됨\n", text)
                self.assertIn("  ML 위험 점수: " + score + "\n", text)
                self.assertIn("  기지 악성: 확인 안 됨\n  규칙: 확인 안 됨\n", text)
                self.assertIn("- 기지 악성 목록: 확인 안 됨\n- 규칙: 확인 안 됨\n", markdown)
                self.assertIn("| 기지 악성 | 규칙 | ML 위험 점수 |", markdown)
                self.assertIn(f"| 확인 안 됨 | 확인 안 됨 | {score} |", markdown)
                self.assertIn("\n- 기지 악성: 확인 안 됨\n- 규칙: 확인 안 됨\n", markdown)
                for output in (text, markdown):
                    self.assertNotIn("미적중", output)  # missing is never not_hit
                    self.assertNotIn("연결 안 됨", output)

    def test_removed_item_and_a_connected_analyzer_without_its_result(self):
        self.old["packages"]["node_modules/gone"] = package()
        self.save_locks()
        report = older(self.scan_with(analyzer=False))
        report["analyzer_version"] = "test-only"  # analysis_missing from a connected analyzer
        text = capture(_print_text, report)
        self.assertIn("[보류] example@1.1.0  (node_modules/example)\n  ML 위험 점수: 없음(실패, 참고값)\n",
                      text)  # fmt: skip
        self.assertIn("[삭제] gone@1.0.0  (node_modules/gone)\n  이유: 현재 lockfile에서 삭제됨\n"
                      "  기지 악성: 확인 안 됨\n", text)  # fmt: skip

    def test_current_reports_do_not_change(self):
        # Every case has all fields: nothing says NOT_CHECKED or a reference value.
        for label, report in self.cases().items():
            with self.subTest(label):
                for output in (capture(_print_text, report), capture(_print_markdown, report)):
                    self.assertNotIn("확인 안 됨", output)
                    self.assertNotIn("참고값", output)


class RuleFailureCountTests(FormatFixture):
    def test_rules_hit_with_failed_checks_shows_both(self):
        # DEC-01 n4 (45-table cells 17 and 22): rules.status hit, a failed check, the item
        # incomplete with detection_failed; the rule slot must not read as a plain hit.
        for signal in (0.1, 0.9):
            with self.subTest(signal=signal):
                rules = Rules((rule("hit"), rule("not_hit", "NO-MATCH"), rule("failed", "R2", detail="timeout"),
                               rule("failed", "R3", detail="timeout")))  # fmt: skip
                report = self.scan_with(signal, known_malicious=KnownList(), rules=rules)
                item = report["results"][0]
                self.assertEqual((item["status"], item["reason"], item["rules"]["status"]),
                                 ("incomplete", "detection_failed", "hit"))  # fmt: skip
                text, markdown = capture(_print_text, report), capture(_print_markdown, report)
                self.assertIn("  이유: 연결된 탐지기 실패\n", text)
                self.assertIn("  규칙: 적중, 실패 2개\n", text)
                matched, failures = text.split("  판정하지 못한 규칙:\n")
                self.assertIn("적중 EXAMPLE-RULE-0001", matched)
                self.assertNotIn("R2", matched)
                self.assertNotIn("NO-MATCH", text)
                self.assertIn("실패 R3 0.0.0-example, 상세: timeout", failures)
                self.assertIn("NO-MATCH", markdown)
                self.assertIn("\n- 규칙: 적중, 실패 2개\n", markdown)
                table = markdown.split("\n")
                (row,) = [line for line in table if "` node_modules/example `" in line]
                self.assertIn(" | 미적중 | 적중, 실패 2개 | ", row)
                self.assertIn(" | 연결된 탐지기 실패 | ", row)

    def test_a_failed_slot_does_not_count_its_checks_again(self):
        report = self.scan_with(0.1, rules=Rules((rule("failed", detail="t"),)))
        self.assertIn("  규칙: 실패 (탐지기 실패)\n", capture(_print_text, report))


class EscapeTests(FormatFixture):
    def report(self, text):
        """A report with connected detectors whose every external string is text."""
        report = self.scan_with(0.1, known_malicious=KnownList((ADVISORY,)),
                                rules=Rules((rule("hit"), rule("failed", "R2", detail="t"))))  # fmt: skip
        report["detectors"]["known_malicious"].update(source=text, list_as_of=text)
        report["detectors"]["rules"]["ruleset_version"] = text
        report["model_id"] = text
        item = report["results"][0]
        # before_version differs from after_version so that the alternative line (ALT-01) shows.
        item.update(package=text, location=text, before_version=f"{text}-old", after_version=text,
                    detail=text, rule_ml_agreement=text, ml={"status": text})  # fmt: skip
        item["known_malicious"].update(status=text, reason=text, detail=text)
        item["known_malicious"]["matches"] = [{"advisory_id": text, "match_kind": text,
                                               "affected": text}]  # fmt: skip
        item["rules"].update(status=text, reason=text, detail=text)
        for check in item["rules"]["checks"]:
            check.update(rule_id=text, rule_version=text, evidence=[text, text], detail=text,
                         status=text, locations=[{"file": text, "line": 3}])  # fmt: skip
        return report

    def test_detector_strings_stay_inert(self):
        plain_md = capture(_print_markdown, self.report("plain"))
        plain_text = capture(_print_text, self.report("plain"))
        self.assertNotIn("plain", outside_code_spans(plain_md))
        self.assertIn(f"- {ALT}: ` plain-old ` (lockfile의 이전 버전, 위치 ` plain `)", plain_md)
        self.assertIn(f"  {ALT}: plain-old (lockfile의 이전 버전)", plain_text)
        for text in HOSTILE:
            with self.subTest(text=text):
                markdown = capture(_print_markdown, self.report(text))
                self.assertEqual(outside_code_spans(markdown), outside_code_spans(plain_md))
                table = [line for line in markdown.split("\n") if line.startswith("|")]
                self.assertEqual(len(table), 3)
                self.assertEqual({unescaped_pipes(line) for line in table}, {10})  # 9 columns
                output = capture(_print_text, self.report(text))
                self.assertEqual(output.count("\n"), plain_text.count("\n"))
                for rendered in (markdown, output):
                    self.assertTrue(all(c.isprintable() or c == "\n" for c in rendered))


if __name__ == "__main__":
    unittest.main()
