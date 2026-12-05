"""What a person at a terminal sees (depbee.terminal): the start screen, the bee mark, colors and
the next steps, and that a pipe, a file, JSON and Markdown get none of them.

Synthetic only: the reports of test_output_formats (fake detectors and predictor). A terminal is
a StringIO whose isatty() says yes; no console is opened here.
"""

import contextlib
import copy
import importlib.util
import io
import json
import os
import re
import unittest
from unittest import mock

from test_detectors import ADVISORY, KnownList
from test_output_formats import EXAMPLE_05_TEXT, EXAMPLES, FormatFixture, capture
from test_workflow import FakePredictor, package

from depbee import __version__, terminal
from depbee.cli import _clean, _preview_lines, _print_markdown, _print_text, main
from depbee.pipeline import scan

WEB = all(importlib.util.find_spec(name) for name in ("starlette", "jinja2", "uvicorn"))
ANSI = re.compile(r"\x1b\[[0-9;]*m")
PREVIEW = {
    "targets": None, "npm_version": "11.6.1", "package_json_sha256": "0" * 64,
    "package_lock_sha256": "1" * 64, "new_package_lock_sha256": "2" * 64,
    "package_json_changed": False, "changed_count": 1, "project_npmrc_ignored": False,
    "notices": ["미리보기만 했고 프로젝트 파일은 아무것도 바꾸지 않았습니다."],
}  # fmt: skip


class Terminal(io.StringIO):
    def isatty(self):
        return True


def run(argv, stream, colors=True, columns=100):
    """main(argv) with stream as stdout: (exit code, stdout, stderr)."""
    err = io.StringIO()
    size = os.terminal_size((columns, 24))
    with contextlib.redirect_stdout(stream), contextlib.redirect_stderr(err), \
            mock.patch.object(terminal, "_colors", return_value=colors), \
            mock.patch("shutil.get_terminal_size", return_value=size):  # fmt: skip
        try:
            code = main(argv)
        except SystemExit as stop:  # argparse: --help and usage errors
            code = stop.code
    return code, stream.getvalue(), err.getvalue()


class StartScreenTests(unittest.TestCase):
    def test_boxed_guide_and_korean_warning_on_stdout(self):
        for columns in (100, 80, 40, 28, 20):
            for stream in (Terminal, io.StringIO):
                with self.subTest(columns=columns, stream=stream):
                    code, plain, err = run([], stream(), colors=False, columns=columns)
                    self.assertEqual((code, err), (2, ""))
                    self.assertNotIn("\x1b", plain)
                    lines = plain.splitlines()
                    self.assertEqual(lines[0], lines[-1])
                    self.assertTrue(lines[0].startswith("+-"))
                    self.assertLess(len(lines[0]), columns)
                    self.assertTrue(all(terminal._width(line) == len(lines[0]) for line in lines))
                    self.assertTrue(
                        all(line.startswith("| ") and line.endswith(" |") for line in lines[1:-1])
                    )
                    content = " ".join(" ".join(line[2:-2].split()) for line in lines[1:-1])
                    self.assertIn(f"depbee {__version__}", content)
                    self.assertIn(terminal.TAGLINE, content)
                    self.assertIn(terminal.GUIDE_WARNING, content)
                    self.assertNotIn("종료 코드", content)
                    self.assertEqual(terminal.STAMP[0] in plain, stream is Terminal)
                    if columns >= 40:
                        for command, _ in terminal.GUIDE:
                            self.assertIn(command, plain)
                    _, color, _ = run([], stream(), columns=columns)
                    self.assertEqual(ANSI.sub("", color), plain)
                    red = re.findall(r"\x1b\[1;31m(.*?)\x1b\[0m", color)
                    self.assertEqual(
                        " ".join(red), terminal.GUIDE_WARNING if stream is Terminal else ""
                    )

    def test_colors_follow_no_color_and_dumb_terminals(self):
        stream = Terminal()
        with mock.patch.dict(os.environ, {"NO_COLOR": "1"}):
            self.assertIs(terminal.painter(stream), terminal.plain)
            with contextlib.redirect_stdout(stream):
                self.assertEqual(main([]), 2)
            self.assertNotIn("\x1b", stream.getvalue())
            self.assertIn(terminal.GUIDE_WARNING, stream.getvalue())
        with mock.patch.dict(os.environ, {"TERM": "dumb"}):
            os.environ.pop("NO_COLOR", None)
            self.assertIs(terminal.painter(stream), terminal.plain)
        self.assertIs(terminal.painter(io.StringIO()), terminal.plain)
        closed = io.StringIO()
        closed.close()
        self.assertFalse(terminal.interactive(closed))
        self.assertFalse(terminal.interactive(object()))

    def test_each_help_lists_commands_and_describes_the_options_in_korean(self):
        commands = "plan scan check update setup guard mcp dashboard".split()
        paths = [[], *([cmd] for cmd in commands)]
        paths.extend(["guard", action] for action in ("ci", "enable", "disable", "status"))
        for path in paths:
            with self.subTest(path=path):
                code, out, err = run([*path, "--help"], io.StringIO())
                self.assertEqual((code, err), (0, ""))
                self.assertTrue(out.startswith("사용법: " + " ".join(["depbee", *path])))
                self.assertRegex(out, r"--help\s+이 도움말을 표시합니다")
                self.assertNotRegex(out, r"usage:|options:|positional arguments|show this help")
                if not path:
                    for cmd in commands:
                        self.assertRegex(out, rf"(?m)^  {cmd}\s+\S")
                    self.assertNotIn("{plan,scan", out)
                    self.assertIn(terminal.TAGLINE, out)
                if path == ["scan"]:
                    self.assertIn("--analysis", out)
                    self.assertIn("--known-only", out)
                    self.assertNotIn("--extract", out)
        _, help_text, _ = run(["--help"], Terminal(), columns=38)
        _, start, _ = run([], Terminal(), columns=38)
        self.assertIn(start.rstrip(), help_text)
        self.assertTrue(
            all(terminal._width(line) < 38 for line in ANSI.sub("", help_text).splitlines())
        )

    def test_argument_errors_keep_exit_2_and_offer_the_relevant_help(self):
        for argv, expected in (
            (["unknown"], "알 수 없는 명령 'unknown'"),
            (["guard", "bad"], "알 수 없는 명령 'bad'"),
            (["scan"], "필수 인자를 입력하세요: PROJECT"),
            (["--wat"], "필수 인자를 입력하세요"),
            (["scan", ".", "--wat"], "알 수 없는 인자: --wat"),
            (["dashboard", "--port"], "--port 뒤에 값을 입력하세요"),
            (["dashboard", "--port", "x"], "--port에는 정수를 입력하세요"),
            (["dashboard", "--s"], "옵션 이름을 더 길게"),
            (["dashboard", "--background=yes"], "--background 옵션에는 값을 지정할 수 없습니다"),
            (["scan", ".", "--base-lock", "x", "--base-ref", "x"], "함께 사용할 수 없습니다"),
            (["scan", ".", "--format", "other"], "가능한 값:"),
        ):
            with self.subTest(argv=argv):
                code, out, err = run(argv, io.StringIO())
                self.assertEqual((code, out), (2, ""))
                self.assertIn(expected, err)
                self.assertIn("도움말: depbee", err)
                self.assertNotIn("error:", err)

    def test_unknown_parser_diagnostic_uses_a_korean_fallback(self):
        from depbee.cli import _parser

        with (
            contextlib.redirect_stderr(io.StringIO()) as err,
            self.assertRaises(SystemExit) as stop,
        ):
            _parser().error("synthetic internal diagnostic")
        self.assertEqual(stop.exception.code, 2)
        self.assertIn("입력한 명령이나 옵션의 형식을 확인하세요.", err.getvalue())
        self.assertNotIn("synthetic", err.getvalue())


class ReportScreenTests(FormatFixture):
    def scan_cli(self, report, stream, *extra, **options):
        with mock.patch("depbee.cli.scan_project", return_value=copy.deepcopy(report)):
            return run(["scan", str(self.project), *extra], stream, **options)

    def test_a_pipe_or_file_gets_a_project_boundary_and_plain_report(self):
        boundary = f"--- 프로젝트: {self.project} ---\n"
        for label, report in self.cases().items():
            with self.subTest(label):
                code, out, err = self.scan_cli(report, io.StringIO())
                self.assertEqual((code, err), (report["exit_code"], ""))
                self.assertEqual(out, boundary + capture(_print_text, report))
        example = json.loads((EXAMPLES / "05-detectors-not-configured.json").read_text("utf-8"))
        self.assertEqual(self.scan_cli(example, io.StringIO())[1], boundary + EXAMPLE_05_TEXT)

    def test_a_terminal_gets_the_stamp_the_steps_and_the_results_in_the_same_words(self):
        report = self.cases()["mixed"]
        text = capture(_print_text, report)
        head, *blocks, safety = text.rstrip("\n").split("\n\n")
        _, summary, *notices, model, known, rules, scope = head.splitlines()
        wings, bee, legs = terminal.STAMP
        verdict = "보류(완료하지 못한 항목 있음)"
        for columns in (100, 60, 40, 30):
            with self.subTest(columns=columns):
                code, out, _ = self.scan_cli(report, Terminal(), columns=columns)
                self.assertEqual(code, report["exit_code"])
                _, plain, _ = self.scan_cli(report, Terminal(), colors=False, columns=columns)
                # No color support: the words alone (the verdict's colored end space aside).
                colored = [line.rstrip() for line in ANSI.sub("", out).splitlines()]
                self.assertEqual(plain.splitlines(), colored)
                top = [f" {wings}", f" {bee}  {terminal.REPORT_TITLE}", f" {legs}"]
                parts = ["보류(완료하지 못한 항목", "있음)"] if columns == 30 else [verdict]
                if columns == 100:
                    top[1] += f"  {verdict}"
                else:
                    top += [f"   {part}" for part in parts]
                boundary = f"--- 프로젝트: {self.project} ---"
                self.assertEqual(plain.splitlines()[: len(top) + 3], [boundary, "", *top, ""])
                self.assertNotIn("종료 코드", plain)
                for part in parts:
                    self.assertIn(f"\x1b[30;43m {part} \x1b[0m", out)
                # Then numbered steps with the plain text's facts, then its notices, each line
                # within the width but for a single word wider than it (left whole to copy).
                screen = plain.partition("\n\n  [위험]")[0]
                for line in screen.splitlines()[1:]:
                    self.assertTrue(
                        terminal._width(line) < columns or " " not in line.strip(), line
                    )
                # A notice's emphasis keeps its color on every line it is broken onto.
                lit = re.findall(r"\x1b\[1;31m(.*?)\x1b\[0m", out.partition("\n\n  [\x1b[1;31m위험")[0])
                self.assertEqual(" ".join(lit), notices[0].partition(".")[0] + ".")
                rest = " ".join(screen.split())
                for part in (summary, "1. 범위", scope.removeprefix("범위: "), "2. 탐지기", model,
                             known, rules, *(f"- {notice}" for notice in notices)):  # fmt: skip
                    self.assertIn(part, rest)
                    rest = rest.partition(part)[2]
                # Each result as in the plain text, indented under the steps.
                for block in blocks:
                    self.assertIn("".join(f"\n  {line}" for line in block.splitlines()), plain)
                # What to do next, and the safety note last.
                body, _, end = plain.partition(f"\n{terminal.NEXT_TITLE}\n")
                self.assertTrue(body.endswith(f"\n  {blocks[-1].splitlines()[-1]}\n"))
                self.assertTrue(
                    " ".join(end.split()).startswith("- 기지 악성 기록과 일치한 2개 항목은")
                )
                self.assertTrue(end.endswith(f"\n\n{safety}\n"))
        _, out, _ = self.scan_cli(report, Terminal())
        self.assertIn("  - \x1b[1;31m경고: 기지 악성 기록 일치 2개.\x1b[0m 낮은 ML", out)
        self.assertIn("  - \x1b[1;33m보류 2개.\x1b[0m 검사를 끝내지 못한", out)
        for status, color in (("위험", "1;31"), ("보류", "1;33"), ("통과", "32"), ("삭제", "2")):
            self.assertIn(f"  [\x1b[{color}m{status}\x1b[0m] ", out)
        self.assertIn("\x1b[1mhigh@1.1.0\x1b[0m  \x1b[2m(node_modules/high)\x1b[0m\n", out)
        self.assertIn("\x1b[33m1.\x1b[0m \x1b[1m범위\x1b[0m", out)
        self.assertIn(f"\x1b[1m{terminal.NEXT_TITLE}\x1b[0m\n", out)
        self.assertTrue(all(ord(c) < 128 or "가" <= c <= "힣" for c in terminal.REPORT_TITLE))

    def test_bullets_break_lines_as_they_always_have(self):
        # What bullets() gave before it shared its breaking with the report's steps.
        spaced = "abc" + " " * 45 + "def"
        dashes = "- - - 하이픈 단어 - 다음 줄로 넘어가는 긴 안내 문장입니다"
        for columns, text, lines in (
            (30, "  initial spaces", ["  -   initial spaces"]),
            (30, spaced, [f"  - abc{' ' * 22}", f"{' ' * 26}def"]),
            (40, spaced, [f"  - abc{' ' * 32}", f"{' ' * 16}def"]),
            (30, dashes, ["  - - - - 하이픈 단어 - 다음", "    줄로 넘어가는 긴 안내", "    문장입니다"]),
            (40, "x" * 40 + " tail", [f"  - {'x' * 40}", "    tail"]),
        ):  # fmt: skip
            with self.subTest(columns=columns, text=text):
                size = os.terminal_size((columns, 24))
                with mock.patch("shutil.get_terminal_size", return_value=size):
                    self.assertEqual(terminal.bullets([text]), lines)

    def test_a_status_the_labels_do_not_know_gets_no_color(self):
        report = copy.deepcopy(self.cases()["mixed"])
        report["results"][0]["status"] = "chip:passed"  # also a tone name: never used as one
        _, out, _ = self.scan_cli(report, Terminal())
        self.assertIn("  [chip:passed] ", out)

    def test_json_and_markdown_are_the_same_on_a_terminal(self):
        report = self.cases()["mixed"]
        _, out, _ = self.scan_cli(report, Terminal(), "--format", "json")
        self.assertEqual(json.loads(out), report)
        _, out, _ = self.scan_cli(report, Terminal(), "--format", "markdown")
        self.assertEqual(out, capture(_print_markdown, report))

    def test_final_lockfile_refusal_is_distinct_from_the_changed_package_report(self):
        report = self.scan_with(0.1)
        hits = [
            {"name": "kept", "version": "1.0.0", "location": f"node_modules/p{i}/node_modules/kept",
             "matches": [{"advisory_id": f"SYNTH-{j}"} for j in range(4)]} for i in range(12)
        ]
        inventory = {
            "detector": {"source": "Synthetic index", "list_as_of": "2026-01-01"},
            "checked_at": "2026-12-01", "hits": hits,
            "counts": {"locations": 15, "checked": 13, "hit": 12, "unchecked": 1, "failed": 1},
        }
        apply = {
            "mode": "install", "outcome": "refused", "reason": "known_malicious_hit", "error": None,
            "install_known": inventory, "blocked": [{"location": h["location"]} for h in hits],
            "confirmation_required": [], "confirmed": False, "files": [], "backup": None,
            "npm_version": None, "npm_ci_exit_code": None, "notices": [],
        }
        result = {"preview": dict(PREVIEW), "report": report, "apply": apply}
        with mock.patch("depbee.cli.apply_update", return_value=result), mock.patch("depbee.cli._record"):
            for fmt in ("text", "markdown", "json"):
                code, out, _ = run(["update", "--apply", "install", "--format", fmt], io.StringIO())
                self.assertEqual(code, 1)  # final-lockfile risk despite a passing change report
                if fmt == "json":
                    self.assertEqual(json.loads(out)["apply"], apply)
                else:
                    self.assertIn("최종 lockfile", out)
                    for field in ("kept", "1.0.0", "node_modules/p0/node_modules/kept", "SYNTH-0",
                                  "Synthetic index", "2026-01-01", "2026-12-01", "외 2개 위치", "외 1건"):
                        self.assertIn(field, out)
                    self.assertNotIn("node_modules/p10/node_modules/kept", out)
                    self.assertNotIn("SYNTH-3", out)
                    self.assertNotIn("기지 악성 기록 일치로 거부한 항목", out)
                    self.assertIn("제거하거나 교체", out)

            del apply["install_known"]
            apply.update(blocked=[], reason="known_index_unavailable", error="unreadable index")
            code, out, _ = run(["update", "--apply", "install"], io.StringIO())
            self.assertEqual(code, 2)
            self.assertIn("색인 경로와 읽기 권한", out)
            self.assertIn("오류: unreadable index", out)

    def test_plan_keeps_stdout_for_the_json_and_hints_on_stderr_of_a_terminal(self):
        argv = ["plan", str(self.project), "--base-lock", str(self.base)]
        code, piped, err = run(argv, io.StringIO())
        self.assertEqual((code, err), (0, ""))
        code, out, err = run(argv, Terminal())
        self.assertEqual((code, out), (0, piped))
        self.assertEqual(len(json.loads(out)["changes"]), 1)
        self.assertEqual(err, terminal.PLAN_STEP.format(count=1, analyzable=1) + "\n")

    def test_an_update_preview_and_apply_on_a_terminal(self):
        report = self.scan_with(0.1)  # passes; the known malicious list is not connected
        result = {"preview": dict(PREVIEW), "report": report}
        with mock.patch("depbee.cli.preview_update", return_value=copy.deepcopy(result)), \
                mock.patch("depbee.cli._record"):  # fmt: skip
            code, out, _ = run(["update", "--project", str(self.project)], Terminal())
            _, piped, _ = run(["update", "--project", str(self.project)], io.StringIO())
        self.assertEqual(code, 0)
        preview = _preview_lines(PREVIEW, _clean)
        self.assertEqual(piped, "\n".join([f"--- 프로젝트: {self.project} ---", "depbee 업데이트 미리보기", *preview, "", ""])
                         + capture(_print_text, report))  # fmt: skip
        # One stamp over the preview and the report; the preview is the first step.
        plain = ANSI.sub("", out)
        self.assertEqual(plain.count(terminal.STAMP[1]), 1)
        self.assertIn("\x1b[30;42m 통과 \x1b[0m", out)
        self.assertNotIn("depbee 업데이트 미리보기", plain)
        rest = " ".join(plain.split())
        for part in ("[요약] 바뀐 의존성", "1. 미리보기", *preview, "2. 범위", "3. 탐지기"):
            self.assertIn(part, rest)
            rest = rest.partition(part)[2]
        steps = " ".join(plain.partition(f"\n{terminal.NEXT_TITLE}\n")[2].split())
        self.assertIn("--apply lockfile", steps)
        self.assertIn("확인이 필요한 항목이 1개 있어", steps)
        self.assertIn("--confirm-warnings", steps)
        applied = {
            "mode": "lockfile", "outcome": "refused", "reason": "confirmation_required",
            "error": None, "blocked": [], "confirmation_required": [], "confirmed": False,
            "files": [], "backup": None, "npm_version": None, "npm_ci_exit_code": None,
            "notices": [],
        }  # fmt: skip
        with mock.patch("depbee.cli.apply_update", return_value={**result, "apply": applied}), \
                mock.patch("depbee.cli._record"):  # fmt: skip
            code, out, _ = run(["update", "--project", str(self.project), "--apply", "lockfile"],
                               Terminal())  # fmt: skip
        self.assertEqual(code, 2)  # refused with a passing report: the apply did not happen
        self.assertIn("depbee 업데이트 반영: \x1b[1;33m반영하지 않음\x1b[0m\n", out)
        self.assertNotIn("종료 코드", out)
        self.assertNotIn("--apply lockfile을", ANSI.sub("", out))  # an apply was already asked


class NextStepTests(FormatFixture):
    def steps(self, report, command="scan", apply=None):
        kept = copy.deepcopy(report)
        steps = terminal.next_steps(command, report, apply)
        self.assertEqual(report, kept)  # reads only
        return steps

    def test_steps_follow_the_verdicts_most_urgent_first(self):
        known = self.scan_with(0.1, known_malicious=KnownList((ADVISORY,)))
        self.assertEqual(self.steps(known), [terminal.KNOWN_STEP.format(count=1)])
        self.assertEqual(self.steps(self.scan_with(0.9)),
                         [terminal.ML_STEP.format(count=1), terminal.INDEX_STEP])  # fmt: skip
        passed = self.scan_with(0.1, known_malicious=KnownList())
        self.assertEqual(self.steps(passed), [terminal.PASS_STEP])
        self.assertEqual(self.steps(self.scan_with(0.1)), [terminal.PASS_STEP, terminal.INDEX_STEP])
        empty = {**passed, "results": []}
        self.assertEqual(self.steps(empty), [terminal.NOTHING_CHANGED])
        # Last: mixed() rewrites the fixture's lockfiles.
        self.assertEqual(self.steps(self.mixed()), [terminal.KNOWN_STEP.format(count=2),
                                                    terminal.ML_STEP.format(count=1),
                                                    terminal.PENDING_STEP.format(count=2)])  # fmt: skip

    def test_a_report_that_only_removes_is_not_told_to_install(self):
        """It passes (exit code 0), but there is no version in it to install."""
        self.old["packages"]["node_modules/gone"] = package()
        self.save_locks()
        mixed = self.scan_with(0.1, known_malicious=KnownList())
        self.assertEqual(sorted(row["status"] for row in mixed["results"]),
                         ["not_flagged", "removed"])  # fmt: skip
        self.assertEqual(self.steps(mixed), [terminal.PASS_STEP])  # for the version that stays
        self.new["packages"] = {}
        self.save_locks()
        removed = scan(self.request(), None, FakePredictor(), known_malicious=KnownList())
        self.assertEqual((removed["exit_code"], [row["status"] for row in removed["results"]]),
                         (0, ["removed", "removed"]))  # fmt: skip
        self.assertEqual(self.steps(removed), [])
        self.assertEqual(self.steps(removed, "update"), [terminal.APPLY_STEP])
        # As typed in a terminal: the report, and no step that speaks of installing.
        code, out, err = run(["scan", str(self.project), "--base-lock", str(self.base)],
                             Terminal(), colors=False)  # fmt: skip
        self.assertEqual(code, 0)
        self.assertIn("모델 점수 계산 건너뜀", err)
        self.assertIn("[삭제] example@1.0.0", out)
        self.assertNotIn("설치는 검사한 버전 그대로", " ".join(out.split()))

    def test_unfinished_items_with_a_remedy_name_it(self):
        no_model = scan(self.request(), self.adapter(), None, known_malicious=KnownList())
        self.assertEqual(no_model["results"][0]["reason"], "model_missing")
        self.assertEqual(
            self.steps(no_model), [terminal.REASON_STEPS["model_missing"].format(count=1)]
        )
        self.assertIn("depbee setup DIR", self.steps(no_model)[0])
        not_analyzed = scan(self.request(), None, FakePredictor(), known_malicious=KnownList())
        self.assertEqual(not_analyzed["results"][0]["reason"], "analysis_missing")
        self.assertEqual(self.steps(not_analyzed),
                         [terminal.REASON_STEPS["analysis_missing"].format(count=1)])  # fmt: skip
        # check and update already run the analyzer.
        self.assertEqual(self.steps(not_analyzed, "check"), [terminal.PENDING_STEP.format(count=1)])

    def test_an_update_preview_says_how_to_apply_and_what_the_gate_will_ask(self):
        listed = KnownList()
        passed = self.scan_with(0.1, known_malicious=listed)
        self.assertEqual(self.steps(passed, "update"), [terminal.APPLY_STEP])
        unchecked = self.scan_with(0.1)  # no list: every new version needs the confirmation
        self.assertEqual(self.steps(unchecked, "update"), [
            terminal.INDEX_STEP, terminal.APPLY_STEP + terminal.CONFIRM_STEP.format(count=1)])  # fmt: skip
        risky = self.scan_with(0.9, known_malicious=listed)
        self.assertEqual(self.steps(risky, "update"), [
            terminal.ML_STEP.format(count=1),
            terminal.APPLY_STEP + terminal.CONFIRM_STEP.format(count=1)])  # fmt: skip
        blocked = self.scan_with(0.1, known_malicious=KnownList((ADVISORY,)))
        self.assertEqual(self.steps(blocked, "update"),
                         [terminal.KNOWN_STEP.format(count=1), terminal.BLOCKED_STEP])  # fmt: skip
        self.assertEqual(self.steps(passed, "update", apply={"outcome": "applied"}), [])

    def test_bullets_break_at_spaces_within_the_terminal_width(self):
        steps = [terminal.INDEX_STEP, terminal.APPLY_STEP + terminal.CONFIRM_STEP.format(count=3),
                 "short"]  # fmt: skip
        for columns in (40, 80, 200):
            with self.subTest(columns=columns):
                size = os.terminal_size((columns, 24))
                with mock.patch("shutil.get_terminal_size", return_value=size):
                    lines = terminal.bullets(steps)
                self.assertLess(max(map(terminal._width, lines)), columns)
                starts = [line for line in lines if line.startswith("  - ")]
                self.assertEqual(len(starts), len(steps))
                self.assertTrue(all(line.startswith(("  - ", "    ")) for line in lines))
                joined = " ".join(line[4:] for line in lines)
                self.assertEqual(joined, " ".join(steps))
        with mock.patch("shutil.get_terminal_size", return_value=os.terminal_size((10, 24))):
            self.assertEqual(terminal.bullets(["x" * 30]), ["  - " + "x" * 30])  # left whole


URL = "http://127.0.0.1:18765/"


def launched(kind, columns=100, colors=True, url=URL, rows=24):
    """terminal.launch() on a terminal of that width: (what it wrote, the waits it made)."""
    stream, waits = Terminal(), []
    size = os.terminal_size((columns, rows))
    with mock.patch.object(terminal, "_colors", return_value=colors), \
            mock.patch("shutil.get_terminal_size", return_value=size):  # fmt: skip
        terminal.launch(stream, kind, url, pause=waits.append)
    return stream.getvalue(), waits


class LaunchTests(unittest.TestCase):
    """The dashboard's start on an interactive terminal (terminal.launch) and who calls it."""

    def test_the_whole_bee_flies_to_the_fixed_address_and_lands_above_the_steps(self):
        moving, waits = launched("foreground")
        still, none = launched("foreground", colors=False)
        self.assertEqual((waits, none), ([terminal.FLIGHT_SECONDS] * 7, []))
        self.assertNotIn("\r", still)
        self.assertNotIn("\x1b", still)
        wings, bee, legs = terminal.STAMP
        self.assertEqual(still.count(URL), 1)  # whole and once
        frames = moving.removeprefix("\n").split("\r\x1b[2A")
        last, after = frames[-1].split("\n\n", 1)
        frames[-1] = last
        distances = (0, 2, 4, 6, 8, 10, 12, len(terminal.TRAIL))
        url_column = still.splitlines()[2].index(URL)
        for offset, frame in zip(distances, frames, strict=True):
            top, middle, bottom = ANSI.sub("", frame).splitlines()
            self.assertEqual(top, " " * (1 + offset) + wings)
            self.assertTrue(middle.startswith(terminal.TRAIL[:offset] + " " + bee))
            self.assertEqual(bottom, " " * (1 + offset) + legs)
            self.assertEqual(middle.index(URL), url_column)
            self.assertIn(f"\x1b[30;43m {URL} \x1b[0m", frame)
        self.assertEqual(ANSI.sub("", f"\n{last}\n\n{after}").replace(f"{URL} ", URL), still)
        self.assertEqual(launched("foreground", rows=2)[1], [])
        # The user's own switches, with nothing patched: the still screen at once.
        for environ in ({"NO_COLOR": "1", "TERM": "xterm"}, {"NO_COLOR": "", "TERM": "dumb"}):
            stream = Terminal()
            with self.subTest(environ=environ), mock.patch.dict(os.environ, environ), \
                    mock.patch("shutil.get_terminal_size",
                               return_value=os.terminal_size((100, 24))):  # fmt: skip
                terminal.launch(stream, "foreground", URL, pause=waits.append)
            self.assertEqual((stream.getvalue(), len(waits)), (still, 7))

    def test_each_start_lists_its_numbered_instructions_under_the_address(self):
        for kind, notes in (
            ("foreground", ("브라우저에서 위 주소를 여세요.", "이 터미널에서 실행 중 (포그라운드)",
                            "종료: Ctrl+C")),
            ("started", ("브라우저에서 위 주소를 여세요.", "백그라운드 시작 (터미널을 닫아도 계속 실행)",
                         "주소 다시 보기: depbee dashboard --status", "종료: depbee dashboard --stop")),
            ("running", ("이미 백그라운드에서 실행 중", "브라우저에서 위 주소를 여세요.",
                         "옵션을 바꾸려면 depbee dashboard --stop 뒤에 다시 시작하세요.")),
        ):
            for columns in (100, 52, 40, 28):
                with self.subTest(kind=kind, columns=columns):
                    out, _ = launched(kind, columns=columns, colors=False)
                    self.assertLess(max(map(terminal._width, out.splitlines())), columns)
                    art, instructions = out.split("\n\n  [depbee 대시보드]\n")
                    self.assertIn(terminal.STAMP[1], art)
                    self.assertEqual(art.count(URL), 1)
                    self.assertEqual(instructions.replace("\n     ", " ").splitlines(),
                                     [f"  {i}. {s}" for i, s in enumerate(notes, 1)])
                    out.encode("cp949")
        # The address as it is, whatever the port (--port): shorter here, so the trail still fits.
        out, _ = launched("foreground", columns=51, colors=False, url="http://127.0.0.1:80/")
        self.assertIn(
            f"{terminal.TRAIL}  {terminal.STAMP[1].strip()}     http://127.0.0.1:80/\n", out
        )

    def test_a_narrow_terminal_gets_the_bee_then_the_address_and_instructions(self):
        wings, bee, legs = terminal.STAMP
        wide = len(f" {bee}  {terminal.TRAIL}   {URL} ")
        for columns, trail in ((wide + 1, True), (wide, False), (40, False), (31, False)):
            with self.subTest(columns=columns):
                out, waits = launched("started", columns=columns)
                text = ANSI.sub("", out)
                self.assertEqual((bool(waits), "\r" in out, terminal.TRAIL in text),
                                 (trail, trail, trail))  # fmt: skip
                self.assertEqual(text.count(URL), 8 if trail else 1)
                self.assertIn(f"\x1b[30;43m {URL} \x1b[0m", out)
                for line in text.split("\r\x1b[2A")[-1].splitlines():
                    self.assertLess(terminal._width(line), columns, line)
        stacked = ANSI.sub("", launched("started", columns=40)[0]).splitlines()
        self.assertEqual(stacked[:8], [
            "", f" {wings}", f" {bee}", f" {legs}", f"   {URL} ", "",
            "  [depbee 대시보드]", "  1. 브라우저에서 위 주소를 여세요.",
        ])  # fmt: skip

    def test_a_background_start_is_drawn_on_a_terminal_and_plain_in_a_pipe(self):
        from depbee import cli
        from depbee.dashboard import lifecycle

        for started, kind, plain in (
            (True, "started", "백그라운드에서 실행 중입니다.\n이 주소를 브라우저에서 여세요.\n"
             "주소를 다시 보려면 depbee dashboard --status, 종료하려면 depbee dashboard --stop을 실행하세요."),
            (False, "running", "이미 백그라운드에서 실행 중이어서 새로 시작하지 않았습니다.\n"
             "옵션을 바꿔 다시 시작하려면 depbee dashboard --stop 뒤에 실행하세요."),
        ):
            with self.subTest(started=started), \
                    mock.patch.object(lifecycle, "start", return_value=({"url": URL}, started)), \
                    mock.patch.object(cli, "_warn_shared"), \
                    mock.patch.object(terminal.time, "sleep"):  # fmt: skip
                code, out, err = run(["dashboard", "--background"], Terminal(), colors=False)
                self.assertEqual((code, err, out), (0, "", launched(kind, colors=False)[0]))
                code, out, err = run(["dashboard", "--background"], io.StringIO())
                self.assertEqual((code, out, err), (0, f"{URL}\n\n{plain}\n", ""))

    @unittest.skipUnless(WEB, "web extra ([web]) not installed; serve() is not tested here")
    def test_a_foreground_start_is_drawn_on_a_terminal_and_ctrl_c_ends_it_in_one_line(self):
        from depbee.dashboard import app

        class Server:
            def __init__(self, config):
                self.port = config.port

            def run(self, sockets):
                raise KeyboardInterrupt

        for stream in (Terminal(), io.StringIO()):
            with self.subTest(stream=type(stream).__name__), \
                    mock.patch.object(app.uvicorn, "Server", Server), \
                    mock.patch.object(app, "build_app"), \
                    mock.patch.object(terminal, "_colors", return_value=False), \
                    mock.patch("shutil.get_terminal_size", return_value=os.terminal_size((100, 24))), \
                    contextlib.redirect_stdout(stream):  # fmt: skip
                app.serve(0)
            out = stream.getvalue()
            url = re.search(r"http://127\.0\.0\.1:\d+/", out)[0]
            if stream.isatty():
                self.assertEqual(
                    out, launched("foreground", colors=False, url=url)[0] + app.STOPPED + "\n"
                )
            else:
                self.assertEqual(out, f"{url}\n{app.STARTED}\n{app.STOPPED}\n")
        # Ctrl+C while the start is being drawn ends the same way.
        with mock.patch.object(app.uvicorn, "Server", Server), mock.patch.object(app, "build_app"), \
                mock.patch.object(terminal, "launch", side_effect=KeyboardInterrupt), \
                contextlib.redirect_stdout(Terminal()) as out:  # fmt: skip
            app.serve(0)
        self.assertEqual(out.getvalue(), app.STOPPED + "\n")


if __name__ == "__main__":
    unittest.main()
