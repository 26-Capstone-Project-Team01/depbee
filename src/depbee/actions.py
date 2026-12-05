"""GitHub Actions gate for action.yml: decides success or failure from a depbee report.

It only reads what `depbee scan` wrote. Detection and the per-result fields stay in pipeline.scan();
this module never recomputes them. Standard library only: action.yml runs this file directly with
`python -I`, so nothing in the checked-out pull request can shadow its imports.

Exit status 0 means the job step passes (possibly with warnings); 1 means it fails.
"""

import argparse
import hashlib
import json
import os
import re
import sys
from decimal import Decimal
from pathlib import Path, PurePosixPath

# Known malicious matches always fail; these can be added with the fail-on input.
FAIL_ON = ("ml-hit", "incomplete")
ROW_STATUSES = ("flagged", "not_flagged", "incomplete", "removed")
SLOT_STATUSES = ("hit", "not_hit", "not_run", "failed")
SHA256 = re.compile(r"[0-9a-f]{64}")
COMMIT = re.compile(r"[0-9a-f]{40}|[0-9a-f]{64}")
# Goes into the Release download URL.
MODEL_VERSION = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,99}")
# All five: the model and the known malicious index of depbee Releases, each checked against its
# hash. None: the ones inside the installed depbee package. Some of them is an input error.
RELEASE_INPUTS = ("MODEL_VERSION", "MODEL_SHA256", "MANIFEST_SHA256",
                  "KNOWN_MALICIOUS_VERSION", "KNOWN_MALICIOUS_SHA256")  # fmt: skip
# The report fields that name the model and the known malicious list a scan used, with their
# labels in the job summary.
ASSETS = {
    "model_id": "모델 ID",
    "detectors.known_malicious.list_as_of": "기지 악성 색인 기준 시점",
}
LOCKFILE_NAME = "package-lock.json"
SAFETY_NOTE = "'통과'는 이번 검사 범위에서의 판정입니다. 패키지가 안전하다는 보증이 아닙니다."
# A score below this would read as 0 in three decimals.
SMALL_SCORE = Decimal("0.001")
# The job summary takes at most 1 MiB a step. Items listed at its top (the rest are in the CLI
# table and report.json), characters of one report string there, and UTF-8 bytes of the CLI
# Markdown kept below them.
MAX_LISTED = 20
MAX_TEXT = 256
MAX_MARKDOWN_BYTES = 512 * 1024
# cli.REASON_LABELS, copied because this file runs alone (tests/test_actions.py keeps them equal).
REASON_LABELS = {
    "analysis_missing": "분석 결과 없음",
    "analysis_failed": "분석 실패",
    "model_missing": "모델 없음",
    "inference_failed": "추론 실패",
    "out_of_training_scope": "학습 범위 밖 입력",
    "no_baseline": "비교할 이전 stable 버전 없음",
    "not_installed_in_head": "현재 lockfile에서 삭제됨",
    "package_identity_changed": "같은 위치의 패키지 이름이 바뀜",
    "workspace_or_non_registry_version": "workspace·링크 또는 registry 버전이 아님",
    "unsupported_registry_source": "npm 공식 registry가 아닌 출처",
    "missing_integrity": "lockfile에 integrity 없음",
    "same_version_artifact_changed": "같은 버전인데 파일 출처·해시가 바뀜",
    "detection_failed": "연결된 탐지기 실패",
}
# After the package name of a result that has no incoming version and is no removal.
UNKNOWN_VERSION = "(설치될 버전 알 수 없음)"
# What a passing item's known malicious slot says, by its status.
KNOWN_PASS = {"not_hit": "기지 악성 기록 일치 없음", "not_run": "기지 악성 대조 안 함",
              "failed": "기지 악성 확인 실패"}  # fmt: skip


class ActionError(Exception):
    """A configuration, integrity or report problem: nothing was checked, so the step fails."""


def _clean(value: object) -> str:
    """Escape characters that a package could use to control the log (same rule as the CLI)."""
    return "".join(c if c.isprintable() else f"\\u{ord(c):04x}" for c in str(value))


def _md(value: object) -> str:
    """Report text as a Markdown code span, so that no HTML, link or emphasis in it is rendered
    (the CLI's rule: control characters escaped, a fence longer than any backtick run inside)."""
    text = _clean(value)
    cut = len(text) > MAX_TEXT
    text = text[:MAX_TEXT]
    fence = "`" * (max((len(run) for run in re.findall("`+", text)), default=0) + 1)
    return f"{fence} {text} {fence}" + (f"(앞 {MAX_TEXT}자)" if cut else "")


# The ML risk score as people read it. The CLI and the dashboard import these from here, the one
# module that must also run alone, so that every output follows one rule. They only format a
# stored number: no status is decided here, and ml.status stays what the scan stored.


def _stored(value: object) -> Decimal | None:
    """A stored number as the decimal its JSON writes (the repr round trip, no digit added).
    None for anything else, NaN and the infinities included."""
    if isinstance(value, bool) or not isinstance(value, int | float):
        return None
    number = Decimal(repr(value))
    return number if number.is_finite() else None


def plain_number(value: object) -> str:
    """A stored number in full and without an exponent (1e-06 is 0.000001), so that a threshold
    and a score are compared digit by digit. Mark a missing threshold explicitly."""
    number = _stored(value)
    return "기록 없음" if number is None else f"{number:f}"


def score_text(score: float, threshold: object = None) -> str:
    """An ML risk score for people: 0 for zero, <0.001 below that, else three decimals.

    threshold: the report's own, if it has one. The short form is kept only while it reads
    against the threshold as the stored score does. When it would land on the other side, read
    as equal to a threshold the score differs from, or say neither (<0.001 with a threshold
    below 0.001), the stored score is shown in full instead.
    """
    stored, limit = _stored(score), _stored(threshold)
    if stored is None:
        return f"{score:.3f}"
    if stored == 0:
        return "0"
    if 0 < stored < SMALL_SCORE:
        return "<0.001" if limit is None or not 0 < limit < SMALL_SCORE else f"{stored:f}"
    text = f"{score:.3f}"
    shown = Decimal(text)
    if shown != 0 and (
        limit is None or (shown > limit) - (shown < limit) == (stored > limit) - (stored < limit)
    ):
        return text
    return f"{stored:f}"


def score_raw(score: float, threshold: object = None) -> str | None:
    """The stored score as the report's JSON writes it (repr), for the details of an item whose
    score_text() is not that very value: rounded, or only said to be below 0.001. Else None."""
    text = score_text(score, threshold)
    exact = not text.startswith("<") and Decimal(text) == _stored(score)
    return None if exact else repr(score)


def _data(text: str) -> str:
    """Workflow command message escaping (actions/toolkit command.ts escapeData)."""
    return text.replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A")


def _property(text: str) -> str:
    """Workflow command property escaping (actions/toolkit command.ts escapeProperty)."""
    return _data(text).replace(":", "%3A").replace(",", "%2C")


def command(level: str, message: str, file: str | None = None, line: int | None = None) -> str:
    """An ::error or ::warning workflow command; message is cleaned and escaped here."""
    props = []
    if file is not None:
        props.append(f"file={_property(file)}")
        if line is not None:
            props.append(f"line={line}")
    head = f"::{level} {','.join(props)}" if props else f"::{level}"
    return f"{head}::{_data(_clean(message))}"


def parse_fail_on(text: str) -> set[str]:
    values = {value for value in re.split(r"[\s,]+", text.strip()) if value}
    unknown = sorted(values - set(FAIL_ON))
    if unknown:
        raise ActionError(
            f"fail-on accepts {', '.join(FAIL_ON)} (comma or space separated), "
            f"got: {', '.join(unknown)}"
        )
    return values


def _relative_file(value: str, what: str, workspace: Path) -> Path:
    # The shell steps pass this value unchanged to dirname, which on Linux keeps "\" in a name
    # and reads a leading "-" as an option: check exactly the path the shell will see.
    # $(dirname ...) also drops trailing newlines, turning "app<LF>/..." into "app".
    if any(char < " " or char == "\x7f" for char in value):
        raise ActionError(f"{what} must not contain control characters: {value!r}")
    if "\\" in value:
        raise ActionError(f"{what} must use / as the path separator: {value!r}")
    path = PurePosixPath(value)
    if any(part.startswith("-") for part in path.parts):
        raise ActionError(f"{what} path components must not start with -: {value!r}")
    if not value or path.is_absolute() or ".." in path.parts or re.match(r"[A-Za-z]:", value):
        raise ActionError(f"{what} must be a path inside the workspace: {value!r}")
    full = workspace / path
    if not full.is_file():
        raise ActionError(f"{what} not found in the workspace: {value!r}")
    # resolve() follows symbolic links and Windows junctions; is_relative_to compares whole
    # components (not /ws against /ws2) and ignores case for Windows paths.
    # shortcut: checked once at this step, not again when a later step reopens the path.
    if not full.resolve().is_relative_to(workspace.resolve()):
        raise ActionError(
            f"{what} must be inside the workspace; links must not point outside: {value!r}"
        )
    return full


def _input(name: str) -> str:
    """The action input of an environment name: MODEL_SHA256 is model-sha256."""
    return name.lower().replace("_", "-")


def check_inputs(env: dict, workspace: Path) -> str | None:
    """Validate the action inputs before anything is installed or downloaded.

    Returns where the model and the known malicious index of the scan come from: "release" (all
    five Release inputs), "bundled" (none of them: the installed depbee package's own), or None
    in self-test mode, which scans nothing.
    """
    lockfile = env.get("LOCKFILE", "")
    _relative_file(lockfile, "lockfile", workspace)
    if PurePosixPath(lockfile).name != LOCKFILE_NAME:
        raise ActionError(f"lockfile must name a {LOCKFILE_NAME} file: {lockfile!r}")
    parse_fail_on(env.get("FAIL_ON", ""))
    if env.get("REPORT"):
        # Self-test mode: no scan, so the model, base commit and change limit are unused.
        _relative_file(env["REPORT"], "report", workspace)
        return None
    limit = env.get("MAX_CHANGES", "")
    if not (limit.isascii() and limit.isdigit() and int(limit) > 0):
        raise ActionError(f"max-changes must be a positive integer: {limit!r}")
    # The index comes with the model, never one without the other: a run without the index could
    # never fail on a known malicious match (client-dev 2.3 1).
    given = [name for name in RELEASE_INPUTS if env.get(name)]
    if given and len(given) < len(RELEASE_INPUTS):
        missing = ", ".join(_input(name) for name in RELEASE_INPUTS if name not in given)
        raise ActionError(
            "Release inputs must be given all five or not at all (none: the model and known "
            f"malicious index inside the installed depbee are used); missing: {missing}"
        )
    for name in given:
        tag = name.endswith("_VERSION")
        if not (MODEL_VERSION if tag else SHA256).fullmatch(env[name]):
            expected = "a Release tag name" if tag else "64 lowercase hex digits"
            raise ActionError(f"{_input(name)} must be {expected}: {env[name]!r}")
    if not COMMIT.fullmatch(env.get("BASE_SHA", "")):
        raise ActionError(
            "No pull request base commit: run this action on pull_request events "
            "(github.event.pull_request.base.sha)"
        )
    return "release" if given else "bundled"


def tree_digest(root: Path) -> str:
    """SHA-256 of every file under root: each relative path and file hash, in path order.
    Bytecode caches are left out: they are not source and change with every checkout."""
    digest = hashlib.sha256()
    files = (p for p in root.rglob("*") if p.is_file() and "__pycache__" not in p.parts)
    for name in sorted(p.relative_to(root).as_posix() for p in files):
        digest.update(os.fsencode(name) + b"\0")
        with (root / name).open("rb") as stream:
            digest.update(hashlib.file_digest(stream, "sha256").digest())
    return digest.hexdigest()


def verify(pairs: list[tuple[Path, str]]) -> None:
    """Each downloaded file must have the expected SHA-256 from the workflow inputs."""
    for path, expected in pairs:
        if not SHA256.fullmatch(expected):
            raise ActionError(f"Expected SHA-256 for {path.name} must be 64 lowercase hex digits")
        with path.open("rb") as stream:
            actual = hashlib.file_digest(stream, "sha256").hexdigest()
        if actual != expected:
            raise ActionError(
                f"SHA-256 mismatch for {path.name}: expected {expected}, got {actual}"
            )


def count_changes(plan: Path, limit: int) -> int:
    """Number of changes in a `depbee plan` request; more than limit is an error."""
    request = json.loads(plan.read_text(encoding="utf-8"))
    changes = request.get("changes") if isinstance(request, dict) else None
    if not isinstance(changes, list):
        raise ActionError("The depbee plan output has no changes list")
    if len(changes) > limit:
        raise ActionError(
            f"{len(changes)} changed lockfile entries exceed max-changes {limit}; "
            "split the update or raise max-changes"
        )
    return len(changes)


def load_report(path: Path) -> tuple[list[dict], dict, object]:
    """The results of a depbee report, checked for the fields this gate reads, its ASSETS
    fields as the scan wrote them (None for one that is absent, empty or no string) and its
    threshold as stored (None if absent), which only words a score (score_text)."""
    report = json.loads(path.read_text(encoding="utf-8"))
    rows = report.get("results") if isinstance(report, dict) else None
    if not isinstance(rows, list):
        raise ActionError("The report has no results list")
    for index, row in enumerate(rows):
        ok = (
            isinstance(row, dict)
            and row.get("status") in ROW_STATUSES
            and isinstance(row.get("package"), str)
            and isinstance(row.get("location"), str)
            and all(
                isinstance(row.get(slot), dict) and row[slot].get("status") in SLOT_STATUSES
                for slot in ("known_malicious", "ml")
            )
        )
        if not ok:
            raise ActionError(
                f"Report result {index} lacks status, package, location, "
                "known_malicious.status or ml.status with a known value"
            )
        if row["status"] == "flagged" and "hit" not in (
            row["known_malicious"]["status"], row["ml"]["status"],
        ):
            raise ActionError(f"Report result {index} is flagged without a known or ML hit")
        matches = row["known_malicious"].get("matches")
        if matches is not None and not isinstance(matches, list):
            raise ActionError(f"Report result {index} has an invalid known_malicious.matches list")
    detectors = report.get("detectors")
    known = detectors.get("known_malicious") if isinstance(detectors, dict) else None
    found = (report.get("model_id"), known.get("list_as_of") if isinstance(known, dict) else None)
    assets = {
        name: value if isinstance(value, str) and value.strip() else None
        for name, value in zip(ASSETS, found, strict=True)
    }
    return rows, assets, report.get("threshold")


def find_line(lines: list[str], location: str) -> int | None:
    """1-based line of the lockfile `packages` key for location, as npm writes one key a line."""
    key = json.dumps(location, ensure_ascii=False) + ":"
    for number, line in enumerate(lines, 1):
        if line.lstrip().startswith(key):
            return number
    return None


def decide(
    rows: list[dict],
    assets: dict,
    fail_on: set[str],
    lockfile: str,
    lines: list[str],
    self_test: bool = False,
    threshold: object = None,
):
    """Return (failed, annotations, summary lines) from the per-result fields and the names of
    the model and the known malicious list in the report (assets, from load_report).

    The top-level exit_code is not used: 2 (unfinished) would hide 1 (risk). threshold (the
    report's, from load_report) only words the score of an ML hit; it decides nothing.
    """
    annotations, counts = [], {"known": 0, "ml": 0, "pending": 0}
    # (order, label, item line) of each result for the top of the summary: failures first.
    items = []
    # A scan whose report names no model or no known malicious list checked nothing with them, so
    # it never passes. Only the self-test, which judges a given report, goes on without them.
    unnamed = [] if self_test else [name for name, value in assets.items() if value is None]
    failed = bool(unnamed)
    if unnamed:
        message = (
            f"depbee: 보고서에 {', '.join(unnamed)} 값이 없습니다. "
            "신뢰한 모델과 기지 악성 색인으로 검사했다는 근거가 없어 통과로 두지 않습니다."
        )
        annotations.append(command("error", message))
    for row in rows:
        known = row["known_malicious"]["status"] == "hit"
        ml = row["ml"]["status"] == "hit"
        pending = row["status"] == "incomplete"
        score = row.get("score")
        number = isinstance(score, int | float) and not isinstance(score, bool)
        # The old version names only a removal; any other row without an incoming version (a
        # workspace link, for one) says so instead of naming the version it replaced.
        version = row.get("after_version") or (
            row.get("before_version") if row["status"] == "removed" else None
        )
        named = f"{row['package']}@{version}" if version else f"{row['package']}{UNKNOWN_VERSION}"
        target = (
            _md(f"{row['package']}@{version}") if version else _md(row["package"]) + UNKNOWN_VERSION
        ) + f" (위치 {_md(row['location'])})"
        if not (known or ml or pending):
            if row["status"] == "removed":
                items.append((3, "삭제", f"{target}: 현재 lockfile에서 삭제되어 검사할 버전 없음"))
                continue
            said = [KNOWN_PASS.get(row["known_malicious"]["status"], "기지 악성 결과 없음")]
            if row["ml"]["status"] == "not_hit" and number:
                said.append(f"ML 위험 점수 {score_text(score, threshold)}(기준 미만)")
            elif row["ml"]["status"] != "not_hit":
                said.append("ML 미실행" if row["ml"]["status"] == "not_run" else "ML 실패")
            items.append((2, "통과", f"{target}: {', '.join(said)}" + _rules_note(row)))
            continue
        counts["known"] += known
        counts["ml"] += ml
        counts["pending"] += pending
        reasons, shown_reasons = [], []
        if known:
            matches = row["known_malicious"].get("matches") or []
            found = [m["advisory_id"] for m in matches if isinstance(m, dict)
                     and isinstance(m.get("advisory_id"), str) and m["advisory_id"].strip()]
            ids = ", ".join(found)
            reasons.append("기지 악성 기록 일치" + (f"({ids})" if ids else ""))
            spans = ", ".join(_md(advisory) for advisory in found[:3])
            more = f" 외 {len(found) - 3}개" if len(found) > 3 else ""
            shown_reasons.append("기지 악성 기록 일치" + (f"({spans}{more})" if spans else ""))
        if ml:
            shown = f"({score_text(score, threshold)})" if number else ""
            reasons.append("ML 위험 점수 기준 이상" + shown)
            shown_reasons.append(reasons[-1])
        if pending:
            reasons.append(f"보류({row.get('reason') or '이유 없음'}), 통과가 아님")
            code = row.get("reason")
            # Only a string can be one of our codes: an older report may hold any JSON value.
            known_label = REASON_LABELS.get(code) if isinstance(code, str) else None
            label = known_label or (_md(code) if code else "이유 없음")
            shown_reasons.append(f"보류({label}), 통과가 아님")
        fails = known or (ml and "ml-hit" in fail_on) or (pending and "incomplete" in fail_on)
        failed |= fails
        message = f"depbee: {named} ({row['location']}): " + "; ".join(reasons)
        line = find_line(lines, row["location"])
        annotations.append(command("error" if fails else "warning", message, lockfile, line))
        text = f"{target}: {'; '.join(shown_reasons)}" + _rules_note(row)
        items.append((0, "실패", text) if fails else (1, "경고", text))
    verdict = "실패" if failed else ("경고" if any(counts.values()) else "통과")
    absent = "보고서에 없음" + ("" if self_test else ": 실패")
    items.sort(key=lambda item: item[0])  # stable: lockfile order within each label
    tally = {label: sum(item[1] == label for item in items) for label in ("실패", "경고", "통과")}
    removed = len(items) - sum(tally.values())
    # The top of the summary: what kind of run this was, why it failed without an item, then
    # each item checked with its reason.
    head = []
    if self_test:
        head.append(
            "- 자기 검사(`report` 입력)입니다. "
            "검사 없이 주어진 보고서만 판정했으므로 실제 검사 결과가 아닙니다."
        )
    if unnamed:
        head.append(
            f"- 실패 이유: 보고서에 {', '.join(f'`{name}`' for name in unnamed)} 값이 없어 "
            "신뢰한 모델과 기지 악성 색인으로 검사했다는 근거가 없습니다."
        )
    nothing = len(items) == removed  # no incoming version: nothing was checked, not a pass
    if not items:
        head.append("- 검사한 버전 없음: lockfile에서 바뀐 의존성이 없습니다.")
    elif nothing:
        head.append(
            f"- 검사한 버전 없음: 바뀐 의존성 {removed}개가 모두 삭제라 검사할 버전이 없습니다."
        )
    else:
        # A held item was a target but its check did not finish: counted apart, never as done.
        targets = len(items) - removed
        finished = f"검사를 끝낸 버전 {targets - counts['pending']}개"
        held = f", 보류 {counts['pending']}개는 끝내지 못함" if counts["pending"] else ""
        counted = ", ".join(f"{label} {count}" for label, count in tally.items())
        deleted = f", 삭제 {removed}개(검사할 버전 없음)" if removed else ""
        head.append(f"- 검사 대상 버전 {targets}개 중 {finished}{held}. 결과: {counted}{deleted}")
    head += [f"- {label}: {text}" for _, label, text in items[:MAX_LISTED]]
    if len(items) > MAX_LISTED:
        rest = len(items) - MAX_LISTED
        head.append(f"- 나머지 {rest}개는 아래 depbee 검사 결과와 report.json에 있습니다.")
    summary = [
        # With no incoming version a pass checked nothing: the headline says that first.
        f"### depbee Actions 판정: {'검사한 버전 없음 (통과)' if nothing and not failed else verdict}",
        "",
        *head,
        "",
        *(
            f"- {label}(`{name}`): {absent if assets[name] is None else _md(assets[name])}"
            for name, label in ASSETS.items()
        ),
        f"- ML 위험 점수 기준(`threshold`): {plain_number(threshold)}",
        "- " + ("" if self_test else "이 판정은 PR의 lockfile 변경 항목에만 적용됩니다. ")
        + "색인 대조 범위는 색인의 기준 시점까지입니다.",
        f"- 기지 악성 기록 일치 {counts['known']}개: 항상 실패",
        f"- ML 위험 점수 기준 이상 {counts['ml']}개: "
        + ("실패(fail-on ml-hit)" if "ml-hit" in fail_on else "경고"),
        f"- 보류 {counts['pending']}개: "
        + ("실패(fail-on incomplete)" if "incomplete" in fail_on else "경고")
        + ". 보류는 검사를 끝내지 못한 항목이며 통과가 아닙니다.",
        "- 판정은 항목별 `known_malicious.status`, `ml.status`, `status`로 정했고 "
        "최상위 `exit_code`는 쓰지 않았습니다. 전체 보고서는 artifact `depbee-report`의 "
        "`report.json`입니다.",
    ]
    return failed, annotations, summary


def _rules_note(row: dict) -> str:
    """Review evidence beside this gate's decision, including partial rule failures."""
    rules = row.get("rules")
    if not isinstance(rules, dict) or rules.get("status") != "hit":
        return ""
    note = "; 정적 규칙 적중(사람이 검토할 근거, 판정에 쓰지 않음)"
    checks = rules.get("checks")
    if isinstance(checks, list):
        hits = [c["rule_id"] for c in checks if isinstance(c, dict) and c.get("status") == "hit"
                and isinstance(c.get("rule_id"), str) and c["rule_id"].strip()]
        if hits:
            note += " " + ", ".join(_md(rule) for rule in hits[:3])
            if len(hits) > 3:
                note += f" 외 {len(hits) - 3}개"
        failed = sum(isinstance(c, dict) and c.get("status") == "failed" for c in checks)
        if failed:
            note += f", 규칙 판정 실패 {failed}개"
    return note


def gate(
    report: Path,
    lockfile: str,
    fail_on_text: str,
    markdown: Path | None,
    summary,
    self_test: bool = False,
) -> int:
    """Print annotations, append the job summary and return the step's exit status.

    self_test: the report was given, not scanned (the report input), and may be one that names
    no model or known malicious list. A scan's report without them fails.
    """
    try:
        fail_on = parse_fail_on(fail_on_text)
        rows, assets, threshold = load_report(report)
        lockfile = PurePosixPath(lockfile.replace("\\", "/")).as_posix()
        try:
            lines = Path(lockfile).read_text(encoding="utf-8").splitlines()
        except (OSError, UnicodeDecodeError):
            lines = []  # annotations fall back to the whole file
        failed, annotations, lines_out = decide(rows, assets, fail_on, lockfile, lines, self_test,
                                                threshold)  # fmt: skip
        # Written by the depbee CLI from the same report; it already escapes package data.
        cli_markdown = _capped(markdown) if markdown is not None else ""
    except (ActionError, OSError, ValueError, RecursionError) as exc:
        print(command("error", f"depbee 보고서를 판정하지 못했습니다(실패로 처리): {exc}"))
        summary.write(
            "### depbee Actions 판정: 실패\n\n- 보고서를 만들거나 읽지 못했습니다. "
            "검사하지 못한 것을 통과로 두지 않습니다.\n"
        )
        return 1
    for annotation in annotations:
        print(annotation)
    # This gate's verdict and items first, then the CLI's own Markdown, which ends with the note.
    summary.write("\n".join(lines_out) + "\n")
    if cli_markdown.strip():
        summary.write("\n" + cli_markdown.rstrip("\n") + "\n")
    else:
        summary.write(f"\n> {SAFETY_NOTE}\n")
    return 1 if failed else 0


def _capped(markdown: Path) -> str:
    """The CLI Markdown up to MAX_MARKDOWN_BYTES, cut only between lines (package data sits in
    one-line code spans, so a cut never opens one), with a note and the safety note after a cut."""
    with markdown.open("rb") as stream:
        prefix = stream.read(MAX_MARKDOWN_BYTES + 1)
    if len(prefix) <= MAX_MARKDOWN_BYTES:
        return prefix.decode("utf-8").replace("\r\n", "\n")
    complete = prefix[:MAX_MARKDOWN_BYTES].rpartition(b"\n")[0]
    return (complete.decode("utf-8").replace("\r\n", "\n").rstrip("\r") +
            "\n\n> depbee 검사 결과가 길어 앞부분만 보였습니다. "
            "전체는 artifact `depbee-report`의 `report.json`입니다.\n\n"
            f"> {SAFETY_NOTE}")


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("inputs", help="Validate the inputs passed in the environment")
    check = commands.add_parser("verify", help="Compare FILE SHA256 pairs")
    check.add_argument("pairs", nargs="+", metavar="FILE SHA256")
    count = commands.add_parser("count", help="Limit the changes in a depbee plan output")
    count.add_argument("plan", type=Path)
    count.add_argument("limit", type=int)
    report = commands.add_parser("report", help="Decide from a depbee report")
    report.add_argument("report", type=Path)
    report.add_argument("--lockfile", required=True)
    report.add_argument("--fail-on", default="")
    report.add_argument("--markdown", type=Path, help="depbee --format markdown output")
    report.add_argument(
        "--self-test",
        action="store_true",
        help="The report was given, not scanned: it need not name a model and known malicious list",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    args = _parser().parse_args(argv)
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8", errors="backslashreplace")
    if args.command == "report":
        options = (args.report, args.lockfile, args.fail_on, args.markdown)
        summary_path = os.environ.get("GITHUB_STEP_SUMMARY")
        if not summary_path:
            return gate(*options, sys.stdout, args.self_test)
        with open(summary_path, "a", encoding="utf-8") as summary:
            return gate(*options, summary, args.self_test)
    try:
        if args.command == "inputs":
            assets = check_inputs(dict(os.environ), Path.cwd())
            output = os.environ.get("GITHUB_OUTPUT")
            if assets and output:
                # identity keeps the feature cache of one trusted model apart from another's: the
                # verified Release hash, else the hash of this depbee package, the files pip
                # installs with the bundled model among them.
                identity = (
                    os.environ["MODEL_SHA256"]
                    if assets == "release"
                    else f"bundled-{tree_digest(Path(__file__).resolve().parent)}"
                )
                with open(output, "a", encoding="utf-8", newline="\n") as stream:
                    stream.write(f"assets={assets}\nidentity={identity}\n")
        elif args.command == "verify":
            if len(args.pairs) % 2:
                raise ActionError("verify needs FILE SHA256 pairs")
            pairs = list(zip(args.pairs[::2], args.pairs[1::2], strict=True))
            verify([(Path(path), expected) for path, expected in pairs])
        else:
            count_changes(args.plan, args.limit)
    except (ActionError, OSError, ValueError, RecursionError) as exc:
        print(command("error", f"depbee action: {exc}"))
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
