"""What a person at a terminal sees beyond the plain report: the bee stamp, colors, the start
screen, the report's head and steps, the next steps and the dashboard's start (launch()).

The stamp, the colors, the report's screen, the next steps and the dashboard's start are for an
interactive terminal only (interactive()). FlowLine writes live progress for human text to
stderr, including a pipe. Colors only repeat the verdict words. NO_COLOR, TERM=dumb and
consoles without ANSI support turn colors off.
"""

import hashlib
import os
import shutil
import time
import unicodedata
from collections import Counter

from .flow import LABELS, PACKAGE_KEYS
from .service import update_gate

# ASCII only, so that any console code page and font shows it.
STAMP = (r"   \\ //", r" -(||||)o", r'   "  "')
REPORT_TITLE = "depbee 검사 결과"
STEP_ROOM = 40  # columns beside the step names below which a step that does not fit goes under
TAGLINE = "설치 전 점검으로 프로젝트의 npm 패키지를 더 안전하게 관리하세요."
# The start screen's commands (ASCII, so that padding by characters lines them up).
GUIDE = (
    ("depbee check lodash@4.17.21", "설치 전에 정확한 버전 하나 검사"),
    ("depbee scan .", "커밋하지 않은 lockfile 변경 검사"),
    ("depbee update", "npm update 미리보기와 검사, --apply로 반영"),
    ("depbee dashboard --background", "로컬 대시보드 실행 (--status, --stop)"),
    ("depbee setup DIR", "자산 폴더를 한 번 저장 (DIR/model, DIR/index)"),
    ("depbee mcp", "에이전트용 MCP 서버 (stdio)"),
)
GUIDE_WARNING = "'통과'와 낮은 점수는 안전 보증이 아닙니다."
NEXT_TITLE = "다음 동작"
NOTHING_CHANGED = "바뀐 의존성이 없어 검사할 것이 없습니다."
KNOWN_STEP = (
    "기지 악성 기록과 일치한 {count}개 항목은 설치하거나 업데이트하지 마세요. "
    "다른 버전을 쓰려면 그 버전을 다시 검사하세요."
)
ML_STEP = (
    "ML 위험 점수가 기준 이상인 {count}개 항목은 위의 추출된 사실과 판단 근거를 검토한 뒤 "
    "설치 여부를 정하세요."
)
# Unfinished items whose reason has a direct remedy; analysis_missing only after scan.
REASON_STEPS = {
    "model_missing": (
        "모델이 연결되지 않아 {count}개 항목을 판정하지 못했습니다. 모델 폴더가 있으면 "
        "depbee setup DIR로 한 번 저장하거나 --model-dir로 지정하세요."
    ),
    "analysis_missing": (
        "분석 결과가 없어 {count}개 항목을 판정하지 못했습니다. 같은 프로젝트와 비교 기준으로 "
        "depbee scan을 기본 모드로 실행하거나 이 변경을 담은 --analysis 파일을 지정하세요."
    ),
}
PENDING_STEP = (
    "보류 {count}개는 통과가 아닙니다. 항목의 이유를 확인하고, 설치하려면 직접 검토하세요."
)
PASS_STEP = (
    "위험이나 보류 항목이 없습니다. 설치는 검사한 버전 그대로 진행하고, 버전을 바꾸면 다시 "
    "검사하세요."
)
INDEX_STEP = (
    "기지 악성 목록이 연결되지 않아 알려진 악성 버전인지는 확인하지 않았습니다. 색인 폴더가 "
    "있으면 depbee setup DIR 또는 --known-malicious-dir로 연결하세요."
)
APPLY_STEP = (
    "반영하려면 같은 명령에 --apply lockfile을, 설치까지 하려면 --apply install을 붙이세요."
)
CONFIRM_STEP = (
    " 확인이 필요한 항목이 {count}개 있어, 검토한 뒤 --confirm-warnings도 함께 줘야 합니다."
)
BLOCKED_STEP = "기지 악성 기록 일치가 있어 이 업데이트는 반영할 수 없습니다."
PLAN_STEP = (
    "바뀐 의존성 {count}개 중 분석할 수 있는 변경은 {analyzable}개입니다. 검사하려면 같은 "
    "프로젝트와 기준으로 depbee scan을 실행하세요."
)
LAUNCH_TITLE = "[depbee 대시보드]"
LAUNCH = {
    "foreground": (
        "브라우저에서 위 주소를 여세요.",
        "이 터미널에서 실행 중 (포그라운드)",
        "종료: Ctrl+C",
    ),
    "started": (
        "브라우저에서 위 주소를 여세요.",
        "백그라운드 시작 (터미널을 닫아도 계속 실행)",
        "주소 다시 보기: depbee dashboard --status",
        "종료: depbee dashboard --stop",
    ),
    "running": (
        "이미 백그라운드에서 실행 중",
        "브라우저에서 위 주소를 여세요.",
        "옵션을 바꾸려면 depbee dashboard --stop 뒤에 다시 시작하세요.",
    ),
}
TRAIL = "- - - - - - -"  # the trail left behind the bee
FLIGHT_SECONDS = 0.06  # a frame
# ANSI SGR codes by tone: the report's statuses, plus mark, strong, dim and address.
_SGR = {
    "flagged": "1;31", "incomplete": "1;33", "passed": "32", "not_flagged": "32",
    "removed": "2", "dim": "2", "strong": "1", "mark": "33",
    "address": "30;43",  # dark on the mark's color; not bold, which some terminals draw gray
    # A report's verdict beside the stamp (report_head()), on its status's color.
    "chip:flagged": "1;37;41", "chip:incomplete": "30;43", "chip:passed": "30;42",
}  # fmt: skip
_VIRTUAL_TERMINAL = 0x0004  # ENABLE_VIRTUAL_TERMINAL_PROCESSING


def interactive(stream) -> bool:
    """A person is reading stream: it is a terminal, not a pipe, a file or a capture."""
    try:
        return bool(stream.isatty())
    except (AttributeError, ValueError):  # no such method, or a closed stream
        return False


def plain(tone: str, text: str) -> str:
    return text


def painter(stream):
    """paint(tone, text) for stream: text in the tone's color if stream is a terminal that takes
    ANSI colors and the user has not turned them off, else text itself (plain)."""
    if not (interactive(stream) and _colors(stream)):
        return plain
    return lambda tone, text: f"\x1b[{_SGR[tone]}m{text}\x1b[0m" if tone in _SGR else text


def _colors(stream) -> bool:
    if os.environ.get("NO_COLOR") or os.environ.get("TERM") == "dumb":
        return False
    if os.name != "nt":
        return True
    # A Windows console shows ANSI colors only in virtual terminal mode. It is switched on here;
    # a console that refuses (or a stream that is no console) stays plain.
    try:
        import ctypes
        import msvcrt
        from ctypes import wintypes

        kernel32 = ctypes.WinDLL("kernel32")
        kernel32.GetConsoleMode.argtypes = (wintypes.HANDLE, wintypes.LPDWORD)
        kernel32.SetConsoleMode.argtypes = (wintypes.HANDLE, wintypes.DWORD)
        handle = msvcrt.get_osfhandle(stream.fileno())
        mode = wintypes.DWORD()
        if not kernel32.GetConsoleMode(handle, ctypes.byref(mode)):
            return False
        return bool(
            mode.value & _VIRTUAL_TERMINAL
            or kernel32.SetConsoleMode(handle, mode.value | _VIRTUAL_TERMINAL)
        )
    except (OSError, ValueError, AttributeError):
        return False


def _width(text: str) -> int:
    """Terminal columns text takes: a wide (Korean) character takes two."""
    return sum(2 if unicodedata.east_asian_width(c) in "WF" else 1 for c in text)


def wrap_help(text: str, width: int) -> list[str]:
    """Wrap Korean help in display columns, including tokens longer than a narrow panel."""
    lines = []
    for line in _wrap(text, width):
        if _width(line) > width:
            fragment, columns = "", 0
            for char in line:
                size = _width(char)
                if fragment and columns + size > width:
                    lines.append(fragment)
                    fragment, columns = "", 0
                fragment += char
                columns += size
            line = fragment
        lines.append(line)
    return lines


def launch(stream, kind: str, url: str, pause=time.sleep) -> None:
    """Draw the bee and address above the numbered instructions for this dashboard launch."""
    paint = painter(stream)
    columns, rows = shutil.get_terminal_size()
    wings, bee, legs = (f" {paint('mark', line)}" for line in STAMP)
    # A space either side of the address is colored with it; uncolored, none is left at the end.
    address = paint("address", f" {url} ").rstrip()
    under = ["", f"  {paint('strong', LAUNCH_TITLE)}"]
    for number, note in enumerate(LAUNCH[kind], 1):
        first, *rest = _wrap(note, columns - 6)
        under += [f"  {paint('mark', f'{number}.')} {first}", *(f"     {part}" for part in rest)]
    if 1 + len(STAMP[1]) + 2 + len(TRAIL) + 2 + len(url) + 2 >= columns:  # no room for the trail
        lines = ["", wings, bee, legs, f"  {address}", *under]
        print("\n".join(lines), file=stream, flush=True)
        return

    def frame(distance: int) -> str:
        shift = " " * distance
        trail = paint("dim", TRAIL[:distance])
        gap = " " * (len(TRAIL) - distance + 4)
        return f"{shift}{wings}\n{trail}{bee}{gap}{address}\n{shift}{legs}"

    print(file=stream)
    if paint is not plain and rows >= len(STAMP):
        for distance in range(0, len(TRAIL), 2):
            stream.write(frame(distance))
            stream.flush()
            pause(FLIGHT_SECONDS)
            stream.write("\r\x1b[2A")  # from the legs back to the start of the wings
    print("\n".join([frame(len(TRAIL)), *under]), file=stream, flush=True)


def guide(version: str, stream) -> str:
    """The boxed start screen shown on its own or in the root help."""
    width = max(2, min(80, shutil.get_terminal_size().columns - 5))
    border = "+" + "-" * (width + 2) + "+"
    paint = painter(stream)
    lines = [border]

    def row(text="", tone="", indent=""):
        for part in wrap_help(text, max(2, width - len(indent))):
            line = indent + part
            lines.append("| " + paint(tone, line) + " " * (width - _width(line)) + " |")

    if interactive(stream):
        row(STAMP[0], "mark")
        row(f"{STAMP[1]}  depbee {version}", "mark")
        row(STAMP[2], "mark")
    else:
        row(f"depbee {version}")
    row(TAGLINE)
    row()
    row("시작하기", "strong")
    pad = max(len(command) for command, _ in GUIDE) + 2
    beside = all(pad + _width(text) <= width for _, text in GUIDE)
    for command, text in GUIDE:
        if beside:
            row(f"{command:<{pad}}{text}")
        else:
            row(command)
            row(text, indent="  " if width >= 6 else "")
    row()
    row(GUIDE_WARNING, "flagged")
    row("명령별 옵션: depbee <명령> --help")
    return "\n".join([*lines, border])


def report_head(paint, verdict: str, status: str) -> list[str]:
    """The verdict beside the report title, or below the stamp when space is limited."""
    columns = shutil.get_terminal_size().columns
    wings, bee, legs = (f" {paint('mark', line)}" for line in STAMP)
    title = f"{bee}  {paint('strong', REPORT_TITLE)}"

    def chip(text: str) -> str:  # like launch()'s address: a colored space either side
        return paint(f"chip:{status}", f" {text} ").rstrip()

    wide = 1 + len(STAMP[1]) + 2 + _width(REPORT_TITLE) + 2 + _width(verdict) + 1
    if wide < columns:
        return [wings, f"{title} {chip(verdict)}", legs]
    return [wings, title, legs, *(f"  {chip(part)}" for part in _wrap(verdict, columns - 5))]


def report_summary(paint, counts: str) -> list[str]:
    lines = _wrap(f"[요약] {counts}", shutil.get_terminal_size().columns - 3)
    return [f"  {paint('strong', line)}" for line in lines]


def numbered_steps(paint, done: list[tuple[str, list[str]]]) -> list[str]:
    """Draw a report's numbered steps: the number in the mark's color,
    the name strong and its details dim beside it, broken at spaces to the terminal's width. Where
    a detail does not fit whole and that leaves under STEP_ROOM columns, every step's details go
    under its name. A word wider than the line is left whole, so that an ID or an address is
    still one piece to copy (the terminal wraps it)."""
    columns = shutil.get_terminal_size().columns
    pad = max(_width(label) for label, _ in done) + 2
    room = columns - 6 - pad  # a line ends before the last column
    beside = room >= STEP_ROOM or all(_width(d) <= room for _, details in done for d in details)
    indent, limit = (" " * (5 + pad), room) if beside else ("     ", columns - 6)
    lines = []
    for number, (label, details) in enumerate(done, 1):
        name = f"  {paint('mark', f'{number}.')} {paint('strong', label)}"
        parts = [paint("dim", part) for detail in details for part in _wrap(detail, limit)]
        if beside and parts:
            first = f"{name}{' ' * (pad - _width(label))}{parts.pop(0)}"
            lines += [first, *(indent + part for part in parts)]
        else:
            lines += [name, *(indent + part for part in parts)]
    return lines


def _wrap(text: str, limit: int) -> list[str]:
    """text broken at spaces into lines of at most limit columns; a wider word is left whole.
    Spaces stay where bullets() has always put them: a run of spaces at a break starts the next
    line, and a line of spaces and dashes alone is never broken off."""
    lines, words = [], []
    for word in text.split(" "):
        line = " ".join(words)
        if line.strip(" -") and _width(line) + 1 + _width(word) > limit:
            lines.append(line)
            words = []
        words.append(word)
    return [*lines, " ".join(words)]


def bullets(steps: list[str]) -> list[str]:
    """steps as "  - " bullets that fit the terminal's width: broken at spaces, the later lines
    of a step indented under its text. A word wider than the terminal is left whole."""
    limit = shutil.get_terminal_size().columns - 5
    lines = []
    for step in steps:
        first, *rest = _wrap(step, limit)
        lines += [f"  - {first}", *(f"    {line}" for line in rest)]
    return lines


def next_steps(command: str, report: dict, apply: dict | None = None) -> list[str]:
    """What the reader can do after this report, most urgent first. Only from the report's own
    fields and service.update_gate(), the gate an apply goes through, so the steps never say
    more than the verdicts do. command: scan, check or update; apply: update's apply document,
    None for a preview."""
    if not report["results"]:
        return [NOTHING_CHANGED]
    blocked, confirm = update_gate(report)
    steps = [KNOWN_STEP.format(count=len(blocked))] if blocked else []
    hits = sum("ml_hit" in item["causes"] for item in confirm)
    if hits:
        steps.append(ML_STEP.format(count=hits))
    pending = Counter(item["reason"] for item in confirm if "incomplete" in item["causes"])
    for reason, text in REASON_STEPS.items():
        if reason != "analysis_missing" or command == "scan":
            count = pending.pop(reason, 0)
            if count:
                steps.append(text.format(count=count))
    if pending:
        steps.append(PENDING_STEP.format(count=sum(pending.values())))
    # A report that only removes dependencies passes too, but has no version to install.
    installs = any(row["status"] != "removed" for row in report["results"])
    if installs and report["exit_code"] == 0 and command != "update":
        steps.append(PASS_STEP)
    if "detectors" in report and report["detectors"]["known_malicious"] is None:
        steps.append(INDEX_STEP)
    if command == "update" and apply is None:
        confirmation = CONFIRM_STEP.format(count=len(confirm)) if confirm else ""
        steps.append(BLOCKED_STEP if blocked else APPLY_STEP + confirmation)
    return steps


# The words for a stage that is not running any more, on the flow line (depbee.flow states).
FLOW_STATE_WORDS = {"active": "중", "done": "완료", "cached": "캐시 재사용", "skipped": "건너뜀", "failed": "실패"}
FLOW_LABELS = {**LABELS, "rules": "정적 규칙 검사", "ml": "모델 점수 계산", "gate": "판정"}


class FlowLine:
    """Write each stage as it happens. Keep the subject on every line for interleaved logs."""

    def __init__(self, stream, clean, subject: str, name: str) -> None:
        self.stream, self.clean, self.subject = stream, clean, subject
        # A short path fingerprint distinguishes projects with the same directory name.
        suffix = hashlib.sha256(subject.encode("utf-8")).hexdigest()[:8]
        short = name[:14]
        while _width(short) > 14:
            short = short[:-1]
        self.tag = f"{short}{'...' if short != name else ''}#{suffix}"
        self.started = False
        self.active: tuple[str, int | None] | None = None

    def __call__(self, flow) -> None:
        if flow.event is None:
            return
        key, state, detail = flow.event
        target = flow.target()
        index = target["index"] if key in PACKAGE_KEYS and target else None
        stage = (key, index)
        word = FLOW_STATE_WORDS[state]
        if state == "active":
            if self.active == stage and detail is None:
                return
            self.active = stage
        elif self.active == stage:
            self.active = None
        elif state == "done":
            # Child and pipeline results arrive in batches after later stages have started.
            if not detail:
                return
            word = "결과"
        label = "레지스트리 메타데이터 조회" if key == "fetch" and target is None else FLOW_LABELS[key]
        parts = [f"{label} {word}", f"[{self.tag}]"]
        if key in PACKAGE_KEYS and target:
            before, after = target["before_version"], target["after_version"]
            versions = self.clean(after if before is None else f"{before} -> {after}")
            parts.append(f"[{target['index']}/{target['total']}] {self.clean(target['name'])} {versions}")
        if detail:
            parts.append(f"({self.clean(detail)})")
        try:
            if not self.started:
                self.stream.write(f"--- {self.subject} [{self.tag}] ---\n")
                self.started = True
            line = " ".join(parts)
            if interactive(self.stream):
                line = "\n  ".join(_wrap(line, shutil.get_terminal_size().columns - 3))
            self.stream.write(line + "\n")
            self.stream.flush()
        except (OSError, ValueError):  # a display problem never stops the scan
            pass
