"""What a person at a terminal sees beyond the plain report: the bee stamp, colors, the start
screen, the report's frame (box()) and the dashboard's start (launch()).

The stamp, the colors, the report's frame and the dashboard's start are for an interactive
terminal only (interactive()). FlowLine writes live progress for human text to stderr: on a
terminal one line rewritten in place and a stage table at the end, to a pipe one line per
stage event. Colors only repeat the verdict words. NO_COLOR, TERM=dumb and consoles without ANSI
support turn colors off.
"""

import hashlib
import os
import re
import shutil
import time
import unicodedata

from .flow import LABELS, PACKAGE_KEYS

# ASCII only, so that any console code page and font shows it.
STAMP = (r"   \\ //", r" -(||||)o", r'   "  "')
REPORT_TITLE = "depbee 검사 결과"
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
    # A report's verdict in its frame (chip()), on its status's color.
    "chip:flagged": "1;37;41", "chip:incomplete": "30;43", "chip:passed": "30;42",
}  # fmt: skip
_VIRTUAL_TERMINAL = 0x0004  # ENABLE_VIRTUAL_TERMINAL_PROCESSING
_ANSI = re.compile(r"\x1b\[[0-9;]*m")  # a color painter() writes
_ANSI_SPLIT = re.compile(r"(\x1b\[[0-9;]*m)")
_RESET = "\x1b[0m"
BOX_WIDTH = 100  # a report's frame (box()) is the terminal's width up to this
BOX_MIN = 24
NOTE_ROOM = 16  # columns the stage table needs beside the states to keep its notes there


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


def visible_width(text: str) -> int:
    """Terminal columns text takes once its colors (paint) are left out."""
    return _width(_ANSI.sub("", text))


def _styled(text: str) -> list[tuple[str, str]]:
    """text's characters, each with the color code it is painted in ("" for none)."""
    chars, style = [], ""
    for part in _ANSI_SPLIT.split(text):
        if _ANSI.fullmatch(part):
            style = "" if part == _RESET else part
        else:
            chars.extend((char, style) for char in part)
    return chars


def _render(chars: list[tuple[str, str]], prefix: str = "") -> str:
    """Characters from _styled() as text again, each color closed where its run ends."""
    out, style = [prefix], ""
    for char, code in chars:
        if code != style:
            out.append(_RESET if style else "")
            out.append(code)
            style = code
        out.append(char)
    if style:
        out.append(_RESET)
    return "".join(out)


def fit(text: str, limit: int, hang: int | None = None) -> list[str]:
    """text, which may be painted, in lines of at most limit columns: broken at spaces, a word
    wider than a line cut so that a frame around it stays whole. Later lines start hang columns
    in (by default the text's own indent and two more); a color carries across a break."""
    chars = _styled(text)
    plain = "".join(char for char, _ in chars)
    if hang is None:
        hang = len(plain) - len(plain.lstrip(" ")) + 2
    hang = max(0, min(hang, limit - 2))
    lines, start = [], 0
    while True:
        room = limit - (hang if lines else 0)
        end, columns, space = start, 0, None
        while end < len(plain) and columns + _width(plain[end]) <= room:
            if plain[end] == " " and plain[start:end].strip():
                space = end
            columns += _width(plain[end])
            end += 1
        if end < len(plain) and plain[end] != " ":
            end = space if space is not None else max(end, start + 1)
        lines.append(_render(chars[start:end], " " * hang if lines else ""))
        start = end
        while start < len(plain) and plain[start] == " ":
            start += 1
        if start >= len(plain):
            return lines


def _clip(text: str, limit: int) -> str:
    """text, which may be painted, cut to limit columns: a line that never wraps."""
    kept, columns = [], 0
    for char, code in _styled(text):
        columns += _width(char)
        if columns > limit:
            break
        kept.append((char, code))
    return _render(kept)


def box(paint, title: str, sections: list[list], columns: int) -> list[str]:
    """sections in one frame of at most BOX_WIDTH columns, title on its top edge and a rule
    between sections. A line is text, or (text, hang) for its later lines' indent (fit()). The
    frame is ASCII, like the start screen's, so that any console font lines it up."""
    width = max(BOX_MIN, min(BOX_WIDTH, columns - 1))
    inner = width - 4

    def edge(text: str) -> str:
        return paint("dim", text)

    head = f" {title} "
    top = edge("+-") + paint("strong", head) + edge("-" * (width - 3 - _width(head)) + "+")
    rule = edge("+" + "-" * (width - 2) + "+")
    lines = [top]
    for number, section in enumerate(sections):
        if number:
            lines.append(rule)
        for item in section:
            text, hang = item if isinstance(item, tuple) else (item, None)
            for part in fit(text, inner, hang):
                pad = " " * (inner - visible_width(part))
                lines.append(f"{edge('|')} {part}{pad} {edge('|')}")
    return [*lines, rule]


def fields(paint, rows: list[tuple[str, list[str]]]) -> list[tuple[str, int]]:
    """Labeled rows for box(): each label dim in one column, its values beside it, one per line,
    and a value that wraps continues under the values."""
    pad = max(_width(label) for label, _ in rows) + 2
    lines = []
    for label, values in rows:
        for number, value in enumerate(values):
            name = paint("dim", label) + " " * (pad - _width(label)) if number == 0 else " " * pad
            lines.append((name + value, pad))
    return lines


def chip(paint, status: str, verdict: str) -> str:
    """A verdict on its status's color, a space either side; uncolored, the words alone."""
    if paint is plain or f"chip:{status}" not in _SGR:
        return paint("strong", verdict)
    return paint(f"chip:{status}", f" {verdict} ")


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


# The words for a stage that is not running any more, on the flow line (depbee.flow states).
FLOW_STATE_WORDS = {"active": "중", "done": "완료", "cached": "캐시 재사용", "skipped": "건너뜀", "failed": "실패"}
FLOW_LABELS = {**LABELS, "rules": "정적 규칙 검사", "ml": "모델 점수 계산", "gate": "판정"}
FLOW_TITLE = "depbee 검사"
FLOW_DONE_TITLE = "검사 단계"
# On a terminal: each stage's cell in the progress bar and the color of its state.
FLOW_CELLS = {"pending": ".", "active": ">", "done": "#", "cached": "=", "skipped": "-",
              "failed": "x"}  # fmt: skip
FLOW_TONES = {"pending": "dim", "active": "mark", "done": "passed", "cached": "passed",
              "skipped": "dim", "failed": "flagged"}  # fmt: skip
# The stage table's words: a stage the run never reached is "진행 안 함", not pending.
FLOW_TABLE_WORDS = {**FLOW_STATE_WORDS, "pending": "진행 안 함", "active": "끝나지 않음"}


class FlowLine:
    """Write each stage as it happens.

    To a pipe or a file: one line per stage event, each with the subject's tag, so that
    interleaved logs of several runs stay apart. To a terminal: the bee and the subject once,
    then one line that is rewritten in place (a cell per stage, the stage running now and its
    package), and when the run ends (close()) that line becomes a table of every stage."""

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
        self.live = interactive(stream)
        self.paint = painter(stream) if self.live else plain
        self.shown = 0  # columns of the line now being rewritten; 0 when there is none
        self.closed = False

    def __call__(self, flow) -> None:
        if flow.event is None:
            return
        try:
            if self.live:
                self._redraw(flow)
            else:
                self._log(flow)
        except (OSError, ValueError):  # a display problem never stops the scan
            pass

    def _log(self, flow) -> None:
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
            parts.append(f"[{target['index']}/{target['total']}] {self._pair(target)}")
        if detail:
            parts.append(f"({self.clean(detail)})")
        if not self.started:
            self.stream.write(f"--- {self.subject} [{self.tag}] ---\n")
            self.started = True
        self.stream.write(" ".join(parts) + "\n")
        self.stream.flush()

    def _pair(self, target: dict) -> str:
        before, after = target["before_version"], target["after_version"]
        versions = self.clean(after if before is None else f"{before} -> {after}")
        return f"{self.clean(target['name'])} {versions}"

    def _redraw(self, flow) -> None:
        if self.closed:
            return
        key, state, detail = flow.event
        paint, columns = self.paint, shutil.get_terminal_size().columns
        if not self.started:
            self.started = True
            wings, bee, legs = (f" {paint('mark', line)}" for line in STAMP)
            under = " " * (len(STAMP[1]) - len(STAMP[2]) + 2)
            # The subject whole, even past the width: a path stays one piece to copy.
            subject = self.clean(self.subject)
            lines = ["", wings, f"{bee}  {paint('strong', FLOW_TITLE)}", f"{legs}{under}{subject}"]
            self.stream.write("\n".join([*lines, "", ""]))
        if key == "gate" and state != "active":  # finish(): the report follows on stdout
            self.close(flow)
            return
        view, target, running = flow.view(), flow.target(), flow.active()
        cells = "".join(
            paint(FLOW_TONES[stage["state"]], FLOW_CELLS[stage["state"]]) for stage in view
        )
        shown = running or key
        label = "레지스트리 메타데이터 조회" if shown == "fetch" and target is None else FLOW_LABELS[shown]
        word = FLOW_STATE_WORDS["active" if running else state]
        line = f"  [{cells}] {paint('strong', f'{label} {word}')}"
        if shown in PACKAGE_KEYS and target:
            index = f"[{target['index']}/{target['total']}]"
            line += f"  {paint('mark', index)} {self._pair(target)}"
        elif detail and shown == key:
            line += f"  {paint('dim', self.clean(detail))}"
        self._replace(_clip(line, columns - 1))
        self.stream.flush()

    def _replace(self, line: str) -> None:
        """Rewrite the line being shown with line (no newline): erased by ANSI where colors work,
        else overwritten with spaces."""
        if self.paint is not plain:
            self.stream.write(f"\r\x1b[K{line}")
        else:
            self.stream.write("\r" + line + " " * max(0, self.shown - visible_width(line)))
        self.shown = visible_width(line)

    def close(self, flow) -> None:
        """The run ended (finish() or an error): on a terminal, the line being rewritten becomes
        the table of every stage, its time and its detail. Once; a pipe gets nothing more."""
        if not self.live or not self.started or self.closed:
            return
        self.closed = True
        paint, columns = self.paint, shutil.get_terminal_size().columns
        view, target = flow.view(), flow.target()
        pad = max(_width(FLOW_LABELS[stage["key"]]) for stage in view) + 2
        room = max(_width(word) for word in FLOW_TABLE_WORDS.values()) + 2
        lines = [f"  {paint('strong', FLOW_DONE_TITLE)}"]
        for number, stage in enumerate(view, 1):
            label, word = FLOW_LABELS[stage["key"]], FLOW_TABLE_WORDS[stage["state"]]
            seconds = stage["seconds"]
            notes = [] if seconds is None else [f"{seconds:.2f}초" if seconds >= 0.01 else "<0.01초"]
            notes += [self.clean(stage["detail"])] if stage["detail"] else []
            name = f"  {paint('mark', str(number))}  {label}{' ' * (pad - _width(label))}"
            state = paint(FLOW_TONES[stage["state"]], word)
            note = paint("dim", ", ".join(notes))
            if 5 + pad + room + NOTE_ROOM <= columns - 1:  # the notes in their own column
                text = f"{name}{state}{' ' * (room - _width(word))}{note}"
                lines += fit(text, columns - 1, 5 + pad + room)
            else:  # a narrow terminal: the state beside the label, the notes under them
                lines += fit(f"{name.rstrip()}  {state}", columns - 1, 5)
                lines += fit(f"     {note}", columns - 1, 5) if notes else []
        if target and target["total"] > 1:
            counts = [
                paint(FLOW_TONES[state], f"{FLOW_STATE_WORDS[state]} {count}개")
                for state, count in target["outcomes"].items() if count
            ]  # fmt: skip
            note = (
                f"  패키지 {target['total']}개: {', '.join(counts)}. 2~4단계는 마지막 패키지 "
                f"{self._pair(target)} 기준입니다."
            )
            lines += fit(note, columns - 1, 4)
        try:  # a display problem never stops the run or hides its error
            self._replace("")
            self.stream.write("\r" + "\n".join(lines) + "\n\n")
            self.stream.flush()
        except (OSError, ValueError):
            pass
