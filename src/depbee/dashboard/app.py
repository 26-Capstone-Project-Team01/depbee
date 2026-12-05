"""The dashboard's web app (extra [web]): Starlette routes, Jinja2 pages and the uvicorn server.

Only depbee.dashboard.serve() imports this module. History goes through depbee.history (a new
connection per call), lockfile rows through service.list_dependencies(), package.json for
individual update buttons, and every verdict,
label and line through the depbee.cli helpers the text output uses.

Every page but the first is one console: the registered projects are tabs (_tabs), and a
project has three views, its packages, its update candidates and its history. A candidate is
only ever a stored update preview of that project made from the files as they are now
(_update_state); a GET reads files and the history and never runs npm or reaches the network.
The console's first page is the overview of the registered projects (_portfolio, _chart), and
the management page when the address asks for it (?manage=1). While no project is registered it
is the start page instead: one button that adds the first one, and nothing else. Registering
that first project comes back to the overview (enroll); a later one opens its own project.

A project is registered by the folder chosen in the desktop's own folder dialog (.picker, a
child process) and by nothing else: no request carries a path to register.

What a project's pages run is named as the CLI names it: a scan of the lockfile's change (depbee
scan), and an update preview of everything or of named packages with its apply (depbee update).
They never run a check, the CLI's lookup of one NAME@VERSION (depbee check): they only show that
command (check_command). An update preview (worded "업데이트 검사" on the pages) is first
confirmed: its form answers with what it would hand npm (_intended) and runs nothing until that
is sent again as confirmed. It then runs in a thread of its own and has one address from its
start, /previews/<id>: its progress while it runs (what the analyzer itself reports, package by
package), why it failed, or the page where it is reviewed and applied. One sent from the packages
view carries that view's search, filter and open candidate to the page's way back (_back).

The pages work without a script. The one script (static/app.js) marks a button whose request is
running and stops a second request meanwhile, shows the confirmation in a dialog over the page
it was asked from, and reads a running check's page again in place; without it the confirmation
is a page and the running check's page asks the browser to load it again (CHECK_REFRESH).

The address is the same at every start, http://127.0.0.1:<port>/, and holds nothing secret:
whoever can reach this computer's 127.0.0.1 (its other accounts and programs) can open the
pages, and there is no login. What is refused is a browser acting for another site (Guard), and
a form of an earlier run (build_app's csrf).
"""

import errno
import hashlib
import hmac
import importlib.resources
import math
import os
import re
import secrets
import socket
import stat
import sys
import threading
from collections import Counter, OrderedDict
from datetime import UTC, datetime
from pathlib import Path, PurePosixPath, PureWindowsPath
from urllib.parse import parse_qs, quote, unquote, urlencode

import jinja2
import uvicorn
from starlette.applications import Starlette
from starlette.concurrency import run_in_threadpool
from starlette.datastructures import QueryParams
from starlette.requests import Request
from starlette.responses import RedirectResponse, Response
from starlette.routing import Route

from .. import flow, history, mcp, preinstall, service, terminal
from ..actions import plain_number, score_text
from ..cli import (
    APPLY_REASON_LABELS,
    CAUSE_LABELS,
    DETECTOR_REASON_LABELS,
    KNOWN_STATUS_LABELS,
    MODE_LABELS,
    NOT_CHECKED,
    NOT_CONFIGURED,
    NOTHING_INSPECTED,
    OUTCOME_LABELS,
    OVERALL_LABELS,
    REASON_LABELS,
    RULE_STATUS_LABELS,
    SAFETY_NOTE,
    STATUS_LABELS,
    _alternative,
    _apply_item,
    _apply_lines,
    _clean,
    _detector_lines,
    _detector_setup,
    _feature_label,
    _feature_value,
    _ml_score,
    _nothing_inspected,
    _notices,
    _ordered,
    _preview_lines,
    _rest_line,
    _slot,
    _summary,
    _text_label,
    _unchecked,
)
from ..contracts import MAX_JSON_BYTES, GuardError, parse_json, read_json
from ..inputs.npm import EXACT_VERSION, MAX_NAME_LENGTH, PACKAGE_NAME
from ..inputs.npm_cli import DEPENDENCY_FIELDS, UPDATE_NAME
from . import picker, theme

HOST = "127.0.0.1"
MAX_BODY = 16 * 1024  # bytes of a request body (Starlette answers 413 above it)
MAX_FIELDS = 4  # form fields; the largest form (a confirmed update check) has four
MAX_PATH = 1024  # characters of a chosen folder's path
MAX_TARGETS = 1024  # characters of the update target names field
KEPT_PREVIEWS = 10  # update checks kept in memory, whatever their state; the oldest goes first
CHECK_REFRESH = 3  # seconds between two reads of a running update check's page
RECENT_RUNS = 10  # runs per project in the list's trend table
MAX_ID = 2**63 - 1  # SQLite's largest integer; a larger id in a URL is simply not found
# A candidate's key in an address (<run id>.<position>), as _back carries it.
ITEM = re.compile(r"[0-9]{1,19}\.[0-9]{1,9}")
# The history stores a lone surrogate in a result row's location as the text \udXXX, which a
# location can also hold as it is: a stored location with this text may stand for either.
ESCAPED_SURROGATE = "\\ud"
# The hexagon mark (style.css .cell) next to a stored status; the words beside it say the status.
CELLS = {"flagged": "risk", "incomplete": "hold", "not_flagged": "pass"}
TAB_STATES = {
    "flagged": ("risk", "위험"),
    "incomplete": ("hold", "보류"),
    "passed": ("pass", "통과"),
}
# The rail's order of the projects by their state (_rail): what needs a look first, then a run
# whose result is not one a report has (drawn as none), then what was never checked, then what
# passed. The first three are what the rail counts as needing a look.
RAIL_ORDER = ("gone", "risk", "hold", "unknown", "none", "pass")
# The packages view's tabs (show): every entry, those with a current candidate, those no current
# check covers, and those a check covered that have no candidate (_kind).
SHOWS = ("all", "candidates", "unchecked", "none")
# The overview's state of a project (_portfolio), in the order its chart lists them, what needs
# a look first: the hexagon mark, the words, and whether the chart lists the state while no
# project is in it. The first three are the stored status of the project's newest run.
STATES = {
    "risk": ("risk", "위험", True),
    "hold": ("hold", "보류", True),
    "pass": ("pass", "통과", True),
    "none": ("none", "미검사", True),
    "stale": ("stale", "파일 바뀜", False),
    # The newest lockfile check (inventories) matched the known malicious index, whatever the
    # newest run says; and a project with such checks alone.
    "known": ("risk", "lockfile 전체 확인 기지 악성 일치", False),
    "inventory": ("none", "lockfile 전체 확인", False),
    # A pass of no incoming version (no change, or removals only): not drawn as a pass.
    "idle": ("none", NOTHING_INSPECTED, False),
    "gone": ("gone", "폴더 없음", False),
    "unknown": ("none", "알 수 없음", False),
}
# The mark of a stored apply outcome on the overview: only an apply that changed the files is a
# success, a refusal stops and a failure is told from it by its own mark.
APPLY_CELLS = {"applied": "pass", "refused": "risk", "failed": "fail"}
# Whether one candidate could be applied (_decision), worded as the update gate decides it.
DECISIONS = {
    "refused": ("risk", "반영 거부"),
    "confirm": ("hold", "확인 필요"),
    "free": ("pass", "반영 가능"),
}
# The updates view's groups of candidates (_grouped), what needs a look first: by whether each
# could be applied (DECISIONS), and a removal that could be apart, after them.
GROUPS = (
    ("refused", "반영 거부"),
    ("confirm", "확인 필요"),
    ("free", "반영 가능"),
    ("removed", "삭제"),
)
REFUSED_WHY = (
    "기지 악성 색인과 일치한 버전입니다. 낮은 ML 위험 점수는 이 거부를 취소하지 않으며, 확인으로도 "
    "반영할 수 없습니다."
)
CONFIRM_WHY = "반영하려면 사용자 확인이 필요합니다"
FREE_WHY = (
    "기지 악성 색인과 일치하지 않고 ML 위험 점수가 판정 기준 미만입니다. 검사 결과일 뿐 안전 보증이 "
    "아닙니다."
)
FREE_OTHER_WHY = "거부하거나 확인할 사유가 없습니다. 검사 결과일 뿐 안전 보증이 아닙니다."
# A static rule hit does not enter the update gate (service.update_gate): the candidate stays
# free, and its evidence says so.
RULE_FREE_WHY = (
    "정적 규칙이 적중했습니다. 규칙 적중은 반영을 막지 않으니 검사 근거의 정적 규칙을 확인하세요. "
    "검사 결과일 뿐 안전 보증이 아닙니다."
)
REMOVED_WHY = "삭제되는 항목이라 새로 설치되는 것이 없습니다."
# The lockfile root entry's fields that declare a direct dependency, as the packages table
# words them next to "직접" (inputs.npm.DEPENDENCY_FIELDS).
DECLARED_LABELS = {
    "dependencies": "일반",
    "devDependencies": "개발",
    "optionalDependencies": "선택",
    "peerDependencies": "피어",
}
NPM_PAGE = "https://www.npmjs.com/package/"
# A package name that every shell takes as it is written (check_command): letters, digits and
# . _ - after a letter or a digit, with or without a scope. An npm name may also hold ~ ! * ' ( ).
SHELL_PLAIN = re.compile(r"(?:@[A-Za-z0-9][A-Za-z0-9._-]*/)?[A-Za-z0-9][A-Za-z0-9._-]*")
# The stylesheets and the one script, each under its own route /static/<name>: nothing else of
# static/ is served, and no file name is ever taken from a request.
STYLES = ("style.css", "overview.css", "check.css", "workbench.css")
SCRIPT = "app.js"
# The two bundled fonts (scripts/build_dashboard_fonts.py), under static/fonts/, each on its own
# route like the stylesheets: the licences and the coverage list beside them are not served.
FONTS = ("NotoSansKR-depbee.woff2", "JetBrainsMono-depbee.woff2")
# The tab icon, the brand's hexagon cell: every page names it, so a browser never asks for
# /favicon.ico, which is not served and would be a 404 in its console.
ICON = (
    '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 16 16"><path fill="#f4b10b" '
    'stroke="#18202b" d="M8 1l6 3.5v7L8 15l-6-3.5v-7z"/></svg>'
)
# script-src 'self' is the one script file (SCRIPT): no inline script or handler ever runs.
# font-src 'self' is the bundled fonts (FONTS): no font is loaded from elsewhere.
# connect-src 'self' is that script reading this dashboard's own pages (an update check's
# confirmation and its progress); Guard answers such a request only from the dashboard's own page.
CSP = (
    "default-src 'none'; style-src 'self'; script-src 'self'; img-src 'self'; font-src 'self'; "
    "connect-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'"
)
# What a browser says of where a request comes from (Sec-Fetch-Site): the dashboard's own page,
# or the user (the address bar, a reload). A browser that sends nothing is left to Origin.
OWN_SITES = (b"same-origin", b"none")
# no-referrer would make a form POST's Origin "null" (Fetch 3.2), which the POST check refuses.
SECURITY_HEADERS = [
    (b"content-security-policy", CSP.encode()),
    (b"x-content-type-options", b"nosniff"),
    (b"referrer-policy", b"same-origin"),
    (b"cache-control", b"no-store"),
]
KIND_LABELS = {
    "scan": "lockfile 변경 검사(scan)", "update_preview": "업데이트 검사(update)",
    "preinstall": "설치 전 검사",
}
THEME_FAILED_TITLE = "화면 테마를 저장하지 못했습니다"
THEME_FAILED = "설정 폴더에 쓸 수 없어 지금 화면 테마를 그대로 둡니다."
# The pages of the console a GET opens: where the theme form may go back to.
PAGES = re.compile(
    r"/(?:|model|help|projects/[0-9]+(?:/updates|/history|/unregister)?|runs/[0-9]+|inventories/[0-9]+"
    r"|previews/[A-Za-z0-9_-]+)"
)
# Taking a project off the list (build_app's unregister): what the management page says once it
# is done, and why it was not done while something runs.
UNREGISTERED = (
    "{name} 프로젝트의 등록을 해제했습니다. 프로젝트 폴더와 그 안의 파일, 저장된 검사 기록은 "
    "그대로입니다."
)
UNREGISTER_BUSY_TITLE = "등록을 해제하지 않았습니다"
UNREGISTER_BUSY = (
    "lockfile 변경 검사, 업데이트 검사나 반영이 실행 중이어서 프로젝트 등록을 해제하지 않았습니다."
)
UNREGISTER_BUSY_NOTE = "실행 중인 작업이 끝난 뒤 프로젝트 관리에서 다시 시도하세요."
MAX_BACK = 2048  # characters of the address the theme form goes back to, decoded
MODEL_LIMITS = (
    "학습 데이터 버전과 공격 유형별 탐지율은 저장된 보고서에 출처가 없어 보이지 않습니다."
)
# Why the folder chosen in the dialog was not registered (_registration_problem).
REGISTER_ERRORS = {
    "long": f"고른 폴더의 경로가 너무 깁니다({MAX_PATH}자 이하).",
    "local": "고른 폴더가 로컬 폴더가 아닙니다(네트워크 공유·장치 경로, Windows 예약 이름).",
    "absolute": "고른 폴더의 절대 경로를 알 수 없습니다.",
    "link": "링크를 확인할 수 없거나 네트워크 공유·장치로 가는 링크가 있는 폴더입니다.",
    "folder": "고른 폴더를 찾을 수 없습니다.",
    "lockfile": "고른 폴더에 package-lock.json 파일이 없습니다.",
    "unreadable": "고른 폴더를 확인할 수 없습니다.",
}
# The folder dialog gave no folder (picker.choose): nothing was registered, and the same button
# is what to use again.
PICK_ERRORS = {
    "unavailable": "폴더 선택 창을 열 수 없어 프로젝트를 등록하지 않았습니다(데스크톱 화면이 없거나 "
    "이 Python에 tkinter가 없음). 데스크톱 화면이 있는 세션에서 tkinter가 있는 Python으로 depbee "
    "dashboard를 실행한 뒤 프로젝트 폴더 선택을 다시 누르세요.",
    "timeout": f"폴더 선택 창에서 {picker.PICK_SECONDS}초 안에 폴더를 고르지 않아 창을 닫았고 "
    "프로젝트를 등록하지 않았습니다. 프로젝트 폴더 선택을 다시 누르세요.",
}
PICK_OPEN_TITLE = "폴더 선택 창이 이미 열려 있습니다"
PICK_OPEN = "먼저 연 폴더 선택 창이 아직 열려 있어 창을 새로 열지 않았습니다."
# The dialog is not the browser's window and may open without the keyboard: the keys that switch
# to it where this dashboard runs.
SWITCH_KEYS = "Cmd+Tab" if sys.platform == "darwin" else "Alt+Tab"
# This page was made while the first dialog was open and does not change when a folder is chosen
# there, and reloading it would send the dialog's POST again: PICK_REOPEN is a link (a GET).
PICK_OPEN_NOTE = (
    "먼저 연 창에서 폴더를 고르거나 그 창을 닫으세요. 이 화면은 저절로 바뀌지 않으니, 폴더를 고른 "
    "뒤 아래 링크로 프로젝트 관리를 다시 열어 등록됐는지 확인하세요. 이 화면을 새로 고치면 폴더 "
    f"선택 요청을 다시 보내게 됩니다. 창이 보이지 않으면 {SWITCH_KEYS}으로 전환하세요."
)
PICK_REOPEN = "프로젝트 관리 다시 열기"
PICK_STOPPED = (
    "대시보드를 종료하는 중이어서 폴더 선택을 취소했고 프로젝트를 등록하지 않았습니다. 대시보드를 "
    "다시 시작한 뒤 화면을 새로 열고 다시 선택하세요."
)
OTHER_SITE = "다른 출처의 요청은 받지 않습니다."
FORM_REFUSED = (
    "이 화면의 폼 값이 지금 실행 중인 대시보드의 것이 아닙니다(대시보드를 다시 시작하기 전에 연 "
    "화면). 대시보드 주소를 다시 열어 화면을 새로 받은 뒤 다시 시도하세요."
)
# serve(): the port could not be bound. {error} is the system's name of the reason.
PORT_REFUSED = (
    "127.0.0.1:{port} could not be opened for the dashboard ({error}): another program is "
    "listening there, or the operating system keeps the port reserved. Nothing was stopped and "
    "no other port was tried. depbee dashboard --status shows the background dashboard if one "
    "runs (it does not see a dashboard started in a terminal, or any other program). To use "
    "another port, run depbee dashboard --port PORT"
)
BUSY = "다른 lockfile 변경 검사, 업데이트 검사나 반영이 실행 중입니다. 끝난 뒤 다시 시도하세요."
BUSY_TITLE = "다른 작업이 실행 중입니다"
BUSY_NOTE = (
    "먼저 보낸 작업은 계속 실행됩니다. 끝나면 그 결과를 프로젝트의 업데이트와 기록 화면에서 볼 수 "
    "있습니다."
)
PREVIEW_GONE = (
    "이 업데이트 미리보기가 없습니다(이미 반영을 시도했거나, 오래되어 지워졌거나, 대시보드를 다시 "
    "시작함). 프로젝트 화면에서 업데이트 검사를 다시 실행하세요."
)
# A check that has not finished has nothing to apply yet (apply).
CHECK_UNFINISHED = (
    "이 업데이트 검사는 끝나지 않았거나 실패해서 반영할 미리보기가 없습니다. 검사 화면을 다시 열어 "
    "상태를 확인하세요."
)
PREVIEW_GONE_TITLE = "미리보기가 없습니다"
SCAN_GONE_TITLE = "검사 화면이 없습니다"
SCAN_GONE = (
    "이 lockfile 변경 검사가 없습니다(오래되어 지워졌거나 대시보드를 다시 시작함). 기록 화면에서 "
    "결과를 찾거나 검사를 다시 실행하세요."
)
PROJECT_MISSING = "등록한 프로젝트 폴더를 찾을 수 없습니다."
PREVIEW_FAILED = "업데이트 검사를 끝내지 못했습니다(파일이나 데이터를 읽거나 쓰지 못함)."
SCAN_TITLE = "lockfile 변경 검사 오류"  # error.html's heading for a scan (default: the update one)
SCAN_FAILED = "lockfile 변경 검사를 끝내지 못했습니다(파일이나 데이터를 읽거나 쓰지 못함)."
SCAN_NOT_RECORDED = (
    "검사는 끝났지만 로컬 이력에 기록하지 못했습니다. 필요한 검사 결과를 이 화면에서 보관하세요."
)
APPLY_FAILED = "반영 중 예기치 않은 오류가 났습니다. 프로젝트 파일과 백업 폴더를 직접 확인하세요."
LOCK_UNREADABLE = "package-lock.json을 읽을 수 없습니다(지원하지 않는 형식이거나 손상됨)."
# The check of every installed version against the known malicious index (check_inventory).
INVENTORY_KIND = "lockfile 전체 확인"
# Its word in the rail, by status and mark (_inventory_mark): what a project with checks alone
# says there instead of "미검사".
INVENTORY_WORDS = {
    ("hit", "risk"): "기지 악성", ("incomplete", "hold"): "확인 못 함",
    ("no_targets", "none"): "대상 없음", ("not_hit", "none"): "일치 없음",
    ("not_hit", "hold"): "일부 미확인",
}  # fmt: skip
INVENTORY_TITLE = "lockfile 전체 버전 기지 악성 확인 오류"
INVENTORY_FAILED = "설치된 버전을 확인하지 못했습니다(package-lock.json이나 색인을 읽지 못함)."
INVENTORY_NOT_RECORDED = (
    "확인은 끝났지만 로컬 이력에 기록하지 못했습니다. 필요한 결과를 이 화면에서 보관하세요."
)
# Its result (pipeline.inventory status): the mark and the words. A miss is said as a miss of the
# list, never as safe; a check that found nothing to look up says so.
INVENTORY_STATES = {
    "hit": ("risk", "기지 악성 일치 있음"),
    "incomplete": ("hold", "확인하지 못한 버전 있음"),
    "no_targets": ("none", "확인할 수 있는 버전 없음"),
    "not_hit": ("none", "기지 악성 일치 없음"),
}
# Why a location of a check failed: a detector's reason, or an entry whose identity is not one
# exact registry version (inputs.npm.registry_identity_problem).
INVENTORY_FAILURES = {
    **DETECTOR_REASON_LABELS,
    "invalid_package_identity": "패키지 이름이나 버전이 올바르지 않음",
    "source_identity_mismatch": "tarball 주소가 항목의 패키지·버전과 다름",
}
TARGETS_TOO_LONG = f"대상 이름이 너무 깁니다({MAX_TARGETS}자 이하)."
TARGETS_BLANK = (
    "패키지 이름이 비어 있어 업데이트 검사를 실행하지 않았습니다. 검사할 패키지 이름을 입력하거나, "
    "전체를 보려면 전체 업데이트 검사를 누르세요."
)
CHOOSE_MODE = "반영 방식(lockfile 반영 또는 설치까지)을 하나 고르세요."
CONFIRM_NEEDED = "확인이 필요한 항목이 있습니다. 목록을 검토하고 확인란을 선택한 뒤 진행하세요."
NPMRC_NO_INSTALL = (
    "이 미리보기 때 프로젝트 .npmrc가 있어 설치까지는 고를 수 없습니다. lockfile만 반영한 뒤 "
    ".npmrc를 직접 검토하고 npm ci --ignore-scripts로 설치합니다."
)
PREVIEW_NOT_RECORDED = (
    "이 미리보기를 로컬 이력에 기록하지 못했습니다. 이 미리보기로 시도한 반영도 이력에 남지 않습니다."
)
APPLY_NOT_RECORDED = (
    "반영 기록을 로컬 이력에 남기지 못했습니다. 필요한 결과를 이 화면에서 보관하세요."
)
# A page drawn although the history could not be read for its rail (build_app's finished): what
# the page says after the result, and the state of the one tab it has (_lone_tab).
RAIL_UNREAD = "이력을 읽지 못해 다른 프로젝트와 최근 실행 상태는 표시하지 않았습니다."
RAIL_UNREAD_STATE = "최근 실행을 읽지 못함"
STARTED = "이 주소를 브라우저에서 여세요. 종료하려면 Ctrl+C를 누르세요."
STOPPED = "대시보드를 종료했습니다. 위 주소는 더 이상 열리지 않습니다."
# _apply_lines wording without the CLI option: a dashboard apply, and a stored one (CLI or here).
DASHBOARD_REASONS = {
    **APPLY_REASON_LABELS,
    "confirmation_required": "확인이 필요한 항목이 있는데 확인하지 않음",
}
CONFIRMED_HERE = "대시보드에서 확인함"
CONFIRMED_STORED = "확인함"
RETRY_HERE = "업데이트 검사를 다시 실행하고 목록을 검토한 뒤 확인란을 선택해 반영합니다."


def _finalize(value):
    """Every {{ }} string is _clean'ed (control, bidi and zero-width characters and lone
    surrogates become visible escapes) before autoescape: html.escape alone keeps them."""
    return _clean(value) if isinstance(value, str) else value


# The zone times are shown in: None is the host's local zone (with its DST); tests set a fixed one.
ZONE = None


def _when(value: object) -> object:
    """A stored time with an offset (UTC, ISO 8601 with Z) in ZONE as "2026-11-21 18:30 +09:00";
    anything else as it is."""
    try:
        stamp = datetime.fromisoformat(value)
    except (TypeError, ValueError):
        return value
    if stamp.tzinfo is None:
        return value
    try:
        local = stamp.astimezone(ZONE)
    except (OSError, OverflowError, ValueError):
        return value
    return f"{local:%Y-%m-%d %H:%M} {local.isoformat(timespec='minutes')[16:]}"


ENV = jinja2.Environment(
    loader=jinja2.PackageLoader("depbee.dashboard", "templates"),
    autoescape=True,  # set here, not left to the file extension
    finalize=_finalize,
    undefined=jinja2.StrictUndefined,
)
ENV.filters["when"] = _when
# A stored threshold in full, and a stored score worded against one, as the text output has them.
ENV.filters["plain"] = plain_number
ENV.filters["score"] = score_text
ENV.filters["short"] = lambda path: _short_path(path)  # defined below; looked up at render


def _text(status: int, text: str) -> Response:
    return Response(text, status, media_type="text/plain; charset=utf-8")


class Guard:
    """Wraps the whole app: what keeps a browser from acting here for another site. It tells no
    user from another, and neither does anything else: the address holds no secret.

    Every request: exactly one Host header equal to 127.0.0.1:<port> (any case), else 400, so a
    name that another site points at 127.0.0.1 is not answered. When the browser says where the
    request comes from (Sec-Fetch-Site) and that is not one of OWN_SITES, only a link's own
    request is answered (a GET that opens the page as the document of a tab), else 403: another
    site can send the user here, and can neither load nor probe anything. A request other than
    GET or HEAD needs one of OWN_SITES there and Origin exactly http://127.0.0.1:<port>, else
    403 (the form handlers then check the form's csrf field). On port 80 a browser writes
    neither port, so both are also taken without it. Cookies are neither read nor set. Every
    response, errors included, gets SECURITY_HEADERS."""

    def __init__(self, app, port: int):
        self.app = app
        ends = (f":{port}", "") if port == 80 else (f":{port}",)
        self.hosts = [f"{HOST}{end}".encode() for end in ends]
        self.origins = [f"http://{HOST}{end}".encode() for end in ends]

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":  # no websockets; lifespan is off
            return

        async def secured(message):
            if message["type"] == "http.response.start":
                message = {**message, "headers": [*message.get("headers", []), *SECURITY_HEADERS]}
            await send(message)

        refused = self.refused(scope)
        if refused is not None:
            await _text(*refused)(scope, receive, secured)
            return
        await self.app(scope, receive, secured)

    def refused(self, scope) -> tuple[int, str] | None:
        """The status and fixed text of a request that is not answered, or None."""
        headers = scope["headers"]  # ASGI header names are lowercase

        def sent(wanted: bytes) -> list[bytes]:
            return [value.lower() for name, value in headers if name == wanted]

        hosts = sent(b"host")
        if len(hosts) != 1 or hosts[0] not in self.hosts:
            return 400, "잘못된 Host 헤더입니다."
        foreign = any(site not in OWN_SITES for site in sent(b"sec-fetch-site"))
        if scope["method"] in ("GET", "HEAD"):
            link = (scope["method"], sent(b"sec-fetch-mode"), sent(b"sec-fetch-dest")) == (
                "GET", [b"navigate"], [b"document"],
            )  # fmt: skip
            return (403, OTHER_SITE) if foreign and not link else None
        origins = [value for name, value in headers if name == b"origin"]
        if foreign or len(origins) != 1 or origins[0] not in self.origins:
            return 403, OTHER_SITE
        return None


def build_app(
    port: int, csrf: str, stopping=None, *, model_dir: Path | None = None,
    cache_dir: Path | None = None, no_cache: bool = False,
    known_malicious_dir: Path | None = None,
):  # fmt: skip
    """The guarded ASGI app for 127.0.0.1:port, whose pages are at the root of that address.
    csrf is this run's value in the hidden field of every form (serve() makes a new one at each
    start): a form is taken only with it, so not one made by another site, which cannot read a
    page, and not one of a page opened before a restart, until that page is loaded again. It is
    never in an address, and it is no login. model_dir, cache_dir, no_cache,
    known_malicious_dir: for update previews, as in depbee update.

    stopping: a function that says whether the server of this app has been asked to end
    (serve() gives its server's own flag). From then on the folder dialog is not opened, an open
    one is closed, and neither registers a folder. None: nothing ends the app."""
    scan_options = {"model_dir": model_dir, "cache_dir": cache_dir, "no_cache": no_cache}
    if known_malicious_dir is not None:  # else the options stay as before (the service's default)
        scan_options["known_malicious_dir"] = known_malicious_dir

    def page(request: Request, name: str, status: int = 200, *, project: dict | None = None,
             section: str | None = None, tabs: list[dict] | None = None, **context) -> Response:  # fmt: skip
        """A page of the console. project: the registered project the page is about, shown as
        the open tab (the template gets its tab); section: the view the page belongs to
        (packages, updates, history; manage and model for the two pages outside a project).
        The theme buttons on a GET page return to that page. A POST has no return address."""
        tabs = _tabs(project) if tabs is None else tabs
        query = urlencode(request.query_params.multi_items())
        back = request.url.path + (f"?{query}" if query else "")
        html = ENV.get_template(name).render(
            safety_note=SAFETY_NOTE, csrf=csrf, tabs=tabs, section=section,
            project=next((tab for tab in tabs if tab["current"]), None), rail=_rail(tabs),
            attention=sum(tab["cell"] in RAIL_ORDER[:3] for tab in tabs),
            theme=theme.load(), theme_back=back if request.method == "GET" else None, **context,
        )  # fmt: skip
        # _finalize has escaped lone surrogates; backslashreplace keeps any left from a 500.
        body = html.encode("utf-8", "backslashreplace")
        return Response(body, status, media_type="text/html; charset=utf-8")

    def stopped(request: Request, status: int, title: str, message: str, note: str | None,
                project: dict | None = None) -> Response:  # fmt: skip
        """A request that ran nothing (another one is running, or its preview is gone), as a
        page with the tabs: a double click must not end on bare text with no way on."""
        return page(request, "error.html", status, project=project, section="updates",
                    title=title, message=message, note=note)  # fmt: skip

    def finished(request: Request, name: str, found: dict, status: int = 200,
                 section: str = "updates", **context) -> Response:  # fmt: skip
        """The page that says what a scan or an apply did on the registered project found,
        once it has run. It cannot be asked for again (the work is not repeated, an applied
        preview is gone), so it does not depend on the history: when the rail cannot be read,
        it is drawn with that project alone (_lone_tab) and says so after the result
        (RAIL_UNREAD), where every other page ends as the fixed 500 (failed)."""
        try:
            tabs = _tabs(found)
        except Exception:  # whatever also kept the run from being recorded (_run_scan)
            tabs, context["rail_unread"] = [_lone_tab(found)], RAIL_UNREAD
        return page(request, name, status, section=section, tabs=tabs, **context)

    async def read_form(request: Request) -> dict | Response:
        """The urlencoded form whose csrf field is this run's value, or the refusal."""
        kind = request.headers.get("content-type", "").split(";")[0].strip().lower()
        if kind != "application/x-www-form-urlencoded":
            return _text(415, "폼(application/x-www-form-urlencoded)만 받습니다.")
        body = await request.body()  # at most MAX_BODY (Starlette max_body_size)
        try:
            form = parse_qs(body.decode("ascii"), keep_blank_values=True,
                            max_num_fields=MAX_FIELDS, errors="strict")  # fmt: skip
        except ValueError:  # also UnicodeError
            return _text(400, "폼을 읽을 수 없습니다.")
        given = form.get("csrf", [])
        if len(given) != 1 or not hmac.compare_digest(given[0].encode(), csrf.encode()):
            return _text(403, FORM_REFUSED)
        return form

    def projects(request: Request, status: int = 200, error: str | None = None,
                 notice: str | None = None) -> Response:  # fmt: skip
        """The management page. error: why the folder dialog registered nothing. notice: what
        was just done here (a project taken off the list)."""
        tabs = _tabs(None, RECENT_RUNS)
        query = request.query_params.get("q", "").strip()
        needle = query.casefold()
        listed = [tab for tab in tabs if needle in _clean(tab["name"]).casefold()
                  or needle in _clean(tab["path"]).casefold()]
        return page(request, "projects.html", status, section="manage",
                    tabs=tabs, listed=listed, query=query, error=error, notice=notice,
                    query_suffix="?" + urlencode({"q": query}) if query else "",
                    pick_seconds=picker.PICK_SECONDS, switch_keys=SWITCH_KEYS)  # fmt: skip

    async def unregister(request: Request) -> Response:
        """Take one registered project off the list. A GET is the confirmation: the project by
        its name and whole path, what stays and what stops, and the form that does it. Only
        that form's POST, with its csrf value, unregisters (history.unregister_project): the
        project's row is marked and nothing else, so its folder is neither read nor written and
        the runs stored for it stay. The answer is the management page, which says so.

        Nothing is unregistered while a check, a scan or an apply runs: here (busy, held for
        the change), or on this project in a dashboard of another process, which holds the
        project meanwhile (history.hold_project; unregister_project needs the same hold). So no
        work ends on a project that left the list under it. The update checks of the project
        that this process still holds are dropped with it; those another process holds are
        refused by the project's generation, which the unregistration raised, also once the
        folder is registered again. A form sent twice finds no project the second time."""
        form = await read_form(request) if request.method == "POST" else {}
        if isinstance(form, Response):
            return form
        tabs = _tabs(None)
        project_id = request.path_params["project_id"]
        target = next((tab for tab in tabs if tab["id"] == project_id), None)
        if target is None:
            return _text(404, "등록된 프로젝트가 아닙니다.")
        if request.method != "POST":
            query = request.query_params.get("q", "").strip()
            return page(request, "unregister.html", section="manage", tabs=tabs, target=target,
                        query_suffix="?" + urlencode({"q": query}) if query else "",
                        manage_url="/?" + urlencode({"manage": 1, "q": query}) if query else "/?manage=1",
                        runs=history.count_runs(project_id))  # fmt: skip

        def running() -> Response:
            return page(request, "error.html", 409, section="manage", tabs=tabs,
                        title=UNREGISTER_BUSY_TITLE, message=UNREGISTER_BUSY,
                        note=UNREGISTER_BUSY_NOTE, reopen=PICK_REOPEN)  # fmt: skip

        if not busy.acquire(blocking=False):
            return running()
        try:
            try:
                done = await run_in_threadpool(history.unregister_project, project_id)
            except history.ProjectBusy:  # work of another process's dashboard on this project
                return running()
            if not done:
                return _text(404, "등록된 프로젝트가 아닙니다.")
            for preview_id, kept in list(previews.items()):
                if kept["project_id"] == project_id:
                    previews.pop(preview_id, None)
        finally:
            busy.release()
        return projects(request, notice=UNREGISTERED.format(name=target["name"]))

    def home(request: Request) -> Response:
        """The console's first page. While no project is registered it is the start page,
        whatever the address asks for: one button that sends the form of pick, and no console
        around it. From then on it is the overview of the registered projects, and the
        management page when the address asks for it (?manage=1): a closed folder dialog and
        the link of a refused one lead there, so that a registration that did not happen never
        ends on the overview."""
        tabs = _tabs(None)
        if not tabs:
            return page(request, "start.html", section="start", tabs=tabs)
        if request.query_params.getlist("manage") == ["1"]:
            return projects(request)
        portfolio = _portfolio(tabs)
        return page(request, "overview.html", section="overview", tabs=tabs,
                    portfolio=portfolio, chart=_chart(portfolio))  # fmt: skip

    def enroll(request: Request, path: str) -> Response:
        """Register the folder selected in the dialog after validating its path. The first
        project of all opens the overview, where it stands with nothing inspected yet: the
        start page's one button ends there. Every later registration opens its own project, as
        does registering a folder again."""
        problem = _registration_problem(path)
        if problem:  # the path is not echoed
            return projects(request, 400, REGISTER_ERRORS[problem])
        first = not history.list_projects()
        project_id = history.register_project(Path(path))
        return RedirectResponse("/" if first else f"/projects/{project_id}", 303)

    picking = threading.Lock()  # one folder dialog at a time; pages stay open meanwhile
    # What picker.choose is given to watch: nothing in an app without a server that ends.
    watch = () if stopping is None else (stopping,)

    def ending() -> bool:
        return stopping is not None and stopping()

    async def pick(request: Request) -> Response:
        """Open the desktop's folder dialog (POST from the start or the management page) and
        register the folder chosen there: the form carries its csrf value and no path, so the
        only path ever registered is the one the dialog's child process answers. The dialog
        runs in that child, which a worker thread waits for (picker.choose). Closing it
        registers nothing, and so does a dialog that cannot be shown or is still open at its
        time limit: the management page then says why, with the same button to try again.

        A server that has been asked to end opens no dialog, and picker.choose closes the open
        one, so that the server does not wait for it. ending() is asked again after the answer,
        here in the server's own thread, where the stop request is taken too: an answer that
        comes back after that request registers nothing either."""
        form = await read_form(request)
        if isinstance(form, Response):
            return form
        if ending():
            return _text(503, PICK_STOPPED)
        if not picking.acquire(blocking=False):
            return page(request, "error.html", 409, section="manage", title=PICK_OPEN_TITLE,
                        message=PICK_OPEN, note=PICK_OPEN_NOTE, reopen=PICK_REOPEN)  # fmt: skip
        try:
            outcome, folder = await run_in_threadpool(picker.choose, *watch)
        finally:
            picking.release()
        if outcome == "stopped" or ending():
            return _text(503, PICK_STOPPED)
        if outcome == "cancelled":
            query = request.query_params.get("q", "").strip()
            back = "/?" + urlencode({"manage": 1, "q": query}) if query else "/?manage=1"
            return RedirectResponse(back, 303)
        if outcome != "chosen":
            return projects(request, 503, PICK_ERRORS[outcome])
        return enroll(request, folder)

    def kept_of(found: dict) -> list[tuple[str, dict]]:
        """The update checks this process holds of the project as it is registered now, newest
        first. One kept before the project left the list (its generation is not the project's
        any more) is of a registration that ended, whoever ended it and whether or not the
        folder is registered again: it is dropped here and never shown or applied. A copy: the
        request handlers of other threads add and drop checks meanwhile."""
        mine = []
        for preview_id, kept in reversed(list(previews.items())):
            if kept["project_id"] != found["id"]:
                continue
            if kept["generation"] != found["generation"]:
                previews.pop(preview_id, None)
                continue
            mine.append((preview_id, kept))
        return mine

    def registered(preview_id: str, kept: dict) -> dict | None:
        """The registered project a kept update check is of, None when the project left the
        list since the check was asked for (kept_of): the check is dropped then."""
        found = _project(kept["project_id"])
        if found is not None and found["generation"] == kept["generation"]:
            return found
        previews.pop(preview_id, None)
        return None

    async def begin(project_id: int, generation: int) -> history.Hold | str:
        """Take what one check, scan or apply runs under, without waiting: this process's one
        lock (busy) and the project's hold among every dashboard on this history
        (history.hold_project, at the generation the work was asked for). The hold to give
        finish() when the work has ended; or why nothing may start, with nothing taken: "busy"
        (other work here, or on this project in another process) or "gone" (the project is not
        registered at that generation any more)."""
        if not busy.acquire(blocking=False):
            return "busy"
        try:
            return await run_in_threadpool(history.hold_project, project_id, generation)
        except history.ProjectBusy:
            busy.release()
            return "busy"
        except history.ProjectGone:
            busy.release()
            return "gone"
        except BaseException:
            busy.release()
            raise

    def finish(hold: history.Hold) -> None:
        """Give back what begin() took, from whatever thread the work ended in."""
        try:
            hold.release()
        finally:
            busy.release()

    def held(found: dict, state: dict) -> list[dict]:
        """The update previews of the project that this process still holds, newest first: the
        only ones that can be applied. A copy: the request handlers of other threads add and
        drop previews meanwhile."""
        return [
            {"id": preview_id, "run_id": kept["run_id"], "created_at": kept["created_at"],
             "lines": _preview_lines(kept["result"]["preview"], _clean)[:2],
             "current": _made_from(kept["result"]["preview"]) == state["now"]}
            for preview_id, kept in kept_of(found) if kept["state"] == "done"
        ]  # fmt: skip

    def underway(found: dict) -> dict | None:
        """The update check of the project that runs now, as its views link it: a page that was
        closed or left is found again while the check goes on."""
        for preview_id, kept in kept_of(found):
            if kept["state"] == "running":
                return {"id": preview_id, "created_at": kept["created_at"],
                        "names": ", ".join(kept["names"])}  # fmt: skip
        return None

    def project(request: Request) -> Response:
        """The packages view: what package-lock.json installs, and for each entry the candidate
        a current update check found for it, that it found none, or that nothing was checked.
        The search, the kind and the tab (show) narrow the list together (_filters); each tab
        counts the rows the search and the kind leave, and a tab with none lists them all.
        selected: the candidate opened beside the list, one of the rows the filters leave: the
        one the address names (_selected)."""
        found = _project(request.path_params["project_id"])
        if found is None:
            return _text(404, "등록된 프로젝트가 아닙니다.")
        params = request.query_params
        filters = _filters(params)
        if filters is None:
            return _text(400, "패키지 이름이나 의존성 종류를 확인하세요.")
        query, scope, show = filters
        dependencies, problem = _dependencies(found["path"])
        direct_count = sum(row["direct"] for row in dependencies)
        state = _update_state(found)
        _mark_direct(state["rows"], _declared(found["path"], dependencies))
        candidates = {row["location"]: row for row in state["rows"]}
        listed = [
            {**row, "candidate": candidates.get(row["location"]),
             "checked": state["full"] is not None or row["location"] in state["covered"],
             "declared": ", ".join(DECLARED_LABELS[field] for field in row["declared"]),
             "declared_as": _declared_as(row)}
            for row in _listed(dependencies, query, scope)
        ]  # fmt: skip
        kinds = [_kind(row) for row in listed]
        counts = {key: len(kinds) if key == "all" else kinds.count(key) for key in SHOWS}
        # A tab with nothing in it lists everything: an address kept from before, or a search
        # that leaves none of that tab, never empties the list.
        show = show if counts[show] else "all"
        rows = [row for row, kind in zip(listed, kinds, strict=True) if show in ("all", kind)]
        head = _head(found, dependencies, problem, state)
        targets = _preview_targets(found["path"]) if any(row["direct"] for row in rows) else set()
        shown = [row["candidate"] for row in rows if row["candidate"] is not None]
        branch_plan = None
        branch_problem = None
        if not problem and not query and scope == "all" and show == "all":
            try:
                branch_plan = preinstall.plan(found)
            except GuardError as exc:
                branch_problem = str(exc)
            except (OSError, ValueError, RecursionError):
                branch_problem = "Git 브랜치와 lockfile을 읽을 수 없어 설치 전 검사를 준비하지 못했습니다."
        return page(request, "project.html", project=found, section="packages", rows=rows,
                    branch_plan=branch_plan, branch_problem=branch_problem,
                    check_example=_check_example(rows),
                    direct_count=direct_count, nested_count=len(dependencies) - direct_count,
                    query=query, scope=scope, show=show, counts=counts,
                    targets=targets, max_query=MAX_NAME_LENGTH, problem=problem, state=state,
                    selected=_selected(params, shown), previews=held(found, state),
                    underway=underway(found), head=head)  # fmt: skip

    def updates(request: Request) -> Response:
        """The updates view: the named preview, the previews this process still holds (held),
        each linked to the page where it is reviewed and applied, and the current candidates in
        groups (_grouped). selected: the candidate opened beside the list, the first one shown
        when the address names none."""
        found = _project(request.path_params["project_id"])
        if found is None:
            return _text(404, "등록된 프로젝트가 아닙니다.")
        state = _update_state(found)
        last = state["last"]
        applied = history.list_applies(found["id"], 1) if last else []
        applied_at = (
            applied[0]["created_at"]
            if applied and applied[0]["run_id"] == last["id"] and applied[0]["outcome"] == "applied"
            else None
        )
        dependencies, problem = _dependencies(found["path"])
        _mark_direct(state["rows"], _declared(found["path"], dependencies))
        head = _head(found, dependencies, problem, state)
        groups = _grouped(state["rows"])
        shown = [row for group in groups for row in group["rows"]]
        return page(request, "updates.html", project=found, section="updates", state=state,
                    head=head, groups=groups, check_example=_check_example(dependencies),
                    previews=held(found, state), applied_at=applied_at, max_targets=MAX_TARGETS,
                    underway=underway(found),
                    selected=_selected(request.query_params, shown))  # fmt: skip

    def project_history(request: Request) -> Response:
        """The history view: the project's applies and runs, each run linked to its report."""
        found = _project(request.path_params["project_id"])
        if found is None:
            return _text(404, "등록된 프로젝트가 아닙니다.")
        runs = history.list_runs(found["id"], with_peak=True)
        scores = history.list_run_scores(found["id"])
        recent = {score["id"]: score for score in scores}
        journal = {}
        for run in runs:
            stamp = _when(run["created_at"])
            dated = stamp != run["created_at"]
            day = stamp[:10] if dated else "날짜 기록 없음"
            journal.setdefault(day, []).append({
                **_run_row(run), "time": stamp[11:] if dated else stamp,
                "peak_score": run["peak_score"], "score_details": recent.get(run["id"]),
            })
        applies = [_apply_row(row) for row in history.list_applies(found["id"])]
        inventories = [{**row, **dict(zip(("cell", "label"),
                                          _inventory_mark(row["status"], row["counts"]), strict=True))}
                       for row in history.list_inventories(found["id"])]  # fmt: skip
        head = _head(found, *_dependencies(found["path"]), _update_state(found),
                     len(runs) + len(inventories))
        return page(request, "history.html", project=found, section="history", journal=journal,
                    run_count=len(runs), inventories=inventories,
                    head=head,
                    applies=applies, score_chart=_score_chart(scores))  # fmt: skip

    def run(request: Request) -> Response:
        run_id = request.path_params["run_id"]
        stored = history.get_run(run_id) if run_id <= MAX_ID else None
        if stored is None:
            return _text(404, "저장된 실행이 아닙니다.")
        preview, applied = stored["preview"], stored["apply"]
        return page(
            request, "run.html", run=_run_row(stored), project=_project(stored["project_id"]),
            section="history",
            preview=None if preview is None else _preview_lines(preview, _clean),
            apply=None if applied is None else _apply_view(
                applied["apply"], CONFIRMED_STORED, threshold=stored["report"].get("threshold")),
            **flow_of(run_id), **_report(stored["report"]),
        )  # fmt: skip

    # Update checks of this process only, newest last, each under the id of its address. Every
    # one has project_id, names (the targets asked for; none: everything), created_at and state:
    # "running" with progress (None until the analyzer starts its first package, then what it
    # last reported: packages done, packages in all, the package it is on), "failed" with error
    # (the message of its page), or "done" with run_id, result, new_package and new_lock, the
    # preview that is reviewed and applied (created_at is then when it finished). The new file
    # bytes never go to a file or the history. generation: the project's registration when the
    # check was asked for (history.list_projects), which every later use of the check requires
    # the project to still have (kept_of, registered, apply's hold). declared: the locations the
    # project's files declared as direct when the check was asked for (_declared), and with a
    # done check declared_new: those the root of its new lockfile declares (_lock_declared).
    # Neither is ever read from the files as they are later (_scope uses the first for what
    # the update removes and the second for the rest). At most KEPT_PREVIEWS are kept; the one
    # that runs is the newest (busy), so it is never the one dropped.
    # Each also holds its flow (depbee.flow), the stages the work reported so far. scans: the
    # lockfile change scans sent with live=1, each under the id of its address, as previews but
    # with state "done" holding report and run_id; at most KEPT_PREVIEWS.
    previews: OrderedDict[str, dict] = OrderedDict()
    scans: OrderedDict[str, dict] = OrderedDict()
    busy = threading.Lock()  # one check, scan or apply at a time; pages stay open meanwhile

    def preview_page(request: Request, kept: dict, preview_id: str, status: int = 200,
                     error: str | None = None) -> Response:  # fmt: skip
        """The page of a kept preview: its report, and the form that applies it. back: the
        packages view it was sent from (_back of the address, which the apply form's address
        keeps), where its way out without applying leads; None: the updates view."""
        back = _back(request.query_params.getlist("back"))
        result = kept["result"]
        blocked, required = service.update_gate(result["report"])
        threshold = result["report"].get("threshold")
        return page(
            request, "preview.html", status, preview_id=preview_id, error=error, back=back,
            carried="" if back is None else "?" + urlencode({"back": back}),
            project=_project(kept["project_id"]), section="updates",
            created_at=kept["created_at"],
            scope=_scope(result, kept["declared"], kept["declared_new"]),
            run_id=kept["run_id"], not_recorded=PREVIEW_NOT_RECORDED if kept["run_id"] is None
            else None, lines=_preview_lines(result["preview"], _clean),
            blocked=[_apply_item(item, _clean, _text_label, threshold) for item in blocked],
            blocked_reason=APPLY_REASON_LABELS["known_malicious_hit"],
            **_flow_context(kept),
            required=[_apply_item(item, _clean, _text_label, threshold) for item in required],
            changed=bool(result["report"]["results"]),
            npmrc=NPMRC_NO_INSTALL if result["preview"]["project_npmrc_ignored"] else None,
            modes=list(MODE_LABELS.items()), **_report(result["report"]),
        )  # fmt: skip

    def check_page(request: Request, kept: dict, preview_id: str, state: str) -> Response:
        """The page of an update check that is running or failed, at the address its preview
        will have. state: the check's state as the caller read it, once: its thread may end it
        meanwhile. Running: what the analyzer last reported and nothing more, no estimate and no
        clock; the page is read again every CHECK_REFRESH seconds (by the script in place, else
        by the browser). Failed: why, and the same check to send again, which is confirmed
        again."""
        back = _back(request.query_params.getlist("back"))
        progress = kept.get("progress")
        done, total, name, version = progress or (0, None, None, None)
        return page(
            request, "check.html", project=_project(kept["project_id"]), section="updates",
            preview_id=preview_id, state=state, names=kept["names"],
            created_at=kept["created_at"], error=kept.get("error"), back=back,
            carried="" if back is None else "?" + urlencode({"back": back}),
            analyzing=progress is not None, done=done, total=total, current=name,
            current_version=version, width=round(100 * done / total) if total else 0,
            refresh=CHECK_REFRESH, job_kind="update", job_url=f"/previews/{preview_id}",
            **_flow_context(kept),
        )  # fmt: skip

    def scan_job_page(request: Request, kept: dict, scan_id: str, state: str) -> Response:
        """The page of a scan sent with live=1 that is running or failed: check.html as for an
        update check, with job_kind "scan" and the stages its work reported (flow)."""
        found = _project(kept["project_id"])
        context = _flow_context(kept)
        # As an update check counts: the package the analyzer is on, index - 1 done before it.
        target = context["flow_target"] or {}
        done, total = (target.get("index") or 1) - 1, target.get("total")
        return page(
            request, "check.html", project=found, section="updates", preview_id=None,
            state=state, names=[], created_at=kept["created_at"], error=kept.get("error"),
            back=None, carried="", analyzing=bool(target), done=done, total=total,
            current=target.get("name"), current_version=target.get("after_version"),
            width=round(100 * done / total) if total else 0, refresh=CHECK_REFRESH,
            job_kind="scan", branch=kept.get("branch"), job_url=f"/scans/{scan_id}", **context,
        )  # fmt: skip

    def flow_of(run_id: int) -> dict:
        """The flow context of the live job of this process that recorded run_id, else none."""
        for kept in [*previews.values(), *scans.values()]:
            if kept.get("state") == "done" and kept.get("run_id") == run_id:
                return _flow_context(kept)
        return {"flow": None, "flow_target": None}

    def work(job: dict, path: Path, names: list[str], hold: history.Hold) -> None:
        """Run one update check to its end in its own thread and leave what came of it in job:
        the preview, or the message of its failure. progress is the analyzer's own report before
        each package (analysis.extractor): index - 1 packages are done by then. Whatever
        happens the check stops being the running one, and the next one may start (finish)."""

        def progress(index: int, total: int, change: dict) -> None:
            after = change.get("after") or {}
            job["progress"] = (index - 1, total, after.get("name"), after.get("version"))

        try:
            try:
                with flow.tracking(job["flow"]):
                    outcome = _run_preview(path, names, {**scan_options, "progress": progress})
            except Exception:  # nothing leaves a check running for ever
                outcome = PREVIEW_FAILED
            if isinstance(outcome, str):
                job["flow"].fail()  # before the state: a failed check shows where it stopped
                job["error"] = outcome
                job["state"] = "failed"
            else:
                result, new_package, new_lock, run_id = outcome
                job["flow"].finish()
                job.update(result=result, new_package=new_package, new_lock=new_lock,
                           run_id=run_id, created_at=_now(),
                           declared_new=_lock_declared(new_lock))  # fmt: skip
                job["state"] = "done"  # last: a reader of a done check finds all of it
        finally:
            finish(hold)

    def scan_work(job: dict, path: Path, hold: history.Hold, branch_plan=None) -> None:
        """Run one scan sent with live=1 to its end in its own thread (as work() does for an
        update check), leaving its report and run id, or its error, in job."""
        try:
            try:
                with flow.tracking(job["flow"]):
                    if branch_plan is None:
                        outcome = _run_scan(path, scan_options)
                    else:
                        flow.begin("lockfile")
                        outcome = preinstall.inspect(path, branch_plan, scan_options)
            except Exception:  # nothing leaves a scan running for ever
                outcome = SCAN_FAILED
            if isinstance(outcome, str):
                job["flow"].fail()
                job["error"] = outcome
                job["state"] = "failed"
            else:
                job["flow"].finish()
                job["report"], job["run_id"] = outcome
                job["state"] = "done"
        finally:
            finish(hold)

    async def check_update(request: Request) -> Response:
        """Check an update of a registered project, of everything or of the names given, as
        depbee update does without --apply (POST from its pages). Nothing of the project is
        written. The form as the pages send it runs nothing: its answer is the confirmation,
        what npm would be handed as package.json says now (_intended), with the form that sends
        the same again as confirmed. Only that one starts the check, in a thread of its own
        (work), and answers at once with the check's address: its progress, then the one place
        where its preview is reviewed and, by another POST, applied. A confirmed check sent
        twice (a double click, a resent form) opens the one that runs."""
        form = await read_form(request)
        if isinstance(form, Response):
            return form
        found = _project(request.path_params["project_id"])
        if found is None:
            return _text(404, "등록된 프로젝트가 아닙니다.")
        targets = form.get("packages", [""])
        if len(targets) != 1:
            return _text(400, "대상 이름 칸이 하나여야 합니다.")
        if len(targets[0]) > MAX_TARGETS:
            return page(request, "error.html", 400, project=found, section="updates",
                        message=TARGETS_TOO_LONG)  # fmt: skip
        # Only the empty field of the button that checks everything means everything: blanks
        # typed where names belong are no names, and never a check of the whole project.
        if targets[0] and not targets[0].split():
            return page(request, "error.html", 400, project=found, section="updates",
                        message=TARGETS_BLANK)  # fmt: skip
        if not _found(found["path"]):  # the registered path, checked as at registration
            return page(request, "error.html", 400, project=found, section="updates",
                        message=PROJECT_MISSING)  # fmt: skip
        names = list(dict.fromkeys(targets[0].split()))  # a name given twice is one target
        back = _back(form.get("back", []))
        dependencies, problem = _dependencies(found["path"])
        if form.get("confirm", []) != ["yes"]:
            return page(request, "confirm.html", project=found, section="updates", back=back,
                        busy=busy.locked(), underway=underway(found),
                        **_intended(found["path"], names, dependencies, problem))  # fmt: skip
        carried = "" if back is None else "?" + urlencode({"back": back})
        hold = await begin(found["id"], found["generation"])
        if hold == "gone":  # it left the list since this request read it
            return _text(404, "등록된 프로젝트가 아닙니다.")
        if hold == "busy":
            same = next((preview_id for preview_id, kept in kept_of(found)
                         if kept["state"] == "running" and kept["names"] == names), None)  # fmt: skip
            if same is not None:
                return RedirectResponse(f"/previews/{same}{carried}", 303)
            return stopped(request, 409, BUSY_TITLE, BUSY, BUSY_NOTE, found)
        try:
            preview_id = secrets.token_urlsafe(16)
            job = {"project_id": found["id"], "generation": found["generation"], "names": names,
                   "created_at": _now(), "state": "running", "progress": None,
                   "declared": _declared(found["path"], dependencies),
                   "flow": flow.Flow()}  # fmt: skip
            previews[preview_id] = job
            while len(previews) > KEPT_PREVIEWS:
                previews.popitem(last=False)
            threading.Thread(target=work, args=(job, Path(found["path"]), names, hold),
                             name="depbee-update-check").start()  # fmt: skip
        except BaseException:  # no thread took the lock and the hold over
            previews.pop(preview_id, None)
            finish(hold)
            raise
        return RedirectResponse(f"/previews/{preview_id}{carried}", 303)

    async def scan(request: Request) -> Response:
        """Scan against Git HEAD or the branch's last passing snapshot under the project hold."""
        form = await read_form(request)
        if isinstance(form, Response):
            return form
        found = _project(request.path_params["project_id"])
        if found is None:
            return _text(404, "등록된 프로젝트가 아닙니다.")
        if not _found(found["path"]):  # the registered path, checked as at registration
            return page(request, "error.html", 400, project=found, section="updates",
                        message=PROJECT_MISSING, title=SCAN_TITLE)  # fmt: skip
        hold = await begin(found["id"], found["generation"])
        if hold == "gone":  # it left the list since this request read it
            return _text(404, "등록된 프로젝트가 아닙니다.")
        if hold == "busy":
            return stopped(request, 409, BUSY_TITLE, BUSY, BUSY_NOTE, found)
        branch_plan = None
        if request.url.path.endswith("/preinstall"):
            try:
                problem = _lock_problem(found["path"])
                if problem:
                    raise GuardError(problem)
                branch_plan = await run_in_threadpool(preinstall.plan, found)
                if form.get("snapshot") != [branch_plan["token"]]:
                    raise GuardError("브랜치나 검사 대상이 바뀌었습니다. 프로젝트 화면을 새로고침하세요.")
            except (GuardError, OSError, ValueError, RecursionError) as exc:
                finish(hold)
                return stopped(request, 409, "설치 전 검사", str(exc), None, found)
            except BaseException:
                finish(hold)
                raise
        if branch_plan is not None or form.get("live", []) == ["1"]:
            try:
                scan_id = secrets.token_urlsafe(16)
                scans[scan_id] = {"project_id": found["id"], "generation": found["generation"],
                                  "branch": branch_plan["branch"] if branch_plan else None,
                                  "created_at": _now(), "state": "running",
                                  "flow": flow.Flow()}  # fmt: skip
                while len(scans) > KEPT_PREVIEWS:
                    scans.popitem(last=False)
                threading.Thread(target=scan_work, args=(scans[scan_id], Path(found["path"]), hold, branch_plan),
                                 name="depbee-scan").start()  # fmt: skip
            except BaseException:  # no thread took the lock and the hold over
                scans.pop(scan_id, None)
                finish(hold)
                raise
            return RedirectResponse(f"/scans/{scan_id}", 303)
        try:
            outcome = await run_in_threadpool(_run_scan, Path(found["path"]), scan_options)
        finally:
            finish(hold)
        if isinstance(outcome, str):
            return page(request, "error.html", 400, project=found, section="updates",
                        message=outcome, title=SCAN_TITLE)  # fmt: skip
        report, run_id = outcome
        if run_id is None:  # the result is not hidden when it could not be recorded
            return finished(request, "scanned.html", found, not_recorded=SCAN_NOT_RECORDED,
                            **_report(report))  # fmt: skip
        return RedirectResponse(f"/runs/{run_id}", 303)

    async def check_inventory(request: Request) -> Response:
        """Match every version the registered project's package-lock.json installs against the
        known malicious index (service.check_installed; POST from the project's head), record it
        and open its stored page. It reads the lockfile and the index alone, writes nothing of
        the project and runs no npm, so it neither waits for nor stops a check, a scan or an
        apply that runs (busy). The lockfile is checked as the packages view reads it on each
        POST (_lock_problem), and the result is recorded only for the registration it was
        asked for (its generation). A result that could not be recorded is shown here once,
        also when the rail cannot be read then (finished)."""
        form = await read_form(request)
        if isinstance(form, Response):
            return form
        found = _project(request.path_params["project_id"])
        if found is None:
            return _text(404, "등록된 프로젝트가 아닙니다.")
        outcome = await run_in_threadpool(_run_inventory, found,
                                          scan_options.get("known_malicious_dir"))  # fmt: skip
        if isinstance(outcome, str):
            return finished(request, "error.html", found, 400, section="history",
                            message=outcome, title=INVENTORY_TITLE)  # fmt: skip
        summary, inventory_id = outcome
        if inventory_id is None:
            return finished(request, "inventory.html", found, section="history",
                            inventory_id=None, not_recorded=INVENTORY_NOT_RECORDED,
                            **_inventory_view(summary))  # fmt: skip
        return RedirectResponse(f"/inventories/{inventory_id}", 303)

    def show_inventory(request: Request) -> Response:
        inventory_id = request.path_params["inventory_id"]
        stored = history.get_inventory(inventory_id) if inventory_id <= MAX_ID else None
        if stored is None:
            return _text(404, "저장된 확인 기록이 아닙니다.")
        return page(request, "inventory.html", project=_project(stored["project_id"]),
                    section="history", inventory_id=inventory_id, not_recorded=None,
                    **_inventory_view(stored["summary"]))  # fmt: skip

    def show_scan(request: Request) -> Response:
        """A scan sent with live=1: its stages while it runs, its error, or once done its stored
        run (or the result itself when it could not be recorded)."""
        scan_id = request.path_params["scan_id"]
        kept = scans.get(scan_id)
        found = None if kept is None else _project(kept["project_id"])
        if found is None or found["generation"] != kept["generation"]:
            scans.pop(scan_id, None)
            return stopped(request, 404, SCAN_GONE_TITLE, SCAN_GONE, None)
        state = kept["state"]  # read once: the scan's thread may end it meanwhile
        if state != "done":
            return scan_job_page(request, kept, scan_id, state)
        if kept["run_id"] is not None:
            return RedirectResponse(f"/runs/{kept['run_id']}", 303)
        return finished(request, "scanned.html", found, not_recorded=SCAN_NOT_RECORDED,
                        **_flow_context(kept), **_report(kept["report"]))  # fmt: skip

    def show_preview(request: Request) -> Response:
        preview_id = request.path_params["preview_id"]
        kept = previews.get(preview_id)
        if kept is None or registered(preview_id, kept) is None:
            return stopped(request, 404, PREVIEW_GONE_TITLE, PREVIEW_GONE, None)
        state = kept["state"]  # read once: the check's thread may end it meanwhile
        if state != "done":
            return check_page(request, kept, preview_id, state)
        return preview_page(request, kept, preview_id)

    async def apply(request: Request) -> Response:
        """Apply a kept preview once: the preview leaves memory before the service runs, so a
        reload or a resent form finds nothing to apply."""
        form = await read_form(request)
        if isinstance(form, Response):
            return form
        preview_id = request.path_params["preview_id"]
        kept = previews.get(preview_id)
        if kept is None or registered(preview_id, kept) is None:
            return stopped(request, 404, PREVIEW_GONE_TITLE, PREVIEW_GONE, None)
        if kept["state"] != "done":
            return stopped(request, 409, PREVIEW_GONE_TITLE, CHECK_UNFINISHED, None)
        modes = form.get("mode", [])
        if len(modes) != 1 or modes[0] not in service.APPLY_MODES:
            return preview_page(request, kept, preview_id, 400, CHOOSE_MODE)
        mode, confirmed = modes[0], form.get("confirm", []) == ["yes"]
        _, required = service.update_gate(kept["result"]["report"])
        if required and not confirmed:
            return preview_page(request, kept, preview_id, 400, CONFIRM_NEEDED)
        if mode == "install" and kept["result"]["preview"]["project_npmrc_ignored"]:
            return preview_page(request, kept, preview_id, 400, NPMRC_NO_INSTALL)
        found = _project(kept["project_id"])
        if found is None or not _found(found["path"]):
            return page(request, "error.html", 400, project=found, section="updates",
                        message=PROJECT_MISSING)  # fmt: skip
        # The hold is asked for at the generation the preview was checked at, not the one the
        # project has now: a project that left the list since is refused under the hold, also
        # when the same folder is registered again.
        hold = await begin(kept["project_id"], kept["generation"])
        if hold == "gone":
            previews.pop(preview_id, None)
            return stopped(request, 404, PREVIEW_GONE_TITLE, PREVIEW_GONE, None)
        if hold == "busy":
            return stopped(request, 409, BUSY_TITLE, BUSY, BUSY_NOTE, found)
        try:
            kept = previews.pop(preview_id, None)
            if kept is None:
                return stopped(request, 404, PREVIEW_GONE_TITLE, PREVIEW_GONE, None, found)
            outcome = await run_in_threadpool(_run_apply, Path(found["path"]), kept, mode,
                                              confirmed)  # fmt: skip
        finally:
            finish(hold)
        if isinstance(outcome, str):  # the preview is used up: this page says to look at the files
            return finished(request, "error.html", found, 500, message=outcome)
        applied, recorded = outcome
        return finished(
            request, "applied.html", found,
            run_id=kept["run_id"] if recorded else None,
            not_recorded=None if recorded else (
                APPLY_NOT_RECORDED if kept["run_id"] is not None else PREVIEW_NOT_RECORDED),
            apply=_apply_view(applied, CONFIRMED_HERE, RETRY_HERE,
                              kept["result"]["report"].get("threshold")),
        )  # fmt: skip

    def model(request: Request) -> Response:
        return page(request, "model.html", section="model", models=_models(),
                    limits=MODEL_LIMITS)  # fmt: skip

    def help_page(request: Request) -> Response:
        return page(request, "help.html", section="help")

    async def choose_theme(request: Request) -> Response:
        """The rail's theme form (theme.py): save the theme chosen and go back to the page the
        form was on (_way_back). A theme that cannot be saved leaves the one there was, and the
        page says so. Nothing else waits for this: it runs while a check runs."""
        form = await read_form(request)
        if isinstance(form, Response):
            return form
        given, back = form.get("theme", []), form.get("back", [])
        if len(given) != 1 or given[0] not in theme.THEMES or len(back) > 1:
            return _text(400, "화면 테마를 확인하세요.")
        try:
            await run_in_threadpool(theme.save, given[0])
        except (OSError, GuardError, RuntimeError):
            return page(request, "error.html", 503, title=THEME_FAILED_TITLE,
                        message=THEME_FAILED, note="")  # fmt: skip
        return RedirectResponse(_way_back(back[0] if back else ""), 303)

    def asset(name: str, media_type: str):
        """The handler of one file of static/ (STYLES, SCRIPT, fonts/ FONTS): the file is the
        route's own."""

        def served(request: Request) -> Response:
            file = importlib.resources.files("depbee.dashboard").joinpath(
                "static", *name.split("/")
            )
            return Response(file.read_bytes(), media_type=media_type)

        return served

    def icon(request: Request) -> Response:
        return Response(ICON, media_type="image/svg+xml")

    def failed(request: Request, exc: Exception) -> Response:
        # No exception text: it can hold paths or package strings.
        return _text(500, "요청을 처리하지 못했습니다(이력 데이터베이스나 파일을 읽지 못함).")

    app = Starlette(
        routes=[
            Route("/", home),
            Route("/projects/pick", pick, methods=["POST"]),
            Route("/projects/{project_id:int}", project),
            Route("/projects/{project_id:int}/updates", updates),
            Route("/projects/{project_id:int}/history", project_history),
            Route("/projects/{project_id:int}/unregister", unregister, methods=["GET", "POST"]),
            Route("/projects/{project_id:int}/previews", check_update, methods=["POST"]),
            Route("/projects/{project_id:int}/scans", scan, methods=["POST"]),
            Route("/projects/{project_id:int}/preinstall", scan, methods=["POST"]),
            Route("/projects/{project_id:int}/inventories", check_inventory, methods=["POST"]),
            Route("/inventories/{inventory_id:int}", show_inventory),
            Route("/scans/{scan_id}", show_scan),
            Route("/previews/{preview_id}", show_preview),
            Route("/previews/{preview_id}/apply", apply, methods=["POST"]),
            Route("/runs/{run_id:int}", run),
            Route("/model", model),
            Route("/help", help_page),
            Route("/theme", choose_theme, methods=["POST"]),
            *(Route(f"/static/{name}", asset(name, "text/css; charset=utf-8")) for name in STYLES),
            Route(f"/static/{SCRIPT}", asset(SCRIPT, "text/javascript; charset=utf-8")),
            *(
                Route(f"/static/fonts/{name}", asset(f"fonts/{name}", "font/woff2"))
                for name in FONTS
            ),
            Route("/static/icon.svg", icon),
        ],
        exception_handlers={Exception: failed},
        max_body_size=MAX_BODY,
    )
    app.router.redirect_slashes = False  # one address per page, and no redirect to a full URL
    return Guard(app, port)


def _found(path: str) -> bool:
    """The registered folder still exists, looked at as at registration (no share or device)."""
    try:
        real = mcp._unlinked(mcp._local_path(path, "project"), "project")
        return real is not None and stat.S_ISDIR(real.stat().st_mode)
    except (GuardError, OSError, ValueError):
        return False


def _registration_problem(text: str) -> str | None:
    """A REGISTER_ERRORS key, or None for an absolute local folder with a regular
    package-lock.json file. The MCP path checks: shares, device paths, reserved names and links
    to them are refused before anything behind them is touched."""
    if len(text) > MAX_PATH:
        return "long"
    try:
        path = mcp._local_path(text, "path")
    except GuardError:
        return "local"
    if not path.is_absolute():
        return "absolute"
    try:
        folder = mcp._unlinked(path, "path")
        if folder is None or not stat.S_ISDIR(folder.stat().st_mode):
            return "folder"
        lock = mcp._unlinked(path / "package-lock.json", "package-lock.json")
        if lock is None or not stat.S_ISREG(lock.stat().st_mode):
            return "lockfile"
    except GuardError:
        return "link"
    except (OSError, ValueError):
        return "unreadable"
    return None


def _way_back(given: str) -> str:
    """The address the theme form goes back to: given, when it is a page of this console that a
    GET opens (PAGES, with the query it had), else the console's first page. Never another site
    (a page's address starts with one slash, so "//host" is none), a form's own address or a
    file."""
    if len(unquote(given)) > MAX_BACK or not given.isprintable() or "\\" in given or "#" in given:
        return "/"
    return given if PAGES.fullmatch(given.partition("?")[0]) else "/"


def _project(project_id: int) -> dict | None:
    return next((p for p in history.list_projects() if p["id"] == project_id), None)


def _short_path(path: str) -> str:
    """A registered path as the overview and a project's head show it: "…", its separator and
    its last three folders, or the path itself when it has no more than three below its drive
    or root. A path is a Windows one by its drive or its UNC "\\\\", else a POSIX one,
    where a backslash is part of a folder's name. The separator shown is the one
    the path is written with; the whole path is on hover (title) and on project management."""
    windows = re.match(r"[A-Za-z]:|\\\\", path) is not None
    pure = PureWindowsPath(path) if windows else PurePosixPath(path)
    parts = pure.parts[1:] if pure.anchor else pure.parts
    if len(parts) <= 3:
        return path
    separator = "\\" if windows and "\\" in path else "/"
    return "…" + separator + separator.join(parts[-3:])


def _names(paths: list[str]) -> list[str]:
    """A tab name per registered path: the folder name, with as many parent folders in front as
    it takes to tell it from every other registered path, joined with "/" (a backslash is drawn
    as a won sign by Korean fonts); the path itself if it takes all of it. Names are compared as
    the OS compares paths, so folders that differ only in case on Windows count as the same
    name."""
    folded = [Path(os.path.normcase(path)).parts for path in paths]
    names = []
    for index, path in enumerate(paths):
        parts, own, depth = Path(path).parts, folded[index], 1
        while depth < len(own) and any(
            other[-depth:] == own[-depth:] for at, other in enumerate(folded) if at != index
        ):
            depth += 1
        names.append("/".join(parts[-depth:]) if depth < len(parts) else path)
    return names


def _tabs(current: dict | None, recent: int = 1) -> list[dict]:
    """Every registered project as a tab of the console, in registration order: the project
    with its name (_names), whether its folder is still there, its latest runs (recent of them,
    as _run_row), its newest installed-version check (inventory, None without one) and the
    hexagon mark, words, rail word and rail counts (tally) of its state, with the record the
    state comes from (source: run or inventory). Never a new verdict.

    The state is a missing folder first. Then a known malicious match that no later check has
    settled (history.latest_inventories): a check that could not look every location up does
    not undo it, nor does a scan or an update, which look at changed versions only. Else the
    newest run's or the newest check's, whichever is more severe (_severity), the newer of the
    two when they are alike: a check that looked nothing up is never hidden behind an older
    pass. The rail's counts are those of that record: a run's risks and holds, or a check's
    matched and unchecked locations."""
    projects = history.list_projects()
    checks = history.latest_inventories()
    tabs = []
    for project, name in zip(projects, _names([p["path"] for p in projects]), strict=True):
        runs = history.list_runs(project["id"], recent)
        found = _found(project["path"])
        check = checks.get(project["id"])
        if check is not None:
            check = {**check, **dict(zip(("cell", "label"),
                                         _inventory_mark(check["status"], check["counts"]),
                                         strict=True))}  # fmt: skip
        run = runs[0] if runs else None
        idle = run is not None and _idle(run["status"], run["counts"])
        if run is None:
            run_cell, run_state = "none", "실행 기록 없음"
        elif idle:
            run_cell, run_state = "none", f"최근 실행 {NOTHING_INSPECTED}"
        else:
            run_cell, short = TAB_STATES.get(run["status"]) or ("none", "알 수 없음")
            run_state = f"최근 실행 {short}"
        settled = check["settled"] if check is not None else None
        unresolved = settled is not None and settled["status"] == "hit"
        source, word = "run", NOTHING_INSPECTED if idle else None
        cell, state = run_cell, run_state
        if not found:
            cell, state, source = "gone", "폴더를 찾을 수 없음", "run"
        elif unresolved:
            source, cell, word = "inventory", "risk", "기지 악성"
            state = (f"{INVENTORY_KIND} {check['label']}" if settled["id"] == check["id"]
                     else f"{INVENTORY_KIND} 기지 악성 일치 미해소, 최근 확인 {check['label']}")  # fmt: skip
        elif check is not None and (
            run is None
            or (_severity(check["cell"]), check["created_at"])
            > (_severity(run_cell), run["created_at"])
        ):
            source, cell, state = "inventory", check["cell"], f"{INVENTORY_KIND} {check['label']}"
            word = INVENTORY_WORDS.get((check["status"], check["cell"]), "알 수 없음")
        if source == "inventory":
            unchecked = check["counts"].get("unchecked", 0) + check["counts"].get("failed", 0)
            hits = settled["counts"].get("hit", 0) if unresolved else 0
            tally = (hits, unchecked, "기지 악성", "미확인")
        else:
            counts = run["counts"] if run is not None else {"flagged": 0, "incomplete": 0}
            tally = (counts["flagged"], counts["incomplete"], "위험", "보류")
        tabs.append({
            **project, "name": name, "found": found, "cell": cell, "state": state,
            "idle": idle and source == "run", "word": word, "inventory": check,
            "source": source, "tally": tally, "runs": [_run_row(run) for run in runs],
            "current": current is not None and project["id"] == current["id"],
        })  # fmt: skip
    return tabs


def _severity(cell: str) -> int:
    """How much a mark asks for a look (_tabs): a risk, then a hold, then anything else."""
    return {"risk": 2, "hold": 1}.get(cell, 0)


def _lone_tab(found: dict) -> dict:
    """The tab of a registered project when neither the other projects nor its runs can be read
    from the history (_tabs failed): its folder's name alone, and the mark and word of a result
    that is unknown (base.html), since it may have runs."""
    return {**found, "name": _names([found["path"]])[0], "found": True, "cell": "none",
            "state": RAIL_UNREAD_STATE, "runs": [], "current": True, "idle": False,
            "word": None, "inventory": None, "source": "run", "tally": (0, 0, "위험", "보류")}  # fmt: skip


def _head(found: dict, dependencies: list[dict], problem: str | None, state: dict,
          runs: int | None = None) -> dict:  # fmt: skip
    """How many each view of a project holds, for its head's links: packages, the lockfile's
    entries (None when it cannot be read); updates, the current candidates (_update_state);
    history, the stored runs and installed-version checks (counted here unless given). full: whether a current check covers
    everything, so the head's check button says it checks again."""
    if runs is None:
        runs = history.count_runs(found["id"]) + len(history.list_inventories(found["id"]))
    return {"packages": None if problem else len(dependencies), "updates": len(state["rows"]),
            "history": runs, "full": state["full"] is not None}  # fmt: skip


def _rail(tabs: list[dict]) -> list[dict]:
    """The tabs (_tabs) in the rail's order (RAIL_ORDER), each state in registration order. The
    state is the tab's, a stored status (a none mark with a run is a result that is unknown):
    the rail hashes no file, so "파일 바뀜" is the overview's alone."""

    def state(tab: dict) -> str:
        if tab.get("idle"):  # its newest run inspected no version: as one never checked
            return "none"
        return "unknown" if tab["cell"] == "none" and tab["runs"] else tab["cell"]

    return sorted(tabs, key=lambda tab: RAIL_ORDER.index(state(tab)))


def _portfolio(tabs: list[dict]) -> list[dict]:
    """The overview's row of each registered project (tabs: _tabs()): its id, name, path and
    whether its folder is found, with what the history says of it.

    run: its newest run, a scan or an update preview alike (a _run_row(), None without one).
    state: that run's stored status as one of STATES, with cell and label: gone for a folder
    that is not found, whatever was stored; none without a run; stale for an update preview
    that the project's files no longer are (_stale); unknown for a status that is not one of
    the three a report has. Never a new verdict.

    attempt: its most recently recorded apply, whatever the outcome (history.latest_applies):
    {run_id, created_at, mode, outcome and reason worded as in the history view, cell, applied
    (it changed the files)}, None if nothing was ever tried. success: the last apply that did
    change the files, {run_id, created_at}, only when the newest attempt is not that one.

    The newest run is the one the tab already has, and both kinds of apply are read once for
    all the projects. Only stored run and apply columns are read, no report or apply document;
    the two project files are hashed only for a project whose newest run is an update preview.

    known: a known malicious match that no later check settled; inventory: the newest check is
    what the tab shows (_tabs), with its mark and words. at: when the shown state was
    recorded, for those two the newest check's; inventory: the tab's."""
    portfolio = []
    attempts, successes = history.latest_applies(applied=False), history.latest_applies()
    for tab in tabs:
        run = tab["runs"][0] if tab["runs"] else None
        check = tab.get("inventory")
        attempt, success = attempts.get(tab["id"]), successes.get(tab["id"])
        if not tab["found"]:
            state = "gone"
        elif tab.get("source") == "inventory":
            state = "known" if tab["cell"] == "risk" else "inventory"
        elif run is None:
            state = "none"
        elif tab["cell"] == "none" and not tab.get("idle"):  # a status none of TAB_STATES
            state = "unknown"
        elif run["preview"] and _stale(tab, run["id"], success):
            state = "stale"
        elif tab.get("idle"):
            state = "idle"
        else:
            state = tab["cell"]
        cell, label, _ = STATES[state]
        if state in ("known", "inventory"):  # the tab's mark and words (_tabs)
            cell, label = tab["cell"], tab["state"]
        at = check["created_at"] if state in ("known", "inventory") else run and run["created_at"]
        row = {**{key: tab[key] for key in ("id", "name", "path", "found")},
               "state": state, "cell": cell, "label": label, "run": run, "at": at,
               "inventory": check, "attempt": None, "success": None}  # fmt: skip
        if attempt is not None:
            applied = attempt["outcome"] == "applied"
            reason = attempt["reason"]
            row["attempt"] = {
                "run_id": attempt["run_id"], "created_at": attempt["created_at"],
                "mode": _text_label(MODE_LABELS, attempt["mode"]),
                "outcome": _text_label(OUTCOME_LABELS, attempt["outcome"]),
                "reason": None if reason is None else _text_label(DASHBOARD_REASONS, reason),
                "cell": APPLY_CELLS.get(attempt["outcome"], "none"), "applied": applied,
            }  # fmt: skip
            if not applied and success is not None:
                row["success"] = {key: success[key] for key in ("run_id", "created_at")}
        portfolio.append(row)
    return portfolio


def _stale(project: dict, run_id: int, applied: dict | None) -> bool:
    """Whether the project's package.json and package-lock.json are no longer the files that
    its newest run, the update preview run_id, says something of: neither the two files it was
    made from (history.list_previews finds it first among the previews of the files as they
    are now) nor the two that applying it left (applied: the project's last apply that changed
    its files, history.latest_applies). A file that cannot be read is not one of those either.
    A scan stores no hash of its files, so this is never asked of one."""
    now = (_sha256(project["path"], "package.json"), _sha256(project["path"], "package-lock.json"))
    if None in now:
        return True
    current = history.list_previews(project["id"], *now)
    if current and current[0]["id"] == run_id:
        return False
    if applied is None or applied["run_id"] != run_id:
        return True
    left = (applied["new_package_json_sha256"] or applied["package_json_sha256"],
            applied["new_package_lock_sha256"])  # fmt: skip
    return left != now


def _chart(portfolio: list[dict]) -> list[dict]:
    """The overview's chart: how many of the registered projects are in each state of STATES,
    in that order, as {key, cell, label, count}. A state that says something went wrong with
    the folder or the files is listed only while a project is in it."""
    counts = Counter(row["state"] for row in portfolio)
    return [{"key": key, "cell": cell, "label": label, "count": counts[key]}
            for key, (cell, label, always) in STATES.items() if always or counts[key]]  # fmt: skip


def _sha256(folder: str, name: str) -> str | None:
    """SHA-256 of the regular file name in a registered folder, reached as at registration; None
    if it is not there, cannot be read or is larger than any file depbee previews."""
    try:
        real = mcp._unlinked(mcp._local_path(folder, "project") / name, name)
        if real is None:
            return None
        mode = real.stat()
        if not stat.S_ISREG(mode.st_mode) or mode.st_size > MAX_JSON_BYTES:
            return None
        with real.open("rb") as stream:
            return hashlib.file_digest(stream, "sha256").hexdigest()
    except (GuardError, OSError, ValueError):
        return None


def _made_from(preview: object) -> tuple:
    """The SHA-256 of the package.json and package-lock.json an update preview was made from."""
    if not isinstance(preview, dict):
        return (None, None)
    return (preview.get("package_json_sha256"), preview.get("package_lock_sha256"))


def _update_state(project: dict) -> dict:
    """What the history says about updating the project's files as they are now; nothing here
    runs npm or reaches the network. Only this project's update previews made from package.json
    and package-lock.json with the SHA-256 they have now count as current checks, however many
    other runs came after them (history.list_previews; _candidates): a result from other files
    or from another project is never a current candidate. now: the two hashes (None for a file
    that cannot be read); last: the newest update preview when the files can be read and none
    is current."""
    now = (_sha256(project["path"], "package.json"), _sha256(project["path"], "package-lock.json"))
    readable = None not in now
    checks = history.list_previews(project["id"], *now) if readable else []
    newest = (
        history.list_runs(project["id"], 1, "update_preview") if readable and not checks else []
    )
    return {"now": now, "readable": readable, "last": newest[0] if newest else None,
            **_candidates(checks)}  # fmt: skip


def _candidates(checks: list[dict]) -> dict:
    """The update candidates of current checks (history.list_previews: newest first, down to
    the newest check of everything). Each lockfile location takes the newest check that covers
    it. A check covers the locations of its result rows, its targets' own locations
    (node_modules/<name>) and, without targets, every location; a covered location without a
    row has no candidate. Locations are compared as the lockfile and the reports spell them. A
    stored location is that spelling unless it holds ESCAPED_SURROGATE, and only a check with
    such a stored location has its locations read from its stored report.

    Only a check that covers a location no newer check covers is used, and beyond that only the
    stored reports of the used checks with a candidate row are read (history.get_run). checks:
    {id, created_at, targets (the names, None for everything)} of the checks used, newest
    first; rows: _result() views in the report order (D-13) with before, after, the run and the
    row's position in its report (the anchor on the run page), and model_id, threshold and
    list_as_of (of the known malicious list) as that report stores them, None for what it does
    not say; covered: the locations the used checks cover; full: the check of everything among
    them (as in checks), None if only named packages were checked; summary: the counts as the
    text output words them, None without a row."""
    reports = {}  # run -> its stored report, read once

    def report_of(run_id: int) -> dict:
        if run_id not in reports:
            reports[run_id] = history.get_run(run_id)["report"]
        return reports[run_id]

    owners = {}  # location -> (run of the newest check that covers it, its row's position or None)
    listed = []
    for check in checks:
        targets = check["targets"]
        names = [n for n in targets if isinstance(n, str)] if isinstance(targets, list) else []
        locations = check["locations"]
        if any(isinstance(place, str) and ESCAPED_SURROGATE in place for place in locations):
            locations = [row["location"] for row in report_of(check["id"])["results"]]
        for position, location in enumerate(locations):
            owners.setdefault(location, (check["id"], position))
        for name in names:
            owners.setdefault(f"node_modules/{name}", (check["id"], None))
        # Joined here: a filter's safe string would be escaped twice after _finalize.
        listed.append({"id": check["id"], "created_at": check["created_at"],
                       "targets": None if targets is None else ", ".join(names)})  # fmt: skip
    used = {run_id for run_id, _ in owners.values()}
    shown = [check for check in listed if check["id"] in used or check["targets"] is None]
    positions = {}  # run -> the positions of its candidate rows, in report order
    for run_id, position in owners.values():
        if position is not None:
            positions.setdefault(run_id, []).append(position)
    picked = {}  # id(a candidate's report row) -> its run, its position and its report
    for run_id, wanted in positions.items():
        report = report_of(run_id)
        for position in wanted:
            picked[id(report["results"][position])] = (run_id, position, report)
    raw = _ordered([report["results"][position] for _, position, report in picked.values()])
    rows = []
    for row in raw:
        run_id, position, report = picked[id(row)]
        detectors = report.get("detectors")
        known = detectors.get("known_malicious") if isinstance(detectors, dict) else None
        rows.append({**_result(row, report), "before": row["before_version"],
                     "after": row["after_version"], "run_id": run_id, "position": position,
                     "model_id": report.get("model_id"), "threshold": report.get("threshold"),
                     "list_as_of": known.get("list_as_of") if isinstance(known, dict) else None,
                     })  # fmt: skip
    full = shown[-1] if shown and shown[-1]["targets"] is None else None
    return {"checks": shown, "rows": rows, "covered": set(owners), "full": full,
            "summary": _summary(raw, False) if raw else None}  # fmt: skip


def _selected(params, shown: list[dict]) -> dict | None:
    """The update candidate a view opens beside its list: one of shown, the candidate rows the
    view lists (_candidates rows, in the view's order). It is the row whose run and position the
    item query names, written <run id>.<position> as in the row's link to its report; else the
    first row shown, None when the view shows none.

    The query is only compared as text with the keys of the rows shown: it is never read as a
    number and nothing is looked up by it. So an item that is repeated, malformed, of a check
    of other files or of another project, or of a row the view's filter leaves out is the same
    as no item."""
    given = params.getlist("item")
    first = shown[0] if shown else None
    if len(given) != 1:
        return first
    return next((row for row in shown if f"{row['run_id']}.{row['position']}" == given[0]), first)


def _crosses(start: tuple, end: tuple, box: tuple) -> bool:
    """Whether the straight line from start to end, (x, y) points, passes through box, (left,
    top, right, bottom): the part of it inside each edge, clipped in turn (Liang and Barsky)."""
    (x1, y1), (x2, y2) = start, end
    left, top, right, bottom = box
    dx, dy = x2 - x1, y2 - y1
    low, high = 0.0, 1.0
    for step, room in ((-dx, x1 - left), (dx, right - x1), (-dy, y1 - top), (dy, bottom - y1)):
        if step == 0:
            if room < 0:
                return False
            continue
        cut = room / step
        if step < 0:
            low = max(low, cut)
        else:
            high = min(high, cut)
        if low > high:
            return False
    return True


def _score_chart(entries: list[dict]) -> dict | None:
    """The history view's chart of the peak ML score of each run (history.list_run_scores
    entries, newest first), drawn on a 440 by 160 box: runs from the oldest on the left (x 44 to
    420), scores from 0 at y 125 to 1 at y 15. None for fewer than two runs: the table is enough.

    points (oldest first): x, y (None for a run without a score), id, score, threshold (each
    None unless a number from 0 to 1), label (the score as the score filter words it, against
    that run's threshold) and over (at or over that threshold). segments: the polyline points
    of each unbroken stretch of scored runs. threshold: the y of the one threshold every run
    shares, else None and ticks: the x and y of each run's own. inline: whether the values of
    the points over their threshold fit beside them (else the page lists them under the chart).
    summary: the chart said in words, for its aria-label, from the stored scores."""
    if len(entries) < 2:
        return None

    def number(value: object) -> float | None:
        if isinstance(value, bool) or not isinstance(value, int | float) or not 0 <= value <= 1:
            return None
        return value

    def spot(value: float) -> float | int:
        value = round(value, 2)
        return int(value) if value == int(value) else value

    runs = entries[::-1]
    step = (420 - 44) / (len(runs) - 1)
    points, segments, line = [], [], []
    for index, run in enumerate(runs):
        score, threshold = number(run["peak_score"]), number(run["threshold"])
        x = spot(44 + index * step)
        y = None if score is None else spot(125 - score * 110)
        points.append({
            "x": x, "y": y, "id": run["id"], "score": score, "threshold": threshold,
            "label": "점수 없음" if score is None else score_text(score, run["threshold"]),
            "over": score is not None and threshold is not None and score >= threshold,
        })  # fmt: skip
        if y is None:
            if line:
                segments.append(" ".join(line))
            line = []
        else:
            line.append(f"{x},{y}")
    if line:
        segments.append(" ".join(line))
    shared = {point["threshold"] for point in points}
    threshold = next(iter(shared)) if len(shared) == 1 else None
    ticks = [] if threshold is not None else [
        {"x": point["x"], "y": spot(125 - point["threshold"] * 110)}
        for point in points if point["threshold"] is not None
    ]  # fmt: skip
    # A value is drawn over its point in 12px mono, about 7.3 units a character: centred, or
    # from the point where centring would reach the value axis's labels (x under 40), or up to
    # the point where it would pass the box's right end. The values are drawn where no two of
    # them meet; else the page lists them under the chart.
    labelled = [point for point in points if point["over"]]
    spans = []
    for point in labelled:
        width = len(point["label"]) * 7.3
        if point["x"] - width / 2 < 40:
            point["anchor"], point["lx"] = "start", spot(point["x"] - 3)
            spans.append((point["lx"], point["lx"] + width))
        elif point["x"] + width / 2 > 440:
            point["anchor"], point["lx"] = "end", spot(point["x"] + 3)
            spans.append((point["lx"] - width, point["lx"]))
        else:
            point["anchor"], point["lx"] = "middle", point["x"]
            spans.append((point["x"] - width / 2, point["x"] + width / 2))
    # A value clears every other run's point (4 units of radius and some room) and every
    # stretch of the line too: its text stands from 20 to 4 units above its point (baseline 9
    # above it; a browser's box for the text reaches about 4 above), and a line through it would
    # read as struck out.
    xs = [point["x"] for point in points]
    pieces = [
        ((a["x"], a["y"]), (b["x"], b["y"]))
        for a, b in zip(points, points[1:], strict=False)
        if a["y"] is not None and b["y"] is not None
    ]
    boxes = [
        (left - 1, point["y"] - 20, right + 1, point["y"] - 4)
        for point, (left, right) in zip(labelled, spans, strict=True)
    ]
    inline = (
        all(left >= 37 and right <= 443 for left, right in spans)
        and all(
            later[0] - earlier[1] >= 6 for earlier, later in zip(spans, spans[1:], strict=False)
        )
        and all(
            not left - 6 < x < right + 6
            for point, (left, right) in zip(labelled, spans, strict=True)
            for x in xs
            if x != point["x"]
        )
        and not any(_crosses(start, end, box) for start, end in pieces for box in boxes)
    )
    # The run numbers under the axis: every k-th where they would meet, the newest always; the
    # two ends lean inwards where centring would cross the box, and a shown number that would
    # still meet the one after it is left out.
    widths = [len(f"#{point['id']}") * 7.3 for point in points]
    every = max(1, math.ceil((max(widths) + 6) / step))
    for index, point in enumerate(points):
        point["tick"] = (len(points) - 1 - index) % every == 0
        point["tick_anchor"], point["tx"] = "middle", point["x"]
    if points[0]["x"] - widths[0] / 2 < 0:
        points[0]["tick_anchor"] = "start"
    if points[-1]["x"] + widths[-1] / 2 > 440:
        points[-1]["tick_anchor"] = "end"

    def span(index: int) -> tuple[float, float]:
        point, width = points[index], widths[index]
        left = {"start": point["tx"], "end": point["tx"] - width}.get(
            point["tick_anchor"], point["tx"] - width / 2
        )
        return left, left + width

    after = None
    for index in range(len(points) - 1, -1, -1):
        if points[index]["tick"]:
            if after is not None and span(index)[1] + 6 > span(after)[0]:
                points[index]["tick"] = False
            else:
                after = index
    scored = [point for point in points if point["score"] is not None]
    compared = [point for point in scored if point["threshold"] is not None]
    summary = f"최근 {len(points)}회 실행의 최고 ML 위험 점수"
    if scored:
        top = max(scored, key=lambda point: point["score"])
        summary += f", 가장 높은 값은 실행 #{top['id']}의 {top['label']}"
    if compared:
        summary += f", 판정 기준 이상 {len(labelled)}회"
    if len(compared) < len(scored):
        summary += f", 기준을 비교할 수 없는 실행 {len(scored) - len(compared)}회"
    if len(scored) < len(points):
        summary += f", 점수 없는 실행 {len(points) - len(scored)}회"
    return {"width": 440, "height": 160, "points": points, "segments": segments,
            "threshold": None if threshold is None else spot(125 - threshold * 110),
            "ticks": ticks, "inline": inline, "summary": summary + "."}  # fmt: skip


def _grouped(rows: list[dict]) -> list[dict]:
    """The updates view's candidates (_update_state rows) in groups, GROUPS' order, the empty ones
    left out: {key, cell (None for removals), label, rows (in the given order)}. A removal that
    could be applied is a group of its own; one that is refused or to confirm stays in that
    group, as what it needs is not told by its being a removal."""

    def key(row: dict) -> str:
        decided = row["decision"]["key"]
        return "removed" if decided == "free" and row["status"] == "removed" else decided

    return [
        {"key": name, "cell": DECISIONS[name][0] if name in DECISIONS else None, "label": label,
         "rows": [row for row in rows if key(row) == name]}
        for name, label in GROUPS
        if any(key(row) == name for row in rows)
    ]  # fmt: skip


def _filters(params) -> tuple[str, str, str] | None:
    """What narrows the packages view's list, from its query: (the name searched for, the kind
    of dependency, the tab: one of SHOWS). The three apply together. None for a query the view
    refuses: a value given twice, a name that is too long or not printable, a kind that is not
    one of the three, or a tab that is not one of SHOWS. The candidates-only filter of before
    (only) is no query of the view any more and changes nothing."""
    query, scope = params.get("q", "").strip(), params.get("scope", "all")
    show = params.getlist("show")
    if (
        len(params.getlist("q")) > 1
        or len(params.getlist("scope")) > 1
        or len(query) > MAX_NAME_LENGTH
        or not query.isprintable()
        or scope not in ("all", "direct", "nested")
        or len(show) > 1
        or (show and show[0] not in SHOWS)
    ):
        return None
    return query, scope, show[0] if show else "all"


def _kind(row: dict) -> str:
    """The tab (SHOWS) of a packages row: it has a current candidate, a current check covered it
    and found none, or no current check covered it."""
    if row["candidate"] is not None:
        return "candidates"
    return "none" if row["checked"] else "unchecked"


def _listed(dependencies: list[dict], query: str, scope: str) -> list[dict]:
    """The lockfile entries the packages view lists under a search and a kind (_filters), in
    the lockfile's order: those of the kind whose name holds the name searched for, whatever
    its case."""
    needle = query.casefold()
    return [
        row
        for row in dependencies
        if (scope == "all" or row["direct"] == (scope == "direct"))
        and (not needle or needle in _clean(row["name"] or "").casefold())
    ]


def _back(given: list[str]) -> str | None:
    """The packages view that a preview was sent from, as the query of that view's address: the
    one value given (the form's back field, then the back query of the preview's page), read as
    the view reads its own address (_filters), with the candidate it had open (item). None
    without a value: the preview was not sent from that view.

    The query is built from what the view reads and never from the text given, and it is only
    ever written after this project's own address: a value the view would refuse, one that is
    no query of it, or one given twice is the view without a filter."""
    if not given:
        return None
    params = QueryParams(given[0] if len(given) == 1 else "")
    query, scope, show = _filters(params) or ("", "all", "all")
    pairs = []
    if query:
        pairs.append(("q", query))
    if scope != "all":
        pairs.append(("scope", scope))
    if show != "all":
        pairs.append(("show", show))
    items = params.getlist("item")
    if len(items) == 1 and ITEM.fullmatch(items[0]):
        pairs.append(("item", items[0]))
    return urlencode(pairs)


def _check_example(rows: list[dict]) -> str | None:
    """The check of one version as a line to run (check_command), for the first of the lockfile
    entries given that has one: an example that is a real package of this project."""
    commands = (check_command(row["name"], row["version"]) for row in rows)
    return next((command for command in commands if command is not None), None)


def _lock_problem(path: str) -> str | None:
    """Why the registered folder's package-lock.json is not to be read now, as a fixed message
    (no error text, which can hold paths), else None: the folder as at registration (_found),
    and the lockfile not a link to a share or a device (mcp._unlinked) and a regular file."""
    if not _found(path):
        return "프로젝트 폴더를 찾을 수 없습니다."
    try:
        lock = mcp._unlinked(Path(path) / "package-lock.json", "package-lock.json")
        if lock is None:
            return "package-lock.json이 없습니다."
        if not stat.S_ISREG(lock.stat().st_mode):
            return "package-lock.json이 일반 파일이 아닙니다."
    except (GuardError, OSError, ValueError):
        return LOCK_UNREADABLE
    return None


def _dependencies(path: str) -> tuple[list[dict], str | None]:
    """The lockfile's dependencies, or a fixed message (no error text, which can hold paths)."""
    problem = _lock_problem(path)
    if problem is not None:
        return [], problem
    try:
        return service.list_dependencies(Path(path), declared=True), None
    except (GuardError, OSError, ValueError, RecursionError):
        return [], LOCK_UNREADABLE


def _declared_as(row: dict) -> str | None:
    """The name the root declares a direct dependency under when it is not the package's own
    name (an alias): the location says it, nothing is read out of the dependency spec."""
    name = row["location"].removeprefix("node_modules/")
    return name if row["direct"] and name != row["name"] else None


def _manifest_names(path: str, fields) -> set[str]:
    """The names package.json declares in the dependency fields given, none when it cannot be
    read."""
    try:
        manifest = mcp._unlinked(Path(path) / "package.json", "package.json")
        if manifest is None or not stat.S_ISREG(manifest.lstat().st_mode):
            return set()
        package, _ = read_json(manifest)
    except (GuardError, OSError, ValueError, RecursionError):
        return set()
    return {name for field in fields if isinstance(package.get(field), dict)
            for name in package[field] if isinstance(name, str)}  # fmt: skip


def _preview_targets(path: str) -> set[str]:
    """Peer-only entries in the lockfile cannot be targeted by npm update."""
    return {name for name in _manifest_names(path, DEPENDENCY_FIELDS)
            if len(name) <= MAX_NAME_LENGTH and UPDATE_NAME.fullmatch(name)}  # fmt: skip


def _declared(path: str, dependencies: list[dict]) -> frozenset[str]:
    """The lockfile locations the project's files declare as direct dependencies, as they are
    now: the lockfile's direct entries (inputs.npm.read_dependencies) and node_modules/<name>
    of every name package.json declares in a field the lockfile's root has (DECLARED_LABELS),
    which covers a dependency package.json already names that the lockfile does not have yet
    and an update adds."""
    return frozenset({row["location"] for row in dependencies if row["direct"]}
                     | {f"node_modules/{name}" for name in _manifest_names(path, DECLARED_LABELS)})  # fmt: skip


def _lock_declared(lock_bytes: bytes) -> frozenset[str] | None:
    """The locations a lockfile's root entry declares as direct, from the lockfile's bytes: the
    new lockfile of an update check, whose root need not declare what the old one did. A name
    is declared at node_modules/<name> alone, so an alias is declared under its alias and a
    copy of the name under another package is not. None for bytes that are no such lockfile."""
    try:
        root = parse_json(lock_bytes, "package-lock.json")[0]["packages"][""]
        return frozenset(f"node_modules/{name}" for field in DECLARED_LABELS
                         if isinstance(root.get(field), dict) for name in root[field])  # fmt: skip
    except (GuardError, ValueError, RecursionError, KeyError, TypeError, AttributeError):
        return None


def _mark_direct(rows: list[dict], declared: frozenset[str]) -> None:
    """Say of each changed lockfile entry (direct) whether the project's files declare it, as
    the packages view says of its rows. declared: _declared of the files as they are."""
    for row in rows:
        row["direct"] = row["location"] in declared


def _intended(path: str, names: list[str], dependencies: list[dict],
              problem: str | None) -> dict:  # fmt: skip
    """What an update check of names (none: everything) hands npm, from package.json as it is
    now, for the confirmation before anything runs. It says what the npm call takes, not a
    guess of what will change.

    Without names npm update is given no name and goes through the whole lockfile within the
    ranges, direct and indirect entries alike: direct_names are the names the lockfile's root
    declares, one per direct entry (the name of its location, so an alias and the package it
    stands for are two) and indirect_count the other entries; both None when the lockfile
    cannot be read (problem), and an empty lockfile has none of either.
    With names, targets are the names the call is given: those package.json declares in the
    fields npm update takes (_preview_targets; npm_cli.DEPENDENCY_FIELDS, which leaves out
    peerDependencies). absent: names it does not declare there, unnameable among them being
    the ones package.json declares in peerDependencies alone (read from package.json as it is,
    never from the lockfile, which may be older); invalid: text that
    is no bare package name (a version, a range, a path). The service refuses a check with any
    of those (npm_cli.check_names), so the confirmation sends on the targets alone. sent: the
    field that starts the check; None when names were given and none is a target."""
    direct = sorted(row["location"].removeprefix("node_modules/")
                    for row in dependencies if row["direct"])  # fmt: skip
    counts = {"direct_names": None if problem else direct,
              "indirect_count": None if problem else len(dependencies) - len(direct)}  # fmt: skip
    if not names:
        return {"everything": True, "targets": [], "absent": [], "unnameable": [],
                "invalid": [], "sent": "", **counts}  # fmt: skip
    declared = _preview_targets(path)
    plain = [name for name in names
             if len(name) <= MAX_NAME_LENGTH and UPDATE_NAME.fullmatch(name)]  # fmt: skip
    targets = [name for name in plain if name in declared]
    absent = [name for name in plain if name not in declared]
    peers = _manifest_names(path, ("peerDependencies",))
    return {"everything": False, "targets": targets,
            "absent": [name for name in absent if name not in peers],
            "unnameable": [name for name in absent if name in peers],
            "invalid": [name for name in names if name not in plain],
            "sent": " ".join(targets) or None, **counts}  # fmt: skip


def _scope(result: dict, before: frozenset[str], after: frozenset[str] | None) -> dict:
    """What an update check was asked for next to what its new lockfile changes, which need not
    be the same: a target may stay as it is, and npm also moves what the targets need.
    everything: no target was named. asked: each named target with its change, None where the
    lockfile keeps it as it is. direct and indirect: the changed entries that are declared and
    those that are not, each {package, location, before, after}; a named target's own entry is
    in asked and not listed again. total: every changed entry.

    An entry the new lockfile has (changed or added) is direct when the root of that lockfile
    declares it (after: the check's declared_new), whatever the files declared before: a
    dependency that is no longer declared but stays installed for another one is indirect now.
    A removed entry is in the old lockfile alone, so it is direct when the files declared it
    when the check was asked for (before: the check's declared). before also stands in for a
    new lockfile whose root could not be read (after None)."""
    targets = result["preview"].get("targets")
    names = [name for name in targets if isinstance(name, str)] if isinstance(targets, list) else []
    kept = before if after is None else after
    rows = [{"package": row["package"], "location": row["location"],
             "before": row.get("before_version"), "after": row.get("after_version"),
             "direct": row["location"] in (before if row.get("status") == "removed" else kept)}
            for row in result["report"]["results"]]  # fmt: skip
    at = {row["location"]: row for row in rows}
    own = {f"node_modules/{name}" for name in names}
    rest = [row for row in rows if row["location"] not in own]
    return {"everything": not names, "total": len(rows),
            "asked": [{"name": name, "change": at.get(f"node_modules/{name}")} for name in names],
            "direct": [row for row in rest if row["direct"]],
            "indirect": [row for row in rest if not row["direct"]]}  # fmt: skip


def _idle(status: object, counts: dict) -> bool:
    """A stored pass without one incoming version (no change, or removals only): no pass."""
    return status == "passed" and not (
        counts["flagged"] + counts["incomplete"] + counts["not_flagged"]
    )


def _risk_words(flagged: int, known: int | None, unknown: int | None) -> str | None:
    """How many of the risks are known malicious matches, None without a risk. known and
    unknown: the flagged results whose known malicious slot is hit, and those whose slot said
    neither hit nor not_hit; None when that was not read, and then nothing is claimed."""
    if not flagged or known is None or unknown is None:
        return None
    if unknown == flagged:
        return f"위험 {flagged}건(기지 악성 여부는 색인으로 확인 안 됨)"
    unchecked = f", 색인 확인 안 됨 {unknown}건" if unknown else ""
    return f"위험 {flagged}건 중 기지 악성 {known}건{unchecked}"


def _run_row(run: dict) -> dict:
    status, counts = run["status"], run["counts"]
    idle = _idle(status, counts)
    return {
        "id": run["id"],
        "kind": _text_label(KIND_LABELS, run["kind"]),
        "preview": run["kind"] == "update_preview",
        "created_at": run["created_at"],
        "status": NOTHING_INSPECTED if idle
        else "-" if status is None else _text_label(OVERALL_LABELS, status),
        "cell": "none" if idle else TAB_STATES.get(status, ("none",))[0],
        "idle": idle,
        "exit_code": run["exit_code"],
        "model_id": run["model_id"],
        "counts": counts,
        "risk": _risk_words(counts["flagged"], run.get("known_hits"), run.get("known_unknown")),
    }  # fmt: skip


def _flow_context(kept: dict) -> dict:
    """flow (the stages, depbee.flow.Flow.view) and flow_target (the latest package) of a kept
    job, for its pages."""
    followed = kept.get("flow")
    if followed is None:
        return {"flow": None, "flow_target": None}
    return {"flow": followed.view(), "flow_target": followed.target()}


def _now() -> str:
    return datetime.now(UTC).isoformat(timespec="seconds").replace("+00:00", "Z")


def _run_preview(project: Path, names: list[str], options: dict) -> tuple | str:
    """(result, new package.json, new lockfile, run id or None) of service.preview_files, recorded
    as the CLI records an update preview; or the message of the error page. A GuardError's own
    message is shown (it says what is missing, e.g. Node.js or the analyzer); other errors are a
    fixed message. Runs in a worker thread."""
    try:
        result, new_package, new_lock = service.preview_files(project, names, **options)
    except GuardError as exc:
        return str(exc)
    except (OSError, ValueError, RecursionError):
        return PREVIEW_FAILED
    try:
        run_id = history.record("update_preview", project, result["report"], result["preview"])
    except Exception:  # the preview stays usable; the page says it was not recorded
        run_id = None
    return result, new_package, new_lock, run_id


def _run_scan(project: Path, options: dict) -> tuple | str:
    """(report, run id or None) of service.scan_project with extraction against Git HEAD,
    recorded as depbee scan records it without base options; or the error page's message
    (a GuardError's own, else fixed). Runs in a worker thread."""
    try:
        report = service.scan_project(project, None, base_ref=None, extract=True, **options)
    except GuardError as exc:
        return str(exc)
    except (OSError, ValueError, RecursionError):
        return SCAN_FAILED
    try:
        run_id = history.record("scan", project, report, None, base_ref=None, base_lock=False)
    except Exception:  # the report is still shown; the page says it was not recorded
        run_id = None
    return report, run_id


def _run_inventory(found: dict, known_malicious_dir: Path | None) -> tuple | str:
    """(summary, inventory id or None) of service.check_installed on the registered project
    found, recorded at its generation; or the error page's message (a fixed one for the folder
    and the lockfile, a GuardError's own, else fixed). Runs in a worker thread."""
    problem = _lock_problem(found["path"])
    if problem is not None:
        return problem
    try:
        summary = service.check_installed(Path(found["path"]),
                                          known_malicious_dir=known_malicious_dir)  # fmt: skip
    except GuardError as exc:
        return str(exc)
    except (OSError, ValueError, RecursionError):
        return INVENTORY_FAILED
    try:
        inventory_id = history.record_inventory(found["id"], found["generation"], summary)
    except Exception:  # the result is still shown; the page says it was not recorded
        inventory_id = None
    return summary, inventory_id


def _inventory_view(summary: dict) -> dict:
    """The context of inventory.html from a stored summary (pipeline.inventory with the
    lockfile hash and time of service.check_installed): its mark and words, its counts, the list
    it was checked with and how old that list was then (days, None when either time cannot be
    read), the hits by location with their advisories, and the reasons of what was not checked.
    Nothing is recomputed."""
    status = summary.get("status")
    counts = summary.get("counts") or {}
    cell, label = _inventory_mark(status, counts)
    detector = summary.get("detector") or {}
    try:
        checked = datetime.fromisoformat(summary["checked_at"])
        listed = datetime.fromisoformat(detector["list_as_of"])
        age = (checked - listed).days
    except (KeyError, TypeError, ValueError):
        age = None
    reasons = summary.get("unchecked_reasons") or {}
    return {
        "outcome": status, "cell": cell, "label": label, "counts": counts,
        "detector": detector, "age": age, "checked_at": summary.get("checked_at"),
        "lock_sha256": summary.get("lock_sha256"), "hits": summary.get("hits") or [],
        "reasons": [(_text_label(REASON_LABELS, reason), count)
                    for reason, count in sorted(reasons.items())],
        "unchecked": summary.get("unchecked") or [],
        "failed": [{**row, "reason": _text_label(INVENTORY_FAILURES, row.get("reason"))}
                   for row in summary.get("failed") or []],
    }  # fmt: skip


def _inventory_mark(status: object, counts: dict) -> tuple[str, str]:
    """The mark and the words of a stored check (INVENTORY_STATES): a miss beside locations it
    could not look up is not drawn as a clean miss."""
    if status == "not_hit" and counts.get("unchecked"):
        return "hold", f"일치 없음, 확인 못 한 위치 {counts['unchecked']}개"
    return INVENTORY_STATES.get(status, ("none", _clean(status)))


def _run_apply(project: Path, kept: dict, mode: str, confirmed: bool) -> tuple | str:
    """(apply document, recorded) of service.apply_preview on the registered path, its apply
    added to the preview's run when that run was recorded; or the error page's message."""
    try:
        applied = service.apply_preview(project, kept["result"], kept["new_package"],
                                        kept["new_lock"], mode=mode, confirm=confirmed)  # fmt: skip
    except (GuardError, OSError, ValueError, RecursionError):
        return APPLY_FAILED
    if kept["run_id"] is None:
        return applied, False
    try:
        recorded = history.record_apply(kept["run_id"], kept["result"]["preview"], applied)
    except Exception:  # the files changed anyway: the result page still shows what happened
        recorded = None
    return applied, recorded is not None


def _report(report: dict) -> dict:
    """The context of report.html: the report as the text output shows it. Each result keeps
    its position in the stored report, the anchor a candidate row links to. The band at its top:
    the overall result (its words and mark), how many results there are of each status and, with
    a risk, how many of them are known malicious matches (_risk_words). A pass without an
    incoming version has the words of the text output and no mark."""
    package_input = report.get("input_kind") == "package"
    position = {id(row): index for index, row in enumerate(report["results"])}
    found = Counter(row["status"] for row in report["results"])
    known = Counter(
        (row.get("known_malicious") or {}).get("status")
        for row in report["results"] if row["status"] == "flagged"
    )  # fmt: skip
    idle = _nothing_inspected(report)
    return {
        "branch_comparison": report.get("branch_comparison"),
        "overall_label": NOTHING_INSPECTED if idle
        else _text_label(OVERALL_LABELS, report["status"]),
        "overall_cell": "none" if idle else TAB_STATES.get(report["status"], ("none",))[0],
        "risk": _risk_words(found["flagged"], known["hit"],
                            found["flagged"] - known["hit"] - known["not_hit"]),
        "exit_code": _clean(report["exit_code"]),
        "counts": {"all": len(report["results"]), "risk": found["flagged"],
                   "hold": found["incomplete"], "pass": found["not_flagged"],
                   "removed": found["removed"]},
        "notices": _notices(report),
        "model_id": report.get("model_id"), "threshold": report.get("threshold"),
        "setup": _detector_setup(report, _clean), "package_input": package_input,
        "results": [{**_result(row, report), "position": position[id(row)]}
                    for row in _ordered(report["results"])],
    }  # fmt: skip


def _apply_view(
    applied: dict, confirmed: str, retry: str | None = None, threshold: object = None
) -> dict:
    """An apply document as cli._apply_lines shows it, with the dashboard's wording. threshold:
    the threshold of the report it was decided from."""
    return {
        "outcome": _text_label(OUTCOME_LABELS, applied["outcome"]),
        "backup": applied["backup"],
        "lines": _apply_lines(
            {**applied, "backup": None},  # The page shows the backup next to the outcome.
            _clean,
            _text_label,
            reasons=DASHBOARD_REASONS,
            confirmed=confirmed,
            retry=retry,
            threshold=threshold,
        ),  # fmt: skip
    }


def _apply_row(row: dict) -> dict:
    """One row of the project's apply history (history.list_applies), as stored."""
    return {
        "run_id": row["run_id"], "created_at": row["created_at"],
        "mode": _text_label(MODE_LABELS, row["mode"]),
        "outcome": _text_label(OUTCOME_LABELS, row["outcome"]),
        "reason": "-" if row["reason"] is None else _text_label(DASHBOARD_REASONS, row["reason"]),
        "confirmed": "예" if row["confirmed"] else "아니요",
        "backup": row["backup"], "npm_ci_exit_code": row["npm_ci_exit_code"],
    }  # fmt: skip


def npm_link(name: object) -> str | None:
    """The npm page of a valid package name: fixed prefix and the percent-encoded name. No link
    for anything else, and none from report, lockfile or registry URLs."""
    if not isinstance(name, str) or len(name) > MAX_NAME_LENGTH or not PACKAGE_NAME.fullmatch(name):
        return None
    return NPM_PAGE + quote(name, safe="@/")


def check_command(name: object, version: object) -> str | None:
    """The CLI command that checks this one registry version and writes nothing, depbee check
    NAME@VERSION, as a line to copy: the dashboard runs no check of its own. None for a name
    or a version that depbee check would refuse (service.check_package), and for a name with a
    character some shell reads (SHELL_PLAIN): a pasted line must be the words it shows."""
    if (
        not isinstance(name, str)
        or not isinstance(version, str)
        or len(name) > MAX_NAME_LENGTH
        or not PACKAGE_NAME.fullmatch(name)
        or not SHELL_PLAIN.fullmatch(name)
        or not EXACT_VERSION.fullmatch(version)
    ):
        return None
    return f"depbee check {name}@{version}"


def _decision(row: dict) -> dict:
    """Whether this one result could be applied as an update, by the update gate's own rule
    (service.update_gate, asked of the row alone; nothing is decided here): refused for a known
    malicious match whatever its score, to confirm for an ML hit, an unfinished item or a list
    that did not say not_hit, else free. {key, cell, label, why (one line)}. The gate of a real
    apply reads the whole preview, not one row."""
    refused, confirm = service.update_gate({"results": [row]})
    if refused:
        key, why = "refused", REFUSED_WHY
    elif confirm:
        causes = []
        for cause in confirm[0]["causes"]:
            text = _text_label(CAUSE_LABELS, cause)
            if cause == "incomplete" and row.get("reason"):
                text += f", 이유: {_text_label(REASON_LABELS, row['reason'])}"
            causes.append(text)
        key, why = "confirm", f"{CONFIRM_WHY}: {'; '.join(causes)}."
    elif row.get("status") == "removed":
        key, why = "free", REMOVED_WHY
    elif (row.get("rules") or {}).get("status") == "hit":
        key, why = "free", RULE_FREE_WHY
    else:
        scored = (row.get("ml") or {}).get("status") == "not_hit"
        key, why = "free", FREE_WHY if scored else FREE_OTHER_WHY
    cell, label = DECISIONS[key]
    return {"key": key, "cell": cell, "label": label, "why": why}


def _signal(row: dict, key: str, labels: dict, report: dict) -> dict:
    """One detector slot of a result on its own (key: known_malicious or rules), as the report
    words it: {cell, status, lines (its matches or checks), note (the display-only line on how
    the rules and the ML path agree)}. A slot the report does not have is said to be unknown or
    unconnected and never not_hit (cli._unchecked). The mark is a risk for a hit, a hold for a
    failure and hollow for what did not run; a slot that ran and found nothing has none."""
    slot = row.get(key)
    if not slot:
        missing = NOT_CHECKED if _unchecked(row, key, report) else NOT_CONFIGURED
        return {"cell": "none", "status": missing, "lines": [], "note": None}
    # The slot alone, so that cli._detector_lines words its matches or checks and nothing else.
    alone = {"known_malicious": None, "rules": None, key: slot}
    if key == "rules" and "rule_ml_agreement" in row:
        alone["rule_ml_agreement"] = row["rule_ml_agreement"]
    found = _detector_lines(alone, _clean, _text_label, {})
    return {
        "cell": {"hit": "risk", "failed": "hold", "not_hit": None}.get(slot.get("status"), "none"),
        "status": _slot(slot, labels, _clean, _text_label),
        "lines": found[0][1] if found else [],
        "note": found[1][0] if len(found) > 1 else None,
    }


def _gauge(score: object, threshold: object) -> dict | None:
    """The ML tile's gauge in the inspector, drawn from 0 to 100: the score's bar (width), the
    threshold's place (tick, None for one that is not a number from 0 to 1) and whether the score
    is at or over it (over). None for a score that is not a number from 0 to 1: the tile then
    shows the score's words alone."""

    def place(value: object) -> float | int | None:
        if isinstance(value, bool) or not isinstance(value, int | float) or not 0 <= value <= 1:
            return None
        spot = round(value * 100, 2)
        return int(spot) if spot == int(spot) else spot

    width = place(score)
    if width is None:
        return None
    tick = place(threshold)
    return {"width": width, "tick": tick, "over": tick is not None and score >= threshold}


def _result(row: dict, report: dict) -> dict:
    """One result as the text output shows it; the facts and the model's explanation apart.
    score_raw: the stored score as the report's JSON writes it, None without one. decision:
    whether it could be applied (_decision); known and rules: its two detector slots, each on
    its own (_signal)."""
    explanation = row.get("explanation") or []
    scale = max((abs(item["contribution"]) for item in explanation), default=0) or 1
    alternative = _alternative(row)
    return {
        "status": row["status"],
        "label": _text_label(STATUS_LABELS, row["status"]),
        "cell": CELLS.get(row["status"], "none"),
        "decision": _decision(row),
        "known": _signal(row, "known_malicious", KNOWN_STATUS_LABELS, report),
        "rules": _signal(row, "rules", RULE_STATUS_LABELS, report),
        "package": row["package"],
        "version": row["after_version"] or row["before_version"],
        "before": row.get("before_version"),
        "after": row.get("after_version"),
        "location": row["location"],
        "npm": npm_link(row["package"]),
        "check": check_command(row["package"], row["after_version"]),
        "score": _ml_score(row, _text_label, report),
        "score_raw": None if row.get("score") is None else repr(row["score"]),
        "gauge": _gauge(row.get("score"), report.get("threshold")),
        "compared": row.get("compared_version"),
        "reason": _text_label(REASON_LABELS, row["reason"]) if row.get("reason") else None,
        "alternative": None if alternative is None else (alternative[0], alternative[1]),
        "detail": row.get("detail"),
        "detectors": _detector_lines(row, _clean, _text_label, report),
        "known_hit": (row.get("known_malicious") or {}).get("status") == "hit",
        "rule_hit": (row.get("rules") or {}).get("status") == "hit",
        "evidence": row.get("evidence") or [],
        "explanation": [
            {
                "risk": item["contribution"] > 0,
                "feature": _feature_label(item["feature"]),
                "value": _feature_value(item["feature"], item["value"]),
                "contribution": f"{item['contribution']:+.2f}",
                "width": round(100 * abs(item["contribution"]) / scale),
            }
            for item in explanation
        ],
        "rest": _rest_line(row, report.get("threshold")) if row.get("explanation_rest") else None,
        "shap": _shap(row, report),
        "elapsed": None if row.get("elapsed_seconds") is None
        else f"{row['elapsed_seconds']:.3f}초" + (" (캐시한 feature 사용)" if row.get("cache_hit") else ""),
    }  # fmt: skip


def _shap(row: dict, report: dict, top: int = 3) -> dict | None:
    """The model's explanation as the report and the inspector draw it: the top features by
    the size of their contribution, each a bar from a centre line (right: towards risk, left:
    towards normal) with its readable name, its observed value and its signed number; then, in
    the same log-odds units and apart from the score and threshold, the model's base value, the
    sum of every other feature and their total. None without an explanation: nothing is drawn
    rather than an empty or made-up chart."""
    explanation = row.get("explanation") or []
    if not explanation:
        return None
    ranked = sorted(explanation, key=lambda item: -abs(item["contribution"]))
    shown, hidden = ranked[:top], ranked[top:]
    scale = max(abs(item["contribution"]) for item in shown) or 1
    bars = []
    for item in shown:
        value = item["contribution"]
        width = round(50 * abs(value) / scale, 2)
        bars.append({
            "feature": _feature_label(item["feature"]),
            "value": _feature_value(item["feature"], item["value"]),
            "contribution": f"{value:+.2f}",
            "side": "risk" if value > 0 else "normal" if value < 0 else "even",
            "toward": "점수 상승" if value > 0 else "점수 하락" if value < 0 else "영향 없음",
            "x": 50 if value >= 0 else round(50 - width, 2),
            "width": width,
        })  # fmt: skip
    rest = row.get("explanation_rest")
    if not rest:
        return {"bars": bars, "rest": None}
    others = rest["others_sum"] + sum(item["contribution"] for item in hidden)
    total = sum(item["contribution"] for item in explanation) + rest["others_sum"]
    return {"bars": bars, "rest": {
        "count": rest["others_count"] + len(hidden), "sum": f"{others:+.2f}",
        "base": f"{rest['base_value']:+.2f}", "total": f"{total + rest['base_value']:+.2f}",
        # The stored score the total stands for, as the report words it: nothing is inferred.
        "score": None if row.get("score") is None
        else score_text(row["score"], report.get("threshold"))}}  # fmt: skip


def _models() -> list[dict]:
    """Each model seen in stored runs, from its latest run's report, newest first."""
    latest: dict[tuple, dict] = {}
    for project in history.list_projects():
        for run in history.list_runs(project["id"]):
            key = (run["model_id"], run["model_sha256"])
            seen = latest.setdefault(key, {"run": run["id"], "runs": 0})
            seen["runs"] += 1
            seen["run"] = max(seen["run"], run["id"])
    models = []
    for seen in sorted(latest.values(), key=lambda s: -s["run"]):
        stored = history.get_run(seen["run"])
        report = stored["report"]
        provenance = report.get("provenance") or {}
        extractor = provenance.get("feature_extractor") or {}
        models.append({
            "model_id": report.get("model_id"),
            "threshold": report.get("threshold"),
            "model_sha256": (provenance.get("model") or {}).get("model_sha256"),
            "manifest_sha256": (provenance.get("model") or {}).get("manifest_sha256"),
            "analyzer_version": report.get("analyzer_version"),
            "extractor": [f"{k}: {extractor[k]}" for k in ("commit", "files_sha256", "python")
                          if extractor.get(k) is not None],
            "provenance": "provenance" in report,
            "runs": seen["runs"],
            "last": stored["created_at"],
        })  # fmt: skip
    return models


def serve(
    port: int, *, model_dir: Path | None = None, cache_dir: Path | None = None,
    no_cache: bool = False, known_malicious_dir: Path | None = None, background=None,
) -> None:  # fmt: skip
    """Bind 127.0.0.1:port (0 picks a free one), print the address once and serve until Ctrl+C,
    which ends with one line and no traceback. No access log, and errors never quote requests.

    A port that cannot be bound is a GuardError that says what to do (PORT_REFUSED): the port
    asked for is the address the user keeps, so no other one is tried, and whatever holds it is
    left alone.

    background (lifecycle.Instance): serve as the background instance instead. The address is
    not printed but published in the instance's state file once the port is bound, and the
    instance's control endpoint, in front of the app, can end the server as Ctrl+C does.

    Either way the server is asked to end by its should_exit flag, which uvicorn's handler of
    Ctrl+C sets as the control endpoint does. It then finishes the requests it has, and the app
    is given that flag (build_app's stopping) so that an open folder dialog is not one of them
    for long: it is closed, and its request registers nothing."""
    if not 0 <= port <= 65535:
        raise GuardError("--port must be between 0 and 65535")
    # Only when given, so that build_app is called as before without an index.
    known = {"known_malicious_dir": known_malicious_dir} if known_malicious_dir else {}
    try:
        sock = socket.create_server((HOST, port))
    except OSError as exc:
        error = errno.errorcode.get(exc.errno, "the system refused it")
        raise GuardError(PORT_REFUSED.format(port=port, error=error)) from exc
    try:
        actual = sock.getsockname()[1]
        csrf = secrets.token_urlsafe(32)  # of this process: a form of an earlier run is refused
        app = build_app(actual, csrf, lambda: server.should_exit, model_dir=model_dir,
                        cache_dir=cache_dir, no_cache=no_cache, **known)  # fmt: skip
        if background is not None:
            app = background.control(app, lambda: setattr(server, "should_exit", True))
        config = uvicorn.Config(
            app, host=HOST, port=actual, access_log=False,
            server_header=False, proxy_headers=False, log_level="warning", lifespan="off",
            ws="none",
        )  # fmt: skip
        server = uvicorn.Server(config)
        # The console's first page, whatever is registered: it reads the history when opened.
        url = f"http://{HOST}:{actual}/"
        if background is not None:
            background.publish(url, actual)
        try:
            # A pipe or a file gets the two lines it always got, the address first. A person at
            # a terminal gets the start as terminal.launch() draws it; Ctrl+C while it is being
            # drawn ends as one during the serving does.
            if background is None and terminal.interactive(sys.stdout):
                terminal.launch(sys.stdout, "foreground", url)
            elif background is None:
                print(url, flush=True)
                print(STARTED, flush=True)
            server.run(sockets=[sock])
        except KeyboardInterrupt:
            # After its graceful shutdown uvicorn re-raises the captured Ctrl+C (capture_signals).
            print(STOPPED, flush=True)
    finally:
        sock.close()
