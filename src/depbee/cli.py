import argparse
import errno
import json
import os
import re
import shlex
import shutil
import subprocess
import sys
from collections import Counter
from pathlib import Path

from . import __version__, config, flow, terminal
from .actions import SAFETY_NOTE, plain_number, score_raw, score_text
from .analysis.extractor import X1_FEATURES
from .contracts import GuardError, error_message
from .service import (
    APPLY_MODES,
    ASSET_VARIABLES,
    active_assets,
    apply_update,
    check_package,
    install_checked,
    plan_project,
    preview_update,
    scan_project,
    setup_assets,
)

STATUS_LABELS = {
    "flagged": "위험",
    "not_flagged": "통과",
    "incomplete": "보류",
    "removed": "삭제",
}
OVERALL_LABELS = {
    "flagged": "위험 판정 있음",
    "passed": "통과",
    "incomplete": "보류(완료하지 못한 항목 있음)",
}
# The verdict of a passed lockfile report with no incoming version (_nothing_inspected).
NOTHING_INSPECTED = "검사한 버전 없음"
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
# Detector slots (docs/result-contract-draft.md 3.2, 3.3); their reasons are a separate namespace.
RULE_STATUS_LABELS = {"hit": "적중", "not_hit": "미적중", "not_run": "미실행", "failed": "실패"}
KNOWN_STATUS_LABELS = {**RULE_STATUS_LABELS, "hit": "일치"}
DETECTOR_REASON_LABELS = {
    "detector_not_configured": "탐지기 연결 안 됨",
    "not_installed_in_head": "현재 lockfile에서 삭제됨",
    "not_analyzable": "분석 대상이 아닌 변경",
    "analyzer_not_configured": "분석기 연결 안 됨",
    "analysis_unsupported": "분석기가 지원하지 않는 변경",
    "input_failed": "탐지기 입력을 얻지 못함",
    "detector_failed": "탐지기 실패",
}
MATCH_KIND_LABELS = {"listed_version": "버전 목록에 있음", "affected_range": "영향 범위에 들어감"}
AGREEMENT_LABELS = {
    "both_hit": "둘 다 적중",
    "rule_only": "규칙만 적중(불일치)",
    "ml_only": "ML 위험 점수만 기준 이상(불일치)",
    "neither_hit": "둘 다 미적중(정상 판정이 아님)",
    "undetermined": "판단하지 않음(규칙이나 ML이 미실행 또는 실패)",
}
ML_LABELS = {"hit": "기준 이상", "not_hit": "기준 미만", "not_run": "미실행", "failed": "실패"}
NOT_CONFIGURED = "연결 안 됨(미실행)"
# A report without the detector fields (older than them, contract 6): unknown, never not_hit.
NOT_CHECKED = "확인 안 됨"
# After an ML status derived from older fields when a report has no ml (contract 4.1, 6).
ML_DERIVED = "참고값"
FEATURE_LABELS = {
    "installScriptPresent": "새 버전에 설치 스크립트 있음",
    "installScriptAdded": "설치 스크립트 추가",
    "scriptEntryAdded": "scripts 항목 추가",
    "newDependencyAdded": "새 의존성 추가",
    "newDependencyCount": "새 의존성 수",
    "updateType": "업데이트 종류",
    "updateInterval": "이전 버전과의 배포 간격",
    "obfChangedFileCount": "추가·수정된 JS 파일 수",
    # code_context (X1, depbee-features-v2)
    "installHookNewProgramCount": "설치 훅의 새 실행 프로그램 수",
    "installHookArgsChanged": "설치 훅 명령·인자 변경",
    "installHookRefFileChanged": "설치 훅이 실행하는 패키지 파일 변경",
    "installHookNewExternalExecCount": "설치 훅의 새 외부 실행·다운로드 수",
    "addedProcExecCallCount": "새로 생기거나 바뀐 프로세스 실행 호출 수",
    "addedNetworkCallCount": "새로 생기거나 바뀐 네트워크 호출 수",
}
METRIC_LABELS = {
    "HexIdentRatio": "16진 형태 식별자 비율",
    "HexNumberRatio": "16진 숫자 비율",
    "BracketAccessRatio": "대괄호 속성 접근 비율",
    "EscapeDensity": "이스케이프 밀도",
    "ShortIdentRatio": "짧은 식별자 비율",
    "MeanIdentLength": "평균 식별자 길이",
    "WhitespaceRatio": "공백 비율",
}
PART_LABELS = {"New": "새 버전", "Change": "변화량", "ChangedCode": "바뀐 코드"}
STATUS_ORDER = {"flagged": 0, "incomplete": 1, "not_flagged": 2, "removed": 3}
# --output is always a JSON file; markdown is a stdout format (e.g. a GitHub job summary).
FORMATS = ("text", "json", "markdown")
ELAPSED = "소요 시간: {seconds:.3f}초"
# update --apply (service.apply_update): outcome, mode, reason and gate cause labels.
OUTCOME_LABELS = {
    "applied": "반영함",
    "unchanged": "바뀐 항목 없음(반영할 것 없음)",
    "refused": "반영하지 않음",
    "failed": "실패",
}
MODE_LABELS = {"lockfile": "lockfile 반영", "install": "설치까지(npm ci --ignore-scripts)"}
CONFIRM_OPTION = "--confirm-warnings"
APPLY_REASON_LABELS = {
    "known_malicious_hit": "기지 악성 기록 일치(예외 없이 거부)",
    "known_index_unavailable": (
        "최종 lockfile을 기지 악성 색인과 대조할 수 없어 설치하지 않았습니다. "
        "색인 경로와 읽기 권한을 확인한 뒤 다시 실행하세요."
    ),
    "package_identity_unverified": (
        "최종 lockfile에서 패키지의 이름·버전과 tarball 출처를 확인할 수 없어 설치하지 않았습니다. "
        "해당 위치의 이름·버전과 resolved 주소를 확인한 뒤 다시 검사하세요."
    ),
    "confirmation_required": f"확인이 필요한 항목이 있는데 {CONFIRM_OPTION}가 없음",
    "project_npmrc": "프로젝트 .npmrc가 있어 설치 거부",
    "project_unsupported": "미리보기 뒤 프로젝트가 지원 범위를 벗어남",
    "project_changed": "미리보기 뒤 package.json 또는 package-lock.json이 바뀜",
    "new_lock_mismatch": "반영할 lockfile이 검사한 것과 다름",
    "new_files_unsupported": "npm이 계산한 새 파일이 지원 범위를 벗어남(registry 밖 출처 등)",
    "integrity_missing": "새 lockfile에 유효한 integrity 없는 항목이 있어 설치 거부",
    "scratch_in_project": "설치용 임시 폴더가 프로젝트 안에 생김(TMP·TEMP 확인)",
    "backup_failed": "원본을 백업하지 못함",
    "write_failed": "프로젝트 파일을 바꾸지 못함",
    "install_failed": "npm ci 실패",
    "lockfile_changed": "npm ci 뒤 package.json 또는 package-lock.json이 반영한 것과 다름",
}
CAUSE_LABELS = {
    "known_malicious_hit": "기지 악성 기록 일치",
    "ml_hit": "ML 위험 점수 기준 이상",
    "incomplete": "보류(통과가 아님)",
    "known_malicious_unchecked": "기지 악성 목록 미확인",
}
# depbee guard ci (service.install_checked) and its settings commands (depbee.guard).
GUARD_REASON_LABELS = {
    **APPLY_REASON_LABELS,
    "confirmation_required": "확인이 필요한 항목이 있어 설치하지 않음(가드는 확인 없이 통과한 결과만 설치)",
    "project_changed": "검사 뒤 package.json 또는 package-lock.json이 바뀜",
    "removal_only": "삭제만 있어 검사한 설치 항목이 없음",
}
GUARD_REMOVAL = (
    "Git HEAD와 비교해 삭제만 있어 depbee가 검사한 설치 항목이 없으므로 설치하지 않았습니다. 남은 "
    "의존성을 그대로 설치할지는 사용자가 정하고, 정하면 사용자가 터미널에서 직접 "
    "npm ci --ignore-scripts를 실행합니다."
)
GUARD_OUTCOME_LABELS = {
    "applied": "설치함",
    "unchanged": "검사한 변경 없음(설치하지 않음)",
    "refused": "설치하지 않음",
    "failed": "실패(설치하지 않았거나 끝내지 못함)",
}
GUARD_INSTALLED = "검사한 package-lock.json 그대로 설치했습니다."
GUARD_NOTHING = (
    "Git HEAD와 비교해 바뀐 의존성이 없어 검사한 것이 없으므로 설치하지 않았습니다. 변경 0건은 통과가 "
    "아닙니다. 커밋된 의존성을 그대로 설치할지는 사용자가 정하고, 정하면 사용자가 터미널에서 직접 "
    "npm ci --ignore-scripts를 실행합니다."
)
GUARD_STOPPED = (
    "설치하지 않았습니다. 판정과 이유를 사용자에게 보여 주고 결정을 기다리세요. 파일이 바뀌었으면 "
    "변경을 확인한 뒤 depbee guard ci를 다시 실행합니다."
)
GUARD_CI_FAILED = (
    "npm ci를 실행했지만 끝내지 못했거나 그 뒤 파일이 검사한 것과 달라졌습니다. node_modules는 중간 "
    "상태일 수 있습니다. 판정과 오류를 사용자에게 보여 주고, 원인을 확인한 뒤 depbee guard ci를 다시 "
    "실행합니다."
)
GUARD_ABSENT = "  depbee 설치 가드 훅이 없습니다. depbee guard enable SETTINGS로 추가합니다."
GUARD_NOT_RUN = (
    "  설정 파일의 명령은 실행하지 않았습니다. 이 depbee로 다시 켜려면 depbee guard enable SETTINGS를 "
    "실행하고, 위 항목은 직접 확인해 고치거나 지웁니다."
)
GUARD_SELF_TEST_PASSED = (
    "  자가 시험 통과: 검사 없는 npm 설치를 거부하고 조회 명령은 그대로 둡니다."
)
GUARD_SELF_TEST_FAILED = "  자가 시험 실패: {problem}"
GUARD_LINK = "  (링크 {named}이(가) 가리키는 파일입니다. 링크는 그대로 둡니다.)"
GUARD_SAME = "바꿀 것이 없습니다."
GUARD_ENABLED = (
    "depbee 설치 가드 훅을 추가했습니다. 다른 설정과 훅은 그대로입니다.\n"
    "Claude Code가 변경된 설정을 다시 읽습니다. /hooks에서 확인하세요.\n"
    "onFailure를 사용하려면 Claude Code 2.1.295 이상이 필요합니다."
)
GUARD_DISABLED = "depbee 설치 가드 훅을 제거했습니다. 다른 설정과 훅은 그대로입니다."
GUARD_BACKUP = (
    "이전 파일은 사용자 전용 폴더에 백업했습니다: {backup}\n"
    "되돌리려면 그 파일을 {path}에 복사합니다."
)
# No path or package text: the report above is already printed and unchanged.
HISTORY_FAILED = (
    "depbee: 이 검사 결과를 로컬 이력에 기록하지 못했습니다. 출력과 종료 코드는 그대로입니다."
)
# update --apply only, after its result is printed; the error JSON of the file follows it.
OUTPUT_FAILED = (
    "depbee: 업데이트 반영 결과를 --output 파일에 쓰지 못했습니다. 반영 결과는 출력에 있는 그대로이며, "
    "다음 오류는 이 파일에 관한 것입니다."
)
WARNING = "경고:"  # starts the known malicious notice (_notices); _print_screen colors by it
# Colors of an apply outcome on an interactive terminal (terminal.painter tones).
OUTCOME_TONES = {
    "applied": "passed", "unchanged": "removed", "refused": "incomplete", "failed": "flagged",
}  # fmt: skip
# Plain output for depbee dashboard --background, --status and --stop.
BACKGROUND_STARTED = (
    "백그라운드에서 실행 중입니다.\n"
    "이 주소를 브라우저에서 여세요.\n"
    "주소를 다시 보려면 depbee dashboard --status, 종료하려면 depbee dashboard --stop을 실행하세요."
)
BACKGROUND_RUNNING = (
    "이미 백그라운드에서 실행 중이어서 새로 시작하지 않았습니다.\n"
    "옵션을 바꿔 다시 시작하려면 depbee dashboard --stop 뒤에 실행하세요."
)
BACKGROUND_STATUS = (
    "백그라운드에서 실행 중입니다(PID {pid}, 시작 {started_at}). 종료하려면 "
    "depbee dashboard --stop을 실행하세요."
)
BACKGROUND_NONE = (
    "실행 중인 백그라운드 대시보드가 없습니다. 시작하려면 depbee dashboard --background를 "
    "실행하세요."
)
BACKGROUND_UNRESPONSIVE = (
    "백그라운드 대시보드 프로세스가 있지만 응답하지 않습니다(시작 중이거나, 하던 작업을 "
    "마치고 종료하는 중). 잠시 뒤 다시 확인하세요."
)
BACKGROUND_STOPPED = (
    "백그라운드 대시보드를 종료했습니다. 다시 시작할 때까지 그 주소는 열리지 않습니다."
)
# depbee setup (config, service.setup_assets, service.active_assets).
ASSET_NAMES = {"model_dir": "모델", "known_malicious_dir": "기지 악성 색인"}
# What an asset's version is: the model's model_id, the index's list_as_of.
VERSION_LABELS = {"model_dir": "모델 ID", "known_malicious_dir": "기준 시점"}
# Where an asset in use comes from (service.active_assets); variable: ASSET_VARIABLES of it.
SOURCE_LABELS = {
    "option": "명령 옵션",
    "environment": "환경 변수 {variable}",
    "saved": "저장된 설정",
    "bundled": "depbee 동봉 기본값",
}
SETUP_NONE = "저장된 자산 설정이 없습니다."
SETUP_HOW = (
    "다른 모델이나 색인을 쓰려면 depbee setup DIR을 실행하세요. DIR/model에는 model.txt와 "
    "manifest.json, DIR/index에는 index.json과 manifest.json을 둡니다. 두 폴더 중 없는 쪽은 "
    "depbee에 동봉된 기본값을 그대로 씁니다."
)
SETUP_CLEARED = (
    "저장된 자산 설정을 지웠습니다. 옵션이나 환경 변수로 지정하지 않으면 모델과 기지 악성 "
    "색인 모두 depbee에 동봉된 기본값을 씁니다."
)
# In place of a folder that depbee setup DIR did not save (DIR has no such subfolder).
SETUP_DEFAULT = "저장하지 않음(depbee 동봉 기본값 사용)"
SETUP_SAVED = (
    "이제 scan, check, update, dashboard, mcp에 --model-dir과 --known-malicious-dir을 주지 "
    "않아도 이 자산을 씁니다. 에이전트에도 경로 옵션 없이 등록합니다."
)
# Instead of the registration commands, when this copy has no command that runs it from any
# folder (_installed).
SETUP_NOT_INSTALLED = (
    "  지금 실행한 depbee는 이 Python에 설치된 사본이 아니어서(설치하지 않은 소스 폴더에서 "
    "실행했거나, 같은 Python에 다른 사본이 설치돼 있음) 에이전트가 다른 폴더에서 이 버전을 "
    "실행할 명령이 없습니다. 에이전트가 쓸 Python 환경에 이 버전을 설치한 뒤, 그 환경의 "
    "depbee로 depbee setup DIR을 다시 실행하면 등록 명령이 나옵니다."
)
# On stderr of an interactive terminal, after a setup or a background start (_warn_shared).
SHARED_FOLDER = (
    "주의: 사용자 설정 폴더({folder})는 이 PC의 다른 계정도 열 수 있습니다(Users, Everyone 같은 "
    "그룹에 권한이 있음). 이 폴더에는 신뢰하는 자산 경로(config.json)와 백그라운드 대시보드의 "
    "주소·제어 값(dashboard.json)이 있습니다. 폴더 권한에서 그 그룹을 빼거나, 아직 없는 "
    "경로를 DEPBEE_CONFIG_DIR로 지정해 depbee가 본인 전용 폴더를 만들게 하세요."
)
# Run by the Python that runs this depbee, started in no particular folder: 0 if what it
# imports as depbee is the folder given (_installed).
_SAME_COPY = (
    "import os, sys, depbee; sys.exit(not os.path.samefile(depbee.__path__[0], sys.argv[1]))"
)


class _HelpFormatter(argparse.HelpFormatter):
    def add_usage(self, usage, actions, groups, prefix=None):
        super().add_usage(usage, actions, groups, "사용법: " if prefix is None else prefix)

    def _format_usage(self, usage, actions, groups, prefix):
        usage = super()._format_usage(usage, actions, groups, prefix)
        if any(terminal._width(line) > self._width for line in usage.splitlines()):
            parts = terminal.wrap_help(" ".join(usage.split()), self._width - 2)
            return "\n  ".join(parts) + "\n\n"
        return usage

    def _split_lines(self, text, width):
        return terminal.wrap_help(" ".join(text.split()), width)

    def _fill_text(self, text, width, indent):
        if text.startswith("+--"):  # the start guide is already laid out in display columns
            return text
        return "\n".join(indent + part for part in self._split_lines(text, width))

    def _format_action(self, action):
        if isinstance(action, argparse._SubParsersAction):
            format_command = super()._format_action
            return "".join(format_command(cmd) for cmd in action._get_subactions())
        rendered = super()._format_action(action)
        lines = []
        for line in rendered.splitlines():
            if terminal._width(line) <= self._width:
                lines.append(line)
                continue
            # A long option and its metavar can exceed the available width on their own.
            label = line.lstrip()
            indent = line[: len(line) - len(label)]
            lines.extend(
                indent + part for part in terminal.wrap_help(label, self._width - len(indent))
            )
        return "\n".join(lines) + "\n"


_ASSET_DIR_ERROR = "신뢰할 수 있는 폴더 경로를 입력하거나 이 옵션을 생략하세요."


class _Parser(argparse.ArgumentParser):
    def __init__(self, **kwargs):
        super().__init__(**kwargs, add_help=False, formatter_class=_HelpFormatter)
        if hasattr(self, "color"):  # Python 3.14+ also colors argparse's own output by default
            self.color = False
        self._positionals.title = "위치 인자"
        self._optionals.title = "옵션"
        self.add_argument("-h", "--help", action="help", help="이 도움말을 표시합니다.")

    def error(self, message):
        name = ""
        if argument := re.fullmatch(r"argument (.+?): (.*)", message, re.DOTALL):
            name, message = argument.groups()
        if match := re.fullmatch(r"invalid choice: (.*?) \(choose from (.*)\)", message, re.DOTALL):
            value, choices = match.groups()
            if name == "<명령>":
                detail = f"알 수 없는 명령 {value}. 사용할 수 있는 명령: {choices}"
            else:
                detail = f"{name} 값 {value}을(를) 사용할 수 없습니다. 가능한 값: {choices}"
        elif message.startswith("unrecognized arguments: "):
            detail = "알 수 없는 인자: " + message.removeprefix("unrecognized arguments: ")
        elif message.startswith("the following arguments are required: "):
            detail = "필수 인자를 입력하세요: " + message.partition(": ")[2]
        elif message.startswith("not allowed with argument "):
            detail = f"{name} 옵션과 {message.removeprefix('not allowed with argument ')} 옵션은 함께 사용할 수 없습니다."
        elif message.startswith("ambiguous option: "):
            detail = (
                "옵션 이름을 더 길게 입력하세요: "
                + message.split(": ", 1)[1].partition(" could match ")[0]
            )
        elif message == "expected one argument":
            detail = f"{name} 뒤에 값을 입력하세요."
        elif message.startswith("invalid int value: "):
            detail = f"{name}에는 정수를 입력하세요. 입력값: {message.partition(': ')[2]}"
        elif message == _ASSET_DIR_ERROR:
            detail = f"{name}: {message}"
        elif message.startswith("ignored explicit argument "):
            detail = f"{name} 옵션에는 값을 지정할 수 없습니다."
        else:
            detail = "입력한 명령이나 옵션의 형식을 확인하세요."
        self.print_usage(sys.stderr)
        lines = [f"{self.prog}: 오류: {_clean(detail)}", f"도움말: {self.prog} --help"]
        if terminal.interactive(sys.stderr):
            width = max(2, shutil.get_terminal_size().columns - 1)
            lines = [part for line in lines for part in terminal.wrap_help(line, width)]
        self.exit(2, "\n".join(lines) + "\n")


def _cache_arguments(cmd: argparse.ArgumentParser) -> None:
    cache = cmd.add_mutually_exclusive_group()
    cache.add_argument(
        "--cache-dir",
        type=Path,
        metavar="DIR",
        help="추출 결과를 보관할 폴더입니다. 본인만 쓸 수 있는 폴더를 지정하세요. 기본값은 ~/.cache/depbee입니다.",
    )
    cache.add_argument("--no-cache", action="store_true", help="캐시를 읽거나 쓰지 않습니다.")


def _asset_directory(value: str) -> Path:
    if not value.strip():
        raise argparse.ArgumentTypeError(_ASSET_DIR_ERROR)
    return Path(value)


def _asset_arguments(cmd: argparse.ArgumentParser) -> None:
    cmd.add_argument(
        "--model-dir",
        type=_asset_directory,
        metavar="DIR",
        help="신뢰하는 모델 폴더(manifest.json, model.txt)입니다. 생략하면 DEPBEE_MODEL_DIR, "
        "depbee setup에 저장한 폴더, 동봉 모델 순으로 선택합니다.",
    )
    cmd.add_argument(
        "--known-malicious-dir",
        type=_asset_directory,
        metavar="DIR",
        help="신뢰하는 기지 악성 색인 폴더(manifest.json, index.json)입니다. 생략하면 "
        "DEPBEE_KNOWN_MALICIOUS_DIR, depbee setup에 저장한 폴더, 동봉 색인 순으로 선택합니다.",
    )


def _parser() -> argparse.ArgumentParser:
    parser = _Parser(prog="depbee", description=terminal.guide(__version__, sys.stdout))
    parser.add_argument(
        "--version", action="version", version=__version__, help="버전을 표시합니다."
    )
    commands = parser.add_subparsers(dest="command", title="명령", metavar="<명령>", required=True)
    output_help = "결과를 새 JSON 파일에 저장합니다. 기존 파일은 덮어쓸 수 없습니다."
    format_help = "화면에 표시할 결과 형식입니다. 기본값은 text입니다."
    for name, help_text in (
        ("plan", "두 package-lock.json을 비교해 변경된 의존성과 버전을 JSON으로 출력합니다."),
        ("scan", "변경된 의존성을 기지 악성 목록, 정적 규칙, ML 모델로 검사합니다."),
    ):
        cmd = commands.add_parser(name, help=help_text, description=help_text)
        cmd.add_argument(
            "project",
            type=Path,
            metavar="PROJECT",
            help="새 package-lock.json이 있는 프로젝트 폴더입니다.",
        )
        base = cmd.add_mutually_exclusive_group()
        base.add_argument(
            "--base-lock", type=Path, metavar="FILE", help="비교할 이전 package-lock.json입니다."
        )
        base.add_argument(
            "--base-ref",
            metavar="REF",
            help="비교할 Git 리비전입니다. --base-lock이 없으면 HEAD를 사용합니다.",
        )
        cmd.add_argument("--output", type=Path, metavar="FILE", help=output_help)
        if name == "scan":
            cmd.description += (
                " 기본 검사에서는 필요한 패키지 소스를 받아 분석하므로 .[extract]가 필요합니다."
            )
            source = cmd.add_mutually_exclusive_group()
            source.add_argument(
                "--analysis",
                type=Path,
                metavar="FILE",
                help="신뢰하는 분석기의 결과 JSON을 사용합니다.",
            )
            source.add_argument(
                "--known-only",
                action="store_true",
                help="패키지를 내려받지 않고 이름과 버전만 로컬 기지 악성 색인과 대조합니다.",
            )
            source.add_argument("--extract", action="store_true", help=argparse.SUPPRESS)
            cmd.add_argument(
                "--local-source",
                action="append",
                default=[],
                metavar="NAME@VERSION=DIR",
                help="기본 검사에서 지정한 버전을 레지스트리 대신 --local-root 아래의 DIR에서 읽습니다. 여러 번 지정할 수 있습니다.",
            )
            cmd.add_argument(
                "--local-root",
                type=Path,
                metavar="DIR",
                help="모든 --local-source 폴더를 포함하는 상위 폴더입니다.",
            )
            _asset_arguments(cmd)
            cmd.add_argument("--format", choices=FORMATS, default="text", help=format_help)
            _cache_arguments(cmd)
    check = commands.add_parser(
        "check",
        help="npm 패키지 한 버전을 검사합니다.",
        description="package-lock.json 없이 npm 패키지 한 버전을 검사합니다. .[extract]가 필요합니다.",
    )
    check.add_argument(
        "package",
        metavar="NAME@VERSION",
        help="+build 메타데이터가 없는 정확한 버전을 지정하세요. 예: lodash@4.17.21, @scope/name@1.0.0",
    )
    check.add_argument("--output", type=Path, metavar="FILE", help=output_help)
    _asset_arguments(check)
    check.add_argument("--format", choices=FORMATS, default="text", help=format_help)
    _cache_arguments(check)
    update = commands.add_parser(
        "update",
        help="npm 업데이트 결과를 미리 보고 검사합니다.",
        description="임시 복사본에서 npm update를 실행해 새 package-lock.json을 검사합니다. "
        "프로젝트에 반영하려면 --apply를 지정하세요. Node.js, npm, .[extract]가 필요합니다.",
    )
    update.add_argument(
        "packages",
        nargs="*",
        metavar="NAME",
        help="package.json에 선언된 버전 범위에서 업데이트할 패키지 이름입니다. 생략하면 모두 업데이트합니다.",
    )
    update.add_argument(
        "--project",
        type=Path,
        default=Path("."),
        metavar="DIR",
        help="프로젝트 폴더입니다. 기본값은 현재 폴더입니다.",
    )
    update.add_argument("--output", type=Path, metavar="FILE", help=output_help)
    _asset_arguments(update)
    update.add_argument("--format", choices=FORMATS, default="text", help=format_help)
    _cache_arguments(update)
    update.add_argument(
        "--apply",
        choices=APPLY_MODES,
        help="원본을 이력 파일 옆에 백업한 뒤 검사한 package-lock.json과 npm이 변경한 package.json을 "
        "반영합니다. lockfile은 변경 항목에서 기지 악성 버전이 발견되면 거부합니다. install은 "
        "새 lockfile 전체를 대조하고 기지 악성 버전 또는 프로젝트 .npmrc가 있으면 설치를 거부합니다. "
        "검사를 통과하면 npm ci --ignore-scripts로 설치합니다.",
    )
    update.add_argument(
        CONFIRM_OPTION,
        action="store_true",
        help="--apply에서 ML 점수가 기준 이상이거나 검사가 미완료되었거나 기지 악성 목록을 확인하지 못한 "
        "항목을 검토한 뒤 반영할 때 사용합니다. 기지 악성 버전으로 차단된 항목은 허용할 수 없습니다.",
    )
    setup = commands.add_parser(
        "setup",
        help="사용할 모델과 기지 악성 색인을 확인하거나 설정합니다.",
        description="현재 사용하는 모델 폴더와 모델 ID, 기지 악성 색인 폴더와 기준 시점을 표시합니다. "
        "DIR을 지정하면 이후 명령과 MCP 등록에 쓸 자산 경로를 저장합니다.",
    )
    setup.add_argument(
        "assets_dir",
        nargs="?",
        type=_asset_directory,
        metavar="DIR",
        help="신뢰하는 자산 폴더입니다. model에는 model.txt와 manifest.json을, index에는 index.json과 "
        "manifest.json을 둡니다. 하위 폴더가 없는 자산은 depbee 동봉 기본값을 사용합니다.",
    )
    setup.add_argument(
        "--clear", action="store_true", help="저장된 설정을 지우고 동봉 기본값으로 되돌립니다."
    )
    guard = commands.add_parser(
        "guard",
        help="Claude Code 설치 가드를 관리하거나 검사한 의존성을 설치합니다.",
        description="Claude Code 설정 파일의 PreToolUse 훅을 관리하거나 의존성을 검사한 뒤 설치합니다. "
        "자세한 설명은 docs/claude-guard.md를 확인하세요.",
    )
    actions = guard.add_subparsers(
        dest="guard_command", title="명령", metavar="<명령>", required=True
    )
    ci = actions.add_parser(
        "ci",
        help="변경된 의존성을 검사한 뒤 통과하면 설치합니다.",
        description="Git HEAD와 현재 package-lock.json을 비교합니다. 추가 또는 변경한 패키지를 하나 이상 "
        "검사하고 모든 항목이 통과해야 설치합니다. 설치 전 전체 lockfile을 기지 악성 목록과 대조합니다. "
        "변경이 없거나 삭제만 있으면 설치하지 않습니다. npm ci --ignore-scripts를 사용하며 "
        "Node.js, npm, .[extract]가 필요합니다.",
    )
    ci.add_argument(
        "project",
        nargs="?",
        type=Path,
        default=Path("."),
        metavar="PROJECT",
        help="프로젝트 폴더입니다. 기본값은 현재 폴더입니다.",
    )
    ci.add_argument("--format", choices=("text", "json"), default="text", help=format_help)
    for name, help_text in (
        (
            "enable",
            "자가 시험 후 현재 Python으로 실행할 가드 훅을 추가합니다. 기존 훅과 설정은 보존합니다.",
        ),
        (
            "status",
            "가드 훅의 설정을 확인하고 자가 시험을 실행합니다. 정상 작동하면 0을 반환합니다.",
        ),
        ("disable", "가드 훅을 제거합니다. 다른 설정과 훅은 보존합니다."),
    ):
        action = actions.add_parser(name, help=help_text, description=help_text)
        action.add_argument(
            "settings",
            type=Path,
            metavar="SETTINGS",
            help="Claude Code 설정 파일입니다. 예: .claude/settings.local.json",
        )
    serve = commands.add_parser(
        "mcp",
        help="에이전트용 읽기 전용 MCP 서버를 실행합니다.",
        description="표준 입출력으로 읽기 전용 MCP 도구 check_package와 scan_lockfile을 제공합니다. "
        ".[mcp]가 필요하며 패키지를 분석하려면 .[extract]도 필요합니다.",
    )
    _asset_arguments(serve)
    dashboard = commands.add_parser(
        "dashboard",
        help="로컬 대시보드를 실행하거나 관리합니다.",
        description="등록한 프로젝트의 의존성과 검사 이력을 보고 업데이트를 미리 보거나 반영합니다. "
        ".[web]가 필요하며 업데이트 미리보기에는 Node.js, npm, .[extract]도 필요합니다.",
    )
    from .dashboard import DEFAULT_PORT

    dashboard.add_argument(
        "--port",
        type=int,
        help=f"로컬 대시보드의 포트입니다. 기본 주소는 http://127.0.0.1:{DEFAULT_PORT}/입니다. "
        "빈 포트를 자동으로 선택하려면 0을 지정하세요.",
    )
    _asset_arguments(dashboard)
    _cache_arguments(dashboard)
    mode = dashboard.add_mutually_exclusive_group()
    mode.add_argument(
        "--background",
        action="store_true",
        help="터미널을 닫아도 실행되도록 백그라운드에서 시작하고 응답하면 주소를 표시합니다. "
        "이미 실행 중이면 기존 주소를 표시합니다.",
    )
    mode.add_argument(
        "--status", action="store_true", help="실행 중인 백그라운드 대시보드의 주소를 표시합니다."
    )
    mode.add_argument(
        "--stop",
        action="store_true",
        help="백그라운드 대시보드에 종료를 요청하고 종료될 때까지 기다립니다.",
    )
    return parser


def _split_package(spec: str) -> tuple[str, str]:
    """NAME@VERSION as check takes it (CLI and MCP); the service checks the two parts."""
    name, at, version = spec.rpartition("@")
    if not at or not name:
        raise GuardError(
            f"검사할 패키지를 NAME@VERSION 형식으로 입력하세요(예: lodash@4.17.21). 입력값: {spec!r}"
        )
    return name, version


def _clean(value: object) -> str:
    """Escape characters that a package could use to control the terminal."""
    text = str(value)
    return "".join(c if c.isprintable() else f"\\u{ord(c):04x}" for c in text)


def _feature_label(name: str) -> str:
    if name in FEATURE_LABELS:
        return FEATURE_LABELS[name]
    for metric, metric_label in METRIC_LABELS.items():
        for part, part_label in PART_LABELS.items():
            if name == f"obf{metric}{part}":
                return f"{metric_label}({part_label})"
    return name


def _feature_value(name: str, value: object) -> str:
    if value is None:
        return "판단할 수 없음(결측)" if name in X1_FEATURES else "계산 대상 없음"
    if isinstance(value, bool):
        return "예" if value else "아니오"
    if name == "updateInterval":
        return f"{value / 86400:.1f}일"
    if isinstance(value, float):
        return f"{value:.3g}"
    return _clean(value)


def _report_subject(args: argparse.Namespace) -> str:
    if args.command == "check":
        return f"패키지: {_clean(args.package)}"
    return f"프로젝트: {_clean(args.project.absolute())}"


def _nothing_inspected(report: dict) -> bool:
    """A lockfile report without one incoming version: no change, or removals only. Its JSON
    status stays passed and its exit code 0; only the words for people say what it was."""
    return (
        report.get("status") == "passed"
        and report.get("input_kind") != "package"
        and all(row.get("status") == "removed" for row in report["results"])
    )


def _verdict(report: dict) -> str:
    if _nothing_inspected(report):
        return NOTHING_INSPECTED
    return OVERALL_LABELS.get(report["status"], report["status"])


def _subject(report: dict) -> str | None:
    """The line under the verdict of a report with exactly one result: which update it is, the
    package and its old -> new version, so that it reads at a glance. A package check (check)
    has no lockfile version: its old one is the version it was compared with, if any. None for
    any other count: more results are listed one by one below, never on this line."""
    if len(report["results"]) != 1:
        return None
    row = report["results"][0]
    name, after = _clean(row["package"]), row.get("after_version")
    new = "삭제" if after is None else _clean(after)
    if report.get("input_kind") == "package":
        before = row.get("compared_version")
        if before is None:
            return f"대상: {name} {new}"
    else:
        before = row.get("before_version")
    old = "새로 추가" if before is None else _clean(before)
    return f"대상: {name} {old} → {new}"


def _summary(results: list[dict], package_input: bool) -> str:
    counts = Counter(row["status"] for row in results)
    if not package_input and counts["removed"] == len(results):
        changed = f"바뀐 의존성 {len(results)}개(모두 삭제)" if results else "바뀐 의존성 없음"
        return f"{changed}, 새로 검사한 버전 없음"
    text = (
        f"{'검사한 패키지' if package_input else '바뀐 의존성'} {len(results)}개: "
        f"위험 {counts['flagged']}, 통과 {counts['not_flagged']}, 보류 {counts['incomplete']}"
    )
    return text + (f", 삭제 {counts['removed']}" if counts["removed"] else "")


# The helpers below only read the report: status, reason and exit_code come from pipeline.scan().
# esc and label are _clean/_text_label for text and _md/_md_label for Markdown.


def _text_label(labels: dict, value: object) -> str:
    return labels[value] if value in labels else _clean(value)


def _notices(report: dict) -> list[tuple[str, str]]:
    """Emphasized notices ahead of the results: known malicious matches, then unfinished items."""
    rows = report["results"]
    known = sum((row.get("known_malicious") or {}).get("status") == "hit" for row in rows)
    pending = sum(row["status"] == "incomplete" for row in rows)
    notices = []
    if known:
        notices.append((
            f"{WARNING} 기지 악성 기록 일치 {known}개.",
            "낮은 ML 위험 점수는 이 경고를 취소하지 않습니다. 이 일치로 위험 판정했습니다.",
        ))  # fmt: skip
    if pending:
        notices.append((f"보류 {pending}개.", "검사를 끝내지 못한 항목이며 통과가 아닙니다."))
    return notices


def _detector_setup(report: dict, esc) -> list[str]:
    """Which detectors besides the model ran; an unconnected one is said here, not per result.

    Each stored entry and each field of it is read on its own, so that a broken neighbor hides
    nothing: a field that is missing or null is said to be unknown and never filled in (no list
    time the report does not have), an entry that is missing or not an object is NOT_CHECKED (a
    report older than the detectors, contract 6) and only a null entry is NOT_CONFIGURED."""
    detectors = report.get("detectors")

    def entry(key: str) -> dict | str:
        found = detectors.get(key, ()) if isinstance(detectors, dict) else ()  # (): no entry
        if found is None:
            return NOT_CONFIGURED
        return found if isinstance(found, dict) else NOT_CHECKED

    def field(found: dict, name: str) -> str:
        return "확인할 수 없음" if found.get(name) is None else esc(found[name])

    known, rules = entry("known_malicious"), entry("rules")
    if isinstance(known, dict):
        known = f"{field(known, 'source')}, 기준 시점 {field(known, 'list_as_of')}"
    if isinstance(rules, dict):
        rules = field(rules, "ruleset_version")
    return [f"기지 악성 목록: {known}", f"규칙: {rules}"]


def _ml_status(row: dict, report: dict) -> tuple[str | None, bool]:
    """ml.status, and whether it is only derived: a report without ml (older) gets the contract
    4.1 value from its status and reason, a reference value (contract 6). Before the detectors
    existed the item status was the ML path's own."""
    if "ml" in row:
        return (row["ml"] or {}).get("status"), False
    status, reason = row.get("status"), row.get("reason")
    if status == "flagged":
        return "hit", True
    if status == "not_flagged":
        return "not_hit", True
    if status == "removed":
        return "not_run", True
    if status == "incomplete":
        connected = isinstance(report.get("analyzer_version"), str)
        failed = reason in ("analysis_failed", "inference_failed") or (
            reason == "analysis_missing" and connected
        )
        return ("failed" if failed else "not_run"), True
    return None, False


def _ml_score(row: dict, label, report: dict) -> str | None:
    """The ML risk score with the ML path's own status (contract 4.1); not a probability.

    An unknown ml.status is shown as other unknown states are (label); one derived for a report
    without ml is marked ML_DERIVED. The number is actions.score_text()'s, worded against the
    report's own threshold so that it never reads as contradicting the status beside it.
    """
    status, derived = _ml_status(row, report)
    shown = None if status is None else label(ML_LABELS, status)
    if shown is not None and derived:
        shown += f", {ML_DERIVED}"
    if row.get("score") is not None:
        score = score_text(row["score"], report.get("threshold"))
        return score + (f" ({shown})" if shown is not None else "")
    if row["status"] != "removed" and shown is not None:
        return f"없음({shown})"
    return None


def _raw_score(row: dict, report: dict) -> str | None:
    """The stored score as the JSON has it, for the details of an item whose shown score
    (_ml_score) is not that very value. None without a score or when the two are the same."""
    if row.get("score") is None:
        return None
    return score_raw(row["score"], report.get("threshold"))


def _alternative(row: dict) -> tuple[str, str] | None:
    """A version already in the report to consider instead of a risky one, and where it came from.

    depbee has not checked it and it is no safety guarantee. None when there is nothing sound to
    show: not flagged, another package at the location, or the same version as the risky one.
    """
    if row["status"] != "flagged" or row.get("reason") == "package_identity_changed":
        return None
    if row["before_version"] is not None:
        version, source = row["before_version"], "lockfile의 이전 버전"
    else:
        version, source = row.get("compared_version"), "비교 기준 버전"
    if version is None or version == row["after_version"]:
        return None
    return version, source


def _slot_status(slot: dict, labels: dict, label) -> str:
    """The slot's status, with the count of failed rule checks under any other status: rules
    hit with some checks failed (DEC-01 n4) shows both, so that the item's detection_failed
    reason does not read as contradicting it."""
    text = label(labels, slot["status"])
    failed = sum(check.get("status") == "failed" for check in slot.get("checks") or [])
    if failed and slot["status"] != "failed":
        text += f", 실패 {failed}개"
    return text


def _slot(slot: dict, labels: dict, esc, label) -> str:
    text = _slot_status(slot, labels, label)
    if slot.get("reason"):
        text += f" ({label(DETECTOR_REASON_LABELS, slot['reason'])})"
    if slot.get("detail"):
        text += f", 상세: {esc(slot['detail'])}"
    return text


def _unchecked(row: dict, key: str, report: dict) -> bool:
    """The result has no slot for this detector and the report does not say it was unconnected
    (a report older than the detectors): shown as NOT_CHECKED, never as not_hit (contract 6)."""
    return key not in row and (report.get("detectors") or {}).get(key, True) is not None


def _detector_lines(
    row: dict, esc, label, report: dict, *, hits_only: bool = False
) -> list[tuple[str, list[str]]]:
    """Each connected detector's slot of one result as a line and its sub-lines; a slot missing
    from an older report is NOT_CHECKED."""
    lines = []
    known, rules = row.get("known_malicious"), row.get("rules")
    if _unchecked(row, "known_malicious", report):
        lines.append((f"기지 악성: {NOT_CHECKED}", []))
    elif known and known.get("reason") != "detector_not_configured":
        matches = [
            f"{esc(match['advisory_id'])} ({label(MATCH_KIND_LABELS, match['match_kind'])}"
            + (f", 영향 버전 {esc(match['affected'])}" if match["affected"] is not None else "")
            + ")"
            for match in known["matches"]
        ]
        lines.append((f"기지 악성: {_slot(known, KNOWN_STATUS_LABELS, esc, label)}", matches))
    if _unchecked(row, "rules", report):
        lines.append((f"규칙: {NOT_CHECKED}", []))
    elif rules and rules.get("reason") != "detector_not_configured":
        checks, failures = [], []
        for check in rules["checks"]:
            if hits_only and check["status"] not in ("hit", "failed"):
                if check["status"] != "not_hit":
                    status = label(RULE_STATUS_LABELS, check["status"])
                    if check["detail"]:
                        status += f", 상세: {esc(check['detail'])}"
                    checks.append(status)
                continue
            text = (f"{label(RULE_STATUS_LABELS, check['status'])} {esc(check.get('rule_id') or '규칙 ID 기록 없음')}"
                    f" {esc(check['rule_version'])}")  # fmt: skip
            if check["evidence"]:
                text += ", 근거: " + "; ".join(esc(evidence) for evidence in check["evidence"])
            if check["locations"]:
                places = (f"{x['file']}:{x['line']}" if x["line"] is not None else x["file"]
                          for x in check["locations"])  # fmt: skip
                text += ", 위치: " + ", ".join(esc(place) for place in places)
            if check["detail"]:
                text += f", 상세: {esc(check['detail'])}"
            if hits_only and check["status"] == "failed":
                failures.append(text)
            else:
                checks.append(text)
        lines.append((f"규칙: {_slot(rules, RULE_STATUS_LABELS, esc, label)}", checks))
        if failures:
            lines.append(("판정하지 못한 규칙:", failures))
        if "rule_ml_agreement" in row:
            agreement = label(AGREEMENT_LABELS, row["rule_ml_agreement"])
            lines.append((f"규칙/ML: {agreement}. 판정에 쓰지 않는 표시입니다.", []))
    return lines


def _ordered(results: list[dict]) -> list[dict]:
    """D-13: risky, unfinished, passed, removed, then by ML risk score (the JSON keeps the
    lockfile order)."""
    return sorted(
        results,
        key=lambda r: (STATUS_ORDER.get(r["status"], len(STATUS_ORDER)), -(r.get("score") or 0.0)),
    )


def _rest_line(row: dict, threshold: object = None) -> str:
    """The explanation_rest line: the other features, the base value and their total. threshold:
    the report's, so that the score at its end is worded as the item's own (_ml_score)."""
    rest = row["explanation_rest"]
    shown = sum(item["contribution"] for item in row.get("explanation") or [])
    total = shown + rest["others_sum"] + rest["base_value"]
    score_note = (
        f" → 점수 {score_text(row['score'], threshold)}" if row.get("score") is not None else ""
    )
    return (
        f"나머지 특징 {rest['others_count']}개 합 {rest['others_sum']:+.2f},"
        f" 모델 기준값 {rest['base_value']:+.2f}"
        f" (합계 {total:+.2f}{score_note})"
    )


def _print_text(report: dict) -> None:
    """The report as text, the same wherever it goes; an interactive terminal gets the same words
    drawn by _print_screen instead."""
    # A console code page (e.g. cp949) may not encode every character in package data.
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(errors="backslashreplace")
    package_input = report.get("input_kind") == "package"
    print(f"depbee 검사 결과: {_verdict(report)}")
    subject = _subject(report)
    if subject is not None:
        print(subject)
    print(f"[요약] {_summary(report['results'], package_input)}")
    for emphasized, rest in _notices(report):
        print(f"{emphasized} {rest}")
    for line in _setup_lines(report):
        print(line)
    print(f"범위: {_scope(package_input)}")
    # Only live extraction reports carry times.
    if report.get("elapsed_seconds") is not None:
        print(ELAPSED.format(seconds=report["elapsed_seconds"]))
    for row in _ordered(report["results"]):
        print()
        print("\n".join(_row_lines(row, report)))
    print()
    print(SAFETY_NOTE)


def _print_screen(
    report: dict, paint, subject: str, preview: dict | None = None, shown: list[str] = ()
) -> None:
    """The report in one frame (terminal.box): the verdict and what was checked, the scope and
    detectors, the notices, each result, then shown (an apply's or install's outcome). The words
    are those of the plain text (_print_text)."""
    package_input = report.get("input_kind") == "package"
    # No incoming version is not drawn as a pass: its chip has no tone.
    status = "none" if _nothing_inspected(report) else report["status"]
    kind, _, where = subject.partition(": ")
    head = [
        ("판정", [terminal.chip(paint, status, _verdict(report))]),
        (kind, [paint("strong", where)]),
    ]
    pair = _subject(report)
    if pair is not None:
        head.append(("대상", [pair.partition(": ")[2]]))
    head.append(("요약", [_summary(report["results"], package_input)]))
    if report.get("elapsed_seconds") is not None:
        head.append(("소요 시간", [f"{report['elapsed_seconds']:.3f}초"]))
    setup = [("미리보기", _preview_lines(preview, _clean))] if preview is not None else []
    setup += [("범위", [_scope(package_input)]), ("탐지기", _setup_lines(report))]
    sections = [terminal.fields(paint, head), terminal.fields(paint, setup)]
    notices = []
    for emphasized, rest in _notices(report):
        tone = "flagged" if emphasized.startswith(WARNING) else "incomplete"
        notices.append(f"- {paint(tone, emphasized)} {rest}")
    sections += [notices] if notices else []
    sections += [_row_lines(row, report, paint) for row in _ordered(report["results"])]
    sections += [list(shown)] if shown else []
    columns = shutil.get_terminal_size().columns
    print("\n".join(terminal.box(paint, terminal.REPORT_TITLE, sections, columns)))


def _apply_screen(
    title: str, apply: dict, report: dict, paint, labels: dict, **options
) -> list[str]:
    """An apply's or install's outcome as lines for the report's frame (_print_screen)."""
    outcome = paint(OUTCOME_TONES.get(apply["outcome"], ""), _text_label(labels, apply["outcome"]))
    lines = [f"{paint('strong', title)}  {outcome}"]
    shown = _apply_lines(
        apply, _clean, _text_label, threshold=report.get("threshold"), human_text=True, **options
    )
    for line, subs in shown:
        lines += [line, *(f"  - {sub}" for sub in subs)]
    return lines


def _scope(package_input: bool) -> str:
    if package_input:
        return (
            "lockfile 없이 registry 정보로 이 버전 하나만 검사했습니다. "
            "프로젝트 전체의 안전성 평가가 아닙니다."
        )
    return "lockfile에서 바뀐 의존성만 검사했습니다. 프로젝트 전체의 안전성 평가가 아닙니다."


def _setup_lines(report: dict) -> list[str]:
    """The model and the other detectors (_detector_setup) the report was made with."""
    lines = []
    if report["model_id"]:
        threshold = plain_number(report.get("threshold"))
        lines.append(f"모델: {_clean(report['model_id'])}, 판정 기준 점수 {threshold}")
    return lines + _detector_setup(report, _clean)


def _row_lines(row: dict, report: dict, paint=terminal.plain) -> list[str]:
    """One result: its head, then each fact indented. paint: colors on a terminal (the status
    word, the package strong, the location dim); by default none."""
    known = row["status"] in STATUS_LABELS  # an unknown status is no tone name either
    label = paint(row["status"] if known else "", STATUS_LABELS.get(row["status"], row["status"]))
    version = row["after_version"] or row["before_version"]
    name = paint("strong", f"{_clean(row['package'])}@{_clean(version)}")
    location = paint("dim", f"({_clean(row['location'])})")
    lines = [f"[{label}] {name}  {location}"]
    score = _ml_score(row, _text_label, report)
    if score is not None:
        lines.append(f"  ML 위험 점수: {score}")
    raw = _raw_score(row, report)
    if raw is not None:
        lines.append(f"  점수 원값: {raw}")
    if row.get("reason"):
        reason = REASON_LABELS.get(row["reason"], row["reason"])
        lines.append(f"  이유: {_clean(reason)}")
    alternative = _alternative(row)
    if alternative:
        lines.append(f"  대안(안전 보증 아님): {_clean(alternative[0])} ({alternative[1]})")
    if row.get("detail"):
        lines.append(f"  상세: {_clean(row['detail'])}")
    for line, subs in _detector_lines(row, _clean, _text_label, report, hits_only=True):
        lines.append(f"  {line}")
        lines += [f"    - {sub}" for sub in subs]
    if row.get("elapsed_seconds") is not None:
        cached = " (캐시한 feature 사용)" if row.get("cache_hit") else ""
        lines.append(f"  분석 시간: {row['elapsed_seconds']:.3f}초{cached}")
    if row["evidence"]:
        lines.append("  추출된 사실:")
        lines += [f"    - {_clean(evidence)}" for evidence in row["evidence"]]
    rest = row.get("explanation_rest")
    if row.get("explanation") or rest:
        lines.append("  판단에 크게 작용한 특징 (로그 오즈 기여도, + 점수 상승, - 점수 하락):")
        for item in row.get("explanation", []):
            sign = "+" if item["contribution"] > 0 else "-"
            name = item["feature"]
            lines.append(
                f"    {sign} {_feature_label(name)} = {_feature_value(name, item['value'])}"
                f" ({item['contribution']:+.2f})"
            )
    if rest:
        lines.append(f"    {_rest_line(row, report.get('threshold'))}")
    return lines


def _md(value: object) -> str:
    """Report text as a Markdown code span, so that no HTML, link, image, emphasis or autolink in
    package data is rendered. Control characters are escaped as in text output; the fence is
    longer than any backtick run inside, and the padding spaces are dropped by CommonMark."""
    text = _clean(value)
    fence = "`" * (max((len(run) for run in re.findall("`+", text)), default=0) + 1)
    return f"{fence} {text} {fence}"


def _md_label(labels: dict, value: object) -> str:
    """Our Korean label, or the unknown value from the report as a code span."""
    return labels[value] if value in labels else _md(value)


def _cell(text: str) -> str:
    # GFM splits table cells on every unescaped pipe, even inside code spans.
    return text.replace("|", "\\|")


def _md_location(location: object) -> str:
    """A lockfile location as a Markdown code span that spells no two locations alike: each
    backslash is doubled before _md. Otherwise a control character, which _clean writes as a
    backslash and its code, would read as a location that holds those very characters."""
    return _md(str(location).replace("\\", "\\\\"))


def _print_markdown(report: dict) -> None:
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(errors="backslashreplace")
    package_input = report.get("input_kind") == "package"
    timed = report.get("elapsed_seconds") is not None
    lines = [
        f"## depbee 검사 결과: "
        f"{NOTHING_INSPECTED if _nothing_inspected(report) else _md_label(OVERALL_LABELS, report['status'])}"
        f" (종료 코드 {report['exit_code']})",
        "",
        f"- {_summary(report['results'], package_input)}",
    ]
    lines += [f"- **{emphasized}** {rest}" for emphasized, rest in _notices(report)]
    if report["model_id"]:
        threshold = plain_number(report.get("threshold"))
        lines.append(f"- 모델: {_md(report['model_id'])}, 판정 기준 점수 {threshold}")
    lines += [f"- {line}" for line in _detector_setup(report, _md)]
    checked = (
        "lockfile 없이 registry 정보로 이 버전 하나만" if package_input
        else "lockfile에서 바뀐 의존성만"
    )  # fmt: skip
    lines.append(f"- 범위: {checked} 검사했습니다. 프로젝트 전체의 안전성 평가가 아닙니다.")
    if timed:
        lines.append(f"- 소요 시간: {report['elapsed_seconds']:.3f}초")
    rows = _ordered(report["results"])
    # Detector columns only when a detector is connected (otherwise the list above says so) or
    # when the report predates them (then each cell says NOT_CHECKED).
    connected = [
        (key, name, labels)
        for key, name, labels in (("known_malicious", "기지 악성", KNOWN_STATUS_LABELS),
                                  ("rules", "규칙", RULE_STATUS_LABELS))
        if (report.get("detectors") or {}).get(key, True) is not None
    ]  # fmt: skip
    if rows:
        header = ["판정", "패키지", "설치될 버전", "비교 버전", *(c[1] for c in connected),
                  "ML 위험 점수", "이유", "위치"]  # fmt: skip
        lines += ["", "| " + " | ".join(header + ["분석 시간"] * timed) + " |",
                  "|" + " --- |" * (len(header) + timed)]  # fmt: skip
    for row in rows:
        cells = [
            _md_label(STATUS_LABELS, row["status"]),
            _md(row["package"]),
            _md(row["after_version"]) if row["after_version"] is not None else "-",
            _md(row["compared_version"]) if row.get("compared_version") is not None else "-",
        ]
        for key, _, labels in connected:
            slot = row.get(key) or {}
            status = slot.get("status")
            if _unchecked(row, key, report):
                cell = NOT_CHECKED
            else:
                cell = "-" if status is None else _slot_status(slot, labels, _md_label)
            cells.append(f"**{cell}**" if key == "known_malicious" and status == "hit" else cell)
        score = _ml_score(row, _md_label, report)
        cells += [
            score if score is not None else "-",
            _md_label(REASON_LABELS, row["reason"]) if row.get("reason") else "-",
            _md_location(row["location"]),
        ]
        if timed:
            seconds = row.get("elapsed_seconds")
            cache = ", 캐시 사용" if row.get("cache_hit") else ""
            cells.append(f"{seconds:.3f}초{cache}" if seconds is not None else "-")
        lines.append("| " + " | ".join(_cell(c) for c in cells) + " |")
    for row in rows:
        lines += _markdown_details(row, report)
    lines += ["", f"> {SAFETY_NOTE}"]
    print("\n".join(lines))


def _markdown_details(row: dict, report: dict) -> list[str]:
    """Detector slots, extracted facts and the model's explanation of one result, kept apart."""
    explanation, rest = row.get("explanation") or [], row.get("explanation_rest")
    detectors = _detector_lines(row, _md, _md_label, report)
    alternative = _alternative(row)
    raw = _raw_score(row, report)
    if not (
        alternative or raw or row.get("detail") or detectors or row.get("evidence")
        or explanation or rest
    ):  # fmt: skip
        return []
    target = _md(f"{row['package']}@{row['after_version'] or row['before_version']}")
    lines = ["", f"### {_md_label(STATUS_LABELS, row['status'])}: {target}", ""]
    if raw:
        # Rows of one package and version share the heading: the location says whose value it is.
        lines += [f"- 점수 원값: {raw}", f"- 위치: {_md_location(row['location'])}"]
    if alternative:
        # The heading has no location and rows without details have no section, so say which.
        lines.append(
            f"- 대안(안전 보증 아님): {_md(alternative[0])}"
            f" ({alternative[1]}, 위치 {_md_location(row['location'])})"
        )
    if row.get("detail"):
        lines.append(f"- 상세: {_md(row['detail'])}")
    for line, subs in detectors:
        lines.append(f"- {line}")
        lines += [f"  - {sub}" for sub in subs]
    if row.get("evidence"):
        lines.append("- 추출된 사실:")
        lines += [f"  - {_md(evidence)}" for evidence in row["evidence"]]
    if explanation or rest:
        lines.append("- 모델 설명, ML 위험 점수에 크게 작용한 특징(기여도 + 위험 쪽, - 정상 쪽):")
        for item in explanation:
            name = item["feature"]
            label = _feature_label(name)
            label = _md(name) if label == name else label
            lines.append(
                f"  - {label} = {_md(_feature_value(name, item['value']))}"
                f" ({item['contribution']:+.2f})"
            )
        if rest:
            lines.append(f"  - {_rest_line(row, report.get('threshold'))}")
    return lines


def _preview_lines(preview: dict, esc) -> list[str]:
    """The update preview header; the report follows with its own renderer."""
    targets = preview["targets"]
    return [
        "대상: " + (", ".join(esc(name) for name in targets) if targets
                    else "package.json 범위 안의 전체 의존성"),
        f"npm {esc(preview['npm_version'])}, package.json "
        + ("바뀜" if preview["package_json_changed"] else "변경 없음")
        + f", lockfile에서 바뀐 항목 {preview['changed_count']}개",
        *preview["notices"],
    ]  # fmt: skip


def _apply_item(item: dict, esc, label, threshold: object = None) -> str:
    """One item of the update gate. threshold: the report's, which words the score."""
    version = item["after_version"] or item["before_version"]
    causes = []
    for cause in item["causes"]:
        text = label(CAUSE_LABELS, cause)
        if cause == "incomplete" and item.get("reason"):
            text += f", 이유: {label(REASON_LABELS, item['reason'])}"
        causes.append(text)
    if item.get("score") is not None:
        causes.append(f"ML 위험 점수 {score_text(item['score'], threshold)}")
    status = label(STATUS_LABELS, item["status"])
    return (f"[{status}] {esc(item['package'])}@{esc(version)} ({esc(item['location'])}): "
            + "; ".join(causes))  # fmt: skip


def _install_known_lines(summary: dict, esc) -> list[tuple[str, list[str]]]:
    """The final lockfile checked for installation, including unchanged locations."""
    counts = summary["counts"]
    detector = summary.get("detector") or {}
    lines = [("설치 대상 최종 lockfile의 기지 악성 대조", [
        f"설치 위치 {counts['locations']}개 중 대조 {counts['checked']}개, 일치 {counts['hit']}개, "
        f"미확인 {counts['unchecked']}개, 실패 {counts['failed']}개",
        f"색인 출처: {esc(detector.get('source') or NOT_CHECKED)}, "
        f"목록 기준 시점: {esc(detector.get('list_as_of') or NOT_CHECKED)}",
        f"대조 시각: {esc(summary.get('checked_at') or NOT_CHECKED)}",
    ])]
    hits = summary["hits"]
    if hits:
        locations = []
        for hit in hits[:10]:
            matches = hit["matches"]
            ids = ", ".join(esc(match["advisory_id"]) for match in matches[:3])
            if len(matches) > 3:
                ids += f" 외 {len(matches) - 3}건"
            locations.append(f"{esc(hit['name'])}@{esc(hit['version'])} ({esc(hit['location'])}): {ids}")
        if len(hits) > 10:
            locations.append(f"외 {len(hits) - 10}개 위치")
        lines.append(("아래 버전이 최종 lockfile에 남아 설치를 거부했습니다. "
                      "해당 버전을 제거하거나 교체한 뒤 다시 검사하세요.", locations))
    return lines


def _apply_lines(
    apply: dict, esc, label, *, reasons: dict = APPLY_REASON_LABELS,
    confirmed: str = f"{CONFIRM_OPTION}로 확인함",
    retry: str | None = f"위 항목을 검토한 뒤 진행하려면 {CONFIRM_OPTION}를 함께 줍니다.",
    threshold: object = None, human_text: bool = False,
) -> list[tuple[str, list[str]]]:  # fmt: skip
    """The update --apply section after the report: lines and their sub-lines. reasons,
    confirmed and retry: the wording that names the CLI option, which the dashboard replaces.
    threshold: the threshold of the report the apply was decided from (_apply_item)."""
    lines = [(f"방식: {label(MODE_LABELS, apply['mode'])}", [])]
    if apply["reason"]:
        lines.append((f"이유: {label(reasons, apply['reason'])}", []))
    if apply["error"]:
        lines.append((f"오류: {esc(apply['error'])}", []))
    blocked = apply["blocked"]
    if (summary := apply.get("install_known")) is not None:
        lines.extend(_install_known_lines(summary, esc))
        final_hits = {h["location"] for h in summary["hits"]}
        blocked = [item for item in blocked if item["location"] not in final_hits]
    if blocked:
        lines.append((
            f"기지 악성 기록 일치로 거부한 항목 {len(blocked)}개:",
            [_apply_item(item, esc, label, threshold) for item in blocked],
        ))  # fmt: skip
    if apply["confirmation_required"]:
        state = confirmed if apply["confirmed"] else "확인하지 않음"
        lines.append((
            f"확인이 필요한 항목 {len(apply['confirmation_required'])}개({state}):",
            [_apply_item(item, esc, label, threshold)
             for item in apply["confirmation_required"]],
        ))  # fmt: skip
    refused_unconfirmed = (
        apply["outcome"] == "refused" and apply["reason"] == "confirmation_required"
    )
    if refused_unconfirmed and retry:
        lines.append((retry, []))
    for changed in apply["files"]:
        lines.append((f"바꾼 파일: {esc(changed['path'])} (sha256 {changed['sha256'][:12]}... → "
                      f"{changed['new_sha256'][:12]}...)", []))  # fmt: skip
    if apply["backup"]:
        lines.append((f"원본 백업: {esc(apply['backup'])}", []))
    if (code := apply["npm_ci_exit_code"]) is not None:
        result = f"종료 코드 {code}"
        if human_text:
            result = "성공" if code == 0 else "실패"
        lines.append((f"npm {esc(apply['npm_version'])}, npm ci {result}", []))
    lines += [(notice, []) for notice in apply["notices"]]
    return lines


def _apply_exit(report: dict, apply: dict) -> int:
    """A final-lockfile hit is a risk; an unavailable install index is an operational error."""
    if apply["outcome"] == "failed":
        return 2
    if apply["outcome"] == "refused":
        if apply["reason"] in ("known_index_unavailable", "package_identity_unverified"):
            return 2
        if apply["reason"] == "known_malicious_hit" and (apply.get("install_known") or {}).get("hits"):
            return 1
        return report["exit_code"] or 2
    return report["exit_code"]


def _check_output(output: Path) -> None:
    """Refuse an --output that cannot be created, before any download, npm run or apply: a taken
    path (the error text of _emit's "x" open) or one below something that is not a folder.
    Missing folders pass: _emit makes them, and its "x" mode still guards against a file created
    meanwhile."""
    if os.path.lexists(output):
        raise FileExistsError(errno.EEXIST, os.strerror(errno.EEXIST), str(output))
    for parent in output.parents:
        if os.path.lexists(parent):
            if not parent.is_dir():
                raise NotADirectoryError(errno.ENOTDIR, os.strerror(errno.ENOTDIR), str(parent))
            return


def _emit(
    report: dict, args: argparse.Namespace, preview: dict | None = None, apply: dict | None = None
) -> OSError | None:
    """Write --output, then print. With an apply, an --output that cannot be written is returned
    instead of raised: what the apply did to the project is printed first, and the caller records
    it before raising the error. Without one nothing was changed and nothing is printed."""
    data = report if preview is None else {"preview": preview, "report": report}
    if (followed := flow.current()) is not None:
        followed.finish()  # analysis has returned; a later output error is not a failed verdict
    if apply is not None:
        data["apply"] = apply
    payload = json.dumps(data, ensure_ascii=True, indent=2, allow_nan=False) + "\n"
    failed = None
    if args.output:
        try:
            args.output.parent.mkdir(parents=True, exist_ok=True)
            with args.output.open("x", encoding="utf-8", newline="\n") as stream:
                stream.write(payload)
        except OSError as exc:
            if apply is None:
                raise
            failed = exc
    _show(payload, report, args, preview, apply)
    return failed


def _show(
    payload: str, report: dict, args: argparse.Namespace, preview: dict | None, apply: dict | None
) -> None:
    if args.command == "plan" or args.format == "json":
        print(payload, end="")
        return
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(errors="backslashreplace")
    if args.format == "markdown":
        if preview is not None:
            lines = ["## depbee 업데이트 미리보기", ""]
            lines += [f"- {line}" for line in _preview_lines(preview, _md)]
            print("\n".join(lines) + "\n")
        _print_markdown(report)
        if apply is not None:
            outcome = _md_label(OUTCOME_LABELS, apply["outcome"])
            lines = ["", f"## depbee 업데이트 반영: {outcome}", ""]
            shown = _apply_lines(apply, _md, _md_label, threshold=report.get("threshold"))
            for line, subs in shown:
                lines += [f"- {line}", *(f"  - {sub}" for sub in subs)]
            print("\n".join(lines))
        return
    if terminal.interactive(sys.stdout):
        paint = terminal.painter(sys.stdout)
        shown = [] if apply is None else _apply_screen(
            "업데이트 반영", apply, report, paint, OUTCOME_LABELS
        )
        _print_screen(report, paint, _report_subject(args), preview, shown)
        return
    print(f"--- {_report_subject(args)} ---")
    if preview is not None:
        print("depbee 업데이트 미리보기")
        for line in _preview_lines(preview, _clean):
            print(line)
        print()
    _print_text(report)
    if apply is not None:
        print()
        print(f"depbee 업데이트 반영: {_text_label(OUTCOME_LABELS, apply['outcome'])}")
        shown = _apply_lines(
            apply, _clean, _text_label, threshold=report.get("threshold"), human_text=True
        )
        for line, subs in shown:
            print(line)
            for sub in subs:
                print(f"  - {sub}")


def _record(
    kind: str,
    args: argparse.Namespace,
    report: dict,
    preview: dict | None = None,
    apply: dict | None = None,
) -> None:
    """Add a printed report to the local history if its project is registered (depbee.history).

    Never changes stdout or the exit code: any failure is one fixed line on stderr. The import
    is here so that a Python without sqlite3 still runs every command.
    """
    try:
        from . import history

        scan = preview is None  # update has no base options
        history.record(
            kind, args.project, report, preview,
            base_ref=args.base_ref if scan else None,
            base_lock=args.base_lock is not None if scan else None, apply=apply,
        )  # fmt: skip
    except Exception:
        if hasattr(sys.stderr, "reconfigure"):
            sys.stderr.reconfigure(errors="backslashreplace")
        print(HISTORY_FAILED, file=sys.stderr)


def _installed() -> bool:
    """This copy of depbee is the one its Python imports when started in any folder: an
    installed one, an editable install included. It is asked of that Python itself, without the
    current folder (-P) and without PYTHONPATH (-E), as an agent starts the registered command.
    False for a source folder that only runs through PYTHONPATH or the current folder, and for
    one beside another installed copy: the console script would then start that other copy."""
    try:
        check = subprocess.run(
            [sys.executable, "-P", "-E", "-c", _SAME_COPY, str(Path(__file__).parent)],
            stdin=subprocess.DEVNULL, capture_output=True, timeout=60,
        )  # fmt: skip
    except (OSError, subprocess.SubprocessError):
        return False
    return check.returncode == 0


def _launcher() -> str:
    """The command that starts this depbee from any folder, quoted for a shell: the console
    script beside the Python that runs it, else that Python with -P -m depbee (-P: the current
    folder is no import path). Only for a copy that is _installed()."""
    quote = (lambda text: f'"{text}"') if os.name == "nt" else shlex.quote
    script = Path(sys.executable).with_name("depbee.exe" if os.name == "nt" else "depbee")
    return quote(str(script)) if script.is_file() else f"{quote(sys.executable)} -P -m depbee"


def _warn_shared(folder: Path) -> None:
    """Tell a person at a terminal (stderr) that the settings folder is open to other accounts
    (config.open_to_others). Captured or piped output stays as it was."""
    if terminal.interactive(sys.stderr) and config.open_to_others(folder):
        if hasattr(sys.stderr, "reconfigure"):
            sys.stderr.reconfigure(errors="backslashreplace")
        print(SHARED_FOLDER.format(folder=_clean(folder)), file=sys.stderr)


def _active_lines(active: dict) -> list[str]:
    """One line per asset in use (service.active_assets): its folder, then its version and
    where it comes from, or why it does not load."""
    lines = []
    for key, name in ASSET_NAMES.items():
        asset = active[key]
        if asset["source"] is None:
            lines.append(f"  {name}: 연결 안 됨")
            continue
        source = SOURCE_LABELS[asset["source"]].format(variable=ASSET_VARIABLES[key])
        if asset["error"] is None:
            detail = f"{VERSION_LABELS[key]} {_clean(asset['version'])}, {source}"
        else:
            detail = f"{source}, 읽지 못함: {_clean(asset['error'])}"
        lines.append(f"  {name}: {_clean(asset['folder'])} ({detail})")
    return lines


def _setup(args: argparse.Namespace) -> int:
    """depbee setup: save or clear the user's asset folder (config), or show the assets in use.
    Showing writes nothing; it is 2 if an asset in use does not load, as a scan would be."""
    if args.clear:
        if args.assets_dir is not None:
            raise GuardError("setup에는 자산 폴더(DIR)와 --clear 중 하나만 지정하세요.")
        print(SETUP_CLEARED if config.clear() else SETUP_NONE)
        return 0
    if args.assets_dir is None:
        saved = config.load()
        active = active_assets()
        print(SETUP_NONE if saved is None else f"저장된 자산 설정: {_clean(config.path())}")
        for line in _active_lines(active):
            print(line)
        if saved is None:
            print(SETUP_HOW)
        else:
            _warn_shared(config.path().parent)
        return 2 if any(asset["error"] is not None for asset in active.values()) else 0
    saved = setup_assets(args.assets_dir)
    print(f"자산 설정을 저장했습니다: {_clean(saved['path'])}")
    versions = {"model_dir": saved["model_id"], "known_malicious_dir": saved["list_as_of"]}
    for key, name in ASSET_NAMES.items():
        if saved[key] is None:
            print(f"  {name}: {SETUP_DEFAULT}")
        else:
            print(f"  {name}: {_clean(saved[key])} ({VERSION_LABELS[key]} {_clean(versions[key])})")
    print(SETUP_SAVED)
    if _installed():
        launcher = _clean(_launcher())
        print(f"  Claude Code: claude mcp add --scope user depbee -- {launcher} mcp")
        print(f"  Codex: codex mcp add depbee -- {launcher} mcp")
    else:
        print(SETUP_NOT_INSTALLED)
    _warn_shared(Path(saved["path"]).parent)
    return 0


def _dashboard(args: argparse.Namespace) -> int:
    """depbee dashboard: serve here until Ctrl+C, or start, show or stop the background one."""
    options = {"model_dir": args.model_dir, "cache_dir": args.cache_dir,
               "no_cache": args.no_cache, "known_malicious_dir": args.known_malicious_dir}  # fmt: skip
    from .dashboard import DEFAULT_PORT, serve

    port = DEFAULT_PORT if args.port is None else args.port
    if not (args.background or args.status or args.stop):
        serve(port, **options)
        return 0
    from .dashboard import lifecycle

    if args.background:
        state, started = lifecycle.start(port, **options)
        if terminal.interactive(sys.stdout):
            terminal.launch(sys.stdout, "started" if started else "running", state["url"])
        else:
            print(state["url"], BACKGROUND_STARTED if started else BACKGROUND_RUNNING, sep="\n\n")
        _warn_shared(config.user_dir())
        return 0
    if args.port is not None or any(options.values()):
        raise GuardError("--status 또는 --stop은 다른 옵션과 함께 사용할 수 없습니다.")
    if args.stop:
        print(BACKGROUND_STOPPED if lifecycle.stop() else BACKGROUND_NONE)
        return 0
    kind, state = lifecycle.status()
    if kind == "running":
        print(state["url"])
        print(BACKGROUND_STATUS.format(pid=state["pid"], started_at=state["started_at"]))
        return 0
    print(BACKGROUND_UNRESPONSIVE if kind == "unresponsive" else BACKGROUND_NONE)
    return 2 if kind == "unresponsive" else 0


def _guard_ci(args: argparse.Namespace) -> int:
    """depbee guard ci (service.install_checked): 0 only when it installed."""
    result = install_checked(args.project)
    if (followed := flow.current()) is not None:
        followed.finish()
    report, apply = result["report"], result["apply"]
    if apply["outcome"] == "applied":
        closing = GUARD_INSTALLED
    elif apply["outcome"] == "unchanged":
        closing = GUARD_NOTHING
    elif apply["reason"] == "removal_only":
        closing = GUARD_REMOVAL
    else:
        # A timeout ends npm ci without an exit code: whether it started is the guard's own.
        closing = GUARD_CI_FAILED if apply.get("npm_ci_started") else GUARD_STOPPED
    options = {"reasons": GUARD_REASON_LABELS, "retry": None}
    if args.format == "json":
        print(json.dumps(result, ensure_ascii=True, indent=2, allow_nan=False))
    elif terminal.interactive(sys.stdout):
        paint = terminal.painter(sys.stdout)
        shown = _apply_screen("검사 후 설치", apply, report, paint, GUARD_OUTCOME_LABELS, **options)
        _print_screen(report, paint, _report_subject(args), None, [*shown, closing])
    else:
        print(f"--- {_report_subject(args)} ---")
        _print_text(report)
        print()
        print(f"depbee 검사 후 설치: {_text_label(GUARD_OUTCOME_LABELS, apply['outcome'])}")
        shown = _apply_lines(
            apply, _clean, _text_label, threshold=report.get("threshold"), human_text=True,
            **options,
        )
        for line, subs in shown:
            print(line)
            for sub in subs:
                print(f"  - {sub}")
        print(closing)
    return 0 if apply["outcome"] == "applied" else _apply_exit(report, apply) or 2


def _guard_settings(args: argparse.Namespace) -> int:
    """depbee guard enable, status and disable on the one settings file given."""
    from . import guard

    named = Path(os.path.abspath(args.settings))
    path = guard.settings_file(named)
    settings, original = guard.read_settings(path)
    # The only Python a self-test runs: this depbee's own, never a command the file names.
    python = os.path.abspath(sys.executable)
    print(f"설정 파일: {_clean(path)}")
    if path != named:
        print(GUARD_LINK.format(named=_clean(named)))
    if args.guard_command == "status":
        found, wrong = guard.problems(settings, python)
        for problem in wrong:
            print(f"  확인 필요: {_clean(problem)}")
        if wrong or not found:
            print(GUARD_NOT_RUN if wrong else GUARD_ABSENT)
            return 2
        print(f"  훅: {_clean(python)} {' '.join(guard.HOOK_ARGS)} (matcher {guard.MATCHER}, "
              "onFailure block)")  # fmt: skip
        problem = guard.self_test(python)
        print(GUARD_SELF_TEST_FAILED.format(problem=_clean(problem)) if problem
              else GUARD_SELF_TEST_PASSED)  # fmt: skip
        return 2 if problem else 0
    enabling = args.guard_command == "enable"
    if enabling:
        problem = guard.self_test(python)
        if problem:
            raise GuardError(
                f"가드 훅의 자가 시험에 실패해 설정을 저장하지 않았습니다: {problem}"
            )
        updated = guard.with_guard(settings, python)
    else:
        updated, _ = guard.without_guard(settings, python)
    if updated == settings:
        print(GUARD_SAME)
    else:
        saved = guard.write_settings(path, updated, original)
        if enabling:
            print()
            print(terminal.painter(sys.stdout)("passed", "[설치 가드 설정 저장 완료]"))
            print(GUARD_ENABLED)
        else:
            print(GUARD_DISABLED)
        if saved is not None:
            if enabling:
                print()
            print(GUARD_BACKUP.format(backup=_clean(saved), path=_clean(path)))
            _warn_shared(saved.parent)
    problems = guard.problems(updated, python)[1]
    if enabling and problems:
        print()
    for problem in problems:
        print(f"  주의: {_clean(problem)}")
    return 0


def main(argv: list[str] | None = None) -> int:
    arguments = sys.argv[1:] if argv is None else argv
    # Korean help and screens must not fail on a stream whose encoding lacks a character.
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(errors="backslashreplace")
    if not arguments:
        # The start screen instead of argparse's usage error; still 2: nothing was checked.
        print(terminal.guide(__version__, sys.stdout))
        return 2
    args = _parser().parse_args(arguments)
    if args.command == "scan":
        args.extract = args.analysis is None and not args.known_only
    try:
        if args.command == "mcp":
            from .mcp import serve

            serve(args.model_dir, args.known_malicious_dir)
            return 0
        if args.command == "dashboard":
            return _dashboard(args)
        if args.command == "setup":
            return _setup(args)
        if args.command == "guard" and args.guard_command != "ci":
            return _guard_settings(args)
        if getattr(args, "output", None) is not None:
            _check_output(args.output)
        if args.command == "plan":
            request = plan_project(args.project, args.base_lock, base_ref=args.base_ref)
            _emit(request, args)
            if terminal.interactive(sys.stdout):  # stdout stays the JSON alone
                changes = request["changes"]
                print(terminal.PLAN_STEP.format(
                    count=len(changes), analyzable=sum(c["analyzable"] for c in changes),
                ), file=sys.stderr)  # fmt: skip
            return 0
        run = _guard_ci if args.command == "guard" else _run
        if args.format != "text":
            return run(args)
        if hasattr(sys.stderr, "reconfigure"):
            sys.stderr.reconfigure(errors="backslashreplace")
        name = args.package if args.command == "check" else args.project.absolute().name
        live = terminal.FlowLine(sys.stderr, _clean, _report_subject(args), _clean(name))
        with flow.tracking(flow.Flow(live)) as followed:
            try:
                return run(args)
            except BaseException:
                followed.fail()
                raise
            finally:
                live.close(followed)  # on a terminal: the stage table, if finish() left none
    except (GuardError, OSError, ValueError, RecursionError) as exc:
        error = {"status": "error", "exit_code": 2, "error": error_message(exc)}
        line = json.dumps(error, ensure_ascii=getattr(args, "format", None) == "json")
        line = "".join(c if c.isprintable() else json.dumps(c)[1:-1] for c in line)
        try:
            line.encode(getattr(sys.stderr, "encoding", None) or "utf-8")
        except UnicodeEncodeError:
            line = json.dumps(error)  # keep valid JSON even on a legacy console code page
        print(line, file=sys.stderr)
        return 2


def _run(args: argparse.Namespace) -> int:
    if args.command == "update":
        if args.confirm_warnings and args.apply is None:
            raise GuardError(f"{CONFIRM_OPTION} 옵션을 사용하려면 --apply를 지정하세요.")
        options = {"model_dir": args.model_dir,
                   "cache_dir": args.cache_dir, "no_cache": args.no_cache,
                   "known_malicious_dir": args.known_malicious_dir}  # fmt: skip
        if args.apply is None:
            result = preview_update(args.project, args.packages, **options)
        else:
            result = apply_update(args.project, args.packages, mode=args.apply,
                                  confirm=args.confirm_warnings, **options)  # fmt: skip
        report, apply = result["report"], result.get("apply")
        failed = _emit(report, args, result["preview"], apply)
        _record("update_preview", args, report, result["preview"], apply)
        if failed is not None:  # the apply is printed and recorded; now the file's error
            if hasattr(sys.stderr, "reconfigure"):
                sys.stderr.reconfigure(errors="backslashreplace")
            print(OUTPUT_FAILED, file=sys.stderr)
            raise failed
        return report["exit_code"] if apply is None else _apply_exit(report, apply)
    if args.command == "check":
        name, version = _split_package(args.package)
        report = check_package(
            name,
            version,
            model_dir=args.model_dir,
            cache_dir=args.cache_dir,
            no_cache=args.no_cache,
            known_malicious_dir=args.known_malicious_dir,
        )
        _emit(report, args)
        return report["exit_code"]
    report = scan_project(
        args.project,
        args.base_lock,
        base_ref=args.base_ref,
        analysis=args.analysis,
        extract=args.extract,
        known_only=args.known_only,
        local_sources=args.local_source,
        local_root=args.local_root,
        model_dir=args.model_dir,
        cache_dir=args.cache_dir,
        no_cache=args.no_cache,
        known_malicious_dir=args.known_malicious_dir,
    )
    _emit(report, args)
    _record("scan", args, report)
    return report["exit_code"]
