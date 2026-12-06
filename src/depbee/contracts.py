"""Small, versioned contracts shared by adapters and the CLI."""

import errno
import hashlib
import json
import math
import time
from pathlib import Path
from typing import Protocol

SCHEMA_VERSION = 1
MAX_JSON_BYTES = 20 * 1024 * 1024


class GuardError(ValueError):
    """An input or integration problem that must not become an allow result."""


class OutOfScopeError(GuardError):
    """Input the model was not trained on. Reported as incomplete and never scored."""


def error_message(exc: Exception) -> str:
    """User-facing reason shared by the CLI and MCP error objects."""
    if isinstance(exc, GuardError):
        return str(exc)
    if isinstance(exc, OSError):
        message = {
            errno.EEXIST: "같은 이름의 파일이나 폴더가 이미 있습니다",
            errno.ENOTDIR: "경로의 상위 항목이 폴더가 아닙니다",
            errno.ENOENT: "파일이나 폴더를 찾을 수 없습니다",
            errno.EACCES: "파일이나 폴더에 접근할 권한이 없습니다",
            errno.ENOSPC: "저장 공간이 부족합니다",
            errno.ENOLCK: "파일 시스템에서 파일 잠금을 사용할 수 없습니다",
        }.get(exc.errno, "파일 또는 폴더를 읽거나 쓰지 못했습니다")
        return message + (f": {exc.filename!r}" if exc.filename is not None else ".")
    return "입력 데이터를 처리하지 못했습니다. 파일의 형식과 내용을 확인하세요."


def _unique_object(pairs: list) -> dict:
    result = {}
    for key, value in pairs:
        if key in result:
            raise GuardError(f"JSON에 중복된 키가 있습니다: {key}")
        result[key] = value
    return result


def parse_json(raw: bytes, source: object) -> tuple[dict, str]:
    """Check JSON bytes from a file or Git and hash them as given; source names them in errors."""
    if len(raw) > MAX_JSON_BYTES:
        raise GuardError(f"JSON이 {MAX_JSON_BYTES}바이트 제한을 초과합니다: {source}")
    try:
        value = json.loads(raw.decode("utf-8-sig"), object_pairs_hook=_unique_object)
    except (UnicodeError, json.JSONDecodeError, RecursionError) as exc:
        raise GuardError(f"JSON 형식이 올바르지 않습니다: {source}") from exc
    if not isinstance(value, dict):
        raise GuardError(f"JSON은 객체 형식이어야 합니다: {source}")
    return value, hashlib.sha256(raw).hexdigest()


def check_sha256(raw: bytes, expected: str | None, source: Path) -> str:
    """SHA-256 of raw, the bytes just read from source and about to be parsed. expected: the
    digest fixed for that file (the assets shipped with depbee, bundled.SHA256); other bytes are
    a GuardError before anything parses them. None: nothing is fixed for this file."""
    actual = hashlib.sha256(raw).hexdigest()
    if expected is not None and actual != expected:
        raise GuardError(
            f"{source.parent.name}/{source.name} is not the released file (SHA-256 mismatch)"
        )
    return actual


def read_json(path: Path, sha256: str | None = None) -> tuple[dict, str]:
    """The JSON object of a file read once and the SHA-256 of its bytes. sha256: the digest
    fixed for it, checked on those bytes before they are parsed (check_sha256)."""
    with path.open("rb") as stream:
        raw = stream.read(MAX_JSON_BYTES + 1)
    if sha256 is not None:
        check_sha256(raw, sha256, path)
    return parse_json(raw, path)


def digest(value: object) -> str:
    raw = json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode()
    return hashlib.sha256(raw).hexdigest()


def finite_number(value: object, label: str) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise GuardError(f"{label} must be a number")
    try:
        number = float(value)
    except OverflowError as exc:
        raise GuardError(f"{label} is too large") from exc
    if not math.isfinite(number):
        raise GuardError(f"{label} must be finite")
    return number


def elapsed_since(started: float) -> float:
    """Seconds on the monotonic clock since started, in milliseconds; always finite and >= 0."""
    seconds = time.monotonic() - started
    return round(seconds, 3) if math.isfinite(seconds) and seconds > 0 else 0.0


class Analyzer(Protocol):
    """Implement with a teammate's Python function or a trusted CLI adapter."""

    def analyze(self, request: dict) -> dict: ...


class Predictor(Protocol):
    feature_schema: str
    feature_names: list[str]
    threshold: float
    model_id: str

    def predict(self, features: dict[str, object]) -> float: ...


class KnownMaliciousDetector(Protocol):
    """Known malicious records (docs/result-contract-draft.md 3). The attributes are the report's
    detectors.known_malicious. pipeline.scan() reports an exception or a malformed return value
    as failed, never as not_hit."""

    source: str
    list_as_of: str  # ISO 8601 UTC with Z
    list_sha256: str | None

    def match(self, name: str, version: str) -> list[dict]:
        """Records naming this npm registry version, each {advisory_id: str, match_kind:
        "listed_version" or "affected_range", affected: str or None}; empty if none."""
        ...


class RuleDetector(Protocol):
    """Rules run on a change and its complete analysis result (contract 3, D-15)."""

    ruleset_version: str

    def check(self, change: dict, analysis: dict) -> list[dict]:
        """One record per rule run: {rule_id: str, rule_version: str, status: "hit", "not_hit"
        or "failed", evidence: [str], locations: [{file: str, line: int or None}], detail: str
        or None}."""
        ...
