"""Read public npm release metadata for the project's declared update targets."""

import http.client
import os
import re
import stat
import time
from collections import Counter
from contextlib import closing
from datetime import UTC, datetime
from urllib.parse import quote

from nodesemver import Range

from .. import mcp
from ..analysis import bounded
from ..contracts import GuardError, parse_json, read_json
from ..inputs import npm, npm_cli
from ..known_malicious import SEMVER, version_key

MAX_REQUESTS = 128  # across one explicit refresh of all registered projects
REFRESH_SECONDS = 60
REQUEST_SECONDS = 8
METADATA_BYTES = 8 * 1024 * 1024
MAX_SEMVER_LENGTH = 256
TAG = re.compile(r"[A-Za-z0-9.!~*'()_-]+")
# A literal upper bound on a complete stable release. An npm range that spells this
# bound explicitly can admit that release's prereleases via another comparator.
EXPLICIT_UPPER = re.compile(r"(?<!\S)<\s*v?(\d+\.\d+\.\d+)(?:\+[\w.+-]+)?(?=\s|$)", re.ASCII)


def _metadata(name: str) -> dict:
    """Only this package's metadata endpoint. Never follow a redirect or a dist URL."""
    with closing(http.client.HTTPSConnection(npm.REGISTRY_LOCATION, timeout=REQUEST_SECONDS)) as client:
        client.request("GET", "/" + quote(name, safe="@"),
                       headers={"Accept": "application/vnd.npm.install-v1+json"})
        with client.getresponse() as response:
            if response.status != 200:
                raise GuardError("Registry metadata unavailable")
            length = response.length
            if length is not None and length > METADATA_BYTES:
                raise GuardError("Registry metadata exceeds the size limit")
            raw = response.read(METADATA_BYTES + 1)
    if len(raw) > METADATA_BYTES:
        raise GuardError("Registry metadata exceeds the size limit")
    if length is not None and len(raw) != length:
        raise GuardError("Incomplete registry metadata")
    return parse_json(raw, name)[0]


def _range(spec: str) -> Range:
    """The Python port expands shorthand to <X.Y.Z. Current npm expands to <X.Y.Z-0,
    which matters when a comparator in the same alternative admits prereleases of X.Y.Z."""
    parsed = Range(spec, loose=False)
    if "-" not in spec:
        return parsed  # no comparator could admit a prerelease
    alternatives = []
    for raw, comparators in zip(spec.split("||"), parsed.set, strict=True):
        explicit = Counter(EXPLICIT_UPPER.findall(raw))
        terms = []
        for comparator in comparators:
            term = comparator.value
            if comparator.operator == "<" and "-" not in term:
                release = term[1:]
                if explicit[release]:
                    explicit[release] -= 1
                else:
                    term += "-0"
            terms.append(term)
        alternatives.append(" ".join(terms))
    return Range(" || ".join(alternatives), loose=False)


def _wanted(name: str, spec: str) -> str:
    metadata = _metadata(name)
    versions = metadata.get("versions")
    if metadata.get("name") != name or not isinstance(versions, dict):
        raise GuardError("Unexpected registry package")
    # npm wanted is the maximum satisfying the declaration. A tag explicitly named by
    # the manifest selects that tag alone. Strict ranges exclude unrelated prereleases.
    spec = spec.strip()
    try:
        allowed = _range(spec)
    except ValueError:
        tags = metadata.get("dist-tags")
        wanted = tags.get(spec) if TAG.fullmatch(spec) and isinstance(tags, dict) else None
    else:
        releases = (v for v in versions if len(v) <= MAX_SEMVER_LENGTH
                    and SEMVER.fullmatch(v) and allowed.test(v))
        wanted = max(releases, key=version_key, default=None)
    manifest = versions.get(wanted) if isinstance(wanted, str) else None
    if not isinstance(manifest, dict) or manifest.get("name") != name or manifest.get("version") != wanted:
        raise GuardError("No matching registry release")
    dist = manifest.get("dist")
    entry = {"name": name, "version": wanted, "link": False,
             "resolved": dist.get("tarball") if isinstance(dist, dict) else None}
    if npm.registry_version_problem(entry) or npm.registry_identity_problem(entry):
        raise GuardError("Unexpected registry release source")
    return wanted


def _inputs(path: str) -> tuple[dict, dict, dict, tuple[str, str]]:
    project = mcp._local_path(path, "project")
    if not project.is_absolute():
        raise GuardError("Project needs an absolute path")
    for filename in ("package.json", "package-lock.json"):
        mcp._require(project / filename, stat.S_ISREG, filename, "a regular file")
    package, package_hash = read_json(project / "package.json")
    if "workspaces" in package or os.path.lexists(project / "npm-shrinkwrap.json"):
        raise GuardError("Expected a root npm project using package-lock.json")
    lock = read_json(project / "package-lock.json")
    entries, lock_hash = npm._snapshot(lock)
    # npm's effective declarations: optional overrides ordinary, which overrides dev.
    specs = {}
    for field in ("devDependencies", "dependencies", "optionalDependencies"):
        values = package.get(field, {})
        if not isinstance(values, dict):
            raise GuardError("Invalid dependency declarations")
        specs.update(values)
    return specs, entries, lock[0]["packages"], (package_hash, lock_hash)


def _target(name: str, spec: object, entry: dict | None, record: dict) -> bool:
    return (
        len(name) <= npm.MAX_NAME_LENGTH and npm_cli.UPDATE_NAME.fullmatch(name) is not None
        and isinstance(spec, str) and spec.isascii() and len(spec) <= MAX_SEMVER_LENGTH
        and npm_cli._registry_spec(spec)
        and entry is not None and entry["name"] == name and not record.get("inBundle")
        and len(entry.get("version") or "") <= MAX_SEMVER_LENGTH
        and not npm.registry_version_problem(entry) and not npm.registry_identity_problem(entry)
    )


def refresh(projects: list[dict]) -> dict:
    """A fresh snapshot keyed by registration generation. Failures preserve other discoveries."""
    results = {}
    deadline = time.monotonic() + REFRESH_SECONDS
    lookups: dict[tuple[str, str], str | None] = {}
    for project in projects:
        checked_at = datetime.now(UTC).isoformat(timespec="seconds")
        result = {"status": "error", "message": "", "checked_at": checked_at, "candidates": [],
                  "hashes": None}
        results[project["id"], project["generation"]] = result
        if time.monotonic() >= deadline:
            result["message"] = "조회 시간을 초과하여 이 프로젝트를 확인하지 못했습니다."
            continue
        try:
            specs, entries, records, result["hashes"] = _inputs(project["path"])
        except (OSError, ValueError, RecursionError):
            result["message"] = "프로젝트의 package.json과 package-lock.json을 확인하세요. 단일 npm 프로젝트만 조회할 수 있습니다."
            continue

        checked = 0
        limited = False
        unsupported = 0
        for name, spec in sorted(specs.items()):
            location = f"node_modules/{name}"
            entry = entries.get(location)
            try:
                supported = _target(name, spec, entry, records.get(location, {}))
            except ValueError:  # malformed source URL in the installed entry
                supported = False
            if not supported:
                unsupported += 1
                continue
            try:
                key = (name, spec)
                if key not in lookups:
                    remaining = deadline - time.monotonic()
                    if len(lookups) >= MAX_REQUESTS or remaining <= 0:
                        limited = True
                        continue
                    lookups[key] = None
                    lookups[key] = bounded.run(_wanted, key, timeout=min(remaining, REQUEST_SECONDS))
                wanted = lookups[key]
                if wanted is None:
                    continue
                current = entry["version"]
                if version_key(wanted) > version_key(current):
                    result["candidates"].append({"name": name, "current": current, "wanted": wanted})
                checked += 1
            except (OSError, ValueError):  # failed package, including a bounded child or deadline
                continue
        missed = len(specs) - checked
        if missed:
            result["status"] = "partial" if checked else "error"
            result["message"] = f"직접 의존성 {len(specs)}개 중 {missed}개를 확인하지 못했습니다."
            if unsupported:
                result["message"] += f" 선언 또는 설치 출처 미지원 {unsupported}개."
            if missed > unsupported and not limited:
                result["message"] += " 레지스트리 응답을 확인하지 못했습니다."
        else:
            result["status"] = "ready"
        if limited:
            result["message"] += " 한 번에 조회할 수 있는 횟수 또는 시간을 초과했습니다."
    return results
