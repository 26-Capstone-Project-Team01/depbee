"""Analyze changes with the team's depbee-analyzer. Package code is read, never executed.

For each analyzable change, the installed version is compared with its registry predecessor
(``baseline.select_baseline``), the same pairing the model was trained on. The lockfile's
previous version is kept only as context in the evidence.
"""

import base64
import dataclasses
import hashlib
import importlib.metadata
import json
import os
import platform
import shlex
import subprocess
import sys
import tempfile
import time
from collections.abc import Callable
from datetime import UTC, datetime
from pathlib import Path

from .. import __version__, flow
from ..contracts import SCHEMA_VERSION, GuardError, digest, elapsed_since
from . import bounded, cache, registry, rules
from .artifact import validate
from .baseline import is_stable, select_baseline

#: Features of depbee-analyzer's package_json (7) and obfuscation (22) extractors, the default
#: extractors, plus the 6 X1 features of its code_context extractor, run by name (v2).
FEATURE_SCHEMA = "depbee-features-v2"
#: code_context's feature names (depbee_analyzer.extractors.code_context.FEATURE_NAMES).
X1_FEATURES = (
    "installHookNewProgramCount",
    "installHookArgsChanged",
    "installHookRefFileChanged",
    "installHookNewExternalExecCount",
    "addedProcExecCallCount",
    "addedNetworkCallCount",
)
BOOLEAN_FEATURES = (
    "installScriptPresent",
    "installScriptAdded",
    "scriptEntryAdded",
    "newDependencyAdded",
    "installHookArgsChanged",
    "installHookRefFileChanged",
)
CATEGORICAL_FEATURES = ("updateType",)
_OBF_METRICS = (
    "HexIdentRatio",
    "HexNumberRatio",
    "BracketAccessRatio",
    "EscapeDensity",
    "ShortIdentRatio",
    "MeanIdentLength",
    "WhitespaceRatio",
)
#: Empty in the training data when there is no file to measure (e.g. no changed JS), and the X1
#: features, which code_context itself leaves empty when it cannot tell (a normal missing value,
#: as in training), and which depbee leaves empty when code_context fails (P3, X1_FAILED).
NULLABLE_FEATURES = tuple(
    f"obf{metric}{part}" for metric in _OBF_METRICS for part in ("New", "Change", "ChangedCode")
) + X1_FEATURES
#: P3: if code_context alone fails, its six features are left empty, the change is scored with
#: the others, and its evidence carries this warning with the error's type (never its message,
#: which can hold local paths). Such a result is not cached, so the next run extracts again.
X1_FAILED = "경고: 코드 문맥(X1) 특징 추출 실패"
#: The private key by which the extraction child reports a code_context failure to the parent; it
#: is removed before the features reach a report, the cache or the model.
_X1_ERROR = "_x1_error"
# Stage details for a person watching (depbee.flow); never in a report.
_TIME_LIMIT = "시간 제한 초과로 중단"
_PRERELEASE = "prerelease는 분석 범위 밖"
_NO_BASELINE = "registry 정보만 확인함, 비교할 이전 stable 버전이 없어 tarball은 받지 않음"
_CACHED_SOURCE = "registry 정보는 확인함, tarball 대신 캐시한 특징 사용"
_CACHED = "캐시한 결과 사용"
#: Same definitions as depbee-analyzer's package_json extractor.
INSTALL_SCRIPT_KEYS = ("preinstall", "install", "postinstall")
DEPENDENCY_FIELDS = ("dependencies", "optionalDependencies")

_MAX_EVIDENCE_TEXT = 120
#: The publish time of the X1 snapshots, as in training (unused by code_context).
_EPOCH = datetime(1970, 1, 1, tzinfo=UTC)
_MAX_LISTED_DEPENDENCIES = 5


def _installed_identity() -> dict | None:
    """Provenance of the installed depbee-analyzer, or None if it cannot be verified.

    Verified: pip installed it from Git at exactly the commit that depbee's ``extract`` extra pins
    (direct_url.json; not editable, not a local folder) and every installed module still has the
    hash pip recorded. Only then are extracted features reused between runs (analysis.cache).
    """
    try:
        dist = importlib.metadata.distribution("depbee-analyzer")
        direct = json.loads(dist.read_text("direct_url.json") or "null")
        pins = importlib.metadata.requires("depbee") or []
    except (importlib.metadata.PackageNotFoundError, ValueError):
        return None
    vcs = direct.get("vcs_info") if isinstance(direct, dict) else None
    if not isinstance(vcs, dict) or vcs.get("vcs") != "git" or "dir_info" in direct:
        return None
    pinned = f"depbee-analyzer @ git+{direct.get('url')}@{vcs.get('commit_id')}"
    if pinned not in (pin.split(";")[0].strip() for pin in pins):
        return None
    recorded = {}
    for file in dist.files or []:
        if file.parts[0] != "depbee_analyzer" or file.hash is None:
            continue
        try:
            data = Path(dist.locate_file(file)).read_bytes()
        except OSError:
            return None
        actual = base64.urlsafe_b64encode(hashlib.sha256(data).digest()).rstrip(b"=").decode()
        if file.hash.mode != "sha256" or actual != file.hash.value:
            return None  # changed after install
        recorded[file.as_posix()] = file.hash.value
    if not recorded:
        return None
    return {
        "commit": vcs["commit_id"],
        "url": direct["url"],
        "files_sha256": digest(recorded),
        "python": platform.python_version(),  # tarfile and re behaviour can change between them
    }


def _with_this_python(*requirements: str) -> str:
    """The end of an instruction: the one command that installs requirements into the Python that
    runs this depbee, named by its own path. The depbee of an environment that is not activated
    is a supported way to run it (docs/usage.md), and there the shell's python can be another
    environment's: a bare "python -m pip" would install into that one. Each form takes a path
    with spaces or quotes. On Windows it is PowerShell's, the shell of the guides, where & calls
    a quoted path and a single quote inside one is doubled: PowerShell 5.1 and 7 read U+2018 to
    U+201B (the curly ones, as in a user name O'Brien typed with U+2019) as single quotes too.
    But & reads a path with [, ] or a backtick as a wildcard pattern (5.1 always, 7 when the file
    is missing) and can run another environment's python.exe; so do Get-Command and
    Start-Process, escaped or not. Such a path goes as it is to Windows' process API
    (ProcessStartInfo without the shell), started in the user's folder so that a relative
    requirement like .[extract] keeps its meaning. A script block keeps its variables local; its
    own Stop preference makes a failed start end the line too (otherwise only that statement
    failed and the line ended with $? true), as a nonzero exit does, without ending PowerShell.
    Elsewhere the POSIX shells' quoting."""
    python = sys.executable or "python"
    if os.name == "nt":

        def quote(text: str) -> str:
            return "'" + text.translate({ord(q): q * 2 for q in "'\u2018\u2019\u201a\u201b"}) + "'"

        if set("[]`").isdisjoint(python):
            words = " ".join(map(quote, requirements))
            return f" (PowerShell): & {quote(python)} -m pip install {words}"
        arguments = subprocess.list2cmdline(["-m", "pip", "install", *requirements])
        return (
            " (PowerShell): & { $ErrorActionPreference = 'Stop'; "
            "$p = [Diagnostics.Process]::Start([Diagnostics.ProcessStartInfo]@{"
            f"FileName = {quote(python)}; Arguments = {quote(arguments)}; UseShellExecute = $false; "
            "WorkingDirectory = $PWD.ProviderPath}); $p.WaitForExit(); "
            'if ($p.ExitCode) { throw "pip exited with code $($p.ExitCode)" } }'
        )
    return f": {shlex.join([python, '-m', 'pip', 'install', *requirements])}"


def _how_to_get_the_analyzer() -> str:
    """What a user without depbee-analyzer can do, said for the depbee at hand.

    An installed depbee names the public commit its own metadata pins and its own interpreter:
    a command for any folder and any PATH. Only depbee run from a source tree, which has no
    metadata, is sent to the extra. The command ends the text: all that
    follows the lead can be typed as it is.
    """
    missing = "depbee-analyzer를 불러올 수 없습니다."
    try:
        pins = importlib.metadata.requires("depbee") or []
    except importlib.metadata.PackageNotFoundError:
        pins = []
    for pin in pins:
        if pin.startswith("depbee-analyzer @"):
            return (
                f"{missing} 현재 depbee의 Python 환경에 지정된 버전을 설치하세요"
                + _with_this_python(pin.split(";")[0].strip())
            )
    return (
        f"{missing} depbee 소스 폴더에서 현재 Python 환경에 분석기를 설치하세요"
        + _with_this_python(".[extract]")
    )


class _RegistrySource:
    """depbee-analyzer SnapshotSource for registry versions, used instead of its
    RegistrySnapshotSource: the snapshot comes from the packument depbee checked (the pinned
    loader's public build_snapshot, which fetches nothing without include_source), and the source
    tree from depbee's checked download (analysis.registry), unpacked under work. depbee-analyzer's
    build_row uses only get_snapshot of the sources it is given. unpacked maps each version whose
    source it unpacked to (package root, the members unpack left out, the files the archive names
    in the root), for the rule scan."""

    def __init__(self, packument: dict, build_snapshot: Callable, work: Path) -> None:
        self._packument = packument
        self._build_snapshot = build_snapshot
        self._work = work
        self.unpacked: dict[str, tuple[Path, list[str], list[str]]] = {}

    def get_snapshot(self, package: str, version: str, *, include_source: bool = False):
        snapshot = self._build_snapshot(self._packument, package, version)
        if not include_source:
            return snapshot
        data = registry.tarball(package, version, self._packument["versions"][version]["dist"])
        target = Path(tempfile.mkdtemp(prefix="version_", dir=self._work))
        omitted: list[str] = []
        written: list[str] = []
        source = registry.unpack(data, target, f"{package}@{version} tarball", omitted, written)
        self.unpacked[version] = (source, omitted, written)
        return dataclasses.replace(snapshot, source_dir=source)


class _Announced:
    """The new version's SnapshotSource for build_row, which reads the old snapshot, then the
    new one, and only then runs the extractors: once the new snapshot is there, the sources are
    acquired and extraction starts (bounded.note)."""

    def __init__(self, source) -> None:
        self._source = source

    def get_snapshot(self, package: str, version: str, *, include_source: bool = False):
        snapshot = self._source.get_snapshot(package, version, include_source=include_source)
        bounded.note("extract")
        return snapshot


class FeatureExtractorBackend:
    """The calls into depbee-analyzer, kept apart so tests can run without network access.

    Registry metadata and tarballs are downloaded by analysis.registry, never by
    depbee-analyzer, so its size, address and integrity checks apply to everything read. The
    metadata download and the extraction (both downloads, unpacking, feature extraction and the
    static rule scan of the same two unpacked versions) run in child processes of
    analysis.bounded, killed when the change's time budget runs out. ruleset_version is the
    pinned depbee-analyzer's (analysis.rules), the version of the rule checks extract() returns.
    """

    def __init__(self) -> None:
        try:
            from depbee_analyzer.core.errors import FeatureExtractorError
            from depbee_analyzer.core.loader import build_snapshot
            from depbee_analyzer.core.models import PackageVersionSnapshot
            from depbee_analyzer.core.pipeline import build_row, resolve_extractors
            from depbee_analyzer.core.sources import LocalArchiveSnapshotSource
            from depbee_analyzer.extractors.code_context import FEATURE_NAMES, CodeContextExtractor
            from depbee_analyzer.rules.diff_scan import RULESET_VERSION
        except ImportError as exc:
            raise GuardError(_how_to_get_the_analyzer()) from exc
        self.errors = (
            FeatureExtractorError,
            registry.RegistryError,
            bounded.StepError,
            bounded.TimeLimitError,
        )
        self.version = f"depbee-analyzer {importlib.metadata.version('depbee-analyzer')}"
        self.identity = _installed_identity()
        self.fetch_packument = registry.packument
        self._build_snapshot = build_snapshot
        self._build_row = build_row
        # The default extractors, unchanged; code_context is run apart (_x1_features).
        self._extractors = resolve_extractors(None)
        if tuple(FEATURE_NAMES) != X1_FEATURES:
            raise GuardError("The pinned depbee-analyzer's code_context features differ from X1")
        self._code_context = CodeContextExtractor
        self._snapshot = PackageVersionSnapshot
        self._local_source = LocalArchiveSnapshotSource
        self.ruleset_version = RULESET_VERSION

    def extract(
        self, name: str, old: str, new: str, packument: dict, local: Path | None
    ) -> tuple[dict, dict, dict | None]:
        """Return (features, package.json of the new version, rule result), the first two from the
        given packument. The rule result is analysis.rules.scan()'s for the two versions just
        unpacked, {"error": text} if that scan failed (the features stand), or None without a
        ruleset_version.

        Both manifests and their dist objects must already be checked (ExtractorAnalyzer does).
        Runs in a bounded child process; only the two versions' manifests and publish times are
        sent. The work folder is the caller's, so it is removed even when the child is killed.
        """
        compared = [v for v in (old, new) if v in packument["versions"]]  # new may be local only
        slim = {
            "versions": {v: packument["versions"][v] for v in compared},
            "time": {v: packument["time"][v] for v in (old, new) if v in packument["time"]},
        }
        with tempfile.TemporaryDirectory(prefix="depbee_src_", ignore_cleanup_errors=True) as work:
            features, new_json, found = bounded.run(
                self._extract_here, (name, old, new, slim, local, Path(work))
            )
        return features, new_json, found

    def _extract_here(
        self, name: str, old: str, new: str, packument: dict, local: Path | None, work: Path
    ) -> tuple[dict, dict, dict | None]:
        source = _RegistrySource(packument, self._build_snapshot, work)
        new_source = self._local_source(local, packument) if local else source
        # label is a dataset column; inference does not use it.
        row = self._build_row(
            name, old, new, 0, self._extractors, old_source=source,
            new_source=_Announced(new_source),
        )  # fmt: skip
        new_json = (
            new_source.get_snapshot(name, new).package_json if local else packument["versions"][new]
        )
        pair = (name, old, new)
        try:  # read once for X1 and the rules: the same package.json files
            read = _read_pair(pair, source, new_source if local else None)
        except Exception as exc:  # each of the two reports it as its own failure
            read = exc
        features = {**row.features, **self._x1_features(pair, read)}
        found = None
        if self.ruleset_version:
            bounded.note("rules")
            found = _scan_rules(read, pair)
        return features, new_json, found

    def _x1_features(self, pair: tuple[str, str, str], read) -> dict:
        """code_context's 6 features as training extracted them (model-training
        experiments/d06_x1_extraction/extract_x1.py): each snapshot's package.json is the one in
        the version's own files (the tarball's, or the local copy's), not the registry manifest
        build_row read, the source is the same unpacked tree, and the publish time is the fixed
        1970-01-01 of training (code_context does not read it). Nothing is fetched again.

        The package.json files are rules.read()'s, which the rule scan judges too: strict JSON
        objects (a UTF-8 BOM is skipped, a duplicate key is refused) that surely are name@old and
        name@new (nothing else spelled package.json in the archive or on disk, the compared
        name and versions). Otherwise, or if read() failed, X1 fails (P3) without running.

        Values code_context returns, None included (it cannot tell), are kept as they are: a
        normal missing value. If it raises, or returns anything but the six features with their
        types (a bool or None for the two flags, an int of 0 or more or None for the four counts),
        the six are left None and _X1_ERROR says why (P3). Failures before this point (metadata,
        downloads, unpacking, the default extractors) fail the whole change."""
        name, old, new = pair
        try:
            if isinstance(read, Exception):
                raise read
            if read["problem"]:  # fixed text: no path in it
                return _x1_failed(read["problem"].removeprefix(f"{rules.UNDETERMINED}: "))
            snapshots = [
                self._snapshot(package=name, version=version, published_at=_EPOCH,
                               package_json=read["manifests"][side], source_dir=read["roots"][side])
                for side, version in (("old", old), ("new", new))
            ]  # fmt: skip
            x1 = self._code_context().extract(*snapshots)
        except Exception as exc:  # code_context alone; the default features stand (P3)
            return _x1_failed(type(exc).__name__)
        if not isinstance(x1, dict) or set(x1) != set(X1_FEATURES):
            return _x1_failed("결과가 X1 특징 6개와 다름")
        if not all(_x1_valid(key, value) for key, value in x1.items()):
            return _x1_failed("값이 X1 형식과 다름")
        return {key: x1[key] for key in X1_FEATURES}


def _x1_failed(kind: str) -> dict:
    return {**dict.fromkeys(X1_FEATURES), _X1_ERROR: kind}


def _x1_valid(name: str, value: object) -> bool:
    """code_context's types: exactly bool for a flag, int (never bool) of 0 or more for a count."""
    if value is None:
        return True
    if name in BOOLEAN_FEATURES:
        return type(value) is bool
    return type(value) is int and value >= 0


def _read_pair(pair: tuple[str, str, str], source: _RegistrySource, local) -> dict:
    """rules.read() of the two package roots build_row read (local: the new version's local
    copy, read where it is, with no archive names to compare with)."""
    name, old, new = pair
    old_root, old_missing, old_names = source.unpacked[old]
    if local is None:
        new_root, new_missing, new_names = source.unpacked[new]
    else:
        new_root = local.get_snapshot(name, new, include_source=True).source_dir
        new_missing, new_names = [], None
    return rules.read({"old": old_root, "new": new_root}, {"old": old_missing, "new": new_missing},
                      pair, {"old": old_names, "new": new_names})  # fmt: skip


def _scan_rules(read, pair: tuple[str, str, str]) -> dict:
    """The rule scan of _read_pair()'s result (or the error that read raised); the scanner
    reports the links of a local copy itself. Any error is kept as the result so that the
    features stand: a GuardError's own message, else the error's type only, since another
    message can hold local paths."""
    try:
        if isinstance(read, Exception):
            raise read
        return rules.scan(read, pair)
    except GuardError as exc:
        return {"error": f"규칙 스캔 오류: {exc}"}
    except Exception as exc:  # any other failure of the scan: the features of the change stand
        return {"error": f"규칙 스캔 오류({type(exc).__name__})"}


def _short(text: str) -> str:
    return text if len(text) <= _MAX_EVIDENCE_TEXT else text[:_MAX_EVIDENCE_TEXT] + "..."


def _integrity_tokens(value: object) -> set[str]:
    return set(value.split()) if isinstance(value, str) else set()


def _object(value: object, label: str) -> dict:
    """Registry data is untrusted: a non-object fails the analysis instead of crashing it."""
    if not value:
        return {}
    if not isinstance(value, dict):
        raise GuardError(f"Registry metadata {label} is not an object")
    return value


def _dist(packument: dict, name: str, version: str) -> dict:
    """dist of a compared version. The analyzer reads dist.tarball without type
    checks (loader.py:100), so a malformed manifest must fail before it is called."""
    manifest = packument["versions"][version]
    if not isinstance(manifest, dict):
        raise GuardError(f"Registry metadata of {name}@{version} is not an object")
    if not isinstance(manifest.get("dist"), dict):
        raise GuardError(f"Registry metadata of {name}@{version} has no dist object")
    return manifest["dist"]


def _dependencies(manifest: dict) -> set[str]:
    return {d for field in DEPENDENCY_FIELDS for d in _object(manifest.get(field), field)}


class ExtractorAnalyzer:
    """``Analyzer`` that runs depbee-analyzer in-process for each analyzable change.

    ``local_sources`` maps (package, version) to a directory holding a copy of that version
    (``.../package/package.json``), for versions the registry no longer serves. Such copies
    cannot be checked against the lockfile integrity, which the evidence states.
    ``progress``, if given, is called as ``progress(index, total, change)`` before each change.
    ``cache_dir`` enables the persistent feature cache (``analysis.cache``) for registry versions,
    used only together with ``cache_model``, the verified model (its ``identity`` hashes are part
    of the key, and its ``encode`` must accept cached and newly stored features), and a backend
    whose installed provenance is verified (``backend.identity``); otherwise nothing is read or
    written. After ``analyze()``, ``measurements`` maps each analyzed change_id to (elapsed seconds
    on the monotonic clock for metadata, cache and extraction, whether the cache supplied the
    features).
    ``known_malicious``, if given, is the run's known malicious index (``known_malicious.load``):
    baseline candidates it lists or has in a bounded range are skipped (D-16), and the evidence
    says so. The cache key needs nothing more: it already holds the chosen baseline.
    ``rules`` is the RuleDetector for pipeline.scan() (analysis.rules.Results) over the rule
    results of the latest ``analyze()``, None for a backend without a ``ruleset_version``. They
    are kept per change_id with the compared pair, and only for a change analyzed completely.
    ``strict_sources`` (depbee guard ci only) also fails a change unless the lockfile entry and
    the dist of the packument this analysis fetched once and uses name the same tarball URL and
    the same single sha512 digest (registry.source_problem): the dist a download is checked
    against (registry.verify), and the one a cache hit was keyed by. Without it nothing changes.
    """

    feature_schema = FEATURE_SCHEMA  # of every artifact analyze() returns

    def __init__(
        self,
        local_sources: dict[tuple[str, str], Path] | None = None,
        backend: FeatureExtractorBackend | None = None,
        progress: Callable[[int, int, dict], None] | None = None,
        *,
        cache_dir: Path | None = None,
        cache_model=None,
        known_malicious=None,
        strict_sources: bool = False,
    ) -> None:
        self.backend = backend or FeatureExtractorBackend()
        self.strict_sources = strict_sources
        self.local_sources = dict(local_sources or {})
        self.progress = progress
        verified = isinstance(getattr(self.backend, "identity", None), dict) and isinstance(
            getattr(cache_model, "identity", None), dict
        )
        self.cache_dir = cache_dir if verified else None
        self.cache_model = cache_model
        self.known_malicious = known_malicious
        self.measurements: dict[str, tuple[float, bool]] = {}
        self._packuments: dict[str, dict] = {}
        version = getattr(self.backend, "ruleset_version", None)
        self.rules = rules.Results(version) if isinstance(version, str) and version else None

    def analyze(self, request: dict) -> dict:
        changes = [c for c in request["changes"] if c["analyzable"]]
        wanted = {(c["after"]["name"], c["after"]["version"]) for c in changes}
        unused = sorted(set(self.local_sources) - wanted)
        if unused:
            # A typo would otherwise silently fall back to the registry.
            name, version = unused[0]
            raise GuardError(f"Local source matches no analyzable change: {name}@{version}")
        # A package request (check) has no lockfile; the evidence must not mention one.
        package_input = request.get("input_kind") == "package"
        if self.rules:
            self.rules.found = {}  # no result of an earlier request answers for this one
        results = []
        for index, change in enumerate(changes, start=1):
            if self.progress:
                self.progress(index, len(changes), change)
            flow.package(index, len(changes), change)
            started = time.monotonic()
            with bounded.budget():  # one time budget per change (check: the service's)
                result, cache_hit = self._analyze(change, package_input)
            self.measurements[change["change_id"]] = (elapsed_since(started), cache_hit)
            results.append({"change_id": change["change_id"], **result})
        artifact = {
            "schema_version": SCHEMA_VERSION,
            "request_id": request["request_id"],
            "analyzer_version": self.backend.version,
            "feature_schema": self.feature_schema,
            "results": results,
        }
        return validate(artifact, request)

    def _analyze(self, change: dict, package_input: bool) -> tuple[dict, bool]:
        try:
            return self._analyze_change(change, package_input)
        except (GuardError, OSError, *self.backend.errors) as exc:
            flow.fail(_TIME_LIMIT if isinstance(exc, bounded.TimeLimitError) else None)
            return {"status": "failed", "error": str(exc) or type(exc).__name__}, False

    def packument(self, name: str) -> dict:
        """Registry metadata of name, fetched once per analyzer and reused by later calls.

        Raises GuardError unless it is an object with versions and time objects, the rule of
        inputs.npm.build_package_request; the analysis reads both without further type checks.
        """
        if name not in self._packuments:
            packument = self.backend.fetch_packument(name)
            if not isinstance(packument, dict):
                raise GuardError(f"npm 레지스트리의 {name} 메타데이터가 JSON 객체 형식이어야 합니다.")
            if not isinstance(packument.get("versions"), dict) or not isinstance(
                packument.get("time"), dict
            ):
                raise GuardError(f"npm 레지스트리의 {name} 메타데이터에 versions와 time 객체가 필요합니다.")
            self._packuments[name] = packument
        return self._packuments[name]

    def _cache_key(self, name: str, new: str, baseline: str, packument: dict) -> dict:
        """Everything the features depend on; any change makes a new key (a miss).

        depbee's own code (downloads, unpacking, the calls into depbee-analyzer) is covered by
        its version, and within one version only by cache.FORMAT, which is raised by hand.

        Not the request, the lockfile's previous version or the location: the same compared pair
        yields the same features, and evidence about the request is rebuilt on every run.
        """
        versions, times = packument["versions"], packument["time"]
        return {
            "format": cache.FORMAT,
            "depbee": __version__,
            "feature_schema": FEATURE_SCHEMA,
            "extractor": self.backend.identity,
            "model": self.cache_model.identity,
            "package": name,
            "version": new,
            "baseline": baseline,
            "integrity": [versions[baseline]["dist"].get("integrity"),
                          versions[new]["dist"].get("integrity")],  # fmt: skip
            "manifests": digest([versions[baseline], versions[new]]),
            "time": [times.get(baseline), times.get(new)],
        }

    def _analyze_change(self, change: dict, package_input: bool) -> tuple[dict, bool]:
        name, new = change["after"]["name"], change["after"]["version"]
        if not is_stable(new):
            for key in flow.PACKAGE_KEYS:
                flow.mark(key, "skipped", _PRERELEASE if key == "fetch" else None)
            return {
                "status": "unsupported",
                "reason": "out_of_training_scope",
                "error": f"{new} is a prerelease; the model was trained on stable versions only",
            }, False
        flow.begin("fetch")
        packument = self.packument(name)
        local = self.local_sources.get((name, new))
        if local is None:
            if (packument.get("versions") or {}).get(new) is None:
                raise GuardError(f"Registry no longer serves {name}@{new}")
            # The tarball is later checked against this registry integrity (analysis.registry).
            # Strict first, so that every digest or address mismatch of a strict check says so;
            # and before the cache: a hit must meet it as a download does.
            if self.strict_sources:
                problem = registry.source_problem(change["after"], _dist(packument, name, new))
                if problem:
                    raise GuardError(f"Strict sources: {problem}")
            published = _integrity_tokens(_dist(packument, name, new).get("integrity"))
            if not published & _integrity_tokens(change["after"]["integrity"]):
                raise GuardError("Lockfile integrity does not match the registry integrity")
        elif self.strict_sources:
            raise GuardError("Strict sources: a local copy is not what npm ci would install")
        skipped: list[tuple[str, list[str]]] = []

        def known(version: str) -> bool:
            records = self.known_malicious.baseline_records(name, version)
            if records:
                skipped.append((version, records))
            return bool(records)

        baseline = select_baseline(packument, new, known if self.known_malicious else None)
        if baseline is None:
            flow.mark("fetch", "done", _NO_BASELINE)  # the metadata only: no tarball
            flow.mark("extract", "skipped")
            flow.mark("rules", "skipped")
            excluded = "".join(f"; {v} skipped as known malicious ({', '.join(ids)})"
                               for v, ids in skipped)  # fmt: skip
            return {
                "status": "unsupported",
                "reason": "no_baseline",
                "error": f"No earlier stable version of {name} to compare {new} with{excluded}",
            }, False
        _dist(packument, name, baseline.version)
        # Local copies are never cached: the key cannot bind files outside the registry.
        key = None
        if self.cache_dir is not None and local is None:
            key = self._cache_key(name, new, baseline.version, packument)
        features, found = (cache.load(self.cache_dir, key) if key else None) or (None, None)
        if features is not None and not self._model_accepts(features):
            features = None  # damaged or foreign entry: extract again
        if features is not None and self.rules:
            found = self._rule_result({"checks": found, "cacheable": True})
            if "error" in found:
                features = None  # an entry without usable rule checks: extract again
        cache_hit = features is not None
        x1_error = None
        if cache_hit:
            new_json = packument["versions"][new]
            flow.mark("fetch", "cached", _CACHED_SOURCE)  # the metadata was still read
            flow.mark("extract", "cached", _CACHED)
        else:
            features, new_json, found = self.backend.extract(
                name, baseline.version, new, packument, local
            )
            features = dict(features)
            x1_error = features.pop(_X1_ERROR, None)  # never in a report, the cache or the model
            if self.rules:
                found = self._rule_result(found)
            # The child announced extract and rules as it reached them (bounded.note); whatever
            # it did not announce ended with it.
            flow.mark("fetch", "done")
            flow.mark("extract", "done", X1_FAILED if x1_error is not None else None)
        if not self.rules:
            flow.mark("rules", "skipped")
        elif "error" in found:
            flow.mark("rules", "failed", found["error"])
        else:
            checks = found["checks"]
            failed = sum(check["status"] == "failed" for check in checks)
            detail = f"{len(checks)}개 중 {failed}개 판정 불가" if failed else ""
            if cache_hit:
                detail = f"{_CACHED}, {detail}" if detail else _CACHED
            state = "failed" if failed else "cached" if cache_hit else "done"
            flow.mark("rules", state, detail or None)
        old_json = packument["versions"][baseline.version]
        evidence = self._evidence(
            change, baseline, local, old_json, new_json, features, package_input, skipped
        )
        if x1_error is not None:  # P3: scored without X1, and said so
            evidence.append(f"{X1_FAILED}({_short(str(x1_error))}): 6개를 결측으로 두고 점수를 계산함")
        result = {
            "status": "complete",
            "baseline_version": baseline.version,
            "features": features,
            "evidence": evidence,
        }
        # The parent parsed the metadata, read the cache, built the evidence and checks the
        # features itself; none of that is in a child, so the deadline is checked here.
        # A failed or one-off rule result (an unreadable file) is not stored: the next run scans.
        stored = found.get("checks") if self.rules else None
        # A code_context failure is not stored: the next run extracts X1 again.
        if key and not cache_hit and x1_error is None and self._model_accepts(features):
            if not self.rules or (stored and found.get("cacheable")):
                bounded.check()  # write nothing for a result already too late
                cache.store(self.cache_dir, key, features, stored)  # checks before publishing
        bounded.check()  # accept only a result finished in time: cold, cache hit or no cache
        if self.rules:
            self.rules.found[change["change_id"]] = {"pair": [name, baseline.version, new], **found}
        return result, cache_hit

    def _rule_result(self, found: object) -> dict:
        """found as analysis.rules.Results keeps it: {"checks", "cacheable"} with checks valid
        for the ruleset, or {"error": text}; anything else (none, empty, partial) is an error."""
        if isinstance(found, dict) and isinstance(found.get("error"), str):
            return {"error": found["error"]}
        checks = rules.checked(found.get("checks") if isinstance(found, dict) else None,
                               self.rules.ruleset_version)  # fmt: skip
        if checks is None:
            return {"error": "규칙 스캔 결과가 없거나 형식이 맞지 않음"}
        return {"checks": checks, "cacheable": found.get("cacheable") is True}

    def _model_accepts(self, features: dict) -> bool:
        """Whether the cache model scores these features. Missing or wrongly typed features are
        not reused or stored, and neither are unsupported ones (an unseen category, an
        OutOfScopeError): the plan keeps failed and unsupported results out of the cache."""
        try:
            self.cache_model.encode(features)
        except GuardError:  # includes OutOfScopeError
            return False
        return True

    def _evidence(
        self, change, baseline, local, old_json, new_json, features, package_input, skipped=()
    ) -> list[str]:
        new = change["after"]["version"]
        if baseline.level == "L1":
            line = "같은 release line의 직전 stable"
        else:
            line = "이전 release line의 최신 stable"
        evidence = [f"비교: {baseline.version} → {new} ({line})"]
        for version, records in skipped:  # D-16
            evidence.append(
                _short(f"비교 기준 후보에서 뺌: {version} (기지 악성 기록 {', '.join(records)})")
            )
        if package_input:
            evidence.append("lockfile 없이 registry 정보로 검사")
        elif change["before"] is None:
            evidence.append("lockfile에 새로 추가된 의존성")
        elif change["before"]["version"] != baseline.version:
            evidence.append(f"lockfile의 이전 버전은 {change['before']['version']}")
        if local:
            evidence.append("새 버전을 로컬 사본에서 읽음(registry 무결성 확인 안 함)")

        if not isinstance(old_json, dict) or not isinstance(new_json, dict):
            raise GuardError("Registry metadata of a compared version is not an object")
        old_scripts = _object(old_json.get("scripts"), "scripts")
        new_scripts = _object(new_json.get("scripts"), "scripts")
        for key in INSTALL_SCRIPT_KEYS:
            if key in new_scripts and key not in old_scripts:
                evidence.append(_short(f"설치 스크립트 추가: {key} = {new_scripts[key]}"))

        added = sorted(_dependencies(new_json) - _dependencies(old_json))
        if added:
            listed = ", ".join(added[:_MAX_LISTED_DEPENDENCIES])
            more = len(added) - _MAX_LISTED_DEPENDENCIES
            suffix = f" 외 {more}개" if more > 0 else ""
            evidence.append(_short(f"새 의존성 {len(added)}개: {listed}{suffix}"))
        evidence.append(f"추가·수정된 JS 파일 {features.get('obfChangedFileCount')}개")
        return evidence
