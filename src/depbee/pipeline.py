"""Orchestration independent of terminal, analyzer implementation, or ML framework."""

import copy
import re
from datetime import datetime

from . import flow
from .contracts import (
    SCHEMA_VERSION,
    Analyzer,
    GuardError,
    KnownMaliciousDetector,
    OutOfScopeError,
    Predictor,
    RuleDetector,
    finite_number,
)
from .inputs.npm import registry_identity_problem, registry_version_problem

LOCKFILE_SCOPE = "changed npm lockfile entries only; not a whole-project safety assessment"
PACKAGE_SCOPE = (
    "one npm registry version checked without a lockfile; not a whole-project safety assessment"
)


def _text(value: object) -> bool:
    return isinstance(value, str)


def _maybe_text(value: object) -> bool:
    return value is None or isinstance(value, str)


def _texts(value: object) -> bool:
    return isinstance(value, list) and all(isinstance(text, str) for text in value)


# Fields of detector records in contract order (docs/result-contract-draft.md 3).
KNOWN_MALICIOUS_INFO = {"source": _text, "list_as_of": _text, "list_sha256": _maybe_text}
RULES_INFO = {"ruleset_version": _text}
MATCH = {
    "advisory_id": _text,
    "match_kind": lambda v: v in ("listed_version", "affected_range"),
    "affected": _maybe_text,
}
CHECK = {
    "rule_id": _text,
    "rule_version": _text,
    "status": lambda v: v in ("hit", "not_hit", "failed"),
    "evidence": _texts,
    "locations": lambda v: isinstance(v, list),
    "detail": _maybe_text,
}
LOCATION = {"file": _text, "line": lambda v: v is None or type(v) is int}
AGREEMENT = {
    ("hit", "hit"): "both_hit",
    ("hit", "not_hit"): "rule_only",
    ("not_hit", "hit"): "ml_only",
    ("not_hit", "not_hit"): "neither_hit",
}


def _record(value: object, fields: dict, what: str) -> dict:
    """A copy with exactly the contract fields in contract order; GuardError if any is bad."""
    if not isinstance(value, dict) or any(
        key not in value or not valid(value[key]) for key, valid in fields.items()
    ):
        raise GuardError(f"Detector gave a malformed {what}")
    return {key: copy.deepcopy(value[key]) for key in fields}


def _detector_info(detector: object, fields: dict, what: str) -> dict | None:
    """The report's detectors entry; a malformed one is a configuration error, not a result."""
    if detector is None:
        return None
    return _record({k: getattr(detector, k) for k in fields if hasattr(detector, k)}, fields, what)


UTC_TIME = re.compile(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(\.\d{1,6})?Z", re.ASCII)


def _list_as_of_problem(info: dict | None) -> str | None:
    """Why list_as_of is not ISO 8601 UTC with Z (contract 3.1), else None."""
    value = info and info["list_as_of"]
    if value is None:
        return None
    try:
        if UTC_TIME.fullmatch(value):
            datetime.strptime(value[:19], "%Y-%m-%dT%H:%M:%S")
            return None
    except ValueError:  # e.g. month 13
        pass
    return "Known malicious list_as_of is not an ISO 8601 UTC time ending in Z"


def _slot(status: str, reason: str | None = None, detail: str | None = None, **found) -> dict:
    return {"status": status, "reason": reason, "detail": detail, **found}


def _failure(exc: Exception) -> str:
    return str(exc) or type(exc).__name__


def _known_malicious(
    detector: KnownMaliciousDetector | None, change: dict, list_problem: str | None = None,
    *, track: bool = False,
) -> dict:
    if detector is None:
        return _slot("not_run", "detector_not_configured", matches=[])
    if change["kind"] == "removed":
        return _slot("not_run", "not_installed_in_head", matches=[])
    # D-5: an exact registry name and version is checked even if it is not analyzed.
    if not change["analyzable"]:
        try:
            problem = registry_version_problem(change["after"])
        except GuardError as exc:  # e.g. an unparsable tarball URL: this change only fails
            return _slot("failed", "input_failed", str(exc), matches=[])
        if problem:
            return _slot("not_run", "not_analyzable", matches=[])
    try:
        name, version = change["after"]["name"], change["after"]["version"]
        if track:
            flow.begin("known", subject=f"{name}@{version}")
        found = detector.match(name, version)
        if not isinstance(found, list):
            raise GuardError("Known malicious detector must return a list")
        matches = [_record(match, MATCH, "known malicious match") for match in found]
    except Exception as exc:  # any detector error is failed, never not_hit
        return _slot("failed", "detector_failed", _failure(exc), matches=[])
    if list_problem and not matches:  # an undated list cannot give not_hit; a hit still stands
        return _slot("failed", "detector_failed", list_problem, matches=[])
    return _slot("hit" if matches else "not_hit", matches=matches)


def _rules(
    detector: RuleDetector | None, change: dict, analyzer: Analyzer | None, row: dict | None
) -> dict:
    if detector is None:
        return _slot("not_run", "detector_not_configured", checks=[])
    if change["kind"] == "removed":
        return _slot("not_run", "not_installed_in_head", checks=[])
    if not change["analyzable"]:
        return _slot("not_run", "not_analyzable", checks=[])
    if analyzer is None:
        return _slot("not_run", "analyzer_not_configured", checks=[])
    if row is not None and row["status"] == "unsupported":
        return _slot("not_run", "analysis_unsupported", checks=[])
    if row is None or row["status"] == "failed":
        return _slot("failed", "input_failed", checks=[])
    try:
        # Copies, so a detector cannot change the request or the report's features and evidence.
        found = detector.check(copy.deepcopy(change), copy.deepcopy(row))
        if not isinstance(found, list):
            raise GuardError("Rule detector must return a list")
        checks = [_record(check, CHECK, "rule check") for check in found]
        for check in checks:
            check["locations"] = [_record(x, LOCATION, "rule location") for x in check["locations"]]
    except Exception as exc:  # any detector error is failed, never not_hit
        return _slot("failed", "detector_failed", _failure(exc), checks=[])
    statuses = {check["status"] for check in checks}
    if "hit" in statuses:
        return _slot("hit", checks=checks)
    if "failed" in statuses:  # the failed rules' checks[].detail explain it
        return _slot("failed", "detector_failed", checks=checks)
    return _slot("not_hit", checks=checks)


def check_feature_schema(
    feature_schema: str, predictor: Predictor | None, advice: str = ""
) -> None:
    """GuardError unless the model takes features of this schema; advice, the caller's words on
    where the model came from, ends the message. Also called before a live analysis (service),
    so that a model of another schema stops it before any download."""
    if predictor is None or feature_schema == predictor.feature_schema:
        return
    raise GuardError(
        f"Analyzer feature_schema does not match model feature_schema: model "
        f"{predictor.model_id} takes {predictor.feature_schema}, the analysis has "
        f"{feature_schema}. Use a model and an analysis of the same feature_schema{advice}"
    )


def scan(
    request: dict,
    analyzer: Analyzer | None,
    predictor: Predictor | None,
    *,
    known_malicious: KnownMaliciousDetector | None = None,
    rules: RuleDetector | None = None,
) -> dict:
    """The report. Detectors are optional (D-15); without them the verdicts are the ML path's."""
    detectors = {
        "known_malicious": _detector_info(known_malicious, KNOWN_MALICIOUS_INFO, "list identity"),
        "rules": _detector_info(rules, RULES_INFO, "ruleset version"),
    }
    list_problem = _list_as_of_problem(detectors["known_malicious"])
    artifact = analyzer.analyze(request) if analyzer else None
    if artifact:
        check_feature_schema(artifact["feature_schema"], predictor)
    records = {r["change_id"]: r for r in artifact["results"]} if artifact else {}
    explain = getattr(predictor, "explain", None)
    results = []
    for change in request["changes"]:
        item = {
            "change_id": change["change_id"],
            "location": change["location"],
            "package": (change["after"] or change["before"])["name"],
            "before_version": change["before"]["version"] if change["before"] else None,
            "after_version": change["after"]["version"] if change["after"] else None,
            "status": "incomplete",
            "score": None,
            "evidence": [],
        }
        row = records.get(change["change_id"])
        ml = "not_run"  # the ML path alone (contract 4.1), whatever the detectors say
        if change["kind"] == "removed":
            item.update(status="removed", reason="not_installed_in_head")
        elif not change["analyzable"]:
            item["reason"] = change["reason"]
        elif row is None:
            item["reason"] = "analysis_missing"
            ml = "failed" if analyzer else "not_run"
        elif row["status"] == "failed":
            item.update(reason="analysis_failed", detail=row["error"])
            ml = "failed"
        elif row["status"] == "unsupported":
            item.update(reason=row["reason"], detail=row["error"])
        elif predictor is None:
            item["reason"] = "model_missing"
        else:
            flow.begin("ml", subject=f"{item['package']}@{item['after_version']}")
            item.update(
                compared_version=row.get("baseline_version"),
                features=row["features"],
                evidence=row.get("evidence", []),
            )
            try:
                score = finite_number(predictor.predict(row["features"]), "model score")
                if not 0 <= score <= 1:
                    raise GuardError("Model score is outside [0, 1]")
                ml = "hit" if score >= predictor.threshold else "not_hit"
                item.update(status="flagged" if ml == "hit" else "not_flagged", score=score)
                if explain:
                    explained = explain(row["features"])
                    item["explanation"] = explained["top"]
                    item["explanation_rest"] = {
                        key: explained[key] for key in ("others_sum", "others_count", "base_value")
                    }
            except OutOfScopeError as exc:
                item.update(reason="out_of_training_scope", detail=str(exc))
            except GuardError as exc:
                item.update(
                    status="incomplete", score=None, reason="inference_failed", detail=str(exc)
                )
                ml = "failed"
        malicious = _known_malicious(known_malicious, change, list_problem, track=True)
        rule = _rules(rules, change, analyzer, row)
        if malicious["status"] == "hit":
            # D-2, ahead of D-7: a low score or an unfinished ML path never cancels it. The ML
            # path's reason and detail stay, and a failed detector stays in its own slot.
            item["status"] = "flagged"
        elif "failed" in (malicious["status"], rule["status"]) or any(
            check["status"] == "failed" for check in rule["checks"]
        ):
            # D-7, also for a failed rule beside a hit (DEC-01 B). An unfinished ML path keeps
            # its reason; a finished one keeps its score.
            if item["status"] != "incomplete":
                item.update(status="incomplete", reason="detection_failed")
        item.update(
            known_malicious=malicious,
            rules=rule,
            ml={"status": ml},
            # Display only (D-4): a disagreement never changes status or exit_code.
            rule_ml_agreement=AGREEMENT.get((rule["status"], ml), "undetermined"),
        )
        results.append(item)
    _close_flow(results, predictor, known_malicious)
    incomplete = any(r["status"] == "incomplete" for r in results)
    flagged = any(r["status"] == "flagged" for r in results)
    exit_code = 2 if incomplete else 1 if flagged else 0
    # Only a package request (check, no lockfile) adds input_kind; lockfile reports are unchanged.
    package = {"input_kind": "package"} if request.get("input_kind") == "package" else {}
    # Verified identities only: a model without one, or an analyzer without a verified
    # depbee-analyzer backend (--analysis, unverified install), gives null. No install URL (D-10).
    model = getattr(predictor, "identity", None)
    extractor = getattr(getattr(analyzer, "backend", None), "identity", None)
    return {
        "schema_version": SCHEMA_VERSION,
        "request_id": request["request_id"],
        **package,
        "scope": PACKAGE_SCOPE if package else LOCKFILE_SCOPE,
        "status": "incomplete" if incomplete else "flagged" if flagged else "passed",
        "exit_code": exit_code,
        "model_id": predictor.model_id if predictor else None,
        "threshold": predictor.threshold if predictor else None,
        "analyzer_version": artifact["analyzer_version"] if artifact else None,
        "detectors": detectors,
        # Before results, so service._timed() puts elapsed_seconds after it unchanged.
        "provenance": {
            "model": _identity(model, ("model_sha256", "manifest_sha256")),
            "feature_extractor": _identity(extractor, ("commit", "files_sha256", "python")),
        },
        "results": results,
    }


def _close_flow(results: list[dict], predictor, detector) -> None:
    """How the ML path and the index lookup ended over all changes (depbee.flow), then the
    verdict starts: failed if one failed, done if one ran, else skipped. When only some of the
    installed changes got a score or a lookup, the detail counts them."""
    present = [row for row in results if row["status"] != "removed"]
    for key, slot, absent in (("ml", "ml", "모델 없음" if predictor is None else None),
                              ("known", "known_malicious", "색인 없음" if detector is None else None)):
        statuses = [row[slot]["status"] for row in present]
        ran = sum(status in ("hit", "not_hit") for status in statuses)
        failed = statuses.count("failed")
        counted = f"{len(present)}개 중 {ran}개 완료" + (f", {failed}개 실패" if failed else "")
        if failed:
            flow.mark(key, "failed", counted)
        elif ran:
            flow.mark(key, "done", counted if ran < len(present) else None)
        else:
            flow.mark(key, "skipped", absent or ("점수를 낼 변경 없음" if key == "ml" else "대조할 변경 없음"))
    flow.begin("gate")


# Locations an inventory keeps one by one, beyond its counts; the rest are only counted.
INVENTORY_KEPT = 50
INVENTORY_SCOPE = (
    "every version package-lock.json installs, matched against the known malicious index only; "
    "no package code, npm, Git, rules or ML"
)


def inventory(entries: dict, detector: KnownMaliciousDetector) -> dict:
    """Every installed lock entry (inputs.npm.read_lock_entries: location -> entry) matched
    against the known malicious index alone, as scan() matches a change it cannot analyze (D-5):
    only an exact npm registry name and version is looked up, anything else is unchecked with
    the reason registry_version_problem() gives, and a registry entry whose identity is invalid
    or contradicts its tarball fails (registry_identity_problem()). Each location counts, so a version installed
    in two places is two locations (versions counts each name@version once).

    status: hit (a match, whatever else), incomplete (a lookup failed), no_targets (nothing could
    be looked up) or not_hit. Hits are kept whole; unchecked and failed locations only up to
    INVENTORY_KEPT each, beside their counts. identity_failure, when present, is the first
    failed package identity across all locations. GuardError for a malformed list identity."""
    info = _detector_info(detector, KNOWN_MALICIOUS_INFO, "list identity")
    if info is None:
        raise GuardError("A known malicious index is required")
    list_problem = _list_as_of_problem(info)
    hits, failed, unchecked, reasons, checked = [], [], [], {}, set()
    not_hit = 0
    for location, entry in sorted(entries.items()):
        where = {"location": location, "name": entry["name"], "version": entry["version"]}
        try:
            problem = registry_version_problem(entry)
        except GuardError as exc:
            failed.append({**where, "reason": "input_failed", "detail": str(exc)})
            continue
        if problem:
            reasons[problem] = reasons.get(problem, 0) + 1
            unchecked.append({**where, "reason": problem})
            continue
        # A registry entry whose name, version or tarball does not say one exact version is
        # corrupt or ambiguous: it fails the check instead of counting as a miss or a hit.
        problem = registry_identity_problem(entry)
        if problem:
            failed.append({**where, "reason": problem, "detail": None})
            continue
        change = {"kind": "added", "analyzable": True, "after": entry}
        slot = _known_malicious(detector, change, list_problem)
        if slot["status"] == "failed":
            failed.append({**where, "reason": slot["reason"], "detail": slot["detail"]})
            continue
        checked.add((entry["name"], entry["version"]))
        if slot["status"] == "hit":
            hits.append({**where, "matches": slot["matches"]})  # no resolved URL: it can hold a query
        else:
            not_hit += 1
    status = (
        "hit" if hits else "incomplete" if failed else "no_targets" if not checked else "not_hit"
    )
    # Keep one actionable identity error even when earlier detector errors fill the sample.
    identity_failure = next((row for row in failed if row["reason"] in (
        "input_failed", "invalid_package_identity", "source_identity_mismatch",
    )), None)
    return {
        "scope": INVENTORY_SCOPE,
        "status": status,
        "detector": info,
        "counts": {
            "locations": len(entries), "checked": len(hits) + not_hit, "hit": len(hits),
            "not_hit": not_hit, "unchecked": len(unchecked), "failed": len(failed),
            "versions": len(checked), "hit_versions": len({(h["name"], h["version"]) for h in hits}),
        },
        "unchecked_reasons": reasons,
        "hits": hits,
        "unchecked": unchecked[:INVENTORY_KEPT],
        "failed": failed[:INVENTORY_KEPT],
        **({"identity_failure": identity_failure} if identity_failure else {}),
    }  # fmt: skip


def _identity(value: object, keys: tuple[str, ...]) -> dict | None:
    """Those keys of a verified identity; null unless every one is a string (contract 3.1)."""
    if isinstance(value, dict) and all(isinstance(value.get(key), str) for key in keys):
        return {key: value[key] for key in keys}
    return None
