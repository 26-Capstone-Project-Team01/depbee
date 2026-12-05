"""Compare a branch's working lockfile to the snapshot from its last passing inspection."""

from pathlib import Path

from . import history, service
from .contracts import GuardError, digest
from .inputs.git import current_branch
from .inputs.npm import compare_entries, read_lock_entries


def plan(project: dict) -> dict:
    path = Path(project["path"])
    branch = current_branch(path)
    entries, head_hash = read_lock_entries(path)
    if current_branch(path) != branch:
        raise GuardError("브랜치가 바뀌었습니다. 프로젝트 화면을 새로고침하세요.")
    last = history.last_branch_check(project["id"], project["generation"], branch)
    base_hash = last["lock_sha256"] if last else None
    previous = last["entries"] if last else {}
    # Keep names, versions and an identity hash. Registry URLs can contain private credentials.
    snapshot = {
        loc: {"name": row["name"], "version": row["version"], "digest": digest(row)}
        for loc, row in entries.items()
    }
    before = {
        loc: entries[loc]
        if old == snapshot.get(loc)
        else {"name": old["name"], "version": old["version"]}
        for loc, old in previous.items()
    }
    request = compare_entries(before, base_hash or digest({}), entries, head_hash)
    return {
        "branch": branch,
        "last": last,
        "first": base_hash is None,
        "generation": project["generation"],
        "request": request,
        "snapshot": snapshot,
        "token": digest([project["id"], project["generation"], branch, base_hash, head_hash]),
    }


def inspect(path: Path, plan: dict, options: dict) -> tuple[dict, int]:
    """Called under the dashboard's cross-process project hold."""
    report = service.scan_changes(plan["request"], strict_sources=True, **options)
    refused, confirm = service.update_gate(report)
    passed = report["status"] == "passed" and not (refused or confirm)
    lock_hash = plan["request"]["head_lock_sha256"]
    decision = "refused" if refused else "review" if not passed else "passed"
    if passed and not any(change["after"] for change in plan["request"]["changes"]):
        decision = "empty"
    report["branch_comparison"] = {
        "branch": plan["branch"],
        "first": plan["first"],
        "advanced": passed,
        "decision": decision,
        "head_sha256": lock_hash,
        "base_sha256": None if plan["first"] else plan["request"]["base_lock_sha256"],
    }
    run_id = history.record(
        "preinstall",
        path,
        report,
        branch_check={
            "branch": plan["branch"],
            "generation": plan["generation"],
            "lock_sha256": lock_hash if passed else None,
            "entries": plan["snapshot"] if passed else None,
        },
    )
    if run_id is None:
        raise GuardError("프로젝트 검사 기록을 저장하지 못했습니다.")
    return report, run_id
