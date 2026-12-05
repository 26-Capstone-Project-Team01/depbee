from pathlib import Path

from ..contracts import SCHEMA_VERSION, GuardError, read_json


def validate(artifact: dict, request: dict) -> dict:
    """Check an analysis result against its request. Every analyzer's output goes through this."""
    version = artifact.get("schema_version")
    if type(version) is not int or version != SCHEMA_VERSION:
        raise GuardError("지원하지 않는 분석 결과 schema_version입니다.")
    if artifact.get("request_id") != request["request_id"]:
        raise GuardError("분석 결과의 request_id가 이 lockfile 변경과 일치하지 않습니다.")
    if not isinstance(artifact.get("analyzer_version"), str) or not artifact["analyzer_version"]:
        raise GuardError("analysis.analyzer_version을 입력하세요.")
    if not isinstance(artifact.get("feature_schema"), str) or not artifact["feature_schema"]:
        raise GuardError("analysis.feature_schema를 입력하세요.")
    rows = artifact.get("results")
    if not isinstance(rows, list):
        raise GuardError("analysis.results는 배열이어야 합니다.")
    expected = {c["change_id"] for c in request["changes"] if c["analyzable"]}
    seen = set()
    for row in rows:
        if not isinstance(row, dict) or not isinstance(row.get("change_id"), str):
            raise GuardError("각 분석 항목에 change_id가 필요합니다.")
        identity = row["change_id"]
        if identity not in expected or identity in seen:
            raise GuardError("분석 결과에 알 수 없거나 중복된 change_id가 있습니다.")
        seen.add(identity)
        if row.get("status") not in ("complete", "failed", "unsupported"):
            raise GuardError("분석 상태는 complete, failed, unsupported 중 하나여야 합니다.")
        if row["status"] == "complete":
            features = row.get("features")
            if not isinstance(features, dict):
                raise GuardError("분석이 완료된 항목에는 features 객체가 필요합니다.")
            # Types are checked against the model manifest by the predictor.
            for value in features.values():
                if value is not None and not isinstance(value, (bool, int, float, str)):
                    raise GuardError("특성값은 숫자, 불리언, 문자열 또는 null이어야 합니다.")
            evidence = row.get("evidence", [])
            if not isinstance(evidence, list) or not all(isinstance(e, str) for e in evidence):
                raise GuardError("evidence는 문자열 배열이어야 합니다.")
            baseline = row.get("baseline_version")
            if baseline is not None and (not isinstance(baseline, str) or not baseline):
                raise GuardError("baseline_version에는 버전을 문자열로 입력하세요.")
        elif not isinstance(row.get("error"), str) or not row["error"]:
            raise GuardError("실패했거나 지원하지 않는 분석 항목에는 오류 메시지가 필요합니다.")
        if row["status"] == "unsupported" and (
            not isinstance(row.get("reason"), str) or not row["reason"]
        ):
            raise GuardError("지원하지 않는 분석 항목에는 사유 코드가 필요합니다.")
    # Missing rows are reported per package as incomplete by the pipeline.
    return artifact


class ArtifactAnalyzer:
    """Consume precomputed JSON; never execute code from the target project."""

    def __init__(self, path: Path):
        self.path = path

    def analyze(self, request: dict) -> dict:
        artifact, _ = read_json(self.path)
        return validate(artifact, request)
