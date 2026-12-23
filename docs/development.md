# 구현 상태와 모델·색인 교체 순서

CLI, 로컬 대시보드, stdio MCP, GitHub Action은 공통 보고서에 기지 악성 일치, 정적 규칙 여덟 개의 검토 결과, ML 점수를 표시한다. 대시보드는 프로젝트 등록, 업데이트 미리보기와 반영, 검사 이력과 실행별 최고 점수 그래프를 지원한다. Claude Code에서는 선택형 설치 가드로 변경된 lockfile을 설치 직전에 다시 검사할 수 있다. [사용 안내](usage.md) · [가드 사용법](claude-guard.md)

## 1. 설치본에 든 모델, 색인, 규칙

| 항목 | 설치본의 값 | 정하는 곳 |
| --- | --- | --- |
| ML 모델 | `D08-G2g-B27-R0-T05-S20261109`, 특징 27개, 판정 기준 점수 0.04010378031560165 | [`assets/model/manifest.json`](../src/depbee/assets/model/manifest.json) |
| 기지 악성 색인 | OSV npm `MAL-` 기록, 기준 시점 `2026-10-06T14:00:47Z` | [`assets/index/manifest.json`](../src/depbee/assets/index/manifest.json) |
| 정적 규칙 | 여덟 개, 규칙 묶음 `2026-12-03.6-final-review-experimental`. 검토용이며 판정을 바꾸지 않는다 | [`analysis/rules.py`](../src/depbee/analysis/rules.py) |
| 분석기 | depbee-analyzer 고정 커밋 `2247f72247c65beed90510c11e7fef677fef90f1` | [`pyproject.toml`](../pyproject.toml)의 `extract` |

모델의 근거와 한계는 [사용 안내](usage.md#설치본-모델의-한계)에 있다. 자산을 바꾸지 않고 다른 모델이나 색인을 시험할 때는 옵션, 환경 변수, `depbee setup`을 쓴다([기본 자산](usage.md#기본-자산)).

## 2. 설치본의 모델이나 색인을 바꿀 때

모델:

1. 모델 담당자에게 native LightGBM 파일, 특징 이름과 순서, 데이터·분할·추출기 버전, 학습에 쓰지 않은 자료에서 정한 임계값과 그 근거를 받는다. manifest는 `scripts/write_manifest.py`로 만든다([모델 준비](usage.md#모델-준비)).
2. 같은 버전 쌍에서 학습 때의 특징·점수와 제품이 계산한 값이 일치하는지 확인한다. 정상 오탐과 악성 미탐을 함께 보고 교체 여부를 기록한다.
3. 모델 파일과 manifest를 함께 바꾸고, `src/depbee/bundled.py`에 고정한 SHA-256도 새 값으로 바꾼다. 값이 다르면 설치본 자산을 읽지 않고 오류로 끝난다.
4. 특징 정의나 배포본 비교 규칙이 바뀌면 특징 스키마, 분석기 고정 커밋, 비교 기준 선택 코드도 함께 맞춘다. 분석기가 바뀌면 `.[extract]`를 설치한 뒤 `PinnedLoaderTests`가 모두 실행되는지 확인한다([연결 규약](contracts.md)).

색인:

1. OSV npm `all.zip`과 받은 시각으로 `scripts/build_known_malicious_index.py`를 실행한다([색인 만들기](usage.md#색인-만들기)).
2. 색인 두 파일과 `src/depbee/bundled.py`의 SHA-256을 함께 바꾼다.
3. [`assets/NOTICE.md`](../src/depbee/assets/NOTICE.md)의 기준 시점과 스냅샷 SHA-256을 맞춘다. `tests/test_bundled.py`가 색인의 값과 같은지 확인한다.

어느 쪽을 바꾸든 모델 ID, 기준 점수, 기준 시점, 예시 커밋을 적은 문서(README, 이 폴더의 문서, NOTICE.md)도 같은 변경에서 고친다.

## 3. 바꾼 뒤의 확인

- 저장소의 검사([검증](usage.md#검증))를 통과한 뒤 wheel을 새 가상환경에 설치하고 CLI, 대시보드, MCP를 그 설치본으로 실행한다. 소비자 저장소의 GitHub Action도 같은 제품 커밋에 고정한다.
- 같은 lockfile 변경의 패키지·버전, 모델 ID, 색인 기준 시점, 규칙 결과, 점수와 판정을 네 보고서에서 대조한다. 정상 변경, 기지 악성 일치, 분석 보류에서 각 진입점이 표시하는 조치도 확인한다. [시연 절차](demo.md) · [Action 판정 정책](ci-cd.md)
- Claude Code 설치 가드를 쓰는 환경에서는 직접 설치 요청이 훅에 차단되고, `depbee guard ci`를 통한 정상 변경이 설치되는 흐름을 이어서 확인한다. [검증 기록](validation.md)

## 4. 구현하지 않은 후보

Actions의 `report.json`을 대시보드에서 열기, 같은 변경의 모델별 점수 비교, CLI 결과로 HTML 보고서 만들기, 정책 설정과 버전별 승인 기록은 구현하지 않았다.
