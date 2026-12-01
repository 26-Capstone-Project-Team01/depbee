"""The final model shipped with depbee and the X1 features it needs (depbee-features-v2).

Model: D08 G2g no_interval27 (27 features), calibration seed 20261109, rule R0 at target FPR 5%,
from model-training experiments/d08_final_model (bundle/manifest.json, bundle/model.txt).
ShippedModelTests use the shipped files and the regression rows of tests/data (normal A-D pairs
and the scores model-training computed for them). X1Tests run the pinned depbee-analyzer on
synthetic tarballs behind a FakeRegistry, as test_extract.PinnedLoaderTests do: no network.
"""

import importlib.util
import json
import math
import unittest
from pathlib import Path
from unittest import mock

from test_extract import packument
from test_registry import FakeRegistry, sri, tarball_url, tgz
from test_workflow import Fixture

from depbee import bundled
from depbee.analysis.extractor import (
    BOOLEAN_FEATURES,
    CATEGORICAL_FEATURES,
    FEATURE_SCHEMA,
    NULLABLE_FEATURES,
    X1_FAILED,
    X1_FEATURES,
    ExtractorAnalyzer,
)
from depbee.contracts import GuardError, OutOfScopeError
from depbee.inference.lightgbm import LightGBMPredictor
from depbee.pipeline import scan
from depbee.service import scan_project

# Taken before any test runs: Fixture leaves the shipped assets out of every other test.
SHIPPED = dict(bundled.DIRS)
DATA = json.loads((Path(__file__).parent / "data" / "final_model_regression.json").read_text("utf-8"))
MODEL_ID = "D08-G2g-B27-R0-T05-S20261109"
THRESHOLD = 0.04010378031560165  # the stored exact value (hex 0x1.4887b91cd8e7ap-5)
FEATURES = (
    "installScriptPresent", "installScriptAdded", "scriptEntryAdded", "newDependencyAdded",
    "newDependencyCount", "updateType", "obfChangedFileCount",
    "obfHexIdentRatioChange", "obfHexIdentRatioChangedCode",
    "obfHexNumberRatioChange", "obfHexNumberRatioChangedCode",
    "obfBracketAccessRatioChange", "obfBracketAccessRatioChangedCode",
    "obfEscapeDensityChange", "obfEscapeDensityChangedCode",
    "obfShortIdentRatioChange", "obfShortIdentRatioChangedCode",
    "obfMeanIdentLengthChange", "obfMeanIdentLengthChangedCode",
    "obfWhitespaceRatioChange", "obfWhitespaceRatioChangedCode",
    *X1_FEATURES,
)  # fmt: skip
PINNED = importlib.util.find_spec("depbee_analyzer") is not None


def shipped_model() -> LightGBMPredictor:
    folder = SHIPPED["model_dir"]
    return LightGBMPredictor(folder, {name: bundled.SHA256[f"model/{name}"]
                                      for name in ("manifest.json", "model.txt")})  # fmt: skip


def masked(features: dict) -> dict:
    return {**features, **dict.fromkeys(X1_FEATURES)}


class ShippedModelTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.model = shipped_model()
        import lightgbm as lgb

        cls.booster = lgb.Booster(model_file=str(SHIPPED["model_dir"] / "model.txt"))

    def test_identity_threshold_and_feature_contract(self):
        manifest = json.loads((SHIPPED["model_dir"] / "manifest.json").read_text("utf-8"))
        self.assertEqual((self.model.model_id, self.model.feature_schema), (MODEL_ID, FEATURE_SCHEMA))
        # The exact stored double, not a rounding of it: JSON keeps every digit of repr().
        self.assertEqual(self.model.threshold, THRESHOLD)
        self.assertEqual(self.model.threshold.hex(), "0x1.4887b91cd8e7ap-5")
        self.assertIn('"threshold": 0.04010378031560165', manifest_text := (
            SHIPPED["model_dir"] / "manifest.json").read_text("utf-8"))  # fmt: skip
        self.assertNotIn("updateInterval", manifest_text)
        self.assertEqual(tuple(self.model.feature_names), FEATURES)
        self.assertEqual(self.booster.feature_name(), list(FEATURES))
        # Types and missing values as the analyzer schema declares them.
        self.assertEqual(self.model.boolean_features, frozenset(BOOLEAN_FEATURES))
        self.assertEqual(set(self.model.categories), set(CATEGORICAL_FEATURES))
        self.assertEqual(self.model.categories["updateType"], ["major", "minor", "patch"])
        self.assertEqual(self.model.nullable_features,
                         frozenset(n for n in NULLABLE_FEATURES if n in FEATURES))  # fmt: skip
        self.assertEqual(manifest["model_sha256"], DATA["model_sha256"])

    def test_scores_and_decisions_equal_model_training(self):
        self.assertEqual(DATA["threshold"], THRESHOLD)
        for row in DATA["rows"]:
            with self.subTest(pair=row["pair"]):
                score = self.model.predict(row["features"])
                self.assertEqual(score, row["score"])  # bit for bit
                self.assertEqual(score >= self.model.threshold, row["flagged"])

    def test_x1_masked_is_lightgbm_missing(self):
        """X1 values code_context leaves empty (it cannot tell) are LightGBM's missing values."""
        import numpy as np

        changed = 0
        for row in DATA["rows"]:
            features = masked(row["features"])
            values = [math.nan if features[n] is None else
                      float(["major", "minor", "patch"].index(features[n])) if n == "updateType"
                      else float(features[n]) for n in FEATURES]  # fmt: skip
            expected = float(self.booster.predict(np.array([values]), num_threads=1)[0])
            with self.subTest(pair=row["pair"]):
                self.assertEqual(self.model.predict(features), expected)
            changed += self.model.predict(features) != row["score"]
        self.assertGreater(changed, 0)  # masking is a different input, not a no-op

    def test_unseen_update_type_and_missing_features_are_not_scored(self):
        features = dict(DATA["rows"][0]["features"])
        for value in ("prerelease", "build", "", 3):
            with self.subTest(updateType=value), self.assertRaises(OutOfScopeError):
                self.model.predict({**features, "updateType": value})
        for name in ("newDependencyCount", "installHookNewProgramCount"):
            with self.subTest(missing=name), self.assertRaisesRegex(GuardError, "lacks model features"):
                self.model.predict({k: v for k, v in features.items() if k != name})
        with self.assertRaisesRegex(GuardError, "must not be missing"):
            self.model.predict({**features, "newDependencyCount": None})

    def test_explanations_add_up_with_categories_and_missing_x1(self):
        for row in DATA["rows"][:12]:
            for features in (row["features"], masked(row["features"])):
                with self.subTest(pair=row["pair"], masked=features is not row["features"]):
                    score = self.model.predict(features)
                    explained = self.model.explain(features)
                    log_odds = explained["base_value"] + explained["others_sum"] + sum(
                        item["contribution"] for item in explained["top"])  # fmt: skip
                    self.assertAlmostEqual(log_odds, math.log(score / (1 - score)), places=9)
                    for item in explained["top"]:
                        self.assertIn(item["feature"], FEATURES)
                        self.assertEqual(item["value"], features[item["feature"]])

    def test_a_model_of_the_earlier_schema_is_refused(self):
        class Earlier:  # D04-E00's contract: 29 features of depbee-features-v1
            feature_schema, model_id, threshold = "depbee-features-v1", "D04-E00", 0.5

        class V2Analyzer:
            def analyze(self, request):
                return {"feature_schema": FEATURE_SCHEMA, "results": [], "analyzer_version": "x"}

        request = {"request_id": "r", "changes": []}
        with self.assertRaisesRegex(GuardError, "feature_schema does not match"):
            scan(request, V2Analyzer(), Earlier())

@unittest.skipUnless(PINNED, "Install .[extract] for the pinned analyzer tests")
class X1Tests(Fixture):
    """The pinned depbee-analyzer on synthetic tarballs: the registry manifest of 1.1.0 adds a
    postinstall hook that the tarball's package.json lacks, so the features show which document
    each extractor read."""

    def setUp(self):
        super().setUp()
        self.doc = packument({"1.0.0": "2026-01-01T00:00:00Z", "1.0.1": "2026-01-02T00:00:00Z",
                              "1.1.0": "2026-01-03T00:00:00Z"})  # fmt: skip
        self.doc["versions"]["1.1.0"]["scripts"] = {"postinstall": "node setup.js"}
        self.served = FakeRegistry()
        for version in self.doc["versions"]:
            files = {"package/package.json": json.dumps({"name": "example",
                                                         "version": version}).encode(),
                     "package/index.js": b"module.exports = 1;\n"}  # fmt: skip
            if version == "1.1.0":
                files["package/lib/added.js"] = b"exports.added = true;\n"
            data = tgz(files)
            self.doc["versions"][version]["dist"]["integrity"] = sri(data)
            self.served.files[tarball_url("example", version)] = data
        self.served.files["https://registry.npmjs.org/example"] = json.dumps(self.doc).encode()
        self.new["packages"]["node_modules/example"]["integrity"] = (
            self.doc["versions"]["1.1.0"]["dist"]["integrity"]
        )
        self.save_locks()
        own = mock.Mock(side_effect=AssertionError("depbee-analyzer fetched"))
        for patcher in (mock.patch("depbee.analysis.registry._open", self.served),
                        mock.patch("depbee_analyzer.core.loader.requests.get", own)):  # fmt: skip
            patcher.start()
            self.addCleanup(patcher.stop)

    def run_scan(self, **options):
        return scan_project(self.project, self.base, extract=True,
                            model_dir=SHIPPED["model_dir"], **options)  # fmt: skip

    def test_x1_reads_the_tarball_package_json_and_the_defaults_the_manifest(self):
        row = ExtractorAnalyzer().analyze(self.request())["results"][0]
        features = row["features"]
        self.assertEqual(set(features) - set(X1_FEATURES), set(NULLABLE_FEATURES[:21]) | {
            "installScriptPresent", "installScriptAdded", "scriptEntryAdded", "newDependencyAdded",
            "newDependencyCount", "updateType", "updateInterval", "obfChangedFileCount"})  # fmt: skip
        self.assertEqual(len(features), 35)
        self.assertEqual(features["installScriptAdded"], True)  # the registry manifest (v1 path)
        # X1 from the tarballs' package.json, which has no install hook: as in training.
        self.assertEqual((features["installHookNewProgramCount"], features["installHookArgsChanged"],
                          features["installHookNewExternalExecCount"]), (0, False, 0))  # fmt: skip
        # Same unpacked trees, the registry manifest instead: code_context sees a new program.
        import io
        import tarfile

        from depbee_analyzer.core.models import PackageVersionSnapshot as Snap
        from depbee_analyzer.extractors.code_context import CodeContextExtractor

        snapshots = {}
        for version in ("1.0.1", "1.1.0"):
            target = self.root / f"unpacked-{version}"
            with tarfile.open(fileobj=io.BytesIO(self.served.files[tarball_url("example", version)]),
                              mode="r:gz") as archive:  # fmt: skip
                archive.extractall(target, filter="data")
            root = target / "package"
            own = json.loads((root / "package.json").read_text("utf-8"))
            snapshots[version] = {document: Snap("example", version, None, json_, root)
                                  for document, json_ in (("tarball", own),
                                                          ("manifest", self.doc["versions"][version]))}  # fmt: skip
        x1 = {document: CodeContextExtractor().extract(snapshots["1.0.1"][document],
                                                       snapshots["1.1.0"][document])
              for document in ("tarball", "manifest")}  # fmt: skip
        self.assertEqual({n: features[n] for n in X1_FEATURES}, {n: x1["tarball"][n] for n in X1_FEATURES})
        self.assertEqual(x1["manifest"]["installHookNewProgramCount"], 1)  # what v1's path would give

    def test_an_x1_extractor_failure_is_held_without_a_score(self):
        cache_dir = self.root / "cache"
        target = "depbee_analyzer.extractors.code_context.CodeContextExtractor.extract"
        for label, effect, detail in (
            ("raises", {"side_effect": RuntimeError("injected /local/path")}, "RuntimeError"),
            ("not a dict", {"return_value": None}, "결과에 X1 특징 6개가 없음"),
            ("a feature missing", {"return_value": {"installHookNewProgramCount": 0}},
             "결과에 X1 특징 6개가 없음"),
            ("a value of another type", {"return_value": {
                **dict.fromkeys(X1_FEATURES, 0), "addedNetworkCallCount": "many"}},
             "값의 자료형이 맞지 않음"),
        ):  # fmt: skip
            with self.subTest(label), mock.patch(target, **effect):
                report = self.run_scan(cache_dir=cache_dir)
                row = report["results"][0]
                # The ordinary failed-analysis path: no score, held, never passed.
                self.assertEqual((row["status"], row["score"], row["reason"], row["ml"]["status"],
                                  report["status"], report["exit_code"]),
                                 ("incomplete", None, "analysis_failed", "failed", "incomplete", 2))
                self.assertEqual(row["detail"], f"{X1_FAILED}({detail})")
                self.assertNotIn("/local/path", json.dumps(report))  # the type only, no message
                self.assertNotIn("features", row)
                # The other detectors keep their own slots, as for any failed analysis.
                self.assertEqual(row["known_malicious"]["status"], "not_run")
                self.assertEqual((row["rules"]["status"], row["rules"]["reason"]),
                                 ("failed", "input_failed"))  # fmt: skip
                self.assertEqual(list(cache_dir.glob("*.json")) if cache_dir.exists() else [], [])
        # Without the fault the next run extracts X1, scores with it and caches it.
        row = self.run_scan(cache_dir=cache_dir)["results"][0]
        self.assertIn(row["status"], ("flagged", "not_flagged"))
        self.assertEqual(len(list(cache_dir.glob("*.json"))), 1)

    def test_missing_values_code_context_returns_are_scored(self):
        """None from code_context itself is its "cannot tell", a missing value as in training."""
        target = "depbee_analyzer.extractors.code_context.CodeContextExtractor.extract"
        for label, values in (
            ("one", {**dict.fromkeys(X1_FEATURES, 0), "installHookRefFileChanged": None,
                     "installHookArgsChanged": False}),
            ("all six", dict.fromkeys(X1_FEATURES)),
        ):  # fmt: skip
            with self.subTest(label), mock.patch(target, return_value=values):
                row = self.run_scan(no_cache=True)["results"][0]
                self.assertIn(row["status"], ("flagged", "not_flagged"))
                self.assertEqual({n: row["features"][n] for n in X1_FEATURES}, values)
                self.assertEqual(row["score"], shipped_model().predict(row["features"]))

    def test_a_whole_extraction_failure_is_never_a_score(self):
        from depbee_analyzer.core.errors import FeatureExtractorError

        for label, patcher in (
            ("default extractors fail", mock.patch(
                "depbee_analyzer.extractors.obfuscation.ObfuscationExtractor.extract",
                side_effect=FeatureExtractorError("injected"))),
            ("tampered tarball", mock.patch.dict(self.served.files, {
                tarball_url("example", "1.0.1"):
                    self.served.files[tarball_url("example", "1.0.1")] + b"x"})),
        ):  # fmt: skip
            with self.subTest(label), patcher:
                report = self.run_scan(no_cache=True)
                row = report["results"][0]
                self.assertEqual((row["status"], row["score"], row["reason"], report["exit_code"]),
                                 ("incomplete", None, "analysis_failed", 2))  # fmt: skip
                self.assertNotEqual(report["status"], "passed")


if __name__ == "__main__":
    unittest.main()
