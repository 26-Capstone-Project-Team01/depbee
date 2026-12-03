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
from depbee.analysis import rules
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
from depbee.service import check_package, scan_project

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
ZERO = {name: False if name in BOOLEAN_FEATURES else 0 for name in X1_FEATURES}  # a valid X1


class Earlier:  # D04-E00's contract: 29 features of depbee-features-v1
    feature_schema, model_id, threshold = "depbee-features-v1", "D04-E00", 0.5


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
        class V2Analyzer:
            def analyze(self, request):
                return {"feature_schema": FEATURE_SCHEMA, "results": [], "analyzer_version": "x"}

        request = {"request_id": "r", "changes": []}
        with self.assertRaisesRegex(GuardError, "feature_schema does not match") as caught:
            scan(request, V2Analyzer(), Earlier())
        self.assertIn("D04-E00 takes depbee-features-v1, the analysis has depbee-features-v2",
                      str(caught.exception))  # fmt: skip

@unittest.skipUnless(PINNED, "Install .[extract] for the pinned analyzer tests")
class X1Tests(Fixture):
    """The pinned depbee-analyzer on synthetic tarballs: the registry manifest of 1.1.0 adds a
    postinstall hook that the tarball's package.json lacks, so the features show which document
    each extractor read."""

    def setUp(self):
        super().setUp()
        self.served = FakeRegistry()
        self.doc = self.publish("example")
        self.save_locks()
        own = mock.Mock(side_effect=AssertionError("depbee-analyzer fetched"))
        for patcher in (mock.patch("depbee.analysis.registry._open", self.served),
                        mock.patch("depbee_analyzer.core.loader.requests.get", own)):  # fmt: skip
            patcher.start()
            self.addCleanup(patcher.stop)

    def publish(self, name):
        """Serve name 1.0.0, 1.0.1, 1.1.0 and put 1.0.0 -> 1.1.0 in the lockfiles."""
        doc = packument({"1.0.0": "2026-01-01T00:00:00Z", "1.0.1": "2026-01-02T00:00:00Z",
                         "1.1.0": "2026-01-03T00:00:00Z"}, name=name)  # fmt: skip
        doc["versions"]["1.1.0"]["scripts"] = {"postinstall": "node setup.js"}
        for version in doc["versions"]:
            files = {"package/package.json": json.dumps({"name": name, "version": version}).encode(),
                     "package/index.js": b"module.exports = 1;\n"}  # fmt: skip
            if version == "1.1.0":
                files["package/lib/added.js"] = b"exports.added = true;\n"
            data = tgz(files)
            doc["versions"][version]["dist"]["integrity"] = sri(data)
            self.served.files[tarball_url(name, version)] = data
        self.served.files[f"https://registry.npmjs.org/{name}"] = json.dumps(doc).encode()
        for lock, version in ((self.old, "1.0.0"), (self.new, "1.1.0")):
            entry = {"version": version, "resolved": doc["versions"][version]["dist"]["tarball"],
                     "integrity": "sha512-test-only-not-an-archive-digest"}  # fmt: skip
            if lock is self.new:
                entry["integrity"] = doc["versions"]["1.1.0"]["dist"]["integrity"]
            lock["packages"][f"node_modules/{name}"] = entry
        return doc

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

    def test_an_x1_extractor_failure_is_scored_without_x1_warned_and_not_cached(self):
        """P3: code_context alone fails; the change is scored with the other features."""
        cache_dir = self.root / "cache"
        target = "depbee_analyzer.extractors.code_context.CodeContextExtractor.extract"
        for label, effect, kind in (
            ("raises", {"side_effect": RuntimeError("injected /local/path")}, "RuntimeError"),
            ("not a dict", {"return_value": None}, "결과가 X1 특징 6개와 다름"),
            ("a feature missing", {"return_value": {"installHookNewProgramCount": 0}},
             "결과가 X1 특징 6개와 다름"),
            ("a seventh key", {"return_value": {**ZERO, "extra": 0}}, "결과가 X1 특징 6개와 다름"),
            ("text for a count", {"return_value": {**ZERO, "addedNetworkCallCount": "many"}},
             "값이 X1 형식과 다름"),
            ("2 for a flag", {"return_value": {**ZERO, "installHookArgsChanged": 2}},
             "값이 X1 형식과 다름"),
            ("0 for a flag", {"return_value": {**ZERO, "installHookRefFileChanged": 0}},
             "값이 X1 형식과 다름"),
            ("true for a count", {"return_value": {**ZERO, "addedNetworkCallCount": True}},
             "값이 X1 형식과 다름"),
            ("a negative count", {"return_value": {**ZERO, "addedProcExecCallCount": -1}},
             "값이 X1 형식과 다름"),
            ("a float count", {"return_value": {**ZERO, "installHookNewProgramCount": 1.0}},
             "값이 X1 형식과 다름"),
        ):  # fmt: skip
            with self.subTest(label), mock.patch(target, **effect):
                report = self.run_scan(cache_dir=cache_dir)
                row = report["results"][0]
                self.assertIn(row["status"], ("flagged", "not_flagged"))  # scored, not held
                self.assertEqual(row["ml"]["status"], "hit" if row["status"] == "flagged" else "not_hit")
                self.assertTrue(all(row["features"][n] is None for n in X1_FEATURES))
                self.assertNotIn("_x1_error", row["features"])
                self.assertEqual(row["score"], shipped_model().predict(row["features"]))
                warning = [e for e in row["evidence"] if e.startswith(X1_FAILED)]
                self.assertEqual(warning, [f"{X1_FAILED}({kind}): 6개를 결측으로 두고 점수를 계산함"])
                self.assertNotIn("/local/path", json.dumps(report))  # the type only, no message
                # The rule scan of the same pair and the known malicious check still run.
                self.assertEqual(len(row["rules"]["checks"]), len(rules.PINNED))
                self.assertNotEqual(row["rules"]["reason"], "input_failed")
                self.assertEqual(row["known_malicious"]["status"], "not_run")  # no index here
                self.assertEqual(list(cache_dir.glob("*.json")) if cache_dir.exists() else [], [])
        # Without the fault the next run extracts X1, scores with it and caches it.
        row = self.run_scan(cache_dir=cache_dir)["results"][0]
        self.assertFalse(any(e.startswith(X1_FAILED) for e in row["evidence"]))
        self.assertEqual(len(list(cache_dir.glob("*.json"))), 1)

    def test_missing_values_code_context_returns_are_scored_and_cached(self):
        """None from code_context itself is its "cannot tell", a missing value as in training."""
        target = "depbee_analyzer.extractors.code_context.CodeContextExtractor.extract"
        for label, values in (
            ("one", {**ZERO, "installHookRefFileChanged": None, "addedNetworkCallCount": 3}),
            ("all six", dict.fromkeys(X1_FEATURES)),
        ):  # fmt: skip
            cache_dir = self.root / f"cache-{label}"
            with self.subTest(label), mock.patch(target, return_value=values):
                row = self.run_scan(cache_dir=cache_dir)["results"][0]
                self.assertIn(row["status"], ("flagged", "not_flagged"))
                self.assertEqual({n: row["features"][n] for n in X1_FEATURES}, values)
                self.assertEqual(row["score"], shipped_model().predict(row["features"]))
                self.assertFalse(any(e.startswith(X1_FAILED) for e in row["evidence"]))
                self.assertEqual(len(list(cache_dir.glob("*.json"))), 1)  # a normal result

    def test_one_package_failing_does_not_stop_the_others(self):
        self.publish("second")
        self.save_locks()
        target = "depbee_analyzer.extractors.code_context.CodeContextExtractor.extract"
        from depbee_analyzer.extractors.code_context import CodeContextExtractor

        real = CodeContextExtractor.extract

        def x1_fails_for_example(extractor, old, new):
            if new.package == "example":
                raise RuntimeError("injected")
            return real(extractor, old, new)

        tampered = mock.patch.dict(self.served.files, {
            tarball_url("example", "1.0.1"): self.served.files[tarball_url("example", "1.0.1")] + b"x"})  # fmt: skip
        for label, patcher, example_status in (
            ("X1 of example fails", mock.patch(target, x1_fails_for_example), ("flagged", "not_flagged")),
            ("default extraction of example fails", tampered, ("incomplete",)),
        ):  # fmt: skip
            with self.subTest(label), patcher:
                report = self.run_scan(no_cache=True)
                rows = {r["package"]: r for r in report["results"]}
                self.assertEqual(set(rows), {"example", "second"})
                self.assertIn(rows["example"]["status"], example_status)
                self.assertIn(rows["second"]["status"], ("flagged", "not_flagged"))
                self.assertIsNotNone(rows["second"]["score"])
                self.assertFalse(any(e.startswith(X1_FAILED) for e in rows["second"]["evidence"]))

    def test_a_model_of_the_earlier_schema_stops_a_live_analysis_before_any_download(self):
        """The advice names only the setting in use; setup --clear only for a saved model."""
        runs = {"scan": self.run_scan, "check": lambda: check_package("example", "1.1.0")}
        for source, advice in (("option", "when --model-dir is left out$"),
                               ("environment", "when DEPBEE_MODEL_DIR is unset$"),
                               ("saved", "setup --clear .*changes nothing$")):  # fmt: skip
            for label, run in runs.items():
                self.served.opened = []
                assets = mock.patch("depbee.service._assets", return_value=(Earlier(), {}, source))
                with (self.subTest(label, source=source), assets,
                      self.assertRaisesRegex(GuardError, f"takes depbee-features-v1.*{advice}")):  # fmt: skip
                    run()
                self.assertEqual(self.served.opened, [])
                if source != "saved":
                    with assets, self.assertRaises(GuardError) as caught:
                        run()
                    self.assertNotIn("setup", str(caught.exception))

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
