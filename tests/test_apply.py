"""depbee update --apply (service.apply_update): npm is always mocked; no test runs npm or Node.js.

Synthetic projects only, inside each test run's folder; backups go next to the test's
DEPBEE_HISTORY_DB there.
"""

import hashlib
import json
import os
import shutil
import stat
from pathlib import Path
from unittest import mock

from test_history import sql
from test_known_malicious import AS_OF, record, snapshot
from test_update import ERROR_SECRET, UpdateFixture, sri
from test_workflow import LINKS, reported

from depbee import history, service
from depbee.cli import CONFIRM_OPTION, HISTORY_FAILED, OUTPUT_FAILED
from depbee.contracts import GuardError
from depbee.known_malicious import build_index
from depbee.service import (
    LOCKFILE_NOTICE,
    NPMRC_INSTALL_NOTICE,
    PREVIEW_NOTICE,
    RESTORE_NOTICE,
    SCRIPTS_NOTICE,
    apply_preview,
    apply_update,
    update_gate,
)

PASS = {"status": "not_flagged", "reason": None, "ml": "not_hit", "known": "not_hit"}


def sha(data):
    return hashlib.sha256(data).hexdigest()


class ApplyFixture(UpdateFixture):
    def setUp(self):
        super().setUp()
        self.npm_ci = lambda project: (0, b"added 1 package\n", b"")
        self.ci_calls = []
        self.backups = self.root / "backups"  # next to DEPBEE_HISTORY_DB (UpdateFixture)
        self.index_dir = self.root / "install-index"
        self.index_dir.mkdir()
        self.index_versions()
        os.environ["DEPBEE_KNOWN_MALICIOUS_DIR"] = str(self.index_dir)
        self.original = {name: (self.upd / name).read_bytes()
                         for name in ("package.json", "package-lock.json")}  # fmt: skip

    def index_versions(self, *versions, name="example"):
        records = [record("MAL-EXAMPLE-0001", name, list(versions))] if versions else []
        index, manifest, _ = build_index(snapshot(records), AS_OF)
        (self.index_dir / "index.json").write_bytes(index)
        (self.index_dir / "manifest.json").write_bytes(manifest)

    def retain_two_locations(self, *, nested_source_version="2.0.0"):
        locations = ["node_modules/example/node_modules/kept", "node_modules/kept"]
        for lock in (self.old, self.new):
            for location in locations:
                source_version = nested_source_version if location == locations[0] else "2.0.0"
                lock["packages"][location] = {
                    "version": "2.0.0", "integrity": sri("2.0.0"),
                    "resolved": f"https://registry.npmjs.org/kept/-/kept-{source_version}.tgz",
                }
        self.save_locks()
        self.original["package-lock.json"] = self.base.read_bytes()
        (self.upd / "package-lock.json").write_bytes(self.original["package-lock.json"])
        self.index_versions("2.0.0", name="kept")
        return locations

    def fake_run(self, argv, cwd, limit, env=None, **kwargs):
        if argv[2] == "ci":
            self.ci_calls.append({"argv": argv, "cwd": Path(cwd), "env": env, "kwargs": kwargs})
            return self.npm_ci(Path(cwd))
        return super().fake_run(argv, cwd, limit, env, **kwargs)

    def verdict(self, rows=None, exit_code=None, during=None):
        """Rewrite the preview's report per item (status, reason, ml, known), as a connected
        known malicious detector would make it; during runs inside the preview."""
        real = service.scan_project

        def scan(*args, **kwargs):
            report = real(*args, **kwargs)
            for row, fields in zip(report["results"], rows or [], strict=False):
                row["status"], row["reason"] = fields["status"], fields["reason"]
                row["ml"] = {"status": fields["ml"]}
                row["known_malicious"] = {**row["known_malicious"], "status": fields["known"]}
            if exit_code is not None:
                report["exit_code"] = exit_code
            if during:
                during()
            return report

        self.patch("depbee.service.scan_project", side_effect=scan)

    def apply(self, mode="lockfile", confirm=False, packages=None):
        return apply_update(self.upd, packages, mode=mode, confirm=confirm, model_dir=self.root)

    def assert_unchanged(self):
        for name, data in self.original.items():
            self.assertEqual((self.upd / name).read_bytes(), data, name)
        self.assertFalse(self.backups.exists())
        extra = [".npmrc"] * (self.upd / ".npmrc").exists()
        self.assertEqual(
            sorted(p.name for p in self.upd.iterdir()), sorted([*self.original, *extra])
        )

    def assert_applied(self, apply):
        self.assertEqual(apply["outcome"], "applied")
        self.assertEqual((self.upd / "package-lock.json").read_bytes(), self.head.read_bytes())
        (backup,) = self.backups.iterdir()
        self.assertEqual(apply["backup"], str(backup))
        self.assertFalse(list(self.upd.glob(".*.depbee")))  # no temporary file left
        return backup


class GateTests(ApplyFixture):
    def test_unverifiable_retained_identity_refuses_install_only(self):
        nested, _ = self.retain_two_locations(nested_source_version="1.9.0")
        self.index_versions()
        for confirm in ([], ["--confirm-warnings"]):
            code, out, _ = self.cli("--apply", "install", "--format", "json", *confirm)
            result = json.loads(out)
            self.assertEqual((code, result["report"]["exit_code"]), (2, 1))
            apply = result["apply"]
            self.assertEqual((apply["outcome"], apply["reason"], apply["blocked"]),
                             ("refused", "package_identity_unverified", []))
            failure, = apply["install_known"]["failed"]
            self.assertEqual((failure["location"], failure["reason"]), (nested, "source_identity_mismatch"))
            self.assertIn(nested, apply["error"])
            self.assert_unchanged()
        code, out, _ = self.cli("--apply", "install", "--confirm-warnings")
        self.assertEqual(code, 2)
        self.assertIn("이름·버전과 tarball 출처를 확인할 수 없어", out)
        self.assertIn(nested, out)
        self.assert_unchanged()
        self.assertTrue(all(call["cwd"] != self.upd for call in self.calls))
        self.assertEqual(self.ci_calls, [])
        self.assert_applied(self.apply("lockfile", confirm=True)["apply"])

    def test_a_confirmed_hit_precedes_a_failed_identity_in_the_same_inventory(self):
        nested, direct = self.retain_two_locations(nested_source_version="1.9.0")
        code, out, _ = self.cli("--apply", "install", "--confirm-warnings", "--format", "json")
        apply = json.loads(out)["apply"]
        self.assertEqual((code, apply["reason"]), (1, "known_malicious_hit"))
        self.assertEqual([row["location"] for row in apply["blocked"]], [direct])
        self.assertEqual(apply["install_known"]["failed"][0]["location"], nested)
        self.assert_unchanged()
        self.assertEqual(self.ci_calls, [])

    def test_cli_retained_hits_stop_only_install_and_are_recorded(self):
        locations = self.retain_two_locations()
        project_id = history.register_project(self.upd)
        # Only the explicit option points to the index containing the retained version.
        os.environ["DEPBEE_KNOWN_MALICIOUS_DIR"] = str(self.root / "absent")
        options = ["--known-malicious-dir", str(self.index_dir), "--format", "json"]
        for confirm in ([], ["--confirm-warnings"]):
            code, out, _ = self.cli("--apply", "install", *options, *confirm)
            self.assertEqual(code, 1)
            result = json.loads(out)
            self.assertEqual([r["package"] for r in result["report"]["results"]], ["example"])
            apply = result["apply"]
            self.assertEqual((apply["outcome"], apply["reason"]), ("refused", "known_malicious_hit"))
            self.assertEqual([hit["location"] for hit in apply["blocked"]], locations)
            finding = apply["install_known"]
            self.assertEqual((finding["counts"]["hit"], finding["counts"]["hit_versions"]), (2, 1))
            self.assertEqual(finding["lock_sha256"], sha(self.head.read_bytes()))
            self.assertEqual([h["matches"][0]["advisory_id"] for h in finding["hits"]],
                             ["MAL-EXAMPLE-0001"] * len(locations))
            self.assertEqual(history.list_applies(project_id)[0]["apply"], apply)
            self.assertEqual(self.ci_calls, [])
            self.assertTrue(all(call["cwd"] != self.upd for call in self.calls))
            self.assert_unchanged()
        _, out, _ = self.cli("--apply", "lockfile", "--confirm-warnings", *options)
        apply = json.loads(out)["apply"]
        self.assert_applied(apply)
        self.assertNotIn("install_known", apply)
        self.assertEqual(self.ci_calls, [])

    def test_replacing_an_indexed_version_allows_a_confirmed_install(self):
        self.index_versions("1.0.0")
        held = self.apply("install")["apply"]
        self.assertEqual(held["reason"], "confirmation_required")  # ordinary ML warning
        self.assert_unchanged()
        applied = self.apply("install", confirm=True)["apply"]
        self.assert_applied(applied)
        self.assertEqual(applied["install_known"]["counts"]["not_hit"], 1)
        self.assertEqual(len(self.ci_calls), 1)

    def test_removing_both_indexed_locations_allows_the_update_to_install(self):
        for location in self.retain_two_locations():
            del self.new["packages"][location]
        self.save_locks()
        apply = self.apply("install", confirm=True)["apply"]
        self.assert_applied(apply)
        self.assertEqual(apply["install_known"]["counts"]["not_hit"], 1)
        self.assertEqual(len(self.ci_calls), 1)

    def test_incomplete_retained_identity_is_counted_separately(self):
        for lock in (self.old, self.new):
            lock["packages"]["node_modules/kept"] = {
                "resolved": "https://registry.npmjs.org/kept/-/kept-2.0.0.tgz",
                "integrity": sri("2.0.0"),
            }
        self.save_locks()
        (self.upd / "package-lock.json").write_bytes(self.base.read_bytes())
        self.index_versions("2.0.0", name="kept")
        held = self.apply("install")["apply"]
        self.assertEqual(held["reason"], "confirmation_required")
        apply = self.apply("install", confirm=True)["apply"]
        self.assertEqual(apply["outcome"], "applied")
        known = apply["install_known"]
        self.assertEqual((known["counts"]["checked"], known["counts"]["unchecked"], known["hits"]),
                         (1, 1, []))
        self.assertEqual(known["unchecked"][0]["location"], "node_modules/kept")

    def test_missing_index_and_unreadable_held_index_have_no_hit_evidence(self):
        result, package, lock = service.preview_files(self.upd, model_dir=self.root)
        del os.environ["DEPBEE_KNOWN_MALICIOUS_DIR"]
        for directory in (None, self.root / "absent"):
            apply = apply_preview(self.upd, result, package, lock, mode="install", confirm=True,
                                  known_malicious_dir=directory)
            self.assertEqual((apply["outcome"], apply["reason"], apply["blocked"]),
                             ("refused", "known_index_unavailable", []))
            self.assertIn("기지 악성 색인", apply["error"])
            if directory is not None:
                self.assertIn(str(directory / "manifest.json"), apply["error"])
            self.assertNotIn("install_known", apply)
            self.assert_unchanged()
            self.assertEqual(self.ci_calls, [])

    def test_unreadable_install_index_is_exit_two_with_an_ml_warning(self):
        with mock.patch.object(service, "_known_index", side_effect=OSError("synthetic index read error")):
            code, out, err = self.cli("--apply", "install", "--format", "json")
        result = json.loads(out)
        self.assertEqual((code, err, result["report"]["exit_code"]), (2, "", 1))
        self.assertEqual(result["apply"]["reason"], "known_index_unavailable")
        self.assertEqual(self.ci_calls, [])
        self.assert_unchanged()

    def test_known_malicious_hit_is_refused_even_with_confirmation(self):
        self.verdict([{"status": "flagged", "reason": None, "ml": "not_hit", "known": "hit"}], 1)
        for confirm in (False, True):
            with self.subTest(confirm=confirm):
                apply = self.apply(confirm=confirm)["apply"]
                self.assertEqual((apply["outcome"], apply["reason"]),
                                 ("refused", "known_malicious_hit"))  # fmt: skip
                self.assertEqual(apply["blocked"][0]["causes"], ["known_malicious_hit"])
                self.assertEqual(apply["confirmation_required"], [])
                self.assert_unchanged()
        self.assertEqual(self.ci_calls, [])

    def test_warnings_need_the_one_confirmation(self):
        cases = {
            "ml hit": ({"status": "flagged", "reason": None, "ml": "hit", "known": "not_hit"},
                       ["ml_hit"]),
            "incomplete": ({"status": "incomplete", "reason": "no_baseline", "ml": "not_run",
                            "known": "not_hit"}, ["incomplete"]),
            "known not_run": ({**PASS, "known": "not_run"}, ["known_malicious_unchecked"]),
            "known failed": ({**PASS, "status": "incomplete", "reason": "detection_failed",
                              "known": "failed"}, ["incomplete", "known_malicious_unchecked"]),
        }  # fmt: skip
        for case, (row, causes) in cases.items():
            with self.subTest(case):
                self.verdict([row], 0)  # the item fields decide, not the report's exit code
                apply = self.apply()["apply"]
                self.assertEqual((apply["outcome"], apply["reason"], apply["confirmed"]),
                                 ("refused", "confirmation_required", False))  # fmt: skip
                (item,) = apply["confirmation_required"]
                self.assertEqual(item["causes"], causes)
                self.assertEqual((item["location"], item["package"], item["after_version"],
                                  item["status"], item["reason"], item["ml_status"],
                                  item["known_malicious_status"]),
                                 ("node_modules/example", "example", "1.1.0", row["status"],
                                  row["reason"], row["ml"], row["known"]))  # fmt: skip
                self.assert_unchanged()
                apply = self.apply(confirm=True)["apply"]
                self.assertTrue(apply["confirmed"])
                backup = self.assert_applied(apply)
                for name, data in self.original.items():  # back to the start for the next case
                    (self.upd / name).write_bytes(data)
                for path in backup.iterdir():
                    path.unlink()
                backup.rmdir()
                self.backups.rmdir()

    def test_passing_items_apply_without_confirmation_whatever_the_exit_code(self):
        self.verdict([PASS], 2)
        result = self.apply()
        self.assertEqual(result["apply"]["confirmation_required"], [])
        self.assert_applied(result["apply"])
        self.assertEqual(result["report"]["exit_code"], 2)  # kept as the report says

    def test_the_gate_reads_item_fields_only(self):
        rows = [
            {"status": "removed", "known_malicious": {"status": "not_run"}, "ml": {}},
            {"status": "not_flagged", "known_malicious": {"status": "not_hit"},
             "ml": {"status": "not_hit"}},
            {"status": "not_flagged", "ml": {"status": "not_hit"}},  # no slot: unchecked
            {"status": "removed", "known_malicious": {"status": "hit"}},
        ]  # fmt: skip
        blocked, confirm = update_gate({"exit_code": 0, "results": rows})
        self.assertEqual([i["causes"] for i in blocked], [["known_malicious_hit"]])
        self.assertEqual([i["causes"] for i in confirm], [["known_malicious_unchecked"]])
        self.assertEqual(update_gate({"exit_code": 2, "results": rows[:2]}), ([], []))

    def test_a_removal_only_apply_needs_no_confirmation(self):
        # Decision 2026-11-16 18:0x: only items that install a new version need confirming.
        def update(work):
            self.write(work / "package-lock.json", {"lockfileVersion": 3, "packages": {}})
            return 0, b"", b""

        self.npm_update = update
        result = self.apply()
        (row,) = result["report"]["results"]
        self.assertEqual((row["status"], row["known_malicious"]["status"]), ("removed", "not_run"))
        self.assertEqual(result["apply"]["confirmation_required"], [])
        self.assertEqual(result["apply"]["outcome"], "applied")

    def test_today_every_item_needs_confirmation(self):
        # No known malicious detector is connected: every installed item is not_run.
        del os.environ["DEPBEE_KNOWN_MALICIOUS_DIR"]
        apply = self.apply()["apply"]
        (item,) = apply["confirmation_required"]
        self.assertEqual(item["causes"], ["ml_hit", "known_malicious_unchecked"])
        self.assert_unchanged()


class PreviewFilesTests(ApplyFixture):
    def test_installed_check_uses_original_snapshot_and_is_part_of_one_journal_entry(self):
        self.verdict([PASS], 0)
        project_id = history.register_project(self.upd)
        old_lock = self.original["package-lock.json"]

        def installed(snapshot, *, known_malicious_dir):
            self.assertNotEqual(snapshot, self.upd)
            self.assertEqual((snapshot / "package-lock.json").read_bytes(), old_lock)
            return {"status": "hit", "counts": {"locations": 1, "checked": 1, "hit": 1}}

        received = []
        with mock.patch.object(service, "check_installed", side_effect=installed):
            result, _, new_lock = service.preview_files(self.upd, model_dir=self.root,
                                                       on_installed=received.append)  # fmt: skip
        preview, report = result["preview"], result["report"]
        self.assertEqual(received, [preview["installed_known"]])
        self.assertNotEqual(new_lock, old_lock)
        self.assertEqual(service.update_gate(report), ([], []))  # the outgoing version can be replaced
        run_id = history.record("update_preview", self.upd, report, preview)
        stored = history.get_run(run_id)["preview"]
        self.assertNotIn("installed_known", stored)
        linked = history.get_inventory(stored["installed_known_id"])
        self.assertEqual(linked["summary"]["counts"], preview["installed_known"]["counts"])
        self.assertEqual(history.latest_inventories()[project_id]["status"], "hit")
        self.assertEqual(history.list_inventories(project_id), [])
        self.assertEqual(history.count_runs(project_id), 1)

    def test_unavailable_installed_check_keeps_its_own_incomplete_status(self):
        with mock.patch.object(service, "check_installed", side_effect=GuardError("index unavailable")):
            result, _, _ = service.preview_files(self.upd, model_dir=self.root, on_installed=mock.Mock())
        self.assertEqual(result["preview"]["installed_known"], {"status": "incomplete", "counts": {}})

    def test_preview_files_returns_the_preview_and_the_new_bytes_for_a_later_apply(self):
        self.verdict([PASS], 0)
        result, new_package, new_lock = service.preview_files(self.upd, ["example"],
                                                              model_dir=self.root)  # fmt: skip
        self.assertEqual(list(result), ["preview", "report"])
        self.assertEqual(result["preview"], self.preview(["example"])["preview"])
        self.assertIn(PREVIEW_NOTICE, result["preview"]["notices"])
        self.assertEqual((new_package, new_lock), (self.original["package.json"],
                                                   self.head.read_bytes()))  # fmt: skip
        self.assertEqual(sha(new_lock), result["preview"]["new_package_lock_sha256"])
        self.assertEqual(self.project_state(), {k: sha(v) for k, v in self.original.items()})
        self.assertFalse(list(self.root.glob("depbee_preview_*")))  # bytes only, no files left
        apply = apply_preview(self.upd, result, new_package, new_lock, mode="lockfile")
        self.assert_applied(apply)


class RecheckTests(ApplyFixture):
    def setUp(self):
        super().setUp()
        self.verdict([PASS], 0)

    def test_project_edit_during_the_final_index_check_is_preserved(self):
        original_check = service._check_inventory
        edited = self.original["package-lock.json"] + b"\n"

        def user_edits(*args):
            checked = original_check(*args)
            (self.upd / "package-lock.json").write_bytes(edited)
            return checked

        with mock.patch.object(service, "_check_inventory", side_effect=user_edits):
            apply = self.apply("install")["apply"]
        self.assertEqual((apply["outcome"], apply["reason"]), ("refused", "project_changed"))
        self.assertEqual((self.upd / "package-lock.json").read_bytes(), edited)
        self.assertFalse(self.backups.exists())
        self.assertEqual(self.ci_calls, [])

    def test_project_files_changed_after_the_preview_are_refused(self):
        for name in ("package.json", "package-lock.json"):
            with self.subTest(name):
                path = self.upd / name
                self.verdict([PASS], 0, during=lambda p=path: p.write_bytes(p.read_bytes() + b" "))
                apply = self.apply()["apply"]
                self.assertEqual((apply["outcome"], apply["reason"]),
                                 ("refused", "project_changed"))  # fmt: skip
                self.assertEqual(path.read_bytes(), self.original[name] + b" ")
                self.assertFalse(self.backups.exists())
                path.write_bytes(self.original[name])

    def test_a_project_out_of_scope_after_the_preview_is_refused(self):
        shrinkwrap = self.upd / "npm-shrinkwrap.json"
        self.verdict([PASS], 0, during=lambda: shrinkwrap.write_text("{}", encoding="utf-8"))
        apply = self.apply()["apply"]
        self.assertEqual((apply["outcome"], apply["reason"]), ("refused", "project_unsupported"))
        self.assertIn("npm-shrinkwrap.json", apply["error"])
        self.assertFalse(self.backups.exists())
        self.assertEqual(
            (self.upd / "package-lock.json").read_bytes(), self.original["package-lock.json"]
        )

    def test_a_new_lockfile_other_than_the_checked_one_is_refused(self):
        result = service.preview_update(self.upd, model_dir=self.root)
        apply = apply_preview(self.upd, result, self.original["package.json"],
                              self.head.read_bytes() + b"\n", mode="lockfile")  # fmt: skip
        self.assertEqual((apply["outcome"], apply["reason"]), ("refused", "new_lock_mismatch"))
        self.assert_unchanged()
        with self.assertRaises(GuardError):
            apply_preview(self.upd, result, b"", b"", mode="other")

    def test_new_files_outside_the_supported_range_are_refused_even_when_confirmed(self):
        lock = json.loads(self.head.read_text(encoding="utf-8"))
        entry = lock["packages"]["node_modules/example"]
        entry["resolved"] = "https://codeload.github.com/x/example/tar.gz/" + "a" * 40

        def update(work):
            (work / "package-lock.json").write_text(json.dumps(lock), encoding="utf-8")
            return 0, b"", b""

        self.npm_update = update
        self.verdict([{**PASS, "status": "incomplete", "reason": "unsupported_registry_source"}], 2)
        apply = self.apply("install", confirm=True)["apply"]
        self.assertEqual((apply["outcome"], apply["reason"]), ("refused", "new_files_unsupported"))
        self.assertIn("node_modules/example", apply["error"])
        self.assert_unchanged()
        self.assertEqual(self.ci_calls, [])

    def test_no_change_writes_nothing(self):
        self.npm_update = lambda work: (0, b"", b"")
        for mode in ("lockfile", "install"):
            with self.subTest(mode):
                result = self.apply(mode)
                self.assertEqual(result["apply"]["outcome"], "unchanged")
                self.assert_unchanged()
        self.assertEqual(self.ci_calls, [])


class BackupAndWriteTests(ApplyFixture):
    def setUp(self):
        super().setUp()
        self.verdict([PASS], 0)

    def test_backup_holds_the_original_bytes_and_a_description(self):
        def update(work):
            (work / "package.json").write_text('{"name": "changed"}', encoding="utf-8")
            return self.write_new_lock(work)

        self.npm_update = update
        result = self.apply()
        backup = self.assert_applied(result["apply"])
        self.assertEqual(backup.parent, Path(os.environ["DEPBEE_HISTORY_DB"]).parent / "backups")
        self.assertFalse(backup.is_relative_to(self.upd))
        for name, data in self.original.items():
            self.assertEqual((backup / name).read_bytes(), data)
        about = json.loads((backup / "backup.json").read_text(encoding="utf-8"))
        preview = result["preview"]
        new_package = (self.upd / "package.json").read_bytes()
        self.assertEqual(new_package, b'{"name": "changed"}')
        self.assertEqual(
            {k: v for k, v in about.items() if k not in ("created_at", "depbee_version")},
            {"project": str(self.upd.absolute()), "mode": "lockfile",
             "package_json_sha256": preview["package_json_sha256"],
             "package_lock_sha256": preview["package_lock_sha256"],
             "new_package_json_sha256": sha(new_package),
             "new_package_lock_sha256": preview["new_package_lock_sha256"]},
        )  # fmt: skip
        self.assertTrue(about["created_at"].endswith("Z"))
        self.assertEqual(
            result["apply"]["files"],
            [{"path": "package-lock.json", "sha256": preview["package_lock_sha256"],
              "new_sha256": preview["new_package_lock_sha256"]},
             {"path": "package.json", "sha256": preview["package_json_sha256"],
              "new_sha256": sha(new_package)}],
        )  # fmt: skip
        self.assertEqual(result["apply"]["notices"], [LOCKFILE_NOTICE, RESTORE_NOTICE])
        self.assertNotIn(PREVIEW_NOTICE, result["preview"]["notices"])

    def test_backup_location_comes_from_the_history_location_only(self):
        home = self.root / "home"
        os.environ["DEPBEE_HISTORY_DB"] = ""
        (self.upd / ".env").write_text("DEPBEE_HISTORY_DB=../elsewhere\n", encoding="utf-8")
        with mock.patch("depbee.history.Path.home", return_value=home):
            apply = self.apply()["apply"]
        self.assertEqual(Path(apply["backup"]).parent,
                         home / ".local" / "share" / "depbee" / "backups")  # fmt: skip

    def test_a_backup_that_cannot_be_written_stops_the_apply(self):
        self.backups.write_text("not a folder", encoding="utf-8")
        apply = self.apply()["apply"]
        self.assertEqual((apply["outcome"], apply["reason"]), ("failed", "backup_failed"))
        self.assertEqual(apply["files"], [])
        for name, data in self.original.items():
            self.assertEqual((self.upd / name).read_bytes(), data)
        self.backups.unlink()
        os.environ["DEPBEE_HISTORY_DB"] = ""
        with mock.patch("depbee.history.Path.home", side_effect=RuntimeError("no home")):
            apply = self.apply()["apply"]
        self.assertEqual((apply["outcome"], apply["reason"]), ("failed", "backup_failed"))
        self.assert_unchanged()

    def test_failed_writes_keep_the_originals_and_leave_no_temporary_file(self):
        def update(work):
            (work / "package.json").write_text('{"name": "changed"}', encoding="utf-8")
            return self.write_new_lock(work)

        self.npm_update = update
        real = os.replace
        for fail_at, replaced in ((1, "없음"), (2, "package-lock.json")):
            with self.subTest(fail_at=fail_at):

                def replace(src, dst, calls=[], fail_at=fail_at):  # noqa: B006 - one list per case
                    calls.append(dst)
                    if len(calls) == fail_at:
                        raise PermissionError(13, "Permission denied", str(src))
                    return real(src, dst)

                with mock.patch("depbee.service.os.replace", replace):
                    apply = self.apply()["apply"]
                self.assertEqual((apply["outcome"], apply["reason"]), ("failed", "write_failed"))
                self.assertTrue(apply["error"].endswith(f"오류 전에 교체한 파일: {replaced}"))
                self.assertNotIn(".depbee", apply["error"])
                self.assertEqual((self.upd / "package.json").read_bytes(),
                                 self.original["package.json"])  # fmt: skip
                self.assertFalse(list(self.upd.glob(".*.depbee")))
                self.assertIn(RESTORE_NOTICE, apply["notices"])
                for name, data in self.original.items():
                    (self.upd / name).write_bytes(data)
        with mock.patch("depbee.service.shutil.copymode", side_effect=OSError("synthetic")):
            apply = self.apply()["apply"]
        self.assertEqual(apply["reason"], "write_failed")
        self.assertEqual((self.upd / "package-lock.json").read_bytes(),
                         self.original["package-lock.json"])  # fmt: skip
        self.assertFalse(list(self.upd.glob(".*.depbee")))


class InstallTests(ApplyFixture):
    def setUp(self):
        super().setUp()
        self.verdict([PASS], 0)

    def test_edit_between_apply_and_npm_ci_keeps_backup_and_does_not_install(self):
        for name in ("package.json", "package-lock.json"):
            def edit_at_version(argv, cwd, limit, env=None, name_to_edit=name, **kwargs):
                if argv[2] == "--version" and Path(cwd) == self.upd:
                    path = self.upd / name_to_edit
                    path.write_bytes(path.read_bytes() + b"\n")
                return self.fake_run(argv, cwd, limit, env, **kwargs)

            with self.subTest(name=name):
                self.run.side_effect = edit_at_version
                apply = self.apply("install")["apply"]
                self.assertEqual((apply["outcome"], apply["reason"]), ("failed", "install_failed"))
                self.assertIn("npm ci를 시작하지 않았습니다", apply["error"])
                self.assertEqual(self.ci_calls, [])
                self.assertTrue((self.upd / name).read_bytes().endswith(b"\n"))
                self.assertEqual((Path(apply["backup"]) / name).read_bytes(), self.original[name])
                for filename, original in self.original.items():
                    (self.upd / filename).write_bytes(original)

    def test_npm_ci_argv_environment_and_limits(self):
        os.environ.update({"npm_config_ignore_scripts": "false", "NODE_OPTIONS": "--require x"})
        apply = self.apply("install")["apply"]
        self.assert_applied(apply)
        (ci,) = self.ci_calls
        version = self.calls[-1]  # the npm --version call before ci, in the project
        project = self.upd.absolute()
        scratch = Path(ci["argv"][-2].removeprefix("--git=")).parent.parent
        self.assertTrue(scratch.name.startswith("depbee_install_"))
        self.assertFalse(scratch.is_relative_to(project))
        self.assertFalse(scratch.exists())  # removed afterwards
        pinned = [f"--prefix={project}", "--workspaces=false",
                  f"--git={scratch / 'no-git' / 'git'}",
                  f"--globalconfig={scratch / 'no-globalconfig' / 'npmrc'}"]  # fmt: skip
        self.assertEqual(ci["argv"], [
            str(self.node), str(self.npm_js), "ci", "--ignore-scripts", "--no-audit", "--no-fund",
            "--no-update-notifier", "--no-progress", "--color=false", "--loglevel=warn",
            "--dry-run=false", "--package-lock=true", "--package-lock-only=false", *pinned,
        ])  # fmt: skip
        self.assertEqual(version["argv"], [str(self.node), str(self.npm_js), "--version", *pinned])
        self.assertEqual((ci["cwd"], version["cwd"]), (project, project))
        self.assertEqual(ci["kwargs"], {"timeout": 600, "stderr_limit": 1024 * 1024, "name": "npm",
                                        "tree": True})  # fmt: skip
        for call in (ci, version):
            env = call["env"]
            self.assertEqual(env["npm_config_ignore_scripts"], "true")
            self.assertNotIn("NODE_OPTIONS", env)
        self.assertEqual((apply["npm_version"], apply["npm_ci_exit_code"]), ("11.6.1", 0))
        self.assertEqual(apply["notices"], [SCRIPTS_NOTICE, RESTORE_NOTICE])

    def test_npm_ci_failures_are_errors_with_the_backup(self):
        def timeout(project):
            raise GuardError("npm did not finish within 600 seconds")

        def rewrite(project):
            (project / "package-lock.json").write_text("{}", encoding="utf-8")
            return 0, b"", b""

        def rewrite_package(project):  # package.json was not replaced: still checked
            (project / "package.json").write_text("{}", encoding="utf-8")
            return 0, b"", b""

        cases = {
            "exit code": (lambda project: (1, ERROR_SECRET, ERROR_SECRET),
                          "npm ci가 종료 코드 1로 실패했습니다."),
            "timeout": (timeout, "npm did not finish within 600 seconds"),
            "lockfile changed": (rewrite, "npm ci 실행 후 package.json 또는 package-lock.json이 검사한 파일과 일치하는지 확인할 수 없습니다."),
            "package.json changed": (rewrite_package,
                                     "npm ci 실행 후 package.json 또는 package-lock.json이 검사한 파일과 일치하는지 확인할 수 없습니다."),
        }  # fmt: skip
        for case, (ci, message) in cases.items():
            with self.subTest(case):
                self.npm_ci = ci
                result = self.apply("install")
                apply = result["apply"]
                self.assertEqual(apply["outcome"], "failed")
                self.assertEqual(apply["error"], message)
                self.assertNotIn("synthetic-token", json.dumps(result))
                self.assertTrue(Path(apply["backup"]).is_dir())
                self.assertEqual([f["path"] for f in apply["files"]], ["package-lock.json"])
                self.assertIn(RESTORE_NOTICE, apply["notices"])
                self.assertFalse([p for p in self.root.glob("depbee_install_*")])
                for name, data in self.original.items():
                    (self.upd / name).write_bytes(data)

    def test_a_project_npmrc_refuses_install_but_not_lockfile(self):
        (self.upd / ".npmrc").write_text("; synthetic\n", encoding="utf-8")
        apply = self.apply("install")["apply"]
        self.assertEqual((apply["outcome"], apply["reason"]), ("refused", "project_npmrc"))
        self.assertIn(NPMRC_INSTALL_NOTICE, apply["notices"])
        self.assert_unchanged()
        self.assertEqual(self.ci_calls, [])
        self.assert_applied(self.apply("lockfile")["apply"])

    def test_valid_sri_takes_only_known_algorithms_with_digests_of_their_length(self):
        valid = service.npm_cli.valid_sri
        good = [sri("a"), sri("a", "sha384"), sri("a", "sha256"), sri("a", "sha1"),
                f"{sri('a')} {sri('b')}", f" {sri('a')}\t{sri('a', 'sha1')}\n"]  # fmt: skip
        bad = [None, "", " ", "\t\n", "abc", "sha512", "sha512-", "md5-" + sri("a")[7:],
               "foo-" + sri("a")[7:], "SHA512-" + sri("a")[7:], "sha512-" + sri("a", "sha256")[7:],
               sri("a")[:-2], sri("a").replace("=", ""), sri("a")[:20] + "!" + sri("a")[21:],
               sri("a") + "?opt", f"{sri('a')} abc", f"{sri('a')} md5-abc", "sha512-é" + "A" * 87,
               ["sha512-x"], 5]  # fmt: skip
        self.assertEqual([v for v in good if not valid(v)], [])
        self.assertEqual([v for v in bad if valid(v)], [])

    def test_valid_sri_splits_only_on_ascii_space_tab_lf_cr(self):
        valid = service.npm_cli.valid_sri
        s, t = sri("a"), sri("b", "sha1")
        # A real lockfile value (lodash 4.17.21) and ASCII separators keep working.
        lodash = "sha512-v2kDEe57lecTulaDIuNTPy3Ry4gLGJ6Z1O3vE1krgXZNrsQ+LFTGHVxVjcXPs17LhbZVGedAJv8XZ1tvj5FvSg=="
        good = [lodash, f"{s} {t}", f" {s}\t{t} ", f"{s}\r\n{t}\n", f"\t\t{s}  \r{t}"]
        self.assertEqual([v for v in good if not valid(v)], [])
        # Python whitespace that ECMAScript \s and trim() do not strip (ssri keeps it in the
        # token and drops it), then other characters outside the four separators.
        others = ["\x85", "\x1c", "\x1d", "\x1e", "\x1f", "\x0b", "\x0c", "\xa0", " ",
                  "﻿", "　", "\x00"]  # fmt: skip
        bad = [v for c in others for v in (c + s, s + c, f"{s}{c}{t}", f"{s} {c} {t}")]
        self.assertEqual([v for v in bad if valid(v)], [])

    def test_install_refuses_a_python_only_whitespace_in_front(self):
        for char in ("\x85", "\x1c", "\x1d", "\x1e", "\x1f"):
            with self.subTest(char=hex(ord(char))):
                lock = json.loads(self.head.read_text(encoding="utf-8"))
                entry = lock["packages"]["node_modules/example"]
                entry["integrity"] = char + entry["integrity"]
                self.assert_install_refused_lockfile_applied(
                    lock,
                    "lockfile 항목 1개에 유효한 integrity가 없습니다: node_modules/example",
                )

    def npm_writes(self, lock):
        """The fake npm update writes lock as the new lockfile; returns its bytes."""
        new_lock = json.dumps(lock).encode("utf-8")

        def update(work):
            (work / "package-lock.json").write_bytes(new_lock)
            return 0, b"", b""

        self.npm_update = update
        return new_lock

    def assert_install_refused_lockfile_applied(self, lock, error):
        """install refuses lock before any change and without npm ci; lockfile writes it."""
        new_lock = self.npm_writes(lock)
        # A bundled entry is a second, unchecked result: confirmed so that the gate passes.
        apply = self.apply("install", confirm=True)["apply"]
        self.assertEqual((apply["outcome"], apply["reason"]), ("refused", "integrity_missing"))
        self.assertEqual(apply["error"], error)
        self.assert_unchanged()
        self.assertEqual(self.ci_calls, [])
        apply = self.apply("lockfile", confirm=True)["apply"]  # the same lockfile, no install
        self.assertEqual(apply["outcome"], "applied")
        self.assertEqual((self.upd / "package-lock.json").read_bytes(), new_lock)
        for name, data in self.original.items():  # back to the start for the next case
            (self.upd / name).write_bytes(data)
        shutil.rmtree(self.backups)

    def test_install_needs_a_valid_integrity_on_every_entry(self):
        self.assertEqual(service.npm_cli.missing_integrity(self.head.read_bytes()), [])
        lock = json.loads(self.head.read_text(encoding="utf-8"))
        lock["packages"]["node_modules/example"]["integrity"] = ""
        self.npm_writes(lock)
        with self.assertRaisesRegex(GuardError, "integrity"):  # the scan's input check
            self.apply("install", confirm=True)
        self.assert_unchanged()
        self.assertEqual(self.ci_calls, [])
        for value in (None, " ", "abc", "foo-" + sri("a")[7:], sri("a")[:-4], "absent"):
            with self.subTest(integrity=value):
                lock = json.loads(self.head.read_text(encoding="utf-8"))
                entry = lock["packages"]["node_modules/example"]
                if value == "absent":
                    del entry["integrity"]
                else:
                    entry["integrity"] = value
                self.assert_install_refused_lockfile_applied(
                    lock,
                    "lockfile 항목 1개에 유효한 integrity가 없습니다: node_modules/example",
                )

    def test_install_refuses_bundled_entries_root_and_nested(self):
        bundled = (". 이 중 1개는 번들 의존성(bundleDependencies)입니다. "
                   "lockfile만 반영하고 검토한 뒤 직접 설치하세요.")  # fmt: skip
        # Root bundleDependencies: npm installs it on its own (arborist node.js 565-570).
        package = {**self.package, "bundleDependencies": ["example"]}
        self.write(self.upd / "package.json", package)
        self.original["package.json"] = (self.upd / "package.json").read_bytes()
        lock = json.loads(self.head.read_text(encoding="utf-8"))
        lock["packages"]["node_modules/example"] = {"version": "1.1.0", "inBundle": True}
        self.assert_install_refused_lockfile_applied(
            lock,
            "lockfile 항목 1개에 유효한 integrity가 없습니다: node_modules/example" + bundled,
        )
        # Inside a dependency, even with the parent's valid integrity.
        lock = json.loads(self.head.read_text(encoding="utf-8"))
        lock["packages"]["node_modules/example/node_modules/inner"] = {
            "version": "1.0.0", "inBundle": True,
        }  # fmt: skip
        self.assert_install_refused_lockfile_applied(
            lock,
            "lockfile 항목 1개에 유효한 integrity가 없습니다: "
            "node_modules/example/node_modules/inner" + bundled,
        )

    def test_a_scratch_folder_inside_the_project_is_refused_before_any_change(self):
        inside = self.upd / "tmp"
        inside.mkdir()
        names = [str(inside)]
        if os.name == "nt":
            names.append(str(inside).upper())  # Windows paths compare without case
        link = self.root / "link"
        try:
            if os.name == "nt":
                import _winapi

                _winapi.CreateJunction(str(self.upd), str(link))
            else:
                os.symlink(self.upd, link, target_is_directory=True)
            self.addCleanup(lambda: os.rmdir(link) if os.name == "nt" else os.unlink(link))
            names.append(str(link / "tmp"))  # resolved to the project's own folder
        except OSError:
            pass
        for name in names:
            with self.subTest(tmp=name), mock.patch("tempfile.tempdir", name):
                apply = self.apply("install")["apply"]
                self.assertEqual((apply["outcome"], apply["reason"]),
                                 ("refused", "scratch_in_project"))  # fmt: skip
                self.assertEqual(self.ci_calls, [])
                self.assertFalse(self.backups.exists())
                for file, data in self.original.items():
                    self.assertEqual((self.upd / file).read_bytes(), data)
                self.assertEqual(list(inside.iterdir()), [])  # scratch and preview removed
        self.assertTrue(link.exists() or len(names) < 3)
        self.assertEqual(len(names), 3 if os.name == "nt" else 2, "the link case did not run")

    def test_clean_install_needs_absolute_folders(self):
        with self.assertRaisesRegex(GuardError, "절대 경로"):
            service.npm_cli.clean_install(Path("relative"), self.root)

    def npm_in_project(self):
        """The npm calls made in the project itself (the preview's run in its own folder)."""
        return [call for call in self.calls if call["cwd"] == self.upd.absolute()]

    def test_install_refuses_a_node_modules_that_is_not_the_projects_own_folder(self):
        # npm ci empties node_modules before it installs (npm 11.6.1 lib/commands/ci.js 90-95):
        # through a link that would be the folder the link names.
        installed = self.upd / "node_modules"
        installed.mkdir()
        (installed / "kept.txt").write_text("synthetic", encoding="utf-8")
        a_file = os.stat_result((stat.S_IFREG | 0o644, 0, 0, 0, 0, 0, 0, 0, 0, 0))
        for case, mode in {**LINKS, "a file": a_file}.items():
            with self.subTest(case), reported(installed, mode), \
                    mock.patch.object(service, "_backup", wraps=service._backup) as backup, \
                    mock.patch.object(service, "_replace", wraps=service._replace) as replace:  # fmt: skip
                apply = self.apply("install")["apply"]
                self.assertEqual((apply["outcome"], apply["reason"]),
                                 ("refused", "project_unsupported"))  # fmt: skip
                self.assertIn("node_modules", apply["error"])
                backup.assert_not_called()
                replace.assert_not_called()
                self.assertEqual((self.ci_calls, self.npm_in_project()), ([], []))
                self.assertFalse(self.backups.exists())
                for name, data in self.original.items():
                    self.assertEqual((self.upd / name).read_bytes(), data, name)
                self.assertEqual([entry.name for entry in installed.iterdir()], ["kept.txt"])
        # Writing the lockfile alone runs no npm in the project, so it is not refused.
        with reported(installed, LINKS["symlink"]):
            self.assert_applied(self.apply("lockfile")["apply"])
        self.assertEqual(self.npm_in_project(), [])
        for name, data in self.original.items():
            (self.upd / name).write_bytes(data)
        shutil.rmtree(self.backups)
        # The project's own folder is installed into as before.
        self.assert_applied(self.apply("install")["apply"])
        self.assertEqual(len(self.ci_calls), 1)

    def test_a_real_link_named_node_modules_is_refused_and_what_it_names_is_kept(self):
        # What os.lstat really says of a link here: a junction on Windows, a symlink elsewhere.
        # npm is the fixture's stand-in, so nothing is removed whatever the outcome.
        elsewhere = self.root / "elsewhere"
        elsewhere.mkdir()
        (elsewhere / "kept.txt").write_text("synthetic", encoding="utf-8")
        link = self.upd / "node_modules"
        try:
            if os.name == "nt":
                import _winapi

                _winapi.CreateJunction(str(elsewhere), str(link))
            else:
                os.symlink(elsewhere, link, target_is_directory=True)
        except OSError as exc:
            self.skipTest(f"no link for this account ({type(exc).__name__})")
        self.addCleanup(lambda: os.rmdir(link) if os.name == "nt" else os.unlink(link))
        apply = self.apply("install")["apply"]
        self.assertEqual((apply["outcome"], apply["reason"]), ("refused", "project_unsupported"))
        self.assertIn("node_modules", apply["error"])
        self.assertEqual((self.ci_calls, self.npm_in_project()), ([], []))
        self.assertFalse(self.backups.exists())
        for name, data in self.original.items():
            self.assertEqual((self.upd / name).read_bytes(), data, name)
        self.assertEqual([entry.name for entry in elsewhere.iterdir()], ["kept.txt"])

    def test_npm_ci_is_not_started_once_node_modules_has_become_a_link(self):
        # Looked at again where npm is started: the files are replaced by then.
        installed = self.upd / "node_modules"
        installed.mkdir()
        real, looks = os.lstat, []

        def lstat(target, *args, **kwargs):
            if Path(target) == installed:
                looks.append(target)
                if len(looks) > 1:
                    return LINKS["symlink"]
            return real(target, *args, **kwargs)

        with mock.patch("os.lstat", lstat):
            apply = self.apply("install")["apply"]
        self.assertEqual((apply["outcome"], apply["reason"]), ("failed", "install_failed"))
        self.assertIn("node_modules", apply["error"])
        self.assertEqual((self.ci_calls, self.npm_in_project()), ([], []))
        self.assertEqual([file["path"] for file in apply["files"]], ["package-lock.json"])
        self.assertTrue(Path(apply["backup"]).is_dir())
        self.assertIn(RESTORE_NOTICE, apply["notices"])


class CliTests(ApplyFixture):
    def test_three_formats_and_the_json_entry_point(self):
        self.verdict([PASS], 0)
        code, out, err = self.cli("--apply", "lockfile", "--format", "json")
        self.assertEqual((code, err), (0, ""))
        data = json.loads(out)
        self.assertEqual(list(data), ["preview", "report", "apply"])
        self.assertEqual(data["apply"]["outcome"], "applied")
        for name, data in self.original.items():
            (self.upd / name).write_bytes(data)
        code, out, _ = self.cli("--apply", "lockfile")
        self.assertEqual(code, 0)
        self.assertIn("depbee 업데이트 반영: 반영함", out)
        self.assertIn("원본 백업: ", out)
        self.assertIn(RESTORE_NOTICE, out)
        self.assertNotIn(PREVIEW_NOTICE, out)
        for name, data in self.original.items():
            (self.upd / name).write_bytes(data)
        code, out, _ = self.cli("--apply", "install", "--format", "markdown")
        self.assertEqual(code, 0)
        self.assertIn("## depbee 업데이트 반영: 반영함", out)
        self.assertIn(f"- {SCRIPTS_NOTICE}", out)
        self.assertIn("- npm ` 11.6.1 `, npm ci 종료 코드 0", out)

    def test_confirmation_list_is_shown_and_the_exit_code_rules(self):
        # The fixture's FakePredictor flags the change: report exit code 1.
        del os.environ["DEPBEE_KNOWN_MALICIOUS_DIR"]
        code, out, _ = self.cli("--apply", "lockfile")
        self.assertEqual(code, 1)
        self.assertIn("depbee 업데이트 반영: 반영하지 않음", out)
        self.assertIn("확인이 필요한 항목 1개(확인하지 않음):", out)
        self.assertIn("  - [위험] example@1.1.0 (node_modules/example): ML 위험 점수 기준 이상; "
                      "기지 악성 목록 미확인; ML 위험 점수 0.900", out)  # fmt: skip
        self.assertIn(f"{CONFIRM_OPTION}를 함께 줍니다", out)
        code, out, _ = self.cli("--apply", "lockfile", "--format", "markdown")
        self.assertIn("  - [위험] ` example `@` 1.1.0 ` (` node_modules/example `)", out)
        self.verdict([{**PASS, "known": "not_run"}], 0)
        self.assertEqual(self.cli("--apply", "lockfile")[0], 2)  # refused, report 0
        self.assertEqual(self.cli("--apply", "lockfile", CONFIRM_OPTION)[0], 0)
        self.verdict([{**PASS, "ml": "hit", "status": "flagged"}], 1)
        for name, data in self.original.items():
            (self.upd / name).write_bytes(data)
        self.assertEqual(self.cli("--apply", "lockfile", CONFIRM_OPTION)[0], 1)  # applied, 1
        self.verdict([PASS], 0)
        for name, data in self.original.items():
            (self.upd / name).write_bytes(data)
        self.npm_ci = lambda project: (1, b"", b"")
        os.environ["DEPBEE_KNOWN_MALICIOUS_DIR"] = str(self.index_dir)
        self.assertEqual(self.cli("--apply", "install")[0], 2)  # failed

    def test_confirmation_without_apply_is_an_error_before_npm(self):
        code, out, err = self.cli(CONFIRM_OPTION)
        self.assertEqual((code, out), (2, ""))
        self.assertIn("--apply를 지정", json.loads(err)["error"])
        self.assert_npm_not_run()

    def test_output_below_a_file_is_refused_before_npm_and_any_change(self):
        taken = self.upd / "package.json"  # a file: no folder can be made below it
        expected = f"경로의 상위 항목이 폴더가 아닙니다: {str(taken)!r}"
        for apply in ((), ("--apply", "lockfile"), ("--apply", "install", CONFIRM_OPTION)):
            for tail in ("report.json", "missing/deep/report.json"):
                with self.subTest(apply=apply, tail=tail):
                    code, out, err = self.cli(*apply, "--output", str(taken / tail))
                    self.assertEqual((code, out), (2, ""))
                    self.assertEqual(json.loads(err)["error"], expected)
                    self.assert_npm_not_run()
                    self.assert_unchanged()

    def test_output_in_missing_folders_is_written(self):
        self.verdict([PASS], 0)
        output = self.root / "new" / "deep" / "report.json"
        code, out, err = self.cli("--apply", "lockfile", "--format", "json",
                                  "--output", str(output))  # fmt: skip
        self.assertEqual((code, err), (0, ""))
        self.assertEqual(output.read_bytes(), out.encode())
        self.assert_applied(json.loads(out)["apply"])


class HistoryTests(ApplyFixture):
    def test_unregistered_projects_are_not_recorded(self):
        db = Path(os.environ["DEPBEE_HISTORY_DB"])
        self.cli("--apply", "lockfile", CONFIRM_OPTION)
        self.assertFalse(db.exists())
        (self.root / "other").mkdir()
        history.register_project(self.root / "other")
        before = db.read_bytes()
        for name, data in self.original.items():
            (self.upd / name).write_bytes(data)
        self.cli("--apply", "lockfile", CONFIRM_OPTION)
        self.assertEqual(db.read_bytes(), before)

    def test_a_registered_apply_is_recorded_with_its_preview_run(self):
        del os.environ["DEPBEE_KNOWN_MALICIOUS_DIR"]
        db = Path(os.environ["DEPBEE_HISTORY_DB"])
        project_id = history.register_project(self.upd)
        code, out, err = self.cli("--apply", "lockfile", CONFIRM_OPTION, "--format", "json")
        self.assertEqual((code, err), (1, ""))
        output = json.loads(out)
        (run,) = history.list_runs(project_id)
        stored = history.get_run(run["id"])
        self.assertEqual(stored["kind"], "update_preview")
        self.assertEqual(
            (stored["preview"], stored["report"]), (output["preview"], output["report"])
        )
        (apply,) = history.list_applies(project_id)
        self.assertEqual(apply["apply"], output["apply"])
        self.assertEqual((apply["run_id"], apply["outcome"], apply["confirmed"], apply["backup"]),
                         (run["id"], "applied", True, output["apply"]["backup"]))  # fmt: skip
        self.assertEqual(apply["apply"]["confirmation_required"][0]["causes"],
                         ["ml_hit", "known_malicious_unchecked"])  # fmt: skip
        self.assertEqual(apply["new_package_lock_sha256"], sha(self.head.read_bytes()))
        # Only hashes, never the new lockfile itself.
        self.assertNotIn(self.head.read_text(encoding="utf-8"), db.read_bytes().decode("latin-1"))
        self.assertEqual(sql(db, "PRAGMA user_version"), [(4,)])

    def late(self, *args, parent=False):
        """Run the CLI with an --output that is free at the start and taken while the preview
        runs (self.verdict's during): by a file, or with parent by a file where its folder would
        be made. Returns that file with the CLI's result."""
        self.count = getattr(self, "count", 0) + 1
        output = self.root / f"late{self.count}" / "report.json"
        self.taken = output.parent if parent else output
        if not parent:
            output.parent.mkdir()
        code, out, err = self.cli(*args, "--output", str(output))
        self.assertEqual(self.taken.read_bytes(), b"keep")  # never overwritten
        return self.taken, code, out, err

    def test_a_late_output_failure_still_shows_and_records_the_apply(self):
        project_id = history.register_project(self.upd)
        self.verdict([PASS], 0, during=lambda: self.taken.write_bytes(b"keep"))
        cases = [("text", False), ("json", False), ("markdown", False), ("json", True)]
        for count, (fmt, parent) in enumerate(cases, 1):
            with self.subTest(fmt=fmt, parent=parent):
                for name, data in self.original.items():
                    (self.upd / name).write_bytes(data)
                shutil.rmtree(self.backups, ignore_errors=True)
                self.calls.clear()
                taken, code, out, err = self.late(
                    "--apply", "lockfile", "--format", fmt, parent=parent
                )
                self.assertEqual(code, 2)
                *_, notice, error = err.splitlines()
                self.assertEqual(notice, OUTPUT_FAILED)
                error = json.loads(error)
                self.assertEqual((error["status"], error["exit_code"]), ("error", 2))
                self.assertIn(repr(str(taken)), error["error"])
                # One npm update, one changed lockfile with one backup, one history entry.
                self.assertEqual([call["argv"][2] for call in self.calls], ["--version", "update"])
                applies = history.list_applies(project_id)
                self.assertEqual((len(applies), len(history.list_runs(project_id))), (count, count))
                backup = self.assert_applied(applies[0]["apply"])
                self.assertEqual(applies[0]["backup"], str(backup))
                if fmt == "json":
                    self.assertEqual(json.loads(out)["apply"], applies[0]["apply"])
                else:
                    self.assertIn("depbee 업데이트 반영: 반영함", out)
                    self.assertIn("원본 백업: ", out)
                    self.assertIn(backup.name, out)

    def test_a_late_output_failure_with_a_refused_apply_or_a_failed_record(self):
        project_id = history.register_project(self.upd)
        # Refused (the fixture's FakePredictor flags the change, report exit code 1): still 2.
        self.verdict(during=lambda: self.taken.write_bytes(b"keep"))
        _, code, out, err = self.late("--apply", "lockfile")
        self.assertEqual(code, 2)
        self.assertIn("depbee 업데이트 반영: 반영하지 않음", out)
        self.assertEqual(err.splitlines()[-2], OUTPUT_FAILED)
        (apply,) = history.list_applies(project_id)
        self.assertEqual(apply["outcome"], "refused")
        self.assert_unchanged()
        # The history fails as well: both lines, and the apply is still shown.
        self.patch("depbee.history.record", side_effect=OSError("synthetic"))
        _, code, out, err = self.late("--apply", "lockfile", CONFIRM_OPTION, "--format", "json")
        self.assertEqual(code, 2)
        self.assert_applied(json.loads(out)["apply"])
        self.assertEqual(err.splitlines()[:2], [HISTORY_FAILED, OUTPUT_FAILED])
        self.assertEqual(json.loads(err.splitlines()[2])["status"], "error")

    def test_a_late_output_failure_of_a_preview_prints_and_records_nothing(self):
        project_id = history.register_project(self.upd)
        self.verdict([PASS], 0, during=lambda: self.taken.write_bytes(b"keep"))
        _, code, out, err = self.late("--format", "json")
        self.assertEqual((code, out), (2, ""))
        self.assertEqual(json.loads(err)["status"], "error")  # the error alone, as before
        self.assertEqual(history.list_runs(project_id), [])
        self.assert_unchanged()
