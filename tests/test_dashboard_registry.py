"""Registry discovery reads metadata and the registered files. No npm or package code."""

import json
import threading
from concurrent.futures import ThreadPoolExecutor
from unittest import mock

import test_dashboard

from depbee import history, service
from depbee.contracts import GuardError


def release(name, version):
    base = name.rsplit("/", 1)[-1]
    return {"name": name, "version": version,
            "dist": {"tarball": f"https://registry.npmjs.org/{name}/-/{base}-{version}.tgz"}}


class RegistryDiscoveryTests(test_dashboard.DashboardFixture):
    def setUp(self):
        super().setUp()
        from depbee.dashboard import discovery

        self.discovery = discovery
        self.project_id = history.register_project(self.project)
        self.address = f"/projects/{self.project_id}/registry"
        self.package = self.project / "package.json"
        self.files({"@scope/pkg": "^1.2.0"})
        self.versions = ["1.2.0", "1.2.10", "1.3.0", "1.4.0-beta.1", "2.0.0"]

    def files(self, specs, **lock_entries):
        self.write(self.package, {"name": "example", "dependencies": specs})
        packages = {"": {"dependencies": specs}}
        for name in specs:
            packages["node_modules/" + name] = {
                "version": "1.2.0", "resolved": release(name, "1.2.0")["dist"]["tarball"]}
        self.write(self.head, {"lockfileVersion": 3, "packages": {**packages, **lock_entries}})

    def metadata(self, name):
        return {"name": name, "versions": {v: release(name, v) for v in self.versions},
                "dist-tags": {"latest": "2.0.0", "beta": "1.4.0-beta.1"}}

    def post(self, csrf=test_dashboard.CSRF, **extra):
        return self.client.post("/registry/refresh", data={"csrf": csrf, **extra},
                                headers={"origin": test_dashboard.BASE}, follow_redirects=False)

    def inline(self):
        # Only replace process isolation. The real range selection and result validation run.
        return mock.patch.object(self.discovery.bounded, "run",
                                 side_effect=lambda fn, args, *, timeout: fn(*args))

    def test_refresh_is_explicit_registered_only_and_separate_from_inspection(self):
        before = self.package.read_bytes(), self.head.read_bytes()
        with self.inline(), mock.patch.object(self.discovery, "_metadata", self.metadata), \
                mock.patch.object(service, "preview_files") as preview, \
                mock.patch.object(service, "apply_preview") as apply, \
                mock.patch.object(service, "check_installed") as inventory:
            self.assertIn("아직 조회하지 않았습니다", self.page(self.address))
            with mock.patch.object(self.discovery, "refresh") as lookup:
                self.assertEqual(self.get("/registry/refresh").status_code, 405)
                self.assertEqual(self.post(csrf="wrong").status_code, 403)
                self.assertEqual(self.post(path="unregistered").status_code, 400)
                self.assertEqual(self.get("/projects/999/registry").status_code, 404)
                lookup.assert_not_called()
            response = self.post()
            self.assertEqual((response.status_code, response.headers["location"]), (303, "/"))
            with mock.patch.object(self.discovery, "_metadata", side_effect=AssertionError):
                self.assertIn("후보 1개", self.page("/"))
                result = self.page(self.address)
                for value in ("@scope/pkg", "<code>1.2.0</code> → <code>1.3.0</code>",
                              'name="packages" value="@scope/pkg"'):
                    self.assertIn(value, result)
                self.assertNotIn("2.0.0", result)
                prompt = self.client.post(f"/projects/{self.project_id}/previews",
                                          data={"csrf": test_dashboard.CSRF, "packages": "@scope/pkg"},
                                          headers={"origin": test_dashboard.BASE})
                self.assertIn('name="confirm" value="yes"', prompt.text)
            for action in (preview, apply, inventory):
                action.assert_not_called()
        self.assertEqual(before, (self.package.read_bytes(), self.head.read_bytes()))
        self.assertFalse((self.project / "node_modules").exists())
        self.assertEqual(history.list_runs(self.project_id), [])

    def test_genuine_empty_differs_from_partial_failure_and_changed_files(self):
        def fetch(name):
            if name == "offline":
                raise GuardError("synthetic registry failure")
            return self.metadata(name)

        with self.inline(), mock.patch.object(self.discovery, "_metadata", side_effect=fetch) as seen:
            self.files({"pinned": "1.2.0"})
            self.post()
            self.assertIn("업데이트할 직접 의존성이 없습니다", self.page(self.address))
            self.files({"pinned": "~1.2", "offline": "^1", "mirror": "*", "alias": "npm:other@*"},
                       **{"node_modules/mirror": {"version": "1.2.0", "resolved": "https://other.test/mirror.tgz"}})
            self.assertIn("파일이 바뀌었습니다", self.page(self.address))
            seen.reset_mock()
            self.post()
            self.assertEqual([call.args[0] for call in seen.call_args_list], ["offline", "pinned"])
            page = self.page(self.address)
            self.assertIn("4개 중 3개", page)
            self.assertIn("<code>1.2.0</code> → <code>1.2.10</code>", page)
            self.assertIn("일부 조회", self.page("/"))
            self.head.write_bytes(self.head.read_bytes() + b" ")
            page = self.page(self.address)
            self.assertIn("다시 조회", page)
            self.assertNotIn("<code>1.2.10</code>", page)
            self.files({"offline": "*"})
            self.post()
            self.assertIn("조회 실패", self.page("/"))
            self.assertNotIn("업데이트할 직접 의존성이 없습니다", self.page(self.address))

    def test_range_or_explicit_tag_and_release_identity(self):
        self.versions.append("malformed")
        with mock.patch.object(self.discovery, "_metadata", self.metadata):
            for spec, version in [("^1.2.0", "1.3.0"), ("1.2.x || 2.0.0", "2.0.0"),
                                  ("1.2.0 - 1.2.11", "1.2.10"), ("beta", "1.4.0-beta.1")]:
                self.assertEqual(self.discovery._wanted("package", spec), version, spec)
            with self.assertRaises(GuardError):
                self.discovery._wanted("package", "^99")
            with self.assertRaises(GuardError):
                self.discovery._wanted("package", ">=1.4.0-beta.0 <1.4")
            self.assertEqual(self.discovery._wanted("package", ">=1.4.0-beta.0 <1.4.0"),
                             "1.4.0-beta.1")
        for bad in ({"name": "another"}, {"version": "3.0.0"},
                    {"dist": {"tarball": "https://registry.npmjs.org/another/-/another-1.3.0.tgz"}}):
            metadata = self.metadata("package")
            metadata["versions"]["1.3.0"].update(bad)
            with mock.patch.object(self.discovery, "_metadata", return_value=metadata), \
                    self.assertRaises(GuardError):
                self.discovery._wanted("package", "^1")

    def test_invalid_range_missing_tag_and_untrusted_lock_do_not_become_empty_results(self):
        self.files({"tagged": "beta", "bad-range": "1.x || not-a-range", "unknown": "untagged",
                    "swapped": "^1.2.0"}, **{"node_modules/swapped": {
                        "version": "1.2.0", "resolved": release("different", "1.2.0")["dist"]["tarball"]}})
        with self.inline(), mock.patch.object(self.discovery, "_metadata", side_effect=self.metadata) as fetch:
            self.post()
            self.assertNotIn(mock.call("swapped"), fetch.call_args_list)
            page = self.page(self.address)
            self.assertIn("4개 중 3개", page)
            self.assertIn("<code>1.2.0</code> → <code>1.4.0-beta.1</code>", page)
            self.assertIn("실제 변경 버전을 다시 결정", page)
            self.package.write_bytes(self.package.read_bytes() + b" ")
            page = self.page(self.address)
            self.assertIn("파일이 바뀌었습니다", page)
            self.assertNotIn("<code>1.4.0-beta.1</code>", page)

    def test_bounds_and_re_registration(self):
        other = self.root / "other"
        other.mkdir()
        (other / "package.json").write_bytes(self.package.read_bytes())
        (other / "package-lock.json").write_bytes(self.head.read_bytes())
        other_id = history.register_project(other)
        self.files({"@scope/pkg": "^1.2.0", "extra": "*"})
        with self.inline(), mock.patch.object(self.discovery, "MAX_REQUESTS", 1), \
                mock.patch.object(self.discovery, "_metadata", side_effect=self.metadata) as fetch:
            self.post()
            fetch.assert_called_once_with("@scope/pkg")
            self.assertIn("횟수 또는 시간", self.page(self.address))
            self.assertIn("<code>1.3.0</code>", self.page(f"/projects/{other_id}/registry"))
            history.unregister_project(self.project_id)
            history.register_project(self.project)
            self.assertIn("아직 조회하지 않았습니다", self.page(self.address))

    def test_malformed_installed_source_is_reported_without_a_registry_lookup(self):
        self.files({"example": "^1"}, **{"node_modules/example": {
            "version": "1.2.0", "resolved": "https://[invalid/example.tgz"}})
        with mock.patch.object(self.discovery.bounded, "run") as fetch:
            self.post()
            result = self.page(self.address)
        fetch.assert_not_called()
        self.assertIn("선언 또는 설치 출처 미지원 1개", result)
        self.assertNotIn("레지스트리 응답을 확인하지 못했습니다", result)

    def test_transport_only_reads_one_public_metadata_document(self):
        with mock.patch.object(self.discovery.http.client, "HTTPSConnection") as opened:
            client = opened.return_value
            response = client.getresponse.return_value.__enter__.return_value
            response.status = 200
            response.read.return_value = json.dumps(self.metadata("@scope/pkg")).encode()
            response.length = len(response.read.return_value)
            self.assertEqual(self.discovery._metadata("@scope/pkg")["name"], "@scope/pkg")
            opened.assert_called_once_with("registry.npmjs.org", timeout=self.discovery.REQUEST_SECONDS)
            client.request.assert_called_once_with("GET", "/@scope%2Fpkg",
                               headers={"Accept": "application/vnd.npm.install-v1+json"})
            response.read.assert_called_once_with(self.discovery.METADATA_BYTES + 1)
            for length in (response.length + 1, self.discovery.METADATA_BYTES + 1):
                response.length = length
                with self.assertRaises(GuardError):
                    self.discovery._metadata("@scope/pkg")
            for status in (302, 404, 500):
                response.status = status
                with self.assertRaises(GuardError):
                    self.discovery._metadata("@scope/pkg")

    def test_overlapping_refreshes_use_one_lookup_and_never_show_old_lock_versions(self):
        entered = threading.Event()
        proceed = threading.Event()

        def fetch(name):
            entered.set()
            if not proceed.wait(5):
                raise AssertionError("refresh did not resume")
            return self.metadata(name)

        with self.inline(), mock.patch.object(self.discovery, "_metadata", side_effect=fetch) as seen, \
                ThreadPoolExecutor(max_workers=1) as pool:
            first = pool.submit(self.post)
            try:
                self.assertTrue(entered.wait(5))
                self.assertEqual(self.post().status_code, 409)
                self.head.write_bytes(self.head.read_bytes() + b"\n")
            finally:
                proceed.set()
            self.assertEqual(first.result().status_code, 303)
            seen.assert_called_once()
        page = self.page(self.address)
        self.assertIn("파일이 바뀌었습니다", page)
        self.assertNotIn("<code>1.3.0</code>", page)
