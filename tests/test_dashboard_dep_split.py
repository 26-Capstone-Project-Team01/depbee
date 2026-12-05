"""The package scope buttons count installation locations independently of the current filters."""

import re
import unittest
from html import unescape

import test_dashboard
from test_workflow import package

from depbee import history


def keys(html):
    """The element, destination, selected flag and count of each scope control."""
    pattern = (
        r'<(a|span) class="scope-count (all|direct|nested)"([^>]*)>[^<]*'
        r'<strong>(\d+)<small>개</small></strong>'
    )
    result = {}
    for tag, kind, attributes, count in re.findall(pattern, html):
        address = re.search(r'href="([^"]*)"', attributes)
        result[kind] = (tag, unescape(address[1]) if address else None,
                        'aria-current="true"' in attributes, int(count))
    return result


@unittest.skipUnless(test_dashboard.WEB, "needs the dashboard extra")
class DependencyScopeTests(test_dashboard.DashboardFixture):
    def lockfile(self, declared, locations):
        self.new["packages"] = {
            "": {"dependencies": dict.fromkeys(declared, "^1.0.0")},
            **{f"node_modules/{location}": package() for location in locations},
        }
        self.save_locks()
        history.register_project(self.project)

    def test_whole_lockfile_counts_are_also_kind_controls(self):
        self.lockfile(["example"], ["example", "hoisted", "example/node_modules/hoisted"])
        url = "/projects/1"
        for filters in ("", "?q=missing", "?scope=nested&show=unchecked", "?q=e&scope=direct"):
            with self.subTest(filters=filters):
                html = self.page(url + filters)
                controls = keys(html)
                self.assertEqual({k: v[3] for k, v in controls.items()},
                                 {"all": 3, "direct": 1, "nested": 2})
                self.assertEqual(sum(data[2] for data in controls.values()), 1)
                self.assertEqual(html.count('popovertarget="help-reading"'), 1)
                self.assertLess(html.index('class="scope-counts"'), html.index('class="filter-tabs"'))
                self.assertNotIn("설치 위치 3곳을 셉니다.", html)
                self.assertIn('aria-describedby="help-reading"', html)
                self.assertNotIn('id="dep-scope"', html)
        for kind, count in (("all", 3), ("direct", 1), ("nested", 2)):
            target = keys(self.page(url))[kind][1]
            self.assertEqual(len(test_dashboard.package_rows(self.page(target))), count)
        self.assertIn("<strong>간접 의존성</strong> 다른 패키지가 필요로 해서 설치한 패키지", html)

    def test_scope_links_keep_search_and_status_with_an_explicit_way_back(self):
        self.lockfile(["example"], ["example", "hoisted"])
        url = "/projects/1"
        controls = keys(self.page(url + "?q=HOI&scope=nested&show=unchecked"))
        self.assertEqual(controls, {
            "all": ("a", url + "?q=HOI&show=unchecked", False, 2),
            "direct": ("a", url + "?q=HOI&scope=direct&show=unchecked", False, 1),
            "nested": ("a", url + "?q=HOI&show=unchecked", True, 1),
        })
        self.assertIn('href="/projects/1?q=a%26b%22%3Cc&amp;scope=direct"',
                      self.page(url + "?q=a%26b%22%3Cc"))
        for _, address, _, _ in controls.values():
            self.assertEqual(self.get(address).status_code, 200, address)

    def test_empty_kind_and_rare_kind_keep_their_exact_count(self):
        self.lockfile(["example"], ["example"])
        self.assertEqual(keys(self.page("/projects/1"))["nested"], ("span", None, False, 0))
        self.assertEqual(keys(self.page("/projects/1?scope=nested"))["nested"],
                         ("a", "/projects/1", True, 0))
        self.new["packages"].update(
            {f"node_modules/example/node_modules/n{index}": package() for index in range(199)})
        self.save_locks()
        self.assertEqual({k: v[3] for k, v in keys(self.page("/projects/1")).items()},
                         {"all": 200, "direct": 1, "nested": 199})

    def test_empty_lockfile_has_real_zero_counts_and_unreadable_file_has_none(self):
        self.lockfile([], [])
        html = self.page("/projects/1")
        self.assertEqual(keys(html), {"all": ("span", None, True, 0),
                                      "direct": ("span", None, False, 0),
                                      "nested": ("span", None, False, 0)})
        self.assertIn("설치된 의존성이 없습니다.", html)
        self.head.write_text("{broken", encoding="utf-8")
        html = self.page("/projects/1")
        self.assertIn("package-lock.json을 읽을 수 없습니다", html)
        self.assertEqual(keys(html), {})
        self.head.unlink()
        self.project.rmdir()
        self.assertEqual(keys(self.page("/projects/1")), {})


if __name__ == "__main__":
    unittest.main()
