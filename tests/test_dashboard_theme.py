"""The dashboard's colours, theme and marks (docs/dashboard-design.md): the tokens of the light
and the dark theme, the contrast of every text and mark pair they make, and no colour of its own
in a rule. Reads the shipped stylesheets as text; no server or browser.
"""

import hashlib
import importlib.util
import json
import os
import re
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from test_dashboard import BASE, CSRF, NO_WEB, PORT, WEB, DashboardFixture

from depbee import history

STATIC = Path(importlib.util.find_spec("depbee.dashboard").origin).parent / "static"
TOKEN = re.compile(r"(--[\w-]+)\s*:\s*([^;]+);")
COLOUR = re.compile(r"#[0-9a-fA-F]{6}\b")
BLOCKS = {
    "light": re.compile(r"^:root \{(.*?)^\}", re.S | re.M),
    "dark": re.compile(
        r'^@media \(prefers-color-scheme: dark\) \{\s*:root:not\(\[data-theme="light"\]\) \{'
        r"(.*?)\}\s*\}",
        re.S | re.M,
    ),
    "forced": re.compile(r'^:root\[data-theme="dark"\] \{(.*?)^\}', re.S | re.M),
}
# text (or a mark), and the grounds it is read on: 4.5:1 for each pair.
TEXT = {
    "--ink": ("--surface", "--sheet", "--head", "--honey-wash"),
    "--muted": ("--surface", "--sheet", "--head", "--honey-wash"),
    "--risk": ("--sheet", "--risk-wash", "--honey-wash"),
    "--hold": ("--sheet", "--hold-wash", "--honey-wash"),
    "--pass": ("--sheet", "--pass-wash", "--honey-wash"),
    "--fail": ("--sheet", "--fail-wash", "--honey-wash"),
    "--on-honey": ("--honey",),
    "--rail-ink": ("--rail-bg", "--rail-current"),
    "--rail-muted": ("--rail-bg", "--rail-current"),
    "--rail-risk": ("--rail-bg", "--rail-current"),
    "--rail-hold": ("--rail-bg", "--rail-current"),
    "--rail-pass": ("--rail-bg", "--rail-current"),
    "--rail-fail": ("--rail-bg", "--rail-current"),
    "--rail-none": ("--rail-bg", "--rail-current"),
}
# The glyph inside a mark, on each mark colour; and the rail's glyph on the rail's marks.
GLYPH = {
    "--glyph": ("--risk", "--hold", "--pass", "--fail", "--muted"),
    "--rail-glyph": ("--rail-risk", "--rail-hold", "--rail-pass", "--rail-fail", "--rail-none"),
}


def strip_comments(css):
    return re.sub(r"/\*.*?\*/", "", css, flags=re.S)


def tokens(css, theme):
    found = BLOCKS[theme].search(strip_comments(css))
    return dict(TOKEN.findall(found.group(1))) if found else {}


def resolved(values, name):
    value = values[name].strip()
    while value.startswith("var("):
        value = values[value[4:-1].strip()].strip()
    return value


def luminance(colour):
    channels = [int(colour[i : i + 2], 16) / 255 for i in (1, 3, 5)]
    linear = [c / 12.92 if c <= 0.03928 else ((c + 0.055) / 1.055) ** 2.4 for c in channels]
    return 0.2126 * linear[0] + 0.7152 * linear[1] + 0.0722 * linear[2]


def contrast(first, second):
    high, low = sorted((luminance(first), luminance(second)), reverse=True)
    return (high + 0.05) / (low + 0.05)


class ThemeTokenTests(unittest.TestCase):
    def setUp(self):
        self.css = (STATIC / "style.css").read_text("utf-8")
        self.light = tokens(self.css, "light")
        self.colours = {
            name for name, value in self.light.items() if COLOUR.fullmatch(value.strip())
        }

    def themes(self):
        """Each theme's full set of values: the dark one is the light one with its own colours."""
        return {"light": self.light, "dark": {**self.light, **tokens(self.css, "dark")}}

    def test_every_colour_token_has_a_dark_value(self):
        dark, forced = tokens(self.css, "dark"), tokens(self.css, "forced")
        self.assertTrue(self.colours)
        # Every colour is redefined, and nothing the light theme does not have.
        self.assertLessEqual(self.colours, set(dark))
        self.assertLessEqual(set(dark), set(self.light))
        self.assertEqual(dark, forced)

    def test_text_and_marks_meet_contrast(self):
        for theme, values in self.themes().items():
            for pairs, floor in ((TEXT, 4.5), (GLYPH, 3)):
                for text, grounds in pairs.items():
                    for ground in grounds:
                        ratio = contrast(resolved(values, text), resolved(values, ground))
                        self.assertGreaterEqual(ratio, floor, f"{theme}: {text} on {ground}")

    def test_the_theme_button_drawn_is_the_one_for_the_other_theme(self):
        # A page writes both buttons (ThemeRouteTests). Light is what a page has unless the
        # dark tokens apply, so the button to light is drawn exactly where they do: under the
        # system's dark setting unless light is chosen, and where dark is chosen.
        css = strip_comments(self.css)
        self.assertRegex(css, r"(?m)^\.theme \.to-light \{ display: none; \}$")
        system = r'(?m)^  :root:not\(\[data-theme="light"\]\) \.theme \.to-%s \{ display: %s; \}$'
        chosen = r'(?m)^:root\[data-theme="dark"\] \.theme \.to-%s \{ display: %s; \}$'
        for rule in (system, chosen):
            self.assertRegex(css, rule % ("light", "inline-flex"))
            self.assertRegex(css, rule % ("dark", "none"))
        media = css[css.index(".theme .to-light { display: none; }") :]
        self.assertRegex(media, r'\A[^\n]*\n@media \(prefers-color-scheme: dark\) \{\n'
                                r'  :root:not\(\[data-theme="light"\]\) \.theme \.to-light')  # fmt: skip

    def test_no_colour_outside_the_tokens(self):
        for name in ("style.css", "overview.css"):
            css = strip_comments((STATIC / name).read_text("utf-8"))
            for block in BLOCKS.values():
                css = block.sub("", css)
            literals = re.findall(r"(?<=[\s:(,])#[0-9a-fA-F]{3,8}\b|\b(?:rgba?|hsla?)\(", css)
            self.assertEqual(literals, [], name)


class FocusAndPickTests(unittest.TestCase):
    def test_on_the_rail_the_ring_is_the_rails_own_light_ink(self):
        css = strip_comments((STATIC / "style.css").read_text("utf-8"))
        rule = re.search(r"^\.masthead :focus-visible \{([^}]*)\}", css, re.M)
        self.assertIsNotNone(rule)
        self.assertIn("outline-color: var(--rail-ink)", rule.group(1))

    def test_a_running_request_holds_the_theme_form_of_its_own_page(self):
        script = (STATIC / "app.js").read_text("utf-8")
        self.assertIn("document.querySelectorAll('[data-busy-label], form.theme button')", script)
        handler = script[script.index("addEventListener('submit'") :]
        self.assertLess(
            handler.index("classList.contains('theme')"), handler.index("dataset.busyLabel")
        )
        self.assertIn(
            "if (running) event.preventDefault();", handler[: handler.index("dataset.busyLabel")]
        )

    def test_a_narrow_update_form_shrinks_with_the_page(self):
        css = strip_comments((STATIC / "style.css").read_text("utf-8"))
        self.assertRegex(css, r"(?m)^\.field input \{[^}]*min-width: 0;")
        self.assertRegex(css, r"(?m)^\.actions form \{ min-width: 0; \}")

    def test_the_packages_table_and_the_inspector_keep_to_their_own(self):
        css = strip_comments((STATIC / "style.css").read_text("utf-8"))
        # A long version breaks inside its cell rather than push a narrow page sideways.
        rule = re.search(r"^\.packages td:nth-child\(2\) \{([^}]*)\}", css, re.M)
        self.assertTrue(rule is None or "nowrap" not in rule.group(1))
        css += strip_comments((STATIC / "workbench.css").read_text("utf-8"))
        # The inspector uses a one-column ledger, scoped away from the updates list.
        self.assertNotRegex(css, r"(?m)^\.detectors")
        self.assertRegex(css, r"(?m)^\.inspector \.detectors \{[^}]*grid-template-columns: 1fr")
        # The row's mark sits at the row's end, whatever the decision's words; a click on it
        # reaches the row's pick under it, and a narrow row keeps room for it.
        rule = re.search(r"(?m)^\.packages \.chev \{([^}]*)\}", css)
        self.assertIn("position: absolute", rule.group(1))
        self.assertIn("pointer-events: none", rule.group(1))
        self.assertRegex(css, r"(?m)^  \.packages tbody tr:not\(\.inspect\) \{ padding-right: 2rem; \}")
        # A score is read digit by digit in the tile too.
        self.assertRegex(css, r"(?m)^\.inspector \.detectors \.score \{[^}]*font-family: var\(--mono\)")

    def test_the_chart_text_and_the_folded_check_keep_their_size(self):
        css = strip_comments((STATIC / "style.css").read_text("utf-8"))
        chart = re.search(r"^\.score-chart \{([^}]*)\}", css, re.M).group(1)
        self.assertIn("min-width: 440px", chart)  # its 12px text stays 12px or more
        # Room above the chart for a value drawn over a point at 1, inside the box that scrolls.
        self.assertRegex(css, r"(?m)^\.chart-scroll \{[^}]*padding-top: 1rem")
        # Where a value stands is the chart's own attribute, not the stylesheet's.
        self.assertNotRegex(css, r"(?m)^\.score-chart \.value \{[^}]*text-anchor")
        self.assertRegex(css, r"(?m)^\.score-chart text \{[^}]*12px")
        summary = re.search(r"^\.named > summary \{([^}]*)\}", css, re.M).group(1)
        self.assertIn("width: auto", summary)  # the whole folded box opens it

    def test_a_long_identifier_in_a_report_breaks_inside_its_line(self):
        css = strip_comments((STATIC / "style.css").read_text("utf-8"))
        rule = re.search(r"^\.meta li \{([^}]*)\}", css, re.M).group(1)
        self.assertIn("min-width: 0", rule)
        self.assertIn("overflow-wrap: anywhere", rule)

    def test_a_picked_list_tab_has_an_ink_underline(self):
        css = strip_comments((STATIC / "style.css").read_text("utf-8"))
        # The open tab, a link or (with no rows) words.
        rule = re.search(r"^\.filter-tabs > \[aria-current\] \{([^}]*)\}", css, re.M)
        self.assertIn("border-bottom-color: var(--ink)", rule.group(1))
        # A pointer over the open tab leaves its underline: only the other tabs' hover greys it.
        self.assertNotRegex(css, r"(?m)^\.filter-tabs a:hover")
        self.assertRegex(css, r"(?m)^\.filter-tabs a:not\(\[aria-current\]\):hover \{")


@unittest.skipUnless(WEB, NO_WEB)
class MarkTests(unittest.TestCase):
    """A verdict's mark is a hexagon of its colour with a sign inside (style.css .cell)."""

    def test_every_kind_has_a_sign_of_its_own(self):
        from depbee.dashboard import app

        kinds = {"none"} | set(app.CELLS.values()) | set(app.APPLY_CELLS.values())
        kinds |= {cell for cell, _, _ in app.STATES.values()}
        kinds |= {cell for cell, _ in app.DECISIONS.values()}
        self.assertEqual(kinds, {"risk", "hold", "pass", "none", "fail", "stale", "gone"})
        css = strip_comments((STATIC / "style.css").read_text("utf-8"))
        signs = {}
        for kind in kinds:
            rule = re.search(rf"^\.cell\.{kind}::after \{{([^}}]*)\}}", css, re.M)
            self.assertIsNotNone(rule, kind)
            signs[kind] = re.search(r"clip-path: (polygon\([^)]*\))", rule.group(1)).group(1)
        self.assertEqual(len(set(signs.values())), len(kinds), signs)


def covered(path):
    """The code points of coverage.txt: lines of U+XXXX or U+XXXX-U+YYYY after its first line,
    which names the SHA-256 of the font it lists (checked by FontCoverageTests)."""
    points = set()
    for line in path.read_text("utf-8").splitlines()[1:]:
        first, _, last = line.partition("-")
        points.update(range(int(first[2:], 16), int((last or first)[2:], 16) + 1))
    return points


class FontCoverageTests(unittest.TestCase):
    def test_the_coverage_list_is_the_one_of_the_shipped_font(self):
        first = (STATIC / "fonts" / "coverage.txt").read_text("utf-8").splitlines()[0]
        digest = hashlib.sha256((STATIC / "fonts" / "NotoSansKR-depbee.woff2").read_bytes())
        self.assertEqual(first, f"# NotoSansKR-depbee.woff2 sha256 {digest.hexdigest()}")

    def test_the_subset_covers_every_character_the_console_can_show(self):
        """A new message with a syllable the bundled subset lacks would be drawn in another font:
        rebuild the fonts (scripts/build_dashboard_fonts.py) when this fails."""
        points = covered(STATIC / "fonts" / "coverage.txt")
        package = STATIC.parent.parent
        texts = [*STATIC.parent.glob("templates/*.html"), *package.rglob("*.py"),
                 *STATIC.glob("*.css"), *STATIC.glob("*.js")]  # fmt: skip
        missing = sorted(
            {c for path in texts for c in path.read_text("utf-8") if ord(c) > 0x7E}
            - {chr(p) for p in points}
        )
        self.assertEqual(missing, [])


class FontTests(DashboardFixture):
    def test_the_two_fonts_are_served_and_nothing_else(self):
        self.assertEqual(self.app.FONTS, ("NotoSansKR-depbee.woff2", "JetBrainsMono-depbee.woff2"))
        for name in self.app.FONTS:
            response = self.get(f"/static/fonts/{name}")
            self.assertEqual(
                (response.status_code, response.headers["content-type"]), (200, "font/woff2")
            )
            self.assertEqual(response.content, (STATIC / "fonts" / name).read_bytes())
        for name in ("x.woff2", "OFL-NotoSansKR.txt", "coverage.txt", "%2e%2e/style.css"):
            self.assertEqual(self.get(f"/static/fonts/{name}").status_code, 404, name)

    def test_the_page_may_load_its_own_fonts_and_nothing_from_elsewhere(self):
        policy = self.get("/").headers["content-security-policy"]
        self.assertIn("font-src 'self'", policy)
        self.assertIn("default-src 'none'", policy)


class ThemeChoiceTests(unittest.TestCase):
    """The theme chosen on the rail, as saved in the user's settings folder (theme.py)."""

    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        patched = mock.patch.dict(os.environ, {"DEPBEE_CONFIG_DIR": folder.name})
        patched.start()
        self.addCleanup(patched.stop)
        self.file = Path(folder.name) / "dashboard-theme.json"
        from depbee.dashboard import theme

        self.theme = theme

    def test_the_theme_never_touches_the_background_dashboards_files(self):
        from depbee.dashboard import lifecycle

        self.assertEqual(self.theme.FILE, "dashboard-theme.json")
        self.assertNotIn(self.theme.FILE, (lifecycle.STATE, lifecycle.LOCK, lifecycle.LOG))
        state = Path(self.file.parent, lifecycle.STATE)
        state.write_text('{"url": "kept"}', "utf-8")
        self.theme.save("dark")
        self.assertEqual(state.read_text("utf-8"), '{"url": "kept"}')

    def test_what_is_not_a_regular_file_is_the_system_theme_at_once(self):
        self.file.mkdir()
        self.assertEqual(self.theme.load(), "system")
        self.file.rmdir()
        if hasattr(os, "mkfifo"):  # a pipe nobody writes to must not make a page wait
            os.mkfifo(self.file)
            self.assertEqual(self.theme.load(), "system")

    def test_what_an_earlier_button_saved_is_still_a_theme(self):
        # The rail's button chooses light or dark. "system", which the button of an earlier
        # depbee could also save, is still read as that.
        self.assertEqual(self.theme.THEMES, ("system", "light", "dark"))
        self.theme.save("system")
        self.assertEqual(json.loads(self.file.read_text("utf-8")), {"theme": "system"})
        self.assertEqual(self.theme.load(), "system")

    def test_what_was_saved_is_loaded(self):
        self.assertEqual(self.theme.load(), "system")
        self.theme.save("dark")
        self.assertEqual(json.loads(self.file.read_text("utf-8")), {"theme": "dark"})
        self.assertEqual(self.theme.load(), "dark")

    def test_a_broken_file_is_the_system_theme(self):
        for text in ("{", '{"theme": "blue"}', '["dark"]', '{"theme": 1}', "x" * 70000):
            self.file.write_text(text, "utf-8")
            self.assertEqual(self.theme.load(), "system", text[:20])

    def test_an_unknown_theme_is_not_saved(self):
        with self.assertRaises(ValueError):
            self.theme.save("blue")
        self.assertFalse(self.file.exists())


class ThemeRouteTests(DashboardFixture):
    """The rail's theme form: a POST with the form's value that saves the choice and comes
    back."""

    def choose(self, value, back, csrf=CSRF, origin=BASE):
        return self.client.post("/theme", data={"csrf": csrf, "theme": value, "back": back},
                                headers={"origin": origin}, follow_redirects=False)  # fmt: skip

    def stored(self):
        path = Path(os.environ["DEPBEE_CONFIG_DIR"]) / "dashboard-theme.json"
        return json.loads(path.read_text("utf-8"))["theme"] if path.exists() else None

    def form(self, html):
        """The theme form's fields and its buttons, each as (value, class, name, title, what
        is inside it), or None."""
        match = re.search(
            r'<form class="theme" method="post" action="/theme">(.*?)</form>', html, re.S
        )
        if not match:
            return None
        fields = dict(
            re.findall(r'<input type="hidden" name="(\w+)" value="([^"]*)">', match.group(1))
        )
        buttons = re.findall(
            r'<button type="submit" name="theme" value="(\w+)" class="([\w-]+)" '
            r'aria-label="([^"]+)" title="([^"]+)">(.*?)</button>', match.group(1), re.S
        )  # fmt: skip
        return fields, buttons

    # The two buttons every page writes: the stylesheet draws the one for the theme the page
    # does not have (ThemeTokenTests).
    BUTTONS = [("dark", "to-dark", "어두운 화면으로 바꾸기"),
               ("light", "to-light", "밝은 화면으로 바꾸기")]  # fmt: skip

    def assert_buttons(self, html):
        fields, buttons = self.form(html)
        self.assertEqual([button[:3] for button in buttons], self.BUTTONS)
        for _, _, name, title, inside in buttons:
            # An icon alone: drawn, hidden from a screen reader, and named in words.
            self.assertEqual(title, name)
            self.assertRegex(inside, r'(?s)\A<svg viewBox="0 0 24 24" aria-hidden="true">.*</svg>\Z')
        self.assertEqual(html.count('name="theme"'), 2)
        return fields

    def test_a_page_offers_both_themes_and_comes_back_to_itself(self):
        history.register_project(self.project)
        html = self.page("/model")
        self.assertIn('<html lang="ko">', html)  # nothing chosen: the system's
        self.assertEqual(self.assert_buttons(html), {"csrf": CSRF, "back": "/model"})
        self.assertEqual(self.form(self.page("/?manage=1"))[0]["back"], "/?manage=1")
        # The form stands at the rail's foot, after the menu and before the projects.
        self.assertLess(html.index('<nav class="aux"'), html.index('<div class="rail-foot">'))
        self.assertLess(html.index('<form class="theme"'), html.index('<nav class="tabs"'))

    def test_the_chosen_theme_is_on_every_page(self):
        history.register_project(self.project)
        response = self.choose("dark", "/?manage=1")
        self.assertEqual(
            (response.status_code, response.headers["location"]), (303, "/?manage=1")
        )
        self.assertEqual(self.stored(), "dark")
        html = self.page("/model")
        self.assertIn('<html lang="ko" data-theme="dark">', html)
        self.assert_buttons(html)
        self.assertEqual(self.choose("light", "/model").status_code, 303)
        self.assertIn('<html lang="ko" data-theme="light">', self.page("/model"))
        # The system's theme, saved by an earlier depbee or sent by a form kept from one, is
        # still a choice: the page then follows the system again.
        self.assertEqual(self.choose("system", "/model").status_code, 303)
        self.assertEqual(self.stored(), "system")
        self.assert_buttons(html := self.page("/model"))
        self.assertIn('<html lang="ko">', html)

    def test_a_way_back_outside_the_console_goes_home(self):
        # Another host is "//host" to a browser, and so is "/\host": the address of a page
        # starts with one slash, and has neither a backslash nor an encoded one in its path.
        for back in ("https://evil.example/", "//evil.example/x", "/s/other-session/model",
                     "/previews/1/apply", "/theme", "/projects", "", "model",
                     "/model\r\nX-Test: 1", "\\model", "//evil.example", "///evil.example",
                     "/\\evil.example", "/\\/evil.example", "/%2F%2Fevil.example", "/%5Cevil.example",
                     f"//127.0.0.1:{PORT}/model", "http:/model", "/model/", "/model//evil.example",
                     "/../model", "/static/style.css"):  # fmt: skip
            response = self.choose("light", back)
            self.assertEqual(
                (response.status_code, response.headers["location"]), (303, "/"), back
            )
        response = self.choose("light", "/projects/1/updates?item=3.2")
        self.assertEqual(response.headers["location"], "/projects/1/updates?item=3.2")
        # A "//" in the query is part of a search, not a way out of the console; one in the path
        # or a digit that is not ASCII is not a page of it.
        response = self.choose("light", "/projects/1?q=a//b")
        self.assertEqual(response.headers["location"], "/projects/1?q=a//b")
        for back in ("/projects//1", "/projects/１"):
            self.assertEqual(self.choose("light", back).headers["location"], "/", back)

    def test_the_way_back_keeps_the_pages_query(self):
        history.register_project(self.project)
        html = self.page("/projects/1?q=ex&item=3.0")
        self.assertEqual(self.form(html)[0]["back"], "/projects/1?q=ex&amp;item=3.0")

    def test_the_way_back_takes_ascii_digits_and_long_encoded_pages(self):
        response = self.choose("light", "/projects/\uff11")
        self.assertEqual(response.headers["location"], "/")
        query = "%ED%95%9C" * 220  # 220 Hangul syllables, percent-encoded
        response = self.choose("light", f"/projects/1?q={query}")
        self.assertEqual(response.headers["location"], f"/projects/1?q={query}")
        response = self.choose("light", "/projects/1?q=" + "a" * 2100)
        self.assertEqual(response.headers["location"], "/")

    def test_a_wrong_theme_or_csrf_changes_nothing(self):
        self.assertEqual(self.choose("blue", "/model").status_code, 400)
        self.assertEqual(self.choose("dark", "/model", csrf="wrong").status_code, 403)
        self.assertEqual(
            self.choose("dark", "/model", origin="http://evil.example").status_code, 403
        )
        self.assertIsNone(self.stored())

    def test_a_theme_that_cannot_be_saved_keeps_the_current_one(self):
        history.register_project(self.project)
        with mock.patch("depbee.dashboard.theme.save", side_effect=OSError("denied")):
            response = self.choose("dark", "/model")
        self.assertEqual(response.status_code, 503)
        self.assertIn("화면 테마를 저장하지 못했습니다", response.text)
        self.assertIsNone(self.form(response.text))
        self.assertIn('<html lang="ko">', self.page("/model"))

    def test_a_page_that_answers_a_post_has_no_theme_form(self):
        history.register_project(self.project)
        self.dialog("relative/folder")  # a folder the registration refuses
        response = self.send_pick()
        self.assertEqual(response.status_code, 400)
        self.assertIsNone(self.form(response.text))

    def test_the_start_page_keeps_its_one_button(self):
        self.choose("dark", "/")
        html = self.page("/")
        self.assertIn('<html lang="ko" data-theme="dark">', html)
        # The one button of the page is the one that adds a project; the theme is at the
        # page's bottom left as on every page, and comes back here.
        main, foot = html.split("</main>", 1)
        self.assertEqual(main.count("<button"), 1)
        self.assertEqual(self.assert_buttons(foot), {"csrf": CSRF, "back": "/"})


if __name__ == "__main__":
    unittest.main()
