#!/usr/bin/env python3
"""Browser tests of the real web UI, served with test data by db2worm-lab.

    pip install -r tests/ui/requirements.txt
    cargo build -p db2worm-lab
    python3 tests/ui/test_web_ui.py

Uses the installed Google Chrome; DB2WORM_UI_BROWSER names another Chromium binary.
"""

import os
import re
import socket
import subprocess
import tempfile
import time
import unittest
import urllib.request
from pathlib import Path

from playwright.sync_api import expect, sync_playwright

ROOT = Path(__file__).resolve().parents[2]
LAB = Path(os.environ.get("DB2WORM_LAB_BIN", ROOT / "target" / "debug" / "db2worm-lab"))
PAGES = ["/", "/backup-jobs", "/files", "/restore", "/standby", "/history", "/settings", "/setup"]
LANGUAGES = ["en", "de"]
DESKTOP = {"width": 1366, "height": 900}
PHONE = {"width": 320, "height": 640}


def free_ports():
    with socket.socket() as a, socket.socket() as b:
        a.bind(("127.0.0.1", 0))
        b.bind(("127.0.0.1", 0))
        return a.getsockname()[1], b.getsockname()[1]


class LabTestCase(unittest.TestCase):
    """Starts one lab scenario and one browser per test class."""

    scenario = ""

    @classmethod
    def setUpClass(cls):
        ui_port, lab_port = free_ports()
        cls.base = f"http://127.0.0.1:{ui_port}"
        log = tempfile.TemporaryFile()
        cls.addClassCleanup(log.close)
        lab = subprocess.Popen(
            [LAB, "--scenario", cls.scenario, "--ui-port", str(ui_port), "--lab-port", str(lab_port)],
            stdout=log,
            stderr=log,
        )
        cls.addClassCleanup(lab.wait)
        cls.addClassCleanup(lab.terminate)
        deadline = time.monotonic() + 60
        while True:
            try:
                urllib.request.urlopen(f"{cls.base}/health", timeout=2).close()
                break
            except OSError:
                if lab.poll() is not None or time.monotonic() > deadline:
                    log.seek(0)
                    raise RuntimeError(f"db2worm-lab did not start:\n{log.read().decode()}") from None
                time.sleep(0.1)

        playwright = sync_playwright().start()
        cls.addClassCleanup(playwright.stop)
        binary = os.environ.get("DB2WORM_UI_BROWSER")
        target = {"executable_path": binary} if binary else {"channel": "chrome"}
        cls.browser = playwright.chromium.launch(**target)
        cls.addClassCleanup(cls.browser.close)

    def open(self, path, lang="en", viewport=DESKTOP, theme="light", status=200):
        """Opens a page in a fresh browser session; any script error fails the test."""
        context = self.browser.new_context(viewport=viewport)
        self.addCleanup(context.close)
        page = context.new_page()
        page.set_default_timeout(10_000)
        self.errors = []
        page.on("pageerror", lambda e: self.errors.append(f"script error: {e}"))
        page.on("console", lambda m: self.errors.append(m.text) if m.type == "error" else None)
        path, _, anchor = path.partition("#")
        query = "&" if "?" in path else "?"
        url = f"{self.base}{path}{query}lang={lang}&theme={theme}" + (f"#{anchor}" if anchor else "")
        response = page.goto(url)
        self.assertEqual(response.status, status, url)
        return page

    def assert_clean(self, page):
        # Background requests of the page start on load; give their handlers time to fail.
        page.wait_for_load_state("load")
        page.wait_for_timeout(300)
        self.assertEqual(self.errors, [], page.url)


class PageChecks:
    """Checks that hold for every page, whatever the state of the installation."""

    def test_every_page_loads_without_errors_and_fits_the_screen(self):
        for path in PAGES:
            for lang, theme, viewport in [
                ("en", "light", DESKTOP),
                ("de", "dark", DESKTOP),
                ("de", "light", PHONE),
            ]:
                with self.subTest(path=path, lang=lang, width=viewport["width"]):
                    page = self.open(path, lang, viewport, theme)
                    self.assert_clean(page)
                    html = page.locator("html")
                    expect(html).to_have_attribute("lang", lang)
                    expect(html).to_have_attribute("data-theme", theme)
                    overflow = page.evaluate(
                        "document.documentElement.scrollWidth - document.documentElement.clientWidth"
                    )
                    self.assertLessEqual(overflow, 0, "the page scrolls sideways")
                    page.context.close()


class HealthyBackupTests(PageChecks, LabTestCase):
    scenario = "healthy-backup"

    def test_a_shorter_worm_lock_asks_for_confirmation(self):
        for lang, text in [("en", "Confirm the weaker lock"), ("de", "Schwächere Sperre bestätigen")]:
            for viewport in [DESKTOP, PHONE]:
                with self.subTest(lang=lang, width=viewport["width"]):
                    page = self.open("/settings#section-retention", lang, viewport)
                    days = page.locator("#worm_lock_days")
                    row = page.locator("#worm-lock-weakened-row")
                    current = int(days.input_value())
                    expect(row).to_be_hidden()
                    days.fill(str(current - 1))
                    expect(row).to_be_visible()
                    expect(row).to_contain_text(text)
                    # Saving from another area leads back to the open question instead of doing nothing.
                    page.locator('[data-area-tab="alerts"]').click()
                    expect(row).to_be_hidden()
                    page.locator("#settings-form").evaluate("form => form.requestSubmit()")
                    expect(row).to_be_visible()
                    days.fill(str(current))
                    expect(row).to_be_hidden()
                    expect(page.locator("#confirm_worm_lock_weakened")).to_have_js_property("required", False)
                    self.assert_clean(page)

    def test_status_light_is_green(self):
        for lang, headline in {"en": "Everything is backed up until", "de": "Alles gesichert bis"}.items():
            page = self.open("/", lang)
            card = page.locator("#health-verdict")
            expect(card).to_contain_text(headline)
            expect(card).to_have_class("health-card health-ok")

    def test_settings_show_one_area_and_links_open_the_right_one(self):
        page = self.open("/settings")
        areas = page.locator("[data-area]")
        self.assertGreaterEqual(areas.count(), 4)
        for name in ["databases", "storage", "alerts", "system"]:
            page.locator(f"[data-area-tab={name}]").click()
            shown = page.evaluate(
                "[...document.querySelectorAll('[data-area]')]"
                ".filter(e => e.checkVisibility()).map(e => e.dataset.area)"
            )
            self.assertEqual(set(shown), {name})
        for anchor in ["section-retention", "section-cutover", "server_timezone"]:
            with self.subTest(anchor=anchor):
                expect(self.open(f"/settings#{anchor}").locator(f"#{anchor}")).to_be_in_viewport()

    def test_hidden_invalid_field_is_brought_to_the_front(self):
        page = self.open("/settings")
        page.locator("[data-area-tab=storage]").click()
        page.locator("#quota_gb").evaluate("e => { e.required = true; e.value = ''; }")
        page.locator("[data-area-tab=system]").click()
        page.locator("#section-appearance button[type=submit]").click()
        expect(page.locator("#quota_gb")).to_be_focused()

    def test_saved_settings_stay_and_confirm_in_the_chosen_language(self):
        page = self.open("/settings", "de")
        page.locator("[data-area-tab=storage]").click()
        page.locator("#retention_days").fill("77")
        page.locator("#section-retention button[type=submit]").click()
        expect(page.locator(".alert-ok").first).to_contain_text("gespeichert")
        expect(self.open("/settings", "de").locator("#retention_days")).to_have_value("77")

    def test_job_can_be_renamed_in_the_short_form(self):
        page = self.open("/backup-jobs", "de")
        page.locator("a[href*='edit=']").first.click()
        page.locator("#job_name").fill("Nachtsicherung")
        page.locator("#job-editor-form button[type=submit]").first.click()
        page.wait_for_load_state()
        expect(page.get_by_text("Nachtsicherung").first).to_be_visible()
        self.assert_clean(page)

    def test_the_job_list_says_what_a_run_was_for(self):
        run = {"state": "completed", "started_at_utc": "2026-12-23T01:00:00Z"}
        jobs = [
            run | {"operation_id": "op-1", "action": "restore_test", "kind": "standby"},
            run | {"operation_id": "op-2", "action": "restore_test", "kind": "restore_test"},
            run | {"operation_id": "op-3", "action": "FULL", "kind": "backup"},
        ]
        reply = {"ok": True, "running_count": 0, "queued_count": 0, "jobs": jobs}
        page = self.open("/restore", "de")
        page.route("**/api/jobs", lambda route: route.fulfill(json=reply))
        page.goto(f"{self.base}/backup-jobs?lang=de")
        rows = page.locator("#live-jobs-container tbody tr")
        for index, text in enumerate(["Hotspare · op-1", "Restore-Test · op-2", "FULL · op-3"]):
            expect(rows.nth(index)).to_contain_text(text)
        self.assert_clean(page)

    def test_tables_say_when_a_run_or_backup_started_and_ended(self):
        date = r"\d{4}-\d\d-\d\d \d\d:\d\d"
        start_and_end = re.compile(rf"Start: {date}.*Ende: {date}", re.S)
        page = self.open("/restore", "de")
        jobs = [
            {"operation_id": "op-1", "action": "FULL", "state": "completed",
             "started_at_utc": "2026-12-23T01:00:00Z", "finished_at_utc": "2026-12-23T01:05:00Z"},
            {"operation_id": "op-2", "action": "FULL", "state": "running",
             "started_at_utc": "2026-12-23T01:00:00Z", "finished_at_utc": None},
            {"operation_id": "op-3", "action": "FULL", "state": "queued",
             "started_at_utc": "2026-12-23T01:00:00Z", "finished_at_utc": None},
        ]
        reply = {"ok": True, "running_count": 1, "queued_count": 1, "jobs": jobs}
        page.route("**/api/jobs", lambda route: route.fulfill(json=reply))
        page.goto(f"{self.base}/backup-jobs?lang=de")
        rows = page.locator("#live-jobs-container tbody tr")
        expect(rows.nth(0)).to_contain_text(start_and_end)
        expect(rows.nth(1)).to_contain_text(re.compile(rf"Start: {date}\s*Ende: —"))
        expect(rows.nth(2)).to_contain_text(re.compile(rf"Wartet seit: {date}"))
        last_run = page.locator("tr", has=page.locator("a[href*='edit=erp-daily-worm']"))
        expect(last_run).to_contain_text(start_and_end)
        self.assert_clean(page)

        page = self.open("/restore", "de")
        chain = page.locator("#section-chains tbody tr").first
        expect(chain).to_contain_text(start_and_end)
        expect(chain).to_contain_text(re.compile(r"vor \d+ (Std\.|Tagen)"))

        page = self.open("/history", "de")
        for table in ["#runs", "#other-runs"]:
            cells = page.locator(f"{table} tbody tr").first.locator("td")
            expect(cells.nth(0)).to_have_text(re.compile(date))
            expect(cells.nth(1)).to_have_text(re.compile(date))
        page.locator("#runs tbody a").first.click()
        expect(page.locator("tbody tr").first).to_contain_text(re.compile(rf"{date}:\d\d.*{date}:\d\d", re.S))
        self.assert_clean(page)

    def test_backup_jobs_page_starts_with_the_runs_ten_per_page(self):
        def run(number, state="completed"):
            done = None if state == "running" else "2026-12-23T01:05:00Z"
            return {
                "operation_id": f"op-{number}",
                "job_name": f"Run {number}",
                "action": "FULL",
                "state": state,
                "started_at_utc": "2026-12-23T01:00:00Z",
                "finished_at_utc": done,
                "completed_dbs_count": 0,
                "total_dbs_count": 0,
            }

        runs = [run(1, "running")] + [run(n) for n in range(2, 24)]
        reply = {"ok": True, "running_count": 1, "queued_count": 0, "jobs": runs}
        for lang, ranges in [
            ("en", ["1–10 of 23", "11–20 of 23", "21–23 of 23"]),
            ("de", ["1–10 von 23", "11–20 von 23", "21–23 von 23"]),
        ]:
            with self.subTest(lang=lang):
                page = self.open("/restore", lang)
                page.route("**/api/jobs", lambda route: route.fulfill(json=reply))
                page.goto(f"{self.base}/backup-jobs?lang={lang}")
                rows = page.locator("#live-jobs-container tbody tr")
                position = page.locator("#live-jobs-range")
                for index, text in enumerate(ranges):
                    expect(position).to_have_text(text)
                    expect(rows).to_have_count([10, 10, 3][index])
                    if index < 2:
                        page.locator("#live-jobs-older").click()
                expect(page.locator("#live-jobs-older")).to_be_disabled()
                # A refresh stays on the page that is being read.
                page.evaluate("refreshLiveJobs(true)")
                expect(position).to_have_text(ranges[2])
                page.locator("#live-jobs-only-active").check()
                expect(rows).to_have_count(1)
                expect(page.locator("#live-jobs-pager")).to_be_hidden()

                tops = [
                    page.locator(selector).first.bounding_box()["y"]
                    for selector in ["#live-activity", "a[href*='edit=']", "#job-editor"]
                ]
                self.assertEqual(tops, sorted(tops))
                self.assert_clean(page)

    def test_new_job_form_opens_in_view_and_can_be_closed(self):
        for viewport in [DESKTOP, PHONE]:
            with self.subTest(width=viewport["width"]):
                page = self.open("/backup-jobs", "en", viewport)
                expect(page.locator("#job-editor-form")).to_have_count(0)
                page.locator("a#job-editor").click()
                expect(page.locator("#job_name")).to_be_in_viewport()
                page.locator("#job-editor .card-header a").click()
                expect(page.locator("#job-editor-form")).to_have_count(0)
                # The overview and the settings link to the form without an anchor.
                page = self.open("/backup-jobs?new=1", "en", viewport)
                expect(page.locator("#live-jobs-placeholder")).to_have_count(0)
                expect(page.locator("#job_name")).to_be_in_viewport()
                self.assert_clean(page)

    def test_rejected_job_shows_the_reason_at_the_form(self):
        page = self.open("/backup-jobs?new=1", "en")
        page.locator("#job_name").fill("Broken")
        page.locator("#job-editor-form").evaluate("form => { form.noValidate = true; }")
        page.locator("#full_interval_hours").fill("9999")
        page.locator("#job-editor-form button[type=submit]").click()
        expect(page.locator("#job-editor-message")).to_be_in_viewport()
        expect(page.locator("#job_name")).to_have_value("Broken")
        self.assert_clean(page)

    def test_job_form_shows_the_space_on_this_server(self):
        page = self.open("/backup-jobs", "de")
        page.locator("a[href*='edit=']").first.click()
        notes = page.locator("#job-server-space .alert")
        expect(notes.first).to_contain_text("Eine Vollsicherung braucht vorübergehend")
        page.locator("#local_backup_copy_dir").fill("/srv/OneDrive/Backup")
        page.locator("#local_copy_retention_days").fill("14")
        expect(notes.filter(has_text="Die zusätzliche Kopie belegt für 14 Tage")).to_be_visible()
        cloud = notes.filter(has_text="gehört zu OneDrive, aber dieser Job verschlüsselt nicht")
        expect(cloud).to_have_count(0)
        page.locator("details:has(#job_encrypt)").evaluate("d => { d.open = true; }")
        page.locator("#job_encrypt").uncheck()
        expect(cloud).to_be_visible()
        self.assert_clean(page)

    def test_copy_folder_rules_and_check(self):
        with tempfile.TemporaryDirectory() as folder:
            for viewport in [DESKTOP, PHONE]:
                with self.subTest(width=viewport["width"]):
                    page = self.open("/backup-jobs", "de", viewport)
                    page.locator("a[href*='edit=']").first.click()
                    rules = page.locator("#local-copy-rules")
                    rules.evaluate("d => { d.open = true; }")
                    expect(page.locator("#local_copy_max_gb")).to_be_visible()
                    expect(page.locator("#local_copy_verify")).to_be_checked()
                    result = page.locator("#copy-folder-check .alert")
                    page.locator("#btn-check-copy-folder").click()
                    expect(result).to_contain_text("Bitte zuerst einen Ordner eintragen")
                    page.locator("#local_backup_copy_dir").fill(folder)
                    page.locator("#btn-check-copy-folder").click()
                    expect(result.first).to_have_text(f"DB2WORM kann in {folder} schreiben.")
                    expect(result.nth(1)).to_contain_text("noch keine Kopien")
                    self.assert_clean(page)
                    sent = []

                    def no_answer(route):
                        sent.append(route.request.post_data_json["operation_id"])
                        route.abort()

                    page.route("**/api/copy-folder/check", no_answer)
                    page.locator("#btn-check-copy-folder").click()
                    expect(result).to_contain_text("Bitte die Seite neu laden")
                    expect(result).to_contain_text(f"(op={sent[0]})")

    def test_checkboxes_beside_inputs_sit_on_the_line_of_the_inputs(self):
        page = self.open("/backup-jobs", "de")
        page.locator("a[href*='edit=']").first.click()

        def middle(selector):
            box = page.locator(selector).bounding_box()
            return box["y"] + box["height"] / 2

        for checkbox, field in [
            ("[name=enabled]", "#job_name"),
            ("[name=diff_enabled]", "#diff_interval_hours"),
            ("[name=log_enabled]", "#log_interval_minutes"),
        ]:
            with self.subTest(checkbox=checkbox):
                self.assertAlmostEqual(
                    middle(f"#job-editor-form {checkbox}"), middle(f"#job-editor-form {field}"), delta=2
                )

    def start_update(self, lang):
        """Runs an update whose release, installer and restarted service are simulated."""
        page = self.open("/settings#section-updates", lang)
        page.clock.install()
        old = page.locator("body").get_attribute("data-version")
        expect(page.locator("#app-version")).to_have_text(f"v{old}")
        reply = {"ok": True, "operation_id": "test"}
        page.route(
            "**/api/updates/check",
            lambda r: r.fulfill(
                json=reply
                | {"result": {"summary": "-", "latest_tag": "v9.9.9", "update_available": True, "can_auto_install": True}}
            ),
        )
        page.route(
            "**/api/updates/apply",
            lambda r: r.fulfill(json=reply | {"result": {"tag": "v9.9.9", "sha256": "0", "installer_launched": True}}),
        )
        page.route("**/health", lambda r: r.fulfill(json={"version": old, "running_jobs": 0}))
        page.locator("#btn-check-updates").click()
        page.locator("#btn-apply-update").click()
        return page, old

    def test_update_reports_the_new_version_once(self):
        for lang, text in {"en": "is running now", "de": "läuft jetzt"}.items():
            with self.subTest(lang=lang):
                page, old = self.start_update(lang)
                expect(page.locator("#update-apply-result")).to_contain_text("v9.9.9")
                expect(page.locator("#btn-apply-update")).to_be_disabled()

                def new_version(route):
                    answer = route.fetch()
                    route.fulfill(response=answer, body=answer.text().replace(old, "9.9.9"))

                page.route("**/settings?*", new_version)
                page.unroute("**/health")
                page.route("**/health", lambda r: r.fulfill(json={"version": "9.9.9", "running_jobs": 0}))
                page.clock.run_for(3000)
                notice = page.locator("#update-done-notice")
                expect(notice).to_contain_text(f"9.9.9 {text}")
                expect(notice).to_contain_text(old)
                page.goto(f"{self.base}/settings?lang={lang}")
                expect(notice).to_be_hidden()
                self.assert_clean(page)

    def test_update_that_never_arrives_is_reported_as_failed(self):
        page, old = self.start_update("en")
        expect(page.locator("#update-apply-result")).to_contain_text("being installed")
        page.clock.fast_forward(301_000)
        expect(page.locator("#update-apply-result")).to_contain_text(f"v{old} is still running")
        expect(page.locator("#btn-apply-update")).to_be_enabled()

    def test_restore_page_leads_to_the_guided_restore(self):
        page = self.open("/restore", "de")
        page.locator("#restore-guided").click()
        expect(page.locator("#wizard-disaster")).to_be_visible()
        expect(page.locator("#setup-hub")).to_be_hidden()
        self.assert_clean(page)


class FreshInstallTests(PageChecks, LabTestCase):
    scenario = "fresh-install"

    def test_first_visit_shows_one_button_that_opens_the_setup(self):
        for lang in LANGUAGES:
            page = self.open("/", lang)
            expect(page.locator("#health-verdict")).to_have_count(0)
            page.locator("#start-setup").click()
            expect(page.locator("#wizard-backup")).to_be_visible()
            self.assert_clean(page)

    def test_every_wizard_can_be_walked_forward_and_back(self):
        for lang in LANGUAGES:
            for name, prefix, steps in [("backup", "w1", 5), ("hotspare", "w2", 5), ("disaster", "w3", 4)]:
                with self.subTest(wizard=name, lang=lang):
                    page = self.open("/setup", lang)
                    page.locator(f"#btn-launch-{name}-wizard").click()
                    wizard = page.locator(f"#wizard-{name}")
                    visible = wizard.locator(f".{prefix}-step:visible")
                    for step in range(1, steps + 1):
                        wizard.locator(f".wiz-step-chip[data-step='{step}']").click()
                        expect(visible).to_have_count(1)
                        expect(visible).to_have_attribute("data-step", str(step))
                        expect(wizard.locator("[aria-current=step]")).to_have_attribute("data-step", str(step))
                    for step in range(steps - 1, 0, -1):
                        wizard.locator(f"[onclick='step{prefix.upper()}(-1)']:visible").first.click()
                        expect(visible).to_have_attribute("data-step", str(step))
                    self.assert_clean(page)
                    page.context.close()


class BrokenChainTests(PageChecks, LabTestCase):
    scenario = "broken-chain-alert"

    def test_part_of_a_job_can_be_backed_up(self):
        for lang, link in [("en", "Choose…"), ("de", "Auswählen…")]:
            for viewport in [DESKTOP, PHONE]:
                with self.subTest(lang=lang, width=viewport["width"]):
                    page = self.open("/backup-jobs", lang, viewport)
                    page.get_by_role("link", name=link).first.click()
                    submit = page.locator("#run-choice-submit")
                    boxes = page.locator("#run-choice input[name=database]")
                    self.assertGreaterEqual(boxes.count(), 2)
                    for box in boxes.all():
                        box.uncheck()
                    expect(submit).to_be_disabled()
                    boxes.first.check()
                    expect(submit).to_be_enabled()
                    # A kind that does not help a database greys it out and says why.
                    boxes.first.evaluate("box => { box.dataset.blockedLog = 'because'; }")
                    page.locator("#run-choice input[value=LOG]").check()
                    expect(boxes.first).to_be_disabled()
                    expect(page.locator("#run-choice [data-blocked-reason]").first).to_have_text("because")
                    expect(submit).to_be_disabled()
                    page.locator("#run-choice input[value=FULL]").check()
                    expect(boxes.first).to_be_enabled()
                    expect(submit).to_be_enabled()
                    self.assert_clean(page)

    def test_status_light_is_red_and_offers_one_way_out(self):
        for lang in LANGUAGES:
            page = self.open("/", lang)
            expect(page.locator("#health-verdict")).to_have_class("health-card health-err")
            page.locator("#health-solve").click()
            page.wait_for_load_state()
            self.assert_clean(page)


class StandbyTests(PageChecks, LabTestCase):
    scenario = "hotspare-standby"

    def test_takeover_needs_a_deliberate_second_step(self):
        page = self.open("/standby", "de")
        page.get_by_role("button", name="Hauptserver ausgefallen").click()
        expect(page.locator("#takeover-newest")).to_be_visible()
        expect(page.locator("[name=confirm_promote]")).not_to_be_checked()
        expect(page.locator("#takeover-submit")).to_be_disabled()

    def test_a_click_on_the_timeline_picks_a_time_and_checks_it(self):
        full = {"value": "2026-06-09 01:05:00", "time": "01:05", "kind": "FULL", "check": "ok"}
        listed = {
            "ok": True,
            "last_good": full["value"],
            "last_good_label": "2026-06-09 01:05 UTC",
            "days": [
                {"day": "2026-06-09", "points": [full], "log_count": 90, "log_from": "00:05", "log_to": "23:55"}
            ],
        }
        asked = []

        def answer(route):
            stop_at = route.request.post_data_json.get("stop_at")
            if stop_at is None:
                return route.fulfill(json=listed)
            asked.append(stop_at)
            if stop_at == full["value"]:
                return route.fulfill(json={"ok": False, "error": "no chain"})
            route.fulfill(json={"ok": True, "plan": {"reaches": stop_at, "files": 7, "size": "1 GiB"}})

        for lang, viewport in [("en", DESKTOP), ("de", PHONE)]:
            page = self.open("/standby", lang, viewport)
            page.context.route("**/api/standby/takeover/points", answer)
            page.goto(f"{self.base}/standby/takeover?lang={lang}")
            track = page.locator(".timeline-track")
            expect(track).to_be_visible()
            track.click(position={"x": track.bounding_box()["width"] / 2, "y": 5})
            expect(page.locator("#takeover-plan")).to_contain_text("7")
            self.assertRegex(asked[-1], r"^2026-06-09 1[12]:\d\d$")
            expect(page.locator("#takeover-submit")).to_be_enabled()
            page.locator(".timeline-chip.is-ok").click()
            expect(page.locator("#takeover-plan")).to_have_text("no chain")
            expect(page.locator("#takeover-submit")).to_be_disabled()
            self.assert_clean(page)

    def test_mirror_form_keeps_the_choice_for_failed_checks(self):
        page = self.open("/standby", "en")
        choice = page.locator("#rt_pause_on_corruption")
        page.get_by_role("button", name="Edit").first.click()
        expect(choice).to_have_value("false")
        page.locator("[data-task-pause-on-corruption]").first.evaluate("b => b.dataset.taskPauseOnCorruption = '1'")
        page.get_by_role("button", name="Edit").first.click()
        expect(choice).to_have_value("true")

    def test_wizard_checks_every_new_full_backup_unless_an_hour_is_given(self):
        page = self.open("/setup?wizard=hotspare", "en")
        sent = []

        def answer(route):
            sent.append(route.request.post_data_json)
            route.fulfill(json={"ok": False, "summary": "", "job_ids": []})

        page.route("**/api/wizard/hotspare/apply", answer)
        page.evaluate("applyHotspareWizard()")
        page.evaluate("document.getElementById('w2_checkdb_hour').value = '0'")
        page.evaluate("applyHotspareWizard()")
        self.assertEqual([body["checkdb_hour_utc"] for body in sent], [None, 0])

    def test_wizard_sets_up_the_login_without_keeping_the_administrator_password(self):
        page = self.open("/setup?wizard=hotspare", "de")
        sent = []

        def answer(route):
            sent.append(route.request.post_data_json)
            route.fulfill(json={"ok": True, "summary": "eingerichtet.", "details": [], "operation_id": "op"})

        page.route("**/api/databases/create-standby-login", answer)
        page.route("**/api/secrets/save", answer)
        page.evaluate("setW2Step(2)")
        page.locator("#w2_win_auth").check()
        page.locator("#w2_admin_pw").fill("admin-secret")
        page.get_by_role("button", name="Zugang automatisch einrichten").click()
        expect(page.locator("#w2-db-res")).to_contain_text("eingerichtet. Das Passwort liegt verschlüsselt im Tresor.")
        created, stored = sent
        self.assertEqual((created["username"], created["password_once"]), ("sa", "admin-secret"))
        self.assertEqual(created["new_login"], "db2worm_standby")
        self.assertEqual(stored["value"], created["new_password"])
        expect(page.locator("#w2_db_user")).to_have_value("db2worm_standby")
        expect(page.locator("#w2_admin_pw")).to_have_value("")
        expect(page.locator("#w2_win_auth")).not_to_be_checked()

    def test_wizards_warn_when_nobody_would_be_notified(self):
        for prefix, wizard in [("w1", "backup"), ("w2", "hotspare")]:
            with self.subTest(wizard=wizard):
                page = self.open(f"/setup?wizard={wizard}", "de")
                note = page.locator(f"#{prefix}-no-alerts")
                step = f"set{prefix.upper()}Step"
                page.evaluate(
                    f"() => {{ document.getElementById('{prefix}_tg_chat').value = '';"
                    f" document.getElementById('{prefix}_webhooks').value = ''; {step}(5); }}"
                )
                expect(note).to_contain_text("Niemand wird benachrichtigt.")
                page.evaluate(f"{step}(4)")
                page.locator(f"#{prefix}_webhooks").fill("https://hooks.example.com/a")
                page.evaluate(f"{step}(5)")
                expect(note).to_be_hidden()

    def test_wizard_follows_a_sync_of_several_hours_to_its_end(self):
        page = self.open("/setup?wizard=hotspare", "de")
        job = {
            "action": "restore_test",
            "state": "running",
            "phase": "downloading",
            "current_db": "erp",
            "started_at_utc": "2026-12-23T08:00:00Z",
        }
        page.route(
            "**/jobs/op1",
            lambda r: r.fulfill(json=job, headers={"date": "Wed, 23 Dec 2026 10:05:00 GMT"}),
        )
        page.clock.install()
        page.evaluate("void pollBackgroundJob('op1', 'w2-apply-res')")
        box = page.locator("#w2-apply-res")
        for _ in range(3):
            page.clock.fast_forward("30:00")
            page.wait_for_timeout(50)
        expect(box).to_contain_text("Download vom WORM-Speicher · DB: erp · läuft seit 2h 5m 0s")
        expect(box).to_contain_text("Eine neue Datenbank erscheint erst auf dem Datenbankserver")
        job["phase"] = "restoring_db"
        page.clock.fast_forward("30:00")
        expect(box).to_contain_text("Datenbank wird wiederhergestellt (nicht mehr abbrechbar)")
        expect(box).not_to_contain_text("Eine neue Datenbank erscheint")
        job.update(
            operation_id="op1",
            has_run_profile=True,
            db_progress={"step": "restore_full", "part": 1, "parts": 1, "percent": 42.9, "remaining_secs": 5460},
        )
        page.clock.fast_forward("30:00")
        expect(box).to_contain_text("42 % · noch etwa 1 h 31 min")
        job.update(state="completed", db_progress=None, summary={"succeeded_dbs": ["erp"]})
        page.clock.fast_forward("30:00")
        expect(box).to_contain_text("✓ erp")
        # The way to the steps stays after the end and keeps the language.
        link = box.locator("a.run-link")
        expect(link).to_have_count(1)
        self.assertRegex(link.get_attribute("href"), r"^/history/run/op1\?.*lang=de")

    def test_history_keeps_showing_all_runs_when_the_language_changes(self):
        page = self.open("/history?runs=all&q=erp", "en")
        expect(page.locator("input[name=runs]")).to_have_value("all")
        href = page.locator("a[href*='lang=de']").first.get_attribute("href")
        self.assertIn("runs=all", href)
        self.assertIn("q=erp", href)
        self.assert_clean(page)


class SecondServerGuideTests(LabTestCase):
    scenario = "windows-prod-safe-onboarding"

    def test_backup_server_explains_the_setup_on_the_second_server(self):
        for lang, title in [("en", "on the second server, not here"), ("de", "nicht hier")]:
            for viewport in [DESKTOP, PHONE]:
                page = self.open("/standby", lang, viewport)
                guide = page.locator("#second-server-guide")
                expect(guide).to_contain_text(title)
                expect(guide.locator("code").first).not_to_be_empty()
                self.assertIsNone(page.locator("#standby-editor").get_attribute("open"))
                self.assert_clean(page)


class BenchmarkTests(LabTestCase):
    scenario = "windows-prod-safe-onboarding"

    def test_benchmark_suggests_the_recommended_and_the_fastest_profile(self):
        for lang, title, warning in [
            ("en", "Fastest", "Not encrypted"),
            ("de", "Am schnellsten", "Nicht verschlüsselt"),
        ]:
            page = self.open("/backup-jobs", lang)
            page.locator("#compression-benchmark-card > summary").click()
            page.evaluate("refreshBenchmarkHistory()")
            boxes = page.locator(".bench-suggestion")
            expect(boxes).to_have_count(2)
            expect(boxes.nth(0)).to_contain_text("7z L")
            expect(boxes.nth(1)).to_contain_text(title)
            expect(boxes.nth(1)).to_contain_text("LZLab compact")
            expect(boxes.nth(1)).not_to_contain_text(warning)
            self.assert_clean(page)

    def open_matrix(self, lang="en", viewport=DESKTOP, theme="light"):
        page = self.open("/backup-jobs", lang, viewport, theme)
        page.locator("#compression-benchmark-card > summary").click()
        page.get_by_role("button", name="Matrix").first.click()
        expect(page.locator(".bench-pick")).to_have_count(3)
        return page

    def test_matrix_recalculates_for_another_upload_speed(self):
        page = self.open_matrix("de")
        sweet = page.locator(".bench-pick.is-sweet")
        expect(sweet).to_contain_text("LZLab utf16")
        slow = sweet.locator(".bench-pick-value").inner_text()
        page.locator("#matrix_upload").fill("10000")
        expect(sweet.locator(".bench-pick-value")).not_to_have_text(slow)
        page.locator("#matrix_upload").fill("0")
        expect(page.locator(".bench-inputs")).to_contain_text("upload_mbit_s")
        self.assert_clean(page)

    def test_matrix_cell_shows_details_and_fits_the_phone(self):
        page = self.open_matrix("de", PHONE, "dark")
        overflow = page.evaluate(
            "document.documentElement.scrollWidth - document.documentElement.clientWidth"
        )
        self.assertLessEqual(overflow, 0, "the page scrolls sideways")
        page.get_by_role("button", name="CPU-Last").click()
        page.get_by_role("row", name="7-Zip").locator(".bench-cell").last.click()
        expect(page.locator(".bench-detail")).to_contain_text("7z L5")
        self.assert_clean(page)

    def test_matrix_choice_needs_an_open_job_to_be_filled_in(self):
        page = self.open_matrix("de")
        page.locator(".bench-pick.is-sweet .btn").click()
        expect(page.locator("#bench-status")).to_contain_text("Noch in keinem Job eingetragen")
        page = self.open("/backup-jobs?new=1", "de")
        page.locator("#compression-benchmark-card > summary").click()
        page.get_by_role("button", name="Matrix").first.click()
        page.locator(".bench-pick.is-sweet .btn").click()
        expect(page.locator("#bench-status")).to_contain_text("jetzt Job speichern")
        expect(page.locator("#archive_format")).to_have_value("lz_lab")
        expect(page.locator("#lzlab_profile")).to_have_value("utf16")
        self.assert_clean(page)

    def test_benchmark_form_fits_the_data_and_the_scope(self):
        page = self.open("/backup-jobs", "en")
        page.locator("#compression-benchmark-card > summary").click()
        for source, mode, sample, threads in [
            (None, None, "1024", ""),
            ("sample", "quick", "32", "2"),
            ("sample", "full", "256", ""),
            ("real", "full", "1024", ""),
        ]:
            if source:
                page.locator("#bench_source").select_option(source)
                page.locator("#bench_mode").select_option(mode)
            expect(page.locator("#bench_source")).to_have_value(source or "real")
            expect(page.locator("#bench_mode")).to_have_value(mode or "quick")
            expect(page.locator("#bench_sample_mib")).to_have_value(sample)
            expect(page.locator("#bench_threads")).to_have_value(threads)
            is_real = source != "sample"
            expect(page.locator("#btn-real-now")).to_be_visible(visible=is_real)
            expect(page.locator("#btn-run-bench")).to_be_visible(visible=not is_real)
        self.assert_clean(page)

    def test_benchmark_with_real_data_waits_for_the_next_backup(self):
        for lang, text, stop in [
            ("en", "waits for the next full backup", "Do not measure"),
            ("de", "wartet auf das nächste volle Backup", "Nicht mehr messen"),
        ]:
            page = self.open("/backup-jobs", lang)
            page.locator("#compression-benchmark-card > summary").click()
            # The runner has no LZLab.
            page.locator("#bench_include_lzlab").uncheck()
            page.locator("#btn-real-next").click()
            expect(page.locator("#bench-waiting")).to_contain_text(text)
            page.reload()
            page.locator("#compression-benchmark-card > summary").click()
            expect(page.locator("#bench-waiting")).to_contain_text(text)
            page.get_by_role("button", name=stop).click()
            expect(page.locator("#bench-waiting")).to_be_hidden()
            page.reload()
            page.evaluate("refreshBenchmarkHistory()")
            expect(page.locator("#bench-waiting")).to_have_class(re.compile("hidden"))
            self.assert_clean(page)

    def test_benchmark_does_not_start_while_the_job_makes_a_backup(self):
        page = self.open("/backup-jobs", "en")
        page.locator("#compression-benchmark-card > summary").click()
        running = {
            "operation_id": "backup-1",
            "job_id": page.locator("#bench_real_job").input_value(),
            "action": "full_copy_only",
            "state": "running",
        }

        def jobs(route):
            response = route.fetch()
            route.fulfill(response=response, json={**response.json(), "jobs": [running]})

        page.route("**/api/jobs", jobs)
        page.locator("#btn-real-now").click()
        expect(page.locator("#bench-status")).to_contain_text("Click again once it is done")
        expect(page.locator("#bench-waiting")).to_be_hidden()
        self.assert_clean(page)

    def test_waiting_benchmark_explains_a_missing_sample(self):
        waiting = {"id": "op-7", "job_name": "Shop", "problem": "not enough free disk space"}

        def history(route):
            response = route.fetch()
            route.fulfill(response=response, json={**response.json(), "waiting": waiting})

        for lang, step in [("en", "Next step"), ("de", "Nächster Schritt")]:
            page = self.open("/backup-jobs", lang)
            page.route("**/api/benchmark/compression/history", history)
            page.locator("#compression-benchmark-card > summary").click()
            box = page.locator("#bench-waiting")
            for text in [waiting["problem"], step, "operation_id=op-7"]:
                expect(box).to_contain_text(text)
            self.assert_clean(page)

    def test_waiting_benchmark_is_followed_once_it_starts(self):
        page = self.open("/backup-jobs", "en")
        page.locator("#compression-benchmark-card > summary").click()
        page.locator("#bench_include_lzlab").uncheck()
        page.locator("#btn-real-next").click()
        expect(page.locator("#bench-waiting")).to_be_visible()

        def history(route):
            response = route.fetch()
            route.fulfill(response=response, json={**response.json(), "waiting": None})

        def jobs(route):
            response = route.fetch()
            body = response.json()
            started = {
                "operation_id": "bench-1",
                "job_name": "Compression benchmark",
                "action": "restore_test",
                "state": "running",
            }
            route.fulfill(response=response, json={**body, "jobs": [started]})

        page.route("**/api/benchmark/compression/history", history)
        page.route("**/api/jobs", jobs)
        page.route("**/jobs/bench-1", lambda r: r.fulfill(json={"state": "completed"}))
        page.evaluate("refreshLiveJobs(true)")
        expect(page.locator("#bench-waiting")).to_be_hidden()
        expect(page.locator("#bench-status")).to_contain_text("completed")
        self.assert_clean(page)

    def test_matrix_warns_if_real_backups_differ_from_the_test(self):
        backup = {
            "label": "LZLab utf16 L2",
            "database": "Shop",
            "created_at_utc": "2026-12-23T07:00:00Z",
            "size_gb": 137.0,
            "savings_percent": 55.0,
            "expected_savings_percent": 71.0,
            "pack_minutes": 6.3,
            "expected_pack_minutes": 10.0,
        }

        def with_backup(**changes):
            def handle(route):
                response = route.fetch()
                body = response.json()
                body["backups"] = [{**backup, **changes}]
                route.fulfill(response=response, json=body)

            return handle

        for changes, text in [
            ({}, "Vorsicht"),
            (
                {"expected_savings_percent": 56.0, "expected_pack_minutes": 6.0},
                "passt gut",
            ),
        ]:
            page = self.open("/backup-jobs", "de", PHONE)
            page.route("**/api/benchmark/compression/matrix*", with_backup(**changes))
            page.locator("#compression-benchmark-card > summary").click()
            page.get_by_role("button", name="Matrix").first.click()
            expect(page.locator(".bench-backups")).to_contain_text("Shop")
            expect(page.locator("#bench-latest-wrap")).to_contain_text(text)
            overflow = page.evaluate(
                "document.documentElement.scrollWidth - document.documentElement.clientWidth"
            )
            self.assertLessEqual(overflow, 0, "the page scrolls sideways")
            self.assert_clean(page)

    def test_job_form_warns_only_about_unencrypted_lzlab_archives(self):
        page = self.open("/backup-jobs?new=1", "en")
        for archive_format, encrypt, hidden in [
            ("seven_zip", True, True),
            ("lz_lab", True, True),
            ("lz_lab", False, False),
        ]:
            page.evaluate(
                """([format, encrypt]) => {
                  document.getElementById('archive_format').value = format;
                  document.getElementById('job_encrypt').checked = encrypt;
                  syncCompressionFormatUi();
                }""",
                [archive_format, encrypt],
            )
            classes = page.locator("#lzlab-unencrypted-warning").get_attribute("class")
            self.assertEqual("hidden" in classes.split(), hidden, archive_format)
        self.assert_clean(page)


class LoginTests(LabTestCase):
    scenario = "remote-auth-login"

    def test_login_is_required_and_leads_back_to_the_requested_page(self):
        page = self.open("/history", "de", status=401)
        page.locator("#token").fill("wrong-token-for-the-lab")
        page.locator("button[type=submit]").click()
        expect(page.locator("#token")).to_be_visible()
        # The browser itself logs refused requests as console errors.
        self.errors.clear()
        page.locator("#token").fill("db2worm-lab-demo-token-2026")
        page.locator("button[type=submit]").click()
        expect(page.locator("header nav")).to_be_visible()
        self.assertIn("/history", page.url)
        self.assert_clean(page)


# PageChecks has no lab of its own and LabTestCase no tests, so only the classes above run.

if __name__ == "__main__":
    unittest.main()
