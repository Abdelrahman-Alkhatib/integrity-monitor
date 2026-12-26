import hashlib
import os
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
from monitor import practice  # noqa: E402
from monitor.scan import Policy, PolicyError, describe  # noqa: E402
from monitor.store import Store, TamperError  # noqa: E402
from monitor.watch import Monitor  # noqa: E402

POLICY = (ROOT / "policy.toml").read_text(encoding="utf-8")


class Base(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.place = Path(temporary.name)
        self.root = self.place / "server"
        practice.build(self.root)
        self.store = Store(self.place / "records")
        self.m = Monitor(self.root, self.store, Policy(POLICY))
        self.m.create()

    def do(self, name):
        practice.ACTIONS[name][1](self.root)
        return {c["path"]: c for c in self.m.check()["changes"]}


class Detection(Base):
    def test_untouched_folder_reports_nothing(self):
        self.assertEqual(self.m.check()["changes"], [])

    def test_hashes_match_hashlib(self):
        for path, f in self.m.state["files"].items():
            self.assertEqual(f["sha256"], hashlib.sha256((self.root / path).read_bytes()).hexdigest())

    def test_setting_change_shows_the_lines(self):
        c = self.do("setting")["config/server.conf"]
        self.assertEqual((c["kind"], c["severity"]), ("modified", "high"))
        self.assertIn("-allow_uploads = no", c["diff"])
        self.assertIn("+allow_uploads = yes", c["diff"])

    def test_new_script_in_the_website_is_critical(self):
        self.assertEqual(self.do("script")["www/health.php"]["severity"], "critical")

    def test_hidden_change_is_noticed_although_size_and_date_are_the_same(self):
        path = self.root / "bin/gardend.exe"
        before = path.stat()
        c = self.do("program")["bin/gardend.exe"]
        self.assertEqual((path.stat().st_size, path.stat().st_mtime_ns), (before.st_size, before.st_mtime_ns))
        self.assertTrue(c["faked"])

    def test_logs_may_grow_but_not_be_rewritten(self):
        self.assertEqual(self.do("grow"), {})
        self.assertIn("logs/access.log", self.do("log"))

    def test_longer_log_with_changed_beginning_is_reported(self):
        log = self.root / "logs/access.log"
        log.write_bytes(b"X" + log.read_bytes()[1:] + b"more\n")
        self.assertEqual([c["path"] for c in self.m.check()["changes"]], ["logs/access.log"])

    def test_move_and_delete(self):
        c = self.do("move")
        self.assertEqual(c["docs/archive/old-notes.txt"]["from_path"], "docs/old-notes.txt")
        self.assertEqual(self.do("delete")["www/about.html"]["kind"], "removed")

    def test_ignored_files_are_left_out(self):
        (self.root / "cache").mkdir()
        (self.root / "cache/x").write_text("x")
        (self.root / "note.tmp").write_text("x")
        self.assertEqual(self.m.check()["changes"], [])

    @unittest.skipIf(os.name == "nt", "Windows does not keep these permissions")
    def test_permission_change(self):
        (self.root / "config/users.ini").chmod(0o666)
        self.assertEqual(self.m.check()["changes"][0]["kind"], "permissions")

    @unittest.skipIf(os.name == "nt", "links need extra rights on Windows")
    def test_links_are_recorded_and_not_followed(self):
        outside = self.place / "outside"
        outside.mkdir()
        (outside / "private.txt").write_text("x")
        (self.root / "way-out").symlink_to(outside)
        paths = [c["path"] for c in self.m.check()["changes"]]
        self.assertEqual(paths, ["way-out"])


class Records(Base):
    def test_each_change_is_written_once(self):
        self.do("page")
        n = len(self.store.entries())
        self.m.check()
        self.assertEqual(len(self.store.entries()), n)
        practice.reset(self.root)
        self.m.check()
        self.assertEqual(self.store.entries()[-1]["event"], "back to the approved state")

    def test_edited_baseline_is_refused(self):
        text = self.store.state_file.read_text()
        real = self.m.state["files"]["bin/backup.exe"]["sha256"]
        self.store.state_file.write_text(text.replace(real, "0" * 64))
        with self.assertRaises(TamperError):
            self.m.check()
        with self.assertRaises(TamperError):
            Monitor(self.root, self.store, Policy(POLICY))

    def test_old_baseline_put_back_is_noticed_while_running(self):
        old = self.store.state_file.read_text()
        self.do("page")
        self.store.state_file.write_text(old)
        with self.assertRaises(TamperError):
            self.m.check()

    def test_journal_edits_removals_and_swaps_are_found(self):
        self.do("page")
        self.do("setting")
        good = self.store.journal_file.read_text().splitlines()
        self.assertTrue(self.store.verify()["ok"])
        for bad in (good[:-1], good[1:], [good[0], good[2], good[1]], [good[0], good[1].replace("medium", "low"), good[2]], good + [good[-1]], ["[]", *good[1:]], ["{", *good[1:]], []):
            self.store.journal_file.write_text("\n".join(bad) + "\n")
            self.assertFalse(self.store.verify()["ok"], bad[:1])

    def test_missing_key_is_not_replaced(self):
        self.store.key_file.unlink()
        with self.assertRaises(TamperError):
            Store(self.store.folder)

    def test_records_may_not_be_inside_the_watched_folder(self):
        with self.assertRaises(ValueError):
            Monitor(self.root, Store(self.root / "records"), Policy(POLICY))


class Approving(Base):
    def test_approval_needs_a_reason_and_a_waiting_change(self):
        self.do("page")
        for paths, reason in ((["www/index.html"], " "), ([], "ok"), (["www/style.css"], "ok")):
            with self.assertRaises(ValueError):
                self.m.approve(paths, reason)

    def test_only_the_chosen_change_is_accepted(self):
        self.do("page")
        self.do("setting")
        left = self.m.approve(["www/index.html"], "New meeting day")["changes"]
        self.assertEqual([c["path"] for c in left], ["config/server.conf"])
        self.assertTrue(self.store.verify()["ok"])

    def test_move_can_be_approved(self):
        self.do("move")
        self.assertEqual(self.m.approve(["docs/archive/old-notes.txt"], "Tidy")["changes"], [])


class Running(Base):
    def test_watching_notices_a_change_by_itself(self):
        self.m.policy.interval = 0.2
        self.m.start()
        self.addCleanup(self.m.stop)
        practice.ACTIONS["script"][1](self.root)
        until = time.time() + 5
        while time.time() < until and not self.m.changes:
            time.sleep(0.05)
        self.assertEqual(self.m.changes[0]["path"], "www/health.php")

    def test_bad_policies_are_refused(self):
        for text in ("", "a =", 'interval = 0.01\n[[rule]]\nmatch=["*"]\nseverity="low"', '[[rule]]\nmatch=["*"]\nseverity="huge"', '[[rule]]\nmatch="*"\nseverity="low"'):
            with self.assertRaises(PolicyError, msg=text):
                Policy(text)

    def test_text_is_kept_only_for_small_text_files(self):
        self.assertIn("text", describe(self.root / "www/index.html", 65536))
        self.assertNotIn("text", describe(self.root / "www/index.html", 10))
        self.assertNotIn("text", describe(self.root / "bin/backup.exe", 65536))

    def test_command_line(self):
        run = lambda *a: subprocess.run([sys.executable, str(ROOT / "app.py"), *map(str, a)], capture_output=True, text=True, encoding="utf-8")  # noqa: E731
        store = self.place / "cli"
        self.assertEqual(run("check", self.root, "--store", store).returncode, 2)
        self.assertFalse(store.exists())
        self.assertEqual(run("init", self.root, "--store", store).returncode, 0)
        self.assertEqual(run("check", self.root, "--store", store).returncode, 0)
        practice.ACTIONS["script"][1](self.root)
        r = run("check", self.root, "--store", store)
        self.assertEqual(r.returncode, 1)
        self.assertIn("www/health.php", r.stdout)
        self.assertEqual(run("verify", "--store", store).returncode, 0)
        journal = store / "journal.jsonl"
        journal.write_text(journal.read_text().replace("critical", "low"))
        self.assertEqual(run("verify", "--store", store).returncode, 1)


if __name__ == "__main__":
    unittest.main()
