"""A-08: Live-Checks duerfen nicht hinter einer langen Datei-Pruefung warten (e2e-Wackler, gemessen:
nach dem Boot ~26 s ohne Dienst-Ergebnis). Datei-Pruefungen laufen in einem eigenen Prozess."""
import contextlib
import io
import os
import tempfile
import unittest
from unittest.mock import patch

from sentinel import cli, watch
from sentinel.store import Store
from tests.fakeroot import make_root, write


class TestPlan(unittest.TestCase):
    def setUp(self):
        self.p = watch.Plan(debounce=2, interval=15, now=0)

    def test_start_runs_files_and_live_at_once(self):
        self.assertEqual(self.p.actions(0), [("files", None), ("live",)])

    def test_live_keeps_its_beat_while_files_job_runs(self):
        self.p.actions(0)                                   # files-Job laeuft ab jetzt
        self.p.changes(["usr/bin/ls"], 1)
        self.assertEqual(self.p.actions(5), [])             # kein zweiter Datei-Job parallel
        self.assertEqual(self.p.actions(15), [("live",)])   # Takt bleibt trotz laufendem Job
        self.assertEqual(self.p.actions(29), [])
        self.assertEqual(self.p.actions(30), [("live",)])

    def test_pending_paths_run_after_job_finishes(self):
        self.p.actions(0)
        self.p.changes(["usr/bin/ls"], 1)
        self.p.changes(["etc/passwd", "usr/bin/ls"], 2)
        self.p.done()
        self.assertEqual(self.p.actions(5), [("files", ["etc/passwd", "usr/bin/ls"])])
        self.p.done()
        self.assertEqual(self.p.actions(6), [])

    def test_debounce_when_idle(self):
        self.p.actions(0)
        self.p.done()
        self.p.changes(["usr/bin/ls"], 20)
        self.assertEqual(self.p.actions(21), [("live",)])   # live faellig (letzter bei 0), Datei-Job noch nicht
        self.assertEqual(self.p.actions(22), [("files", ["usr/bin/ls"])])

    def test_timeout(self):
        self.p.actions(0)
        self.assertLessEqual(self.p.timeout(1), 0.5)        # Job laeuft: oft nach dem Prozessende schauen
        self.p.done()
        self.assertEqual(self.p.timeout(1), 14)
        self.p.changes(["usr/bin/ls"], 1)
        self.assertEqual(self.p.timeout(1), 2)


class TestTargetWatcher(unittest.TestCase):
    def test_returns_after_one_batch_even_when_more_events_are_ready(self):
        with tempfile.TemporaryDirectory() as root, patch.object(watch, "Inotify") as inotify:
            first = os.path.join(root, "usr/bin/ls")
            second = os.path.join(root, "usr/bin/cat")
            read = inotify.return_value.read
            read.side_effect = [
                [(first, 0), (first, 0), (os.path.join(root, "var/log/ignored"), 0), (watch.OVERFLOW, 0)],
                [(second, 0)],
                [],
            ]
            with watch.TargetWatcher(root, targets=[("usr/bin", "*")]) as watcher:
                self.assertEqual(watcher.relevant(0.5), ["usr/bin/ls", watch.OVERFLOW])
                read.assert_called_once_with(0.5)
                self.assertEqual(watcher.relevant(0), ["usr/bin/cat"])


class TestFilesJob(unittest.TestCase):
    """Der Datei-Job laeuft wirklich als eigener Prozess und schreibt sein Ergebnis in die DB."""

    def setUp(self):
        self.td = make_root()
        self.r = self.td.name
        self.dbd = tempfile.TemporaryDirectory()
        self.db = os.path.join(self.dbd.name, "s.db")
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(cli.main(["baseline", "--root", self.r, "--db", self.db]), 0)

    def tearDown(self):
        self.td.cleanup()
        self.dbd.cleanup()

    def _integrity_subjects(self):
        return {f["subject"] for f in Store(self.db).latest_by_check()["integrity"]["findings"]}

    def run_job(self, paths):
        with open(os.devnull, "w") as sink:
            return watch.spawn_files(self.r, self.db, paths, stdout=sink).wait(60)

    def test_full_then_paths_in_child_process(self):
        write(self.r, "usr/bin/ls", b"\x7fELF-evil")
        self.assertEqual(self.run_job(None), 11)                     # voll
        self.assertEqual(self._integrity_subjects(), {"/usr/bin/ls"})
        write(self.r, "usr/bin/ls", b"\x7fELF-ls")                  # Original zurueck
        self.assertEqual(self.run_job(["usr/bin/ls"]), 0)            # inkrementell
        self.assertEqual(self._integrity_subjects(), set())


if __name__ == "__main__":
    unittest.main()
