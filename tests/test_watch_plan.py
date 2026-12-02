"""A-08: Live-Checks duerfen nicht hinter einer langen Datei-Pruefung warten (e2e-Wackler, gemessen:
nach dem Boot ~26 s ohne Dienst-Ergebnis). Datei-Pruefungen laufen in einem eigenen Prozess."""
import contextlib
import io
import os
import signal
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

from sentinel import cli, watch
from sentinel.store import Store
from tests.fakeroot import make_root, write


class TestShutdown(unittest.TestCase):
    def test_reaps_stubborn_and_cooperative_children(self):
        stubborn = "import signal,time; signal.signal(signal.SIGTERM,signal.SIG_IGN); print('ready',flush=True); time.sleep(20)"
        with subprocess.Popen([sys.executable, "-c", stubborn], stdout=subprocess.PIPE) as first:
            with subprocess.Popen([sys.executable, "-c", "import time; time.sleep(20)"]) as second:
                try:
                    self.assertEqual(first.stdout.readline(), b"ready\n")
                    watch.stop_jobs([first, second], grace=0.1)
                    self.assertEqual(first.returncode, -signal.SIGKILL)
                    self.assertEqual(second.returncode, -signal.SIGTERM)
                finally:
                    for child in (first, second):
                        if child.poll() is None:
                            child.kill()


class TestPlan(unittest.TestCase):
    def setUp(self):
        self.p = watch.Plan(debounce=2, interval=15, now=0)

    def finish_beats(self):
        self.p.done("live")
        self.p.done("net")

    def test_start_runs_files_live_and_net_at_once(self):
        self.assertEqual(self.p.actions(0), [("files", None), ("live",), ("net",)])

    def test_live_keeps_its_beat_while_files_job_runs(self):
        self.p.actions(0)                                   # files-Job laeuft ab jetzt
        self.finish_beats()
        self.p.changes(["usr/bin/ls"], 1)
        self.assertEqual(self.p.actions(5), [])             # kein zweiter Datei-Job parallel
        self.assertEqual(self.p.actions(15), [("live",), ("net",)])   # Takt bleibt trotz laufendem Job
        self.finish_beats()
        self.assertEqual(self.p.actions(29), [])
        self.assertEqual(self.p.actions(30), [("live",), ("net",)])

    def test_slow_network_check_does_not_hold_the_live_checks(self):
        # Gemessen 2026-12-02: DNS 10 s je Anfrage, der Netz-Check brauchte > 15 s und hielt
        # im selben Prozess Dienste/Journal an ("sshd wieder gruen" 34 s statt <= 30 s).
        self.p.actions(0)
        self.p.done()
        self.p.done("live")                                 # net haengt noch
        self.assertEqual(self.p.actions(15), [("live",)])   # kein zweiter Netz-Lauf parallel
        self.p.done("live")
        self.assertEqual(self.p.actions(30), [("live",)])
        self.p.done("net")
        self.assertEqual(self.p.actions(31), [("net",)])    # ueberfaellig: sofort nach dem Ende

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
        self.finish_beats()
        self.p.changes(["usr/bin/ls"], 20)
        self.assertEqual(self.p.actions(21), [("live",), ("net",)])   # Takt faellig, Datei-Job noch nicht
        self.assertEqual(self.p.actions(22), [("files", ["usr/bin/ls"])])

    def test_timeout(self):
        self.p.actions(0)
        self.assertLessEqual(self.p.timeout(1), 0.5)        # Jobs laufen: oft nach dem Prozessende schauen
        self.p.done()
        self.p.done("live")
        self.assertLessEqual(self.p.timeout(1), 0.5)        # net laeuft noch
        self.p.done("net")
        self.assertEqual(self.p.timeout(1), 14)
        self.p.changes(["usr/bin/ls"], 1)
        self.assertEqual(self.p.timeout(1), 2)


class TestCheckKinds(unittest.TestCase):
    def test_live_and_net_split_the_live_checks(self):
        with patch.object(cli, "main", return_value=0) as m:
            watch._check("/r", "/d", "live")
            watch._check("/r", "/d", "net")
        live, net = (c.args[0][c.args[0].index("--checks") + 1].split(",") for c in m.call_args_list)
        self.assertNotIn("network", live)
        self.assertEqual(net, ["network"])
        self.assertEqual(sorted(live + net), sorted(watch.LIVE + watch.NET))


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
