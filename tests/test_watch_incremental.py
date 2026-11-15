"""A-06: Watch prueft bei Ereignissen nur die geaenderten Pfade. Massstab ist immer der volle Check:
nach jedem Schritt muessen inkrementelles und volles Ergebnis gleich sein."""
import contextlib
import io
import os
import shutil
import tempfile
import unittest

from sentinel import cli, watch
from sentinel.inotify import OVERFLOW
from sentinel.store import Store
from tests.fakeroot import make_root, write

KEY = ("check", "severity", "subject", "evidence")


def _quiet(fn, *a):
    with contextlib.redirect_stdout(io.StringIO()):
        return fn(*a)


class TestIncremental(unittest.TestCase):
    def setUp(self):
        self.td = make_root()
        self.r = self.td.name
        self.dbdir = tempfile.TemporaryDirectory(prefix="sentinel-db-")
        self.db = os.path.join(self.dbdir.name, "s.db")
        self.assertEqual(_quiet(cli.main, ["baseline", "--root", self.r, "--db", self.db]), 0)
        self.assertEqual(_quiet(cli.main, ["check", "--root", self.r, "--db", self.db]), 0)

    def tearDown(self):
        self.td.cleanup()
        self.dbdir.cleanup()

    def _integrity(self, db):
        latest = Store(db).latest_by_check()
        return {tuple(f[k] for k in KEY) for c in ("integrity", "accounts") for f in latest.get(c, {}).get("findings", [])}

    def _full(self):
        """Voller Check auf einer Kopie der DB, damit die inkrementelle Kette unbeeinflusst bleibt."""
        copy = self.db + ".full"
        shutil.copy(self.db, copy)
        rc = _quiet(cli.main, ["check", "--root", self.r, "--db", copy])
        return rc, self._integrity(copy)

    def step(self, changed):
        rc = _quiet(watch.check_paths, self.r, self.db, changed)
        full_rc, full = self._full()
        self.assertEqual(self._integrity(self.db), full)
        self.assertEqual(rc, full_rc)
        return rc, full

    def test_modify_then_undo_keeps_unrelated_finding(self):
        p = os.path.join(self.r, "usr/bin/ls")
        with open(p, "rb") as f:
            orig = f.read()
        write(self.r, "usr/bin/ls", b"\x7fELF-evil")
        rc, fs = self.step(["usr/bin/ls"])
        self.assertEqual(rc, 11)
        self.assertTrue(any(s == "/usr/bin/ls" and sev == "CRIT" for _, sev, s, _ in fs))
        write(self.r, "etc/hostname", b"other\n", mode=0o755)      # zweiter, unabhaengiger Befund (WARN)
        self.step(["etc/hostname"])
        write(self.r, "usr/bin/ls", orig)                          # Undo nur von ls
        rc, fs = self.step(["usr/bin/ls"])
        self.assertEqual(rc, 10)                                   # hostname-Befund bleibt sichtbar
        self.assertEqual({s for _, _, s, _ in fs}, {"/etc/hostname"})

    def test_deleted_file_and_new_dir(self):
        os.remove(os.path.join(self.r, "usr/sbin/sshd"))
        self.step(["usr/sbin/sshd"])
        write(self.r, "usr/libexec/neu/helper", b"\x7fELF")
        rc, fs = self.step(["usr/libexec/neu"])                    # inotify meldet oft nur das neue Verzeichnis
        self.assertIn("/usr/libexec/neu/helper", {s for _, _, s, _ in fs})

    def test_removed_dir_reports_its_baseline_files(self):
        write(self.r, "usr/libexec/pkg/a", b"\x7fELF-a")
        _quiet(cli.main, ["baseline", "--root", self.r, "--db", self.db])
        shutil.rmtree(os.path.join(self.r, "usr/libexec/pkg"))
        rc, fs = self.step(["usr/libexec/pkg"])
        self.assertIn("/usr/libexec/pkg/a", {s for _, _, s, _ in fs})

    def test_new_suid_file_in_target_is_crit(self):
        write(self.r, "usr/bin/rootme", b"\x7fELF", mode=0o4755)
        rc, _ = self.step(["usr/bin/rootme"])
        self.assertEqual(rc, 11)

    def test_accounts_rechecked(self):
        with open(os.path.join(self.r, "etc/passwd"), "a") as f:
            f.write("toor:x:0:0::/root:/bin/bash\n")
        rc, _ = self.step(["etc/passwd"])
        self.assertEqual(rc, 11)

    def test_irrelevant_path_changes_nothing(self):
        write(self.r, "usr/lib/python3/README.txt", b"doku")
        rc, fs = self.step(["usr/lib/python3/README.txt"])
        self.assertEqual((rc, fs), (0, set()))

    def test_new_baseline_invalidates_carried_findings(self):
        # e2e-Befund A-06: Befunde gegen eine ALTE Baseline duerfen nach "sentinel baseline" nicht weiterleben
        write(self.r, "usr/sbin/sshd", b"\x7fELF-neu")
        self.assertEqual(_quiet(cli.main, ["check", "--root", self.r, "--db", self.db]), 11)
        _quiet(cli.main, ["baseline", "--root", self.r, "--db", self.db])   # neuer Soll-Zustand, kein check danach
        rc, fs = self.step(["usr/bin/bash"])                       # Ereignis an ganz anderer Stelle
        self.assertEqual((rc, fs), (0, set()))

    def test_run_against_old_baseline_finishing_late_is_not_trusted(self):
        # e2e-Befund (A-02-Lauf): ein voller Check laedt Baseline A, scannt lange, speichert NACH dem Anlegen
        # von Baseline B. Sein Zeitstempel ist juenger als B, seine Befunde gelten trotzdem nur fuer A.
        write(self.r, "usr/sbin/sshd", b"\x7fELF-neu")
        self.assertEqual(_quiet(cli.main, ["check", "--root", self.r, "--db", self.db]), 11)
        _quiet(cli.main, ["baseline", "--root", self.r, "--db", self.db])
        st = Store(self.db)
        with st.db:
            st.db.execute("UPDATE runs SET ts='2999-01-01T00:00:00+00:00'")   # "fertig nach der Baseline"
        st.close()
        rc, fs = self.step(["usr/bin/bash"])
        self.assertEqual((rc, fs), (0, set()))

    def test_overflow_falls_back_to_full(self):
        write(self.r, "usr/bin/ls", b"\x7fELF-evil")              # ohne Pfad gemeldet: nur ein voller Scan sieht es
        rc, _ = self.step([OVERFLOW])
        self.assertEqual(rc, 11)


class TestSchedulerPaths(unittest.TestCase):
    def test_paths_run_keeps_live_schedule(self):
        s = watch.Scheduler(debounce=2, interval=15, now=0)
        s.event(10)
        self.assertEqual(s.due(12), "full")
        s.ran("paths", 12)
        self.assertIsNone(s.due(13))
        self.assertEqual(s.due(15), "live")                        # Live-Takt laeuft weiter (letzter live bei 0)


if __name__ == "__main__":
    unittest.main()
