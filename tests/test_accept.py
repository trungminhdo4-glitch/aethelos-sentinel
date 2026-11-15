"""A-07: Das woechentliche CA-Update (make-ca) wird gezielt in die Baseline uebernommen, sonst nichts."""
import configparser
import contextlib
import io
import os
import tempfile
import unittest

from sentinel import cli, host
from sentinel.store import Store
from tests.fakeroot import make_root, write

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def _run(*argv):
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        rc = cli.main(list(argv))
    return rc, out.getvalue() + err.getvalue()


class TestAcceptCa(unittest.TestCase):
    def setUp(self):
        self.td = make_root()
        self.r = self.td.name
        write(self.r, "etc/ssl/certs/a.pem", b"A", mode=0o644)
        write(self.r, "etc/ssl/certs/b.pem", b"B", mode=0o644)
        write(self.r, "etc/pki/tls/certs/ca-bundle.crt", b"AB", mode=0o444)
        self.dbd = tempfile.TemporaryDirectory()
        self.db = os.path.join(self.dbd.name, "s.db")
        self.assertEqual(_run("baseline", "--root", self.r, "--db", self.db)[0], 0)

    def tearDown(self):
        self.td.cleanup()
        self.dbd.cleanup()

    def digest(self):
        return Store(self.db).get_meta("digest")

    def test_accepts_ca_changes_but_nothing_else(self):
        write(self.r, "etc/ssl/certs/a.pem", b"A2", mode=0o644)          # geaendert
        os.remove(os.path.join(self.r, "etc/ssl/certs/b.pem"))            # entfernt
        write(self.r, "etc/ssl/certs/c.pem", b"C", mode=0o644)            # neu
        os.chmod(os.path.join(self.r, "etc/pki/tls/certs/ca-bundle.crt"), 0o644)   # make-ca ersetzt die Datei
        write(self.r, "etc/pki/tls/certs/ca-bundle.crt", b"AC", mode=0o444)
        write(self.r, "usr/bin/ls", b"\x7fELF-evil")                      # gehoert NICHT dazu
        rc, out = _run("accept", "ca", "--root", self.r, "--db", self.db)
        self.assertEqual(rc, 0, out)
        self.assertIn("1 neu, 2 geaendert, 1 entfernt", out)
        rc, out = _run("check", "--root", self.r, "--db", self.db, "--json")
        self.assertEqual(rc, 11)
        self.assertIn("/usr/bin/ls", out)
        self.assertNotIn("/etc/ssl", out)
        self.assertNotIn("/etc/pki", out)

    def test_precheck_refuses_pre_existing_change(self):
        # Echttest 2026-11-15 (Snapshot-VM): eine VOR dem Update manipulierte CA-Datei wurde danach mit
        # uebernommen. Der Vorab-Check muss das verhindern, ohne die Baseline anzufassen.
        before = self.digest()
        self.assertEqual(_run("accept", "ca", "--precheck", "--root", self.r, "--db", self.db)[0], 0)
        write(self.r, "etc/ssl/certs/a.pem", b"A-manipuliert", mode=0o644)
        rc, out = _run("accept", "ca", "--precheck", "--root", self.r, "--db", self.db)
        self.assertEqual(rc, 2)
        self.assertIn("/etc/ssl/certs/a.pem", out)
        self.assertEqual(self.digest(), before)

    def test_suid_in_ca_tree_is_refused(self):
        before = self.digest()
        write(self.r, "etc/ssl/certs/evil", b"x", mode=0o4755)
        rc, out = _run("accept", "ca", "--root", self.r, "--db", self.db)
        self.assertEqual(rc, 2)
        self.assertIn("SUID", out)
        self.assertEqual(self.digest(), before)

    def test_unknown_set_is_refused(self):
        before = self.digest()
        with self.assertRaises(SystemExit):                               # argparse: nur 'ca' erlaubt
            _run("accept", "usr", "--root", self.r, "--db", self.db)
        self.assertEqual(self.digest(), before)

    def test_without_baseline_nothing_happens(self):
        db = os.path.join(self.dbd.name, "fehlt.db")
        rc, out = _run("accept", "ca", "--root", self.r, "--db", db)
        self.assertEqual(rc, 0)
        self.assertFalse(os.path.exists(db))


class TestPkiDropIn(unittest.TestCase):
    def test_runs_after_successful_make_ca(self):
        c = configparser.ConfigParser(strict=False, interpolation=None)
        c.optionxform = str
        p = os.path.join(REPO, "systemd", "update-pki.service.d", "sentinel.conf")
        with open(p) as f:
            lines = [l.strip() for l in f if l.startswith(("ExecStartPre=", "ExecStartPost="))]
        # Pre ohne '-': weicht der CA-Baum schon vorher ab, laeuft make-ca gar nicht (Unit failed, Befund bleibt).
        # Post laeuft nur, wenn ExecStart (make-ca) erfolgreich war.
        self.assertEqual(lines, ["ExecStartPre=/usr/bin/sentinel accept ca --precheck",
                                 "ExecStartPost=/usr/bin/sentinel accept ca",
                                 "ExecStartPost=-/usr/bin/sentinel check --checks integrity,accounts"])
        with open(os.path.join(REPO, "systemd", "install.sh")) as f:
            self.assertIn("update-pki.service.d", f.read())


class TestHostHint(unittest.TestCase):
    def test_ca_only_detection(self):
        self.assertTrue(host.ca_only([("/etc/ssl/certs/a.pem", "geaendert"), ("/etc/pki/x", "neu")]))
        self.assertFalse(host.ca_only([("/etc/ssl/certs/a.pem", "geaendert"), ("/usr/bin/ls", "geaendert")]))
        self.assertFalse(host.ca_only([("suid:/etc/ssl/evil", "neu")]))
        self.assertFalse(host.ca_only([]))


if __name__ == "__main__":
    unittest.main()
