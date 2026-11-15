"""A-02: root fuehrt nur noch eine root-eigene Release-Kopie aus, nie Code aus ~agent oder dem aktuellen Ordner."""
import os
import stat
import subprocess
import sys
import tempfile
import unittest

from sentinel.scan import wanted

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
WRAPPERS = ("sentinel", "sentinel-fault", "sentinel-selftest", "sentinel-demo")


class TestWrappers(unittest.TestCase):
    def test_wrappers_isolated_and_use_release_copy(self):
        for w in WRAPPERS:
            with open(os.path.join(REPO, "bin", w)) as f:
                src = f.read()
            self.assertIn("python3 -I ", src, w)                  # kein cwd/PYTHONPATH/User-site im sys.path
            self.assertIn('"/usr/lib/sentinel"', src, w)
            self.assertNotIn("/home/", src, w)

    def test_isolated_wrapper_ignores_module_in_cwd(self):
        # Verhalten, nicht nur Text: gleicher Aufruf wie im Wrapper, mit einer praeparierten json.py im cwd
        with tempfile.TemporaryDirectory() as d:
            with open(os.path.join(d, "json.py"), "w") as f:
                f.write("raise SystemExit('HIJACK')\n")
            r = subprocess.run([sys.executable, "-I", "-c", "import json; print('ok')"], cwd=d,
                               capture_output=True, text=True)
            self.assertEqual((r.returncode, r.stdout.strip()), (0, "ok"))


class TestTargets(unittest.TestCase):
    def test_release_copy_watched_dev_tree_not(self):
        self.assertTrue(wanted("usr/lib/sentinel/sentinel/cli.py"))
        self.assertTrue(wanted("usr/lib/sentinel/sentinel/__pycache__/cli.cpython-314.pyc"))
        self.assertFalse(wanted("home/agent/sentinel/sentinel/cli.py"))   # agent darf dort frei entwickeln


class TestInstallLib(unittest.TestCase):
    def test_installs_package_readonly_and_precompiled(self):
        with tempfile.TemporaryDirectory() as dest:
            r = subprocess.run(["sh", os.path.join(REPO, "systemd", "install-lib.sh"), dest],
                               capture_output=True, text=True)
            self.assertEqual(r.returncode, 0, r.stderr)
            lib = os.path.join(dest, "usr/lib/sentinel")
            self.assertTrue(os.path.isfile(os.path.join(lib, "sentinel/cli.py")))
            self.assertTrue(os.path.isfile(os.path.join(lib, "REVISION")))
            self.assertFalse(os.path.exists(os.path.join(lib, "tests")))     # nur das Paket, keine Tests/Tools
            pyc = os.listdir(os.path.join(lib, "sentinel/__pycache__"))
            self.assertTrue(any(p.startswith("cli.") for p in pyc))           # root muss zur Laufzeit nichts schreiben
            for dirpath, dirnames, filenames in os.walk(lib):
                for n in dirnames + filenames:
                    m = os.lstat(os.path.join(dirpath, n)).st_mode
                    self.assertFalse(m & (stat.S_IWGRP | stat.S_IWOTH), os.path.join(dirpath, n))
            # zweiter Lauf ersetzt sauber (kein Rest der alten Kopie, kein .new)
            open(os.path.join(lib, "sentinel", "alt.py"), "w").close()
            r = subprocess.run(["sh", os.path.join(REPO, "systemd", "install-lib.sh"), dest],
                               capture_output=True, text=True)
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertFalse(os.path.exists(os.path.join(lib, "sentinel", "alt.py")))
            self.assertEqual(sorted(os.listdir(os.path.join(dest, "usr/lib"))), ["sentinel", "sentinel.prev"])


if __name__ == "__main__":
    unittest.main()
