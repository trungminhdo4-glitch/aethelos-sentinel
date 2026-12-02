import unittest

from host.selftest_rows import render


class HostSelftestRows(unittest.TestCase):
    def setUp(self):
        self.rows = [dict(id=f"F{i}", desc="Probe", exit=11, severity="CRIT",
                          exit_after=0, result="PASS") for i in range(1, 9)]

    def test_complete_report(self):
        self.assertEqual(len(render(self.rows, 0).splitlines()), 8)
        self.rows[0]["result"] = "FAIL"
        self.assertIn("FAIL", render(self.rows, 1))

    def test_exit_must_agree(self):
        for status in (1, 2, 255):
            with self.assertRaises(ValueError):
                render(self.rows, status)

    def test_reject_incomplete_or_duplicate_evidence(self):
        for bad in ([], self.rows[:-1], [self.rows[0]] * 8):
            with self.assertRaises(ValueError):
                render(bad, 0)

    def test_malformed_row(self):
        for field, value in (("desc", "line\nbreak"), ("exit", True), ("result", "SKIP")):
            with self.subTest(field=field), self.assertRaises(ValueError):
                render([dict(self.rows[0], **{field: value}), *self.rows[1:]], 0)
