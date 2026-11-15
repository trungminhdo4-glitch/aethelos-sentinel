"""Dauerbetrieb (sentinel watch / sentinel-watch.service):
- inotify auf alle Integritaets-Pfade: relevante Aenderung -> nach kurzer Ruhepause (debounce) voller Check
- alle INTERVAL Sekunden die Live-Checks (Dienste, Netz, Journal, Ressourcen, Boot)
"""
from __future__ import annotations

import contextlib
import fnmatch
import io
import os
import signal
import sys
import time

from sentinel import config
from sentinel.inotify import OVERFLOW, Inotify

DEBOUNCE = 2.0
INTERVAL = 15.0
LIVE = ("services", "network", "logs", "resources", "boot")


class Scheduler:
    """Reine Zeitlogik, ohne Uhr: 'full' nach Ereignis + Ruhepause, sonst 'live' im festen Abstand."""

    def __init__(self, debounce=DEBOUNCE, interval=INTERVAL, now=0.0):
        self.debounce, self.interval = debounce, interval
        self.last_event = None
        self.last_live = now
        self.retry_full_at = None

    def event(self, now: float) -> None:
        self.last_event = now

    def due(self, now: float):
        if self.retry_full_at is not None:
            # A failed integrity check must not postpone the live-check clock.
            if now - self.last_live >= self.interval:
                return "live"
            if now >= self.retry_full_at:
                return "full"
        elif self.last_event is not None and now - self.last_event >= self.debounce:
            return "full"
        if now - self.last_live >= self.interval:
            return "live"
        return None

    def ran(self, kind: str, now: float) -> None:
        if kind in ("full", "paths"):
            self.last_event = None
            self.retry_full_at = None
        if kind != "paths":                   # ein voller Lauf enthaelt die Live-Checks, ein Pfad-Lauf nicht
            self.last_live = now

    def failed(self, kind: str, now: float) -> None:
        """Throttle retries without treating a failed full check as completed."""
        if kind in ("full", "paths"):
            self.retry_full_at = now + self.interval
        else:
            self.last_live = now              # retry live checks at their normal interval

    def timeout(self, now: float) -> float:
        t = self.last_live + self.interval - now
        if self.retry_full_at is not None:
            t = min(t, self.retry_full_at - now)
        elif self.last_event is not None:
            t = min(t, self.last_event + self.debounce - now)
        return max(0.0, t)


class TargetWatcher:
    """Beobachtet config.TARGETS unter root und meldet nur Pfade, die der Integritaets-Check auch erfasst."""

    def __init__(self, root: str, targets=config.TARGETS, exclude=config.EXCLUDE):
        self.root, self.targets, self.exclude = root, targets, exclude
        self.ino = Inotify()
        self.count = 0
        for top in sorted({t for t, _ in targets}):
            base = os.path.join(root, top)
            if os.path.isdir(base):
                self.count += self.ino.add_tree(base)

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.ino.close()

    def is_relevant(self, rel: str) -> bool:
        if rel in self.exclude:
            return False
        name = os.path.basename(rel)
        return any((rel + "/").startswith(top + "/") and fnmatch.fnmatch(name, pat) for top, pat in self.targets)

    def relevant(self, timeout: float) -> list[str]:
        """Relevante Pfade aus einem inotify-Lesevorgang; der Scheduler verwaltet die Ruhepause."""
        out: dict[str, None] = {}
        for path, _mask in self.ino.read(timeout):
            if path == OVERFLOW:
                out[OVERFLOW] = None
                continue
            rel = os.path.relpath(path, self.root)
            if self.is_relevant(rel):
                out[rel] = None
        return list(out)


def _check(root: str, db: str, kind: str) -> int:
    from sentinel import cli
    args = ["check", "--root", root, "--db", db]
    if kind == "live":
        args += ["--checks", ",".join(LIVE)]
    out = io.StringIO()
    with contextlib.redirect_stdout(out):
        rc = cli.main(args)
    if rc != 0:                                    # Befunde ins Journal (stdout der Unit), OK-Laeufe still
        print(out.getvalue().rstrip(), flush=True)
    return rc


def check_paths(root: str, db: str, changed) -> int:
    """A-06: nur die geaenderten Pfade gegen die Baseline pruefen, die uebrigen Integritaets-Befunde
    aus dem letzten Lauf uebernehmen. Ergebnis = was ein voller integrity+accounts-Lauf melden wuerde
    (fuer alle Pfade, die inotify sieht; SUID ausserhalb der Ziele deckt weiter der Timer ab).
    Overflow, kein Vorlauf oder Vorlauf gegen eine andere Baseline (Digest) -> voller Check."""
    from sentinel import cli
    from sentinel.checks import accounts, integrity
    from sentinel.model import Finding, Severity, exit_code
    from sentinel.scan import scan_paths
    from sentinel.store import Store

    changed = list(changed)
    st = Store(db)
    prev = st.latest_by_check().get("integrity")
    if OVERFLOW in changed or prev is None:
        st.close()
        return _check(root, db, "full")
    try:
        b = st.load_baseline()
    except ValueError as e:
        print(f"sentinel: {e}", file=sys.stderr, flush=True)
        return cli.EXIT_INTERNAL
    if b is None:
        print(f"sentinel: keine Baseline in {db}", file=sys.stderr, flush=True)
        return cli.EXIT_INTERNAL
    base, _, meta = b
    # Vorlauf gegen eine andere Baseline: seine Befunde gelten nicht mehr. Bewusst der Digest, nicht die Zeit:
    # ein langer voller Check kann die alte Baseline laden und erst NACH der neuen fertig werden (e2e, A-02-Lauf).
    if prev.get("baseline") != meta["digest"]:
        st.close()
        return _check(root, db, "full")
    res = scan_paths(root, changed)
    if res.errors:
        print("sentinel: Pruefung unvollstaendig, nicht lesbar:\n  " + "\n  ".join(res.errors[:20]), file=sys.stderr, flush=True)
        return cli.EXIT_INTERNAL
    affected = set(res.entries)
    for rel in changed:
        affected.add(rel)
        affected.update(k for k in base if k.startswith(rel + "/"))
    sub_base = {k: v for k, v in base.items() if k in affected}
    fresh = integrity.check(sub_base, set(), res.entries, set())
    kept = [Finding(f["check"], Severity[f["severity"]], f["subject"], f["evidence"], f["first_seen"])
            for f in prev["findings"] if f["subject"].lstrip("/") not in affected]
    try:
        acc = accounts.check(root)
    except OSError as e:
        print(f"sentinel: Konten-Pruefung nicht moeglich: {e}", file=sys.stderr, flush=True)
        return cli.EXIT_INTERNAL
    findings = kept + fresh + acc
    rc = exit_code(findings)
    names = ["integrity", "accounts"]
    st.record_run(findings, rc, names, baseline=meta["digest"])
    st.close()
    if os.path.realpath(root) == "/":
        cli._journal(findings, rc, names)
    if rc != 0:
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            cli._print_table([f.to_dict() for f in findings], rc)
        print(out.getvalue().rstrip(), flush=True)
    return rc


def main(root: str, db: str, interval: float = INTERVAL, debounce: float = DEBOUNCE) -> int:
    if not os.path.exists(db):
        print(f"sentinel watch: keine Datenbank {db} (zuerst: sudo sentinel baseline)", file=sys.stderr)
        return 2
    stop = []
    signal.signal(signal.SIGTERM, lambda *a: stop.append(1))
    with TargetWatcher(root) as w:
        print(f"sentinel watch: {w.count} Verzeichnisse beobachtet, Live-Checks alle {interval:.0f} s", flush=True)
        sched = Scheduler(debounce, interval, now=time.monotonic())
        if _check(root, db, "full") == 2:
            print("sentinel watch: initialer Check fehlgeschlagen (exit 2)", file=sys.stderr, flush=True)
            return 2
        sched.ran("full", time.monotonic())
        pending: set[str] = set()
        while not stop:
            changed = w.relevant(sched.timeout(time.monotonic()))
            if changed:
                print(f"sentinel watch: Aenderung: {', '.join('/' + c for c in changed[:5])}"
                      + (f" (+{len(changed) - 5})" if len(changed) > 5 else ""), flush=True)
                pending.update(changed)
                sched.event(time.monotonic())
            kind = sched.due(time.monotonic())
            if kind:
                if kind == "full" and pending:          # Ereignis: nur die geaenderten Pfade (A-06)
                    rc = check_paths(root, db, sorted(pending))
                    kind = "full" if OVERFLOW in pending else "paths"
                    pending.clear()
                else:
                    rc = _check(root, db, kind)
                if rc == 2:
                    print("sentinel watch: Check fehlgeschlagen (exit 2)", file=sys.stderr, flush=True)
                    sched.failed(kind, time.monotonic())
                else:
                    sched.ran(kind, time.monotonic())
    return 0
