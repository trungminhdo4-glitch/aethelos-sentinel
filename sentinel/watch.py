"""Dauerbetrieb (sentinel watch / sentinel-watch.service):
- inotify auf alle Integritaets-Pfade: relevante Aenderung -> nach kurzer Ruhepause (debounce) Pruefung
  genau dieser Pfade (A-06), beim Start einmal voll; Datei-Pruefungen laufen als eigener Prozess (A-08)
- sofort und dann alle INTERVAL Sekunden die Live-Checks (Dienste, Netz, Journal, Ressourcen, Boot),
  auch waehrend eine Datei-Pruefung laeuft
"""
from __future__ import annotations

import contextlib
import fnmatch
import io
import json
import os
import signal
import subprocess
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


class Plan:
    """Entscheidungslogik des Watchers ohne Uhr und Prozesse (A-08). Datei-Pruefungen (integrity+accounts)
    laufen als eigener Prozess, hoechstens einer zugleich: beim Start einmal voll, danach fuer gesammelte
    Pfade nach der Ruhepause. Live-Checks laufen sofort beim Start und dann im festen Takt, auch waehrend
    ein Datei-Job laeuft (vorher blockierte ein voller Scan sie bis zu ~26 s, e2e-Wackler)."""

    def __init__(self, debounce=DEBOUNCE, interval=INTERVAL, now=0.0):
        self.debounce, self.interval = debounce, interval
        self.last_event = None
        self.last_live = None            # None = sofort faellig
        self.pending: set[str] = set()
        self.busy = False
        self.full_needed = True

    def changes(self, paths, now: float) -> None:
        self.pending.update(paths)
        self.last_event = now

    def done(self) -> None:
        self.busy = False

    def actions(self, now: float) -> list:
        acts = []
        if not self.busy:
            if self.full_needed:
                acts.append(("files", None))
                self.full_needed, self.busy = False, True
            elif self.pending and self.last_event is not None and now - self.last_event >= self.debounce:
                acts.append(("files", sorted(self.pending)))
                self.pending, self.last_event, self.busy = set(), None, True
        if self.last_live is None or now - self.last_live >= self.interval:
            acts.append(("live",))
            self.last_live = now
        return acts

    def timeout(self, now: float) -> float:
        t = 0.0 if self.last_live is None else self.last_live + self.interval - now
        if self.busy:
            t = min(t, 0.5)               # Ende des Datei-Jobs zeitnah bemerken
        elif self.pending and self.last_event is not None:
            t = min(t, self.last_event + self.debounce - now)
        return max(0.0, t)


# Kindprozess fuer Datei-Jobs: gleiche Paketwurzel wie der Watcher, isoliert (-I), Pfade als JSON auf stdin
_CHILD = ("import json, sys; sys.path.insert(0, sys.argv[1]); from sentinel import watch; "
          "sys.exit(watch.files_job(sys.argv[2], sys.argv[3], json.load(sys.stdin)))")


def files_job(root: str, db: str, paths) -> int:
    """None = voller integrity+accounts-Lauf, sonst nur diese Pfade (check_paths)."""
    return _check(root, db, "files") if paths is None else check_paths(root, db, paths)


def spawn_files(root: str, db: str, paths, stdout=None) -> subprocess.Popen:
    pkg = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    p = subprocess.Popen([sys.executable, "-I", "-c", _CHILD, pkg, root, db],
                         stdin=subprocess.PIPE, stdout=stdout, text=True)
    p.stdin.write(json.dumps(paths))
    p.stdin.close()
    return p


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
    elif kind == "files":
        args += ["--checks", "integrity,accounts"]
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
        return _check(root, db, "files")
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
        return _check(root, db, "files")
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
    job = None
    with TargetWatcher(root) as w:
        print(f"sentinel watch: {w.count} Verzeichnisse beobachtet, Live-Checks alle {interval:.0f} s, "
              f"Datei-Pruefungen im eigenen Prozess", flush=True)
        plan = Plan(debounce, interval, now=time.monotonic())
        try:
            while not stop:
                changed = w.relevant(plan.timeout(time.monotonic()))
                if changed:
                    print(f"sentinel watch: Aenderung: {', '.join('/' + c for c in changed[:5])}"
                          + (f" (+{len(changed) - 5})" if len(changed) > 5 else ""), flush=True)
                    plan.changes(changed, time.monotonic())
                if job is not None and job.poll() is not None:
                    if job.returncode == 2:
                        print("sentinel watch: Datei-Pruefung fehlgeschlagen (exit 2)", file=sys.stderr, flush=True)
                    job = None
                    plan.done()
                for act in plan.actions(time.monotonic()):
                    if act[0] == "files":
                        job = spawn_files(root, db, act[1])
                    elif _check(root, db, "live") == 2:
                        print("sentinel watch: Live-Check fehlgeschlagen (exit 2)", file=sys.stderr, flush=True)
        finally:
            if job is not None and job.poll() is None:
                job.terminate()
                job.wait(10)
    return 0
