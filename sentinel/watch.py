"""Dauerbetrieb (sentinel watch / sentinel-watch.service):
- inotify auf alle Integritaets-Pfade: relevante Aenderung -> nach kurzer Ruhepause (debounce) Pruefung
  genau dieser Pfade (A-06), beim Start einmal voll; Datei-Pruefungen laufen als eigener Prozess (A-08)
- sofort und dann alle INTERVAL Sekunden die Live-Checks (Dienste, Journal, Ressourcen, Boot) und getrennt
  davon der Netz-Check, jeweils als eigener Prozess: ein langsames DNS (gemessen 10 s je Anfrage) haelt
  weder die Dienst-Befunde noch inotify auf (A-08, 2026-12-02)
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
LIVE = ("services", "logs", "resources", "boot")
NET = ("network",)
BEATS = ("live", "net")      # Takt-Jobs, je hoechstens einer zugleich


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
        self.last_beat = {k: None for k in BEATS}   # None = sofort faellig
        self.running: set[str] = set()              # laufende Takt-Jobs
        self.pending: set[str] = set()
        self.in_flight_paths: list[str] | None = None
        self.retry_files_at: float | None = None
        self.busy = False
        self.full_needed = True

    def changes(self, paths, now: float) -> None:
        self.pending.update(paths)
        self.last_event = now

    def done(self, kind: str = "files") -> None:
        if kind == "files":
            self.in_flight_paths = None
            self.retry_files_at = None
            self.busy = False
        else:
            self.running.discard(kind)

    def failed(self, kind: str = "files", now: float = 0.0) -> None:
        """Throttle retries after an internal error (exit 2) without dropping pending file checks."""
        if kind == "files":
            if self.in_flight_paths is None:
                self.full_needed = True
            else:
                self.pending.update(self.in_flight_paths)
            self.in_flight_paths = None
            self.retry_files_at = now + self.interval
            self.busy = False
        else:
            self.running.discard(kind)
            self.last_beat[kind] = now

    def actions(self, now: float) -> list:
        acts = []
        if not self.busy:
            if self.retry_files_at is not None:
                if now >= self.retry_files_at:
                    if self.full_needed:
                        acts.append(("files", None))
                        self.in_flight_paths = None
                        self.pending, self.last_event = set(), None
                        self.full_needed, self.retry_files_at, self.busy = False, None, True
                    elif self.pending:
                        paths = sorted(self.pending)
                        acts.append(("files", paths))
                        self.in_flight_paths = paths
                        self.pending, self.last_event, self.retry_files_at, self.busy = set(), None, None, True
                    else:
                        self.retry_files_at = None
            elif self.full_needed:
                acts.append(("files", None))
                self.in_flight_paths = None
                self.full_needed, self.busy = False, True
            elif self.pending and self.last_event is not None and now - self.last_event >= self.debounce:
                paths = sorted(self.pending)
                acts.append(("files", paths))
                self.in_flight_paths = paths
                self.pending, self.last_event, self.busy = set(), None, True
        for kind in BEATS:                 # ein noch laufender Takt-Job wird nicht verdoppelt, sondern danach nachgeholt
            last = self.last_beat[kind]
            if kind not in self.running and (last is None or now - last >= self.interval):
                acts.append((kind,))
                self.last_beat[kind] = now
                self.running.add(kind)
        return acts

    def timeout(self, now: float) -> float:
        idle = [self.last_beat[k] for k in BEATS if k not in self.running]
        t = min((0.0 if last is None else last + self.interval - now) for last in idle) if idle else self.interval
        if self.busy or self.running:
            t = min(t, 0.5)               # Ende des Datei-Jobs zeitnah bemerken
        elif self.retry_files_at is not None:
            t = min(t, self.retry_files_at - now)
        elif self.full_needed:
            t = 0.0
        elif self.pending and self.last_event is not None:
            t = min(t, self.last_event + self.debounce - now)
        return max(0.0, t)


# Kindprozess fuer alle Jobs: gleiche Paketwurzel wie der Watcher, isoliert (-I), Pfade als JSON auf stdin
_CHILD = ("import json, sys; sys.path.insert(0, sys.argv[1]); from sentinel import watch; "
          "sys.exit(watch.child_job(sys.argv[2], sys.argv[3], sys.argv[4], json.load(sys.stdin)))")


def child_job(kind: str, root: str, db: str, paths) -> int:
    return files_job(root, db, paths) if kind == "files" else _check(root, db, kind)


def files_job(root: str, db: str, paths) -> int:
    """None = voller integrity+accounts-Lauf, sonst nur diese Pfade (check_paths)."""
    return _check(root, db, "files") if paths is None else check_paths(root, db, paths)


def spawn_files(root: str, db: str, paths, stdout=None) -> subprocess.Popen:
    return spawn_job("files", root, db, paths, stdout)


def spawn_job(kind: str, root: str, db: str, paths=None, stdout=None) -> subprocess.Popen:
    pkg = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    p = subprocess.Popen([sys.executable, "-I", "-c", _CHILD, pkg, kind, root, db],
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
        """Relevante Pfade aus einem inotify-Lesevorgang; Plan sammelt sie bis zur Ruhepause."""
        out: dict[str, None] = {}
        for path, _mask in self.ino.read(timeout):
            if path == OVERFLOW:
                out[OVERFLOW] = None
                continue
            rel = os.path.relpath(path, self.root).replace("\\", "/")
            if self.is_relevant(rel):
                out[rel] = None
        return list(out)


def _check(root: str, db: str, kind: str) -> int:
    from sentinel import cli
    args = ["check", "--root", root, "--db", db]
    if kind == "live":
        args += ["--checks", ",".join(LIVE)]
    elif kind == "net":
        args += ["--checks", ",".join(NET)]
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


_LABEL = {"files": "Datei-Pruefung", "live": "Live-Check", "net": "Netz-Check"}


def stop_jobs(jobs, grace=10.0):
    """Reap every direct child, including checks that ignore SIGTERM."""
    deadline = time.monotonic() + grace
    for job in jobs:
        if job.poll() is None:
            job.terminate()
    for job in jobs:
        try:
            job.wait(timeout=max(0.0, deadline - time.monotonic()))
        except subprocess.TimeoutExpired:
            job.kill()
            job.wait()


def main(root: str, db: str, interval: float = INTERVAL, debounce: float = DEBOUNCE) -> int:
    if not os.path.exists(db):
        print(f"sentinel watch: keine Datenbank {db} (zuerst: sudo sentinel baseline)", file=sys.stderr)
        return 2
    stop = []
    signal.signal(signal.SIGTERM, lambda *a: stop.append(1))
    jobs: dict[str, subprocess.Popen] = {}
    with TargetWatcher(root) as w:
        print(f"sentinel watch: {w.count} Verzeichnisse beobachtet, Live-Checks alle {interval:.0f} s, "
              f"Pruefungen in eigenen Prozessen (Dateien, Live, Netz)", flush=True)
        plan = Plan(debounce, interval, now=time.monotonic())
        initial_files = True

        def reap() -> int:
            nonlocal initial_files
            for kind, job in list(jobs.items()):
                if job.poll() is None:
                    continue
                rc = job.returncode
                del jobs[kind]
                if rc == 2:
                    if kind == "files" and initial_files:
                        print("sentinel watch: initialer Check fehlgeschlagen (exit 2)", file=sys.stderr, flush=True)
                        return 2
                    print(f"sentinel watch: {_LABEL[kind]} fehlgeschlagen (exit 2)", file=sys.stderr, flush=True)
                    plan.failed(kind, time.monotonic())
                else:
                    if kind == "files":
                        initial_files = False
                    plan.done(kind)
            return 0

        try:
            while not stop:
                if reap() == 2:
                    return 2
                for act in plan.actions(time.monotonic()):
                    jobs[act[0]] = spawn_job(act[0], root, db, act[1] if len(act) > 1 else None)
                if reap() == 2:
                    return 2
                if stop:
                    break
                changed = w.relevant(plan.timeout(time.monotonic()))
                if changed:
                    print(f"sentinel watch: Aenderung: {', '.join('/' + c for c in changed[:5])}"
                          + (f" (+{len(changed) - 5})" if len(changed) > 5 else ""), flush=True)
                    plan.changes(changed, time.monotonic())
        finally:
            stop_jobs(jobs.values())
    return 0
