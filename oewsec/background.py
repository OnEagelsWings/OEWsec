"""Hintergrundschutz: läuft unsichtbar ab der Anmeldung.

* Echtzeit-Wächter mit lokalem Lernen
* Bedrohungsdaten alle 6 Stunden aktualisieren
* Programm-Update täglich prüfen (Installation nur mit gültiger Signatur)
* Wöchentliche Vollprüfung, Benachrichtigung bei neuen Gefahren
"""

from __future__ import annotations

import json
import os
import threading
import time

from oewsec import intel, updater
from oewsec.audit import run_audit
from oewsec.learning import Learner
from oewsec.monitor import Event, Monitor, notify
from oewsec.system import System

INTEL_EVERY = 6 * 3600
PROGRAM_EVERY = 24 * 3600
AUDIT_EVERY = 7 * 24 * 3600


def log_path(system: System) -> str:
    return os.path.join(intel.data_dir(system), "oewsec.log")


def _state_path(system: System) -> str:
    return os.path.join(intel.data_dir(system), "background.json")


def _single_instance() -> object | None:
    """Benannter Mutex: verhindert, dass der Hintergrundschutz doppelt läuft."""
    try:
        import ctypes

        handle = ctypes.windll.kernel32.CreateMutexW(None, False, "Local\\OEWsecHintergrundschutz")
        if ctypes.windll.kernel32.GetLastError() == 183:  # ERROR_ALREADY_EXISTS
            return None
        return handle
    except Exception:  # noqa: BLE001
        return object()


class Background:
    def __init__(self, system: System, on_event=None, clock=time.time):
        self.system = system
        self.clock = clock
        self.learner = Learner(system)
        self.on_event = on_event
        self.monitor = Monitor(system, self._event, learner=self.learner, on_tick=self.tick)
        try:
            with open(_state_path(system), encoding="utf-8") as fh:
                self.state = json.load(fh)
        except (OSError, ValueError):
            self.state = {}
        self._busy = threading.Lock()

    def _save(self) -> None:
        os.makedirs(os.path.dirname(_state_path(self.system)), exist_ok=True)
        with open(_state_path(self.system), "w", encoding="utf-8") as fh:
            json.dump(self.state, fh, indent=2)

    def log(self, level: str, title: str, detail: str = "") -> None:
        try:
            os.makedirs(os.path.dirname(log_path(self.system)), exist_ok=True)
            with open(log_path(self.system), "a", encoding="utf-8") as fh:
                fh.write(f"{time.strftime('%Y-%m-%d %H:%M:%S')} [{level}] {title}: {detail}\n")
        except OSError:
            pass

    def _event(self, e: Event) -> None:
        self.log(e.level, e.title, e.detail)
        if self.on_event:
            self.on_event(e)

    def _due(self, key: str, every: float) -> bool:
        return self.clock() - self.state.get(key, 0) >= every

    def tick(self) -> None:
        """Wird vom Wächter regelmäßig aufgerufen; startet fällige Aufgaben im Hintergrund."""
        if not self._busy.acquire(blocking=False):
            return

        def work():
            try:
                self.run_due_tasks()
            finally:
                self._busy.release()
        threading.Thread(target=work, daemon=True).start()

    def run_due_tasks(self) -> None:
        if self._due("intel", INTEL_EVERY):
            self.state["intel"] = self.clock()
            r = intel.update(self.system, force=True)
            self.log("info", "Bedrohungsdaten", r.message)
            self._save()
        if self._due("program", PROGRAM_EVERY):
            self.state["program"] = self.clock()
            info = updater.check()
            if info.available:
                info = updater.download_and_install(self.system, info)
                self._event(Event(time.strftime("%H:%M:%S"), "warn", "OEWsec-Update", info.message))
                notify(self.system, "OEWsec-Update", info.message)
            self._save()
        if self._due("audit", AUDIT_EVERY):
            self.state["audit"] = self.clock()
            res = run_audit(self.system, learner=self.learner)
            risks = sorted({f.title for f in res.findings if f.status == "risk"})
            new = sorted(set(risks) - set(self.state.get("known_risks", [])))
            self.state["known_risks"] = risks
            self.log("info", "Wöchentliche Prüfung", f"{len(risks)} Gefahr(en)")
            if new:
                notify(self.system, f"OEWsec: {len(new)} neue Gefahr(en)", "; ".join(new)[:240])
            self._save()

    def run(self) -> int:
        if _single_instance() is None:
            return 0
        updater.cleanup_old()
        intel.ensure_loaded(self.system)
        self.log("info", "Hintergrundschutz gestartet",
                 f"Bedrohungsdaten {intel.K.INTEL_INFO.get('version')}, Lernphase: "
                 + (f"noch {self.learner.days_left()} Tag(e)" if self.learner.in_learning() else "beendet"))
        self.tick()
        try:
            self.monitor.run()
        finally:
            self.learner.save()
        return 0
