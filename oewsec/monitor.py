"""Echtzeit-Wächter: meldet sofort, wenn sich etwas Spionage-Relevantes ändert.

Leichte Prüfungen (nur Registry/Datei) laufen alle paar Sekunden:
Kamera/Mikrofon in Benutzung, neue Autostart-Einträge, Proxy, neue
Stammzertifikate, Änderung der hosts-Datei.
Schwere Prüfungen (PowerShell) laufen seltener: neue Fernwartungs-/Spyware-
Prozesse und neu geöffnete Netzwerk-Ports.
"""

from __future__ import annotations

import hashlib
import threading
import time
from dataclasses import dataclass
from typing import Callable

from oewsec import knowledge as K
from oewsec.checks import (
    autostart_entries,
    capability_usage,
    hosts_path,
    match_spyware,
    proxy_state,
    user_root_cert_thumbprints,
)
from oewsec.system import System


@dataclass
class Event:
    time: str
    level: str  # "risk" | "warn" | "info"
    title: str
    detail: str


def light_snapshot(system: System) -> dict:
    snap = {}
    for cap in ("webcam", "microphone"):
        snap[cap] = {u["path"] or u["app"] for u in capability_usage(system, cap) if u["active"]}
    snap["autostart"] = {f"{e['name']} → {e['command']}" for e in autostart_entries(system)}
    snap["proxy"] = proxy_state(system)
    snap["rootcerts"] = set(user_root_cert_thumbprints(system))
    text = system.read_text(hosts_path(system)) or ""
    snap["hosts"] = hashlib.sha256(text.encode("utf-8", "replace")).hexdigest()
    return snap


def heavy_snapshot(system: System) -> dict:
    snap: dict = {"spy": set(), "listen": set()}
    procs = system.processes()
    names = {p.pid: p.name for p in procs}
    for p in procs:
        n = p.name.lower()
        label = K.REMOTE_ACCESS_PROCESSES.get(n) or K.SPYWARE_PROCESSES.get(n) or match_spyware(n)
        if label:
            snap["spy"].add(f"{label}: {p.name} ({p.path or 'Pfad unbekannt'})")
    for c in system.tcp_connections():
        if c.state.lower() == "listen" and not c.local_address.startswith(("127.", "::1")):
            snap["listen"].add(f"Port {c.local_port} – {names.get(c.pid, f'PID {c.pid}')}")
    return snap


_CAP_LABEL = {"webcam": "Kamera", "microphone": "Mikrofon"}


def diff(old: dict, new: dict) -> list[Event]:
    ts = time.strftime("%H:%M:%S")
    ev: list[Event] = []
    for cap in ("webcam", "microphone"):
        if cap in new:
            for app in sorted(new[cap] - old.get(cap, set())):
                ev.append(Event(ts, "warn", f"{_CAP_LABEL[cap]} wurde eingeschaltet", app))
            for app in sorted(old.get(cap, set()) - new[cap]):
                ev.append(Event(ts, "info", f"{_CAP_LABEL[cap]} wieder aus", app))
    if "autostart" in new:
        for entry in sorted(new["autostart"] - old.get("autostart", set())):
            ev.append(Event(ts, "risk", "Neuer Autostart-Eintrag", entry))
    if "proxy" in new and new["proxy"] != old.get("proxy"):
        ev.append(Event(ts, "risk" if new["proxy"] else "info", "Proxy-Einstellung geändert", new["proxy"] or "Proxy entfernt"))
    if "rootcerts" in new:
        for t in sorted(new["rootcerts"] - old.get("rootcerts", set())):
            ev.append(Event(ts, "risk", "Neues Stammzertifikat installiert (kann HTTPS mitlesen)", t))
    if "hosts" in new and old.get("hosts") and new["hosts"] != old["hosts"]:
        ev.append(Event(ts, "risk", "hosts-Datei wurde verändert", "Webseiten könnten umgeleitet werden."))
    if "spy" in new:
        for s in sorted(new["spy"] - old.get("spy", set())):
            ev.append(Event(ts, "risk", "Fernwartungs-/Überwachungs-Programm gestartet", s))
    if "listen" in new:
        for s in sorted(new["listen"] - old.get("listen", set())):
            port = int(s.split()[1]) if s.split()[1].isdigit() else 0
            level = "risk" if port in K.SUSPICIOUS_LISTEN_PORTS else "info"
            ev.append(Event(ts, level, "Neuer offener Netzwerk-Port", s))
    return ev


def notify(system: System, title: str, text: str) -> None:
    """Windows-Benachrichtigung (Toast) – best effort, ohne Zusatzmodule."""
    if not system.is_windows:
        return
    t = title.replace("'", "''")[:120]
    b = text.replace("'", "''")[:240]
    script = (
        "[Windows.UI.Notifications.ToastNotificationManager, Windows.UI.Notifications, ContentType = WindowsRuntime] > $null;"
        "$x = [Windows.UI.Notifications.ToastNotificationManager]::GetTemplateContent([Windows.UI.Notifications.ToastTemplateType]::ToastText02);"
        f"$n = $x.GetElementsByTagName('text'); $n.Item(0).AppendChild($x.CreateTextNode('{t}')) > $null;"
        f"$n.Item(1).AppendChild($x.CreateTextNode('{b}')) > $null;"
        "$app = '{1AC14E77-02E7-4E5D-B744-2EB1AE5198B7}\\WindowsPowerShell\\v1.0\\powershell.exe';"
        "[Windows.UI.Notifications.ToastNotificationManager]::CreateToastNotifier($app).Show([Windows.UI.Notifications.ToastNotification]::new($x))"
    )
    threading.Thread(target=system.powershell, args=(script, 20), daemon=True).start()


class Monitor:
    def __init__(self, system: System, on_event: Callable[[Event], None], interval: float = 3.0,
                 heavy_every: int = 10, toast: bool = True):
        self.system = system
        self.on_event = on_event
        self.interval = interval
        self.heavy_every = max(1, heavy_every)
        self.toast = toast
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None

    def _emit(self, events: list[Event]) -> None:
        for e in events:
            self.on_event(e)
            if self.toast and e.level in ("risk", "warn"):
                notify(self.system, f"OEWsec: {e.title}", e.detail)

    def run(self) -> None:
        state = light_snapshot(self.system)
        try:
            state.update(heavy_snapshot(self.system))
        except Exception:  # noqa: BLE001
            pass
        # Was beim Start schon läuft, einmal melden:
        self._emit(diff({}, {k: state[k] for k in ("webcam", "microphone", "spy") if k in state}))
        tick = 0
        while not self._stop.wait(self.interval):
            tick += 1
            try:
                new = light_snapshot(self.system)
                if tick % self.heavy_every == 0:
                    new.update(heavy_snapshot(self.system))
                self._emit(diff(state, new))
                state.update(new)
            except Exception as exc:  # noqa: BLE001
                self.on_event(Event(time.strftime("%H:%M:%S"), "info", "Wächter: Prüfung fehlgeschlagen", str(exc)[:200]))

    def start(self) -> None:
        self._stop.clear()
        self._thread = threading.Thread(target=self.run, daemon=True)
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()

    @property
    def running(self) -> bool:
        return bool(self._thread and self._thread.is_alive() and not self._stop.is_set())
