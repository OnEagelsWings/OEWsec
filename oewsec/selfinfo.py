"""Angaben über OEWsec selbst (eigener Autostart-Eintrag, Aufrufbefehl)."""

from __future__ import annotations

import ntpath
import os
import sys

from oewsec.system import HKCU, System

RUN_KEY = r"Software\Microsoft\Windows\CurrentVersion\Run"
RUN_NAME = "OEWsec Hintergrundschutz"


def is_frozen() -> bool:
    return bool(getattr(sys, "frozen", False))


def background_command() -> str:
    """Befehl, mit dem der Hintergrundschutz bei der Anmeldung startet (ohne Konsolenfenster)."""
    if is_frozen():
        exe = sys.executable
        if ntpath.basename(exe).lower() == "oewsec-cli.exe":
            sibling = ntpath.join(ntpath.dirname(exe), "OEWsec.exe")
            exe = sibling if os.path.isfile(sibling) else exe
        return f'"{exe}" background'
    pyw = ntpath.join(ntpath.dirname(sys.executable), "pythonw.exe")
    if not os.path.isfile(pyw):
        pyw = sys.executable
    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    return f'"{pyw}" -c "import sys; sys.path.insert(0, r\'{root}\'); from oewsec.cli import main; sys.exit(main([\'background\']))"'


def autostart_installed(system: System) -> bool:
    return system.reg_get(HKCU, RUN_KEY, RUN_NAME) is not None


def install_autostart(system: System) -> str:
    cmd = background_command()
    system.reg_set(HKCU, RUN_KEY, RUN_NAME, cmd, "sz")
    return cmd


def uninstall_autostart(system: System) -> None:
    system.reg_delete(HKCU, RUN_KEY, RUN_NAME)


def is_own_autostart(system: System, entry: dict) -> bool:
    """Nur der exakt von uns geschriebene Eintrag wird ausgenommen – nicht alles, was sich 'OEWsec' nennt."""
    return (entry.get("hive") == HKCU and entry.get("path", "").lower() == RUN_KEY.lower()
            and entry.get("name") == RUN_NAME and entry.get("command") == background_command())
