"""Programm-Updates über GitHub Releases.

Ein neues Programm wird nur installiert, wenn
* das Programm als EXE läuft,
* in trust.py ein öffentlicher Schlüssel hinterlegt ist und
* die heruntergeladene EXE mit genau diesem Schlüssel signiert ist.
Andernfalls meldet OEWsec die neue Version nur und verlinkt die Release-Seite –
ein unsigniertes, selbst austauschendes Programm wäre selbst ein Einfallstor.
"""

from __future__ import annotations

import json
import os
import re
import sys
from dataclasses import dataclass
from typing import Callable

from oewsec import __version__, ed25519, trust
from oewsec.intel import data_dir, fetch
from oewsec.selfinfo import is_frozen
from oewsec.system import System

ASSET = "OEWsec.exe"
CLI_ASSET = "oewsec-cli.exe"


def version_tuple(v: str) -> tuple[int, ...]:
    return tuple(int(x) for x in re.findall(r"\d+", v or "")[:4])


@dataclass
class UpdateInfo:
    available: bool
    latest: str = ""
    url: str = ""
    message: str = ""
    installed: bool = False


def check(fetcher: Callable[..., bytes] = fetch) -> UpdateInfo:
    try:
        rel = json.loads(fetcher(trust.RELEASES_API, max_bytes=2 * 1024 * 1024))
    except Exception as exc:  # noqa: BLE001
        return UpdateInfo(False, message=f"Update-Prüfung fehlgeschlagen: {exc}")
    tag = str(rel.get("tag_name") or "")
    if not tag or rel.get("draft") or rel.get("prerelease"):
        return UpdateInfo(False, message="Keine veröffentlichte Version gefunden.")
    if version_tuple(tag) <= version_tuple(__version__):
        return UpdateInfo(False, tag, message=f"OEWsec ist aktuell ({__version__}).")
    return UpdateInfo(True, tag, str(rel.get("html_url") or ""),
                      f"Neue Version {tag} verfügbar (installiert: {__version__}).")


def _assets(fetcher) -> dict[str, str]:
    rel = json.loads(fetcher(trust.RELEASES_API, max_bytes=2 * 1024 * 1024))
    return {a.get("name"): a.get("browser_download_url") for a in rel.get("assets", []) if a.get("name")}


def download_and_install(system: System, info: UpdateInfo, fetcher: Callable[..., bytes] = fetch,
                         target: str | None = None) -> UpdateInfo:
    """Neue EXE laden, Signatur prüfen und die laufende EXE ersetzen (wirksam beim nächsten Start)."""
    if not trust.PUBLIC_KEY_HEX:
        info.message += " Automatische Installation ist erst nach Einrichtung des Signierschlüssels möglich – bitte manuell laden."
        return info
    target = target or (sys.executable if is_frozen() else None)
    if not target:
        info.message += " (Quellcode-Version: bitte per git aktualisieren.)"
        return info
    name = os.path.basename(target)
    asset_name = CLI_ASSET if name.lower() == CLI_ASSET else ASSET
    try:
        assets = _assets(fetcher)
        exe_url, sig_url = assets.get(asset_name), assets.get(asset_name + ".sig")
        if not exe_url or not sig_url:
            raise RuntimeError("Release enthält keine signierte EXE")
        content = fetcher(exe_url, max_bytes=300 * 1024 * 1024, timeout=300)
        sig = fetcher(sig_url, max_bytes=4096).decode("ascii", "replace")
        if not ed25519.verify_content(trust.PUBLIC_KEY_HEX, "program", content, sig):
            raise RuntimeError("Signatur der neuen Version ist UNGÜLTIG – Installation abgebrochen")
        stage_dir = os.path.join(data_dir(system), "update")
        os.makedirs(stage_dir, exist_ok=True)
        staged = os.path.join(stage_dir, f"{info.latest}-{asset_name}")
        with open(staged, "wb") as fh:
            fh.write(content)
        old = target + ".old"
        if os.path.exists(old):
            os.remove(old)
        os.replace(target, old)  # Windows erlaubt das Umbenennen einer laufenden EXE
        try:
            os.replace(staged, target)
        except OSError:
            os.replace(old, target)
            raise
        info.installed = True
        info.message = f"Version {info.latest} installiert (Signatur geprüft). Wirksam nach dem nächsten Start."
    except Exception as exc:  # noqa: BLE001
        info.message = f"Update nicht installiert: {exc}"
    return info


def cleanup_old(target: str | None = None) -> None:
    target = target or (sys.executable if is_frozen() else None)
    if target and os.path.exists(target + ".old"):
        try:
            os.remove(target + ".old")
        except OSError:
            pass
