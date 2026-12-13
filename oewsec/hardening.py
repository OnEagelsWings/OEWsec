"""Härtungsmaßnahmen: Katalog, Anwenden mit Sicherung, Rückgängigmachen.

Jede Änderung wird vorher gesichert (alter Wert und Typ, oder "war nicht
vorhanden"). ``restore`` stellt genau diesen Zustand wieder her.
"""

from __future__ import annotations

import json
import os
import time
from dataclasses import dataclass, field
from typing import Iterable

from oewsec.model import Fix, PsChange, RegChange
from oewsec.system import HKCU, HKLM, System


def _le(limit: int):
    return lambda v: isinstance(v, int) and v <= limit


# ---------------------------------------------------------------------------
# Katalog der Datenschutz-Maßnahmen. Die Datenschutzprüfung meldet jede
# Maßnahme, die noch nicht umgesetzt ist, als Befund.
# ---------------------------------------------------------------------------
CATALOG: list[Fix] = [
    Fix(
        "telemetry",
        "Diagnosedaten an Microsoft minimieren",
        "Setzt die Richtlinie 'AllowTelemetry' auf das Minimum (Enterprise: aus; Home/Pro: nur erforderliche Daten).",
        [RegChange(HKLM, r"SOFTWARE\Policies\Microsoft\Windows\DataCollection", "AllowTelemetry", 0, ok=_le(1))],
    ),
    Fix(
        "diagtrack",
        "Telemetrie-Dienst 'DiagTrack' deaktivieren",
        "Der Dienst 'Benutzererfahrung und Telemetrie im verbundenen Modus' sendet Nutzungsdaten. Er wird deaktiviert (Starttyp 4).",
        [RegChange(HKLM, r"SYSTEM\CurrentControlSet\Services\DiagTrack", "Start", 4, missing_ok=True)],
    ),
    Fix(
        "advertising-id",
        "Werbe-ID abschalten",
        "Apps können über die Werbe-ID ein Profil über Sie bilden.",
        [RegChange(HKCU, r"Software\Microsoft\Windows\CurrentVersion\AdvertisingInfo", "Enabled", 0)],
    ),
    Fix(
        "tailored-experiences",
        "Personalisierte Angebote aus Diagnosedaten abschalten",
        "Microsoft nutzt sonst Diagnosedaten für Tipps und Werbung.",
        [RegChange(HKCU, r"Software\Microsoft\Windows\CurrentVersion\Privacy", "TailoredExperiencesWithDiagnosticDataEnabled", 0)],
    ),
    Fix(
        "activity-history",
        "Aktivitätsverlauf nicht speichern/hochladen",
        "Windows protokolliert sonst geöffnete Programme, Dateien und Webseiten.",
        [
            RegChange(HKLM, r"SOFTWARE\Policies\Microsoft\Windows\System", "PublishUserActivities", 0),
            RegChange(HKLM, r"SOFTWARE\Policies\Microsoft\Windows\System", "UploadUserActivities", 0),
        ],
    ),
    Fix(
        "recall",
        "Windows Recall (Bildschirm-Schnappschüsse) abschalten",
        "Recall speichert regelmäßig Bildschirmfotos samt Texten – ein Spion im eigenen System.",
        [RegChange(HKCU, r"Software\Policies\Microsoft\Windows\WindowsAI", "DisableAIDataAnalysis", 1)],
    ),
    Fix(
        "recall-feature",
        "Recall-Funktion systemweit sperren",
        "Verhindert, dass Recall auf diesem PC aktiviert werden kann.",
        [RegChange(HKLM, r"SOFTWARE\Policies\Microsoft\Windows\WindowsAI", "AllowRecallEnablement", 0)],
    ),
    Fix(
        "typing-data",
        "Tipp- und Freihanddaten nicht sammeln",
        "Windows sammelt sonst Eingaben, um 'Ihr Wörterbuch' zu verbessern.",
        [
            RegChange(HKCU, r"Software\Microsoft\InputPersonalization", "RestrictImplicitTextCollection", 1),
            RegChange(HKCU, r"Software\Microsoft\InputPersonalization", "RestrictImplicitInkCollection", 1),
            RegChange(HKCU, r"Software\Microsoft\InputPersonalization\TrainedDataStore", "HarvestContacts", 0),
        ],
    ),
    Fix(
        "online-speech",
        "Online-Spracherkennung abschalten",
        "Sprachaufnahmen werden sonst zur Erkennung an Microsoft gesendet.",
        [RegChange(HKCU, r"Software\Microsoft\Speech_OneCore\Settings\OnlineSpeechPrivacy", "HasAccepted", 0)],
    ),
    Fix(
        "feedback",
        "Feedback-Anfragen abschalten",
        "Windows fragt sonst regelmäßig nach Feedback und sendet es mit Diagnosedaten.",
        [RegChange(HKCU, r"Software\Microsoft\Siuf\Rules", "NumberOfSIUFInPeriod", 0)],
    ),
    Fix(
        "web-search",
        "Websuche im Startmenü abschalten",
        "Alles, was Sie ins Startmenü tippen, geht sonst auch an Bing.",
        [RegChange(HKCU, r"Software\Policies\Microsoft\Windows\Explorer", "DisableSearchBoxSuggestions", 1)],
    ),
    Fix(
        "clipboard",
        "Zwischenablage-Verlauf und Cloud-Zwischenablage abschalten",
        "Kopierte Passwörter und Texte bleiben sonst im Verlauf gespeichert bzw. werden geräteübergreifend synchronisiert.",
        [
            RegChange(HKLM, r"SOFTWARE\Policies\Microsoft\Windows\System", "AllowClipboardHistory", 0),
            RegChange(HKLM, r"SOFTWARE\Policies\Microsoft\Windows\System", "AllowCrossDeviceClipboard", 0),
        ],
    ),
    Fix(
        "location",
        "Standortzugriff für alle Apps sperren",
        "Verhindert, dass Apps Ihren Standort abfragen. Achtung: Karten/Wetter funktionieren dann eingeschränkt.",
        [RegChange(HKLM, r"SOFTWARE\Microsoft\Windows\CurrentVersion\CapabilityAccessManager\ConsentStore\location",
                   "Value", "Deny", kind="sz")],
        recommended=False,
        severity="info",
    ),
    # --- Fernzugriff -----------------------------------------------------
    Fix(
        "remote-assistance",
        "Remoteunterstützung abschalten",
        "Über die Remoteunterstützung kann jemand Ihren Bildschirm sehen und steuern.",
        [RegChange(HKLM, r"SYSTEM\CurrentControlSet\Control\Remote Assistance", "fAllowToGetHelp", 0)],
        category="remote",
    ),
    Fix(
        "rdp",
        "Remotedesktop (RDP) abschalten",
        "Ist RDP aktiv, kann man sich aus dem Netzwerk an diesem PC anmelden.",
        [RegChange(HKLM, r"SYSTEM\CurrentControlSet\Control\Terminal Server", "fDenyTSConnections", 1, missing_ok=True)],
        category="remote",
        severity="risk",
    ),
    # --- Schutzfunktionen -------------------------------------------------
    Fix(
        "uac",
        "Benutzerkontensteuerung (UAC) einschalten",
        "Ohne UAC können Programme unbemerkt Administratorrechte erhalten. Wirksam nach Neustart.",
        [RegChange(HKLM, r"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System", "EnableLUA", 1, missing_ok=True)],
        category="defense",
        severity="risk",
    ),
    Fix(
        "uac-prompt",
        "UAC-Nachfrage für Administratoren einschalten",
        "Bei Einstellung 0 erhalten Programme Adminrechte ohne jede Nachfrage.",
        [RegChange(HKLM, r"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System", "ConsentPromptBehaviorAdmin", 5,
                   ok=lambda v: v != 0, missing_ok=True)],
        category="defense",
        severity="risk",
    ),
    Fix(
        "smb1",
        "Veraltetes SMBv1-Protokoll abschalten",
        "SMBv1 ist unsicher und wurde u. a. von WannaCry ausgenutzt.",
        [RegChange(HKLM, r"SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters", "SMB1", 0, missing_ok=True)],
        category="network",
    ),
]

CATALOG_BY_ID = {f.id: f for f in CATALOG}


def fix_state(system: System, fix: Fix) -> tuple[bool, list[str]]:
    """(umgesetzt?, Liste der aktuellen Werte für die Anzeige)."""
    done = True
    evidence: list[str] = []
    for ch in fix.changes:
        if isinstance(ch, RegChange):
            cur = system.reg_get(ch.hive, ch.path, ch.name)
            evidence.append(f"{ch.location} = {'(nicht gesetzt)' if cur is None else cur!r}")
            if not ch.is_satisfied(cur):
                done = False
    return done, evidence


# ---------------------------------------------------------------------------
# Anwenden und Rückgängigmachen
# ---------------------------------------------------------------------------
def backup_dir(system: System) -> str:
    base = system.env("LOCALAPPDATA") or os.path.join(os.path.expanduser("~"), ".local", "share")
    return os.path.join(base, "OEWsec", "backups")


@dataclass
class ApplyResult:
    applied: list[str] = field(default_factory=list)
    skipped: list[str] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)
    backup_file: str | None = None


def apply_fixes(system: System, fixes: Iterable[Fix], dry_run: bool = False, directory: str | None = None) -> ApplyResult:
    result = ApplyResult()
    entries: list[dict] = []
    admin = system.is_admin()
    for fix in fixes:
        if fix.needs_admin and not admin and not dry_run:
            result.errors.append(f"{fix.title}: Administratorrechte erforderlich")
            continue
        changed = False
        for ch in fix.changes:
            if isinstance(ch, RegChange):
                before = system.reg_get_with_kind(ch.hive, ch.path, ch.name)
                cur = None if before is None else before[0]
                # Bereits sicher (oder fehlt und der Windows-Standard ist sicher):
                # nichts anlegen – z. B. keinen Dienstschlüssel für einen
                # Dienst, den es gar nicht gibt.
                if ch.value is not None and ch.is_satisfied(cur):
                    continue
                if ch.value is None and before is None:
                    continue
                if dry_run:
                    changed = True
                    continue
                try:
                    if ch.value is None:
                        system.reg_delete(ch.hive, ch.path, ch.name)
                    else:
                        system.reg_set(ch.hive, ch.path, ch.name, ch.value, ch.kind)
                except Exception as exc:  # noqa: BLE001
                    result.errors.append(f"{fix.title}: {exc}")
                    continue
                entries.append({
                    "type": "reg", "fix": fix.id, "hive": ch.hive, "path": ch.path, "name": ch.name,
                    "before": None if before is None else {"value": _jsonable(before[0]), "kind": before[1]},
                    "after": None if ch.value is None else {"value": _jsonable(ch.value), "kind": ch.kind},
                })
                changed = True
            elif isinstance(ch, PsChange):
                if dry_run:
                    changed = True
                    continue
                rc, out, err = system.powershell(ch.apply)
                if rc != 0:
                    result.errors.append(f"{fix.title}: {(err or out).strip()[:300]}")
                    continue
                entries.append({"type": "ps", "fix": fix.id, "undo": ch.undo, "description": ch.description})
                changed = True
        (result.applied if changed else result.skipped).append(fix.title)

    if entries and not dry_run:
        directory = directory or backup_dir(system)
        os.makedirs(directory, exist_ok=True)
        path = os.path.join(directory, time.strftime("backup-%Y%m%d-%H%M%S") + f"-{os.getpid()}.json")
        with open(path, "w", encoding="utf-8") as fh:
            json.dump({"created": time.strftime("%Y-%m-%d %H:%M:%S"), "entries": entries}, fh, indent=2, ensure_ascii=False)
        result.backup_file = path
    return result


def _jsonable(value):
    if isinstance(value, bytes):
        return {"__bytes__": value.hex()}
    return value


def _from_json(value):
    if isinstance(value, dict) and "__bytes__" in value:
        return bytes.fromhex(value["__bytes__"])
    return value


def list_backups(system: System, directory: str | None = None) -> list[str]:
    directory = directory or backup_dir(system)
    try:
        names = sorted(n for n in os.listdir(directory) if n.startswith("backup-") and n.endswith(".json"))
    except OSError:
        return []
    return [os.path.join(directory, n) for n in names]


def restore(system: System, backup_file: str) -> ApplyResult:
    result = ApplyResult(backup_file=backup_file)
    with open(backup_file, "r", encoding="utf-8") as fh:
        data = json.load(fh)
    for e in reversed(data.get("entries", [])):
        label = f"{e.get('hive', '')}\\{e.get('path', '')}\\{e.get('name', '')}" if e["type"] == "reg" else e.get("description", "")
        try:
            if e["type"] == "reg":
                before = e.get("before")
                if before is None:
                    system.reg_delete(e["hive"], e["path"], e["name"])
                else:
                    system.reg_set(e["hive"], e["path"], e["name"], _from_json(before["value"]), before["kind"])
            elif e["type"] == "ps":
                rc, out, err = system.powershell(e["undo"])
                if rc != 0:
                    raise RuntimeError((err or out).strip()[:300])
            result.applied.append(label)
        except Exception as exc:  # noqa: BLE001
            result.errors.append(f"{label}: {exc}")
    if not result.errors:
        os.replace(backup_file, backup_file[:-5] + ".restored.json")
    return result
