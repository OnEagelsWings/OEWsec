"""Kommandozeile: oewsec audit | harden | restore | backups | fixes | monitor | gui"""

from __future__ import annotations

import argparse
import os
import sys
import time

from oewsec import APP_NAME, __version__
from oewsec.audit import run_audit
from oewsec.hardening import CATALOG, apply_fixes, list_backups, restore
from oewsec.model import STATUS_LABEL
from oewsec.report import to_html, to_json, to_text
from oewsec.system import System, get_system


def _require_windows(system: System) -> bool:
    if not system.is_windows:
        print(f"{APP_NAME} läuft nur unter Windows 10/11.", file=sys.stderr)
        return False
    return True


def _write(path: str, content: str) -> None:
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(content)
    print(f"Gespeichert: {os.path.abspath(path)}")


def cmd_audit(args, system: System) -> int:
    def progress(label, i, n):
        if not args.quiet and label != "fertig":
            print(f"  [{i + 1}/{n}] {label} …", file=sys.stderr)

    result = run_audit(system, progress)
    if args.json:
        _write(args.json, to_json(result))
    if args.html:
        _write(args.html, to_html(result))
    if not args.quiet:
        print(to_text(result, verbose=args.verbose))
    return {"risk": 2, "warn": 1}.get(result.overall, 0) if args.exit_code else 0


def _select_fixes(args, system: System):
    if args.fix:
        catalog = {f.id: f for f in CATALOG}
        # Maßnahmen wie 'firewall' oder 'autostart-remove:…' entstehen erst aus Befunden.
        result = run_audit(system) if any(f not in catalog for f in args.fix) else None
        dynamic = {f.fix.id: f.fix for f in (result.findings if result else []) if f.fix}
        out = []
        for fid in args.fix:
            fix = catalog.get(fid) or dynamic.get(fid)
            if not fix:
                print(f"Unbekannte Maßnahme: {fid} (Liste: oewsec fixes)", file=sys.stderr)
                return None
            out.append(fix)
        return out
    if args.recommended:
        result = run_audit(system)
        seen, out = set(), []
        for f in result.fixable():
            if f.fix.recommended and f.fix.id not in seen:
                seen.add(f.fix.id)
                out.append(f.fix)
        return out
    print("Bitte --recommended oder --fix ID angeben. Liste aller Maßnahmen: oewsec fixes", file=sys.stderr)
    return None


def cmd_harden(args, system: System) -> int:
    fixes = _select_fixes(args, system)
    if fixes is None:
        return 2
    if not fixes:
        print("Nichts zu tun – alle empfohlenen Maßnahmen sind bereits umgesetzt.")
        return 0
    print(("Vorschau – es wird nichts geändert:" if args.dry_run else "Wende an:"))
    for f in fixes:
        print(f"  · {f.title}" + ("  (Admin)" if f.needs_admin else ""))
    if not args.dry_run and not args.yes:
        if input("Fortfahren? [j/N] ").strip().lower() not in ("j", "ja", "y", "yes"):
            print("Abgebrochen.")
            return 1
    res = apply_fixes(system, fixes, dry_run=args.dry_run)
    for t in res.applied:
        print(f"  ✔ {t}")
    for t in res.skipped:
        print(f"  – {t} (bereits umgesetzt)")
    for t in res.errors:
        print(f"  ✘ {t}")
    if res.backup_file:
        print(f"Sicherung: {res.backup_file}\nRückgängig: oewsec restore")
    if res.applied and not args.dry_run:
        print("Einige Änderungen werden erst nach Ab-/Anmeldung oder Neustart wirksam.")
    return 1 if res.errors else 0


def cmd_restore(args, system: System) -> int:
    path = args.backup
    if not path:
        backups = [b for b in list_backups(system) if not b.endswith(".restored.json")]
        if not backups:
            print("Keine Sicherung vorhanden.")
            return 1
        path = backups[-1]
    print(f"Stelle wieder her: {path}")
    res = restore(system, path)
    for t in res.applied:
        print(f"  ✔ {t}")
    for t in res.errors:
        print(f"  ✘ {t}")
    return 1 if res.errors else 0


def cmd_backups(args, system: System) -> int:
    for b in list_backups(system):
        print(b)
    return 0


def cmd_fixes(args, system: System) -> int:
    for f in CATALOG:
        flags = ("empfohlen" if f.recommended else "optional") + (", Admin" if f.needs_admin else "")
        print(f"{f.id:22} {f.title}  [{flags}]\n{'':22} {f.description}")
    print("\nZusätzlich schlägt 'oewsec audit' je nach Befund Maßnahmen vor (Firewall, Defender, Autostart-Einträge).")
    return 0


def cmd_monitor(args, system: System) -> int:
    from oewsec.monitor import Monitor

    print(f"{APP_NAME}: Wächter läuft (Strg+C beendet). Prüfintervall {args.interval} s.")

    def on_event(e):
        line = f"{e.time} [{STATUS_LABEL.get(e.level, e.level)}] {e.title}: {e.detail}"
        print(line, flush=True)
        if args.log:
            with open(args.log, "a", encoding="utf-8") as fh:
                fh.write(time.strftime("%Y-%m-%d ") + line + "\n")

    m = Monitor(system, on_event, interval=args.interval, toast=not args.no_toast)
    try:
        m.run()
    except KeyboardInterrupt:
        print("Wächter beendet.")
    return 0


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="oewsec", description=f"{APP_NAME} {__version__} – schützt Windows vor dem Ausspionieren.")
    p.add_argument("--version", action="version", version=__version__)
    sub = p.add_subparsers(dest="cmd")

    a = sub.add_parser("audit", help="System auf Spionage-Risiken prüfen (ändert nichts)")
    a.add_argument("--json", metavar="DATEI")
    a.add_argument("--html", metavar="DATEI")
    a.add_argument("-v", "--verbose", action="store_true", help="auch OK-Befunde und Hinweise zeigen")
    a.add_argument("-q", "--quiet", action="store_true")
    a.add_argument("--exit-code", action="store_true", help="Rückgabewert 2 bei Gefahr, 1 bei Warnung")

    h = sub.add_parser("harden", help="Schutzmaßnahmen anwenden (mit Sicherung)")
    h.add_argument("--recommended", action="store_true", help="alle empfohlenen, noch offenen Maßnahmen")
    h.add_argument("--fix", nargs="+", metavar="ID", help="bestimmte Maßnahmen (siehe 'oewsec fixes')")
    h.add_argument("--dry-run", action="store_true", help="nur anzeigen")
    h.add_argument("-y", "--yes", action="store_true", help="nicht nachfragen")

    r = sub.add_parser("restore", help="letzte (oder angegebene) Sicherung wiederherstellen")
    r.add_argument("backup", nargs="?")

    sub.add_parser("backups", help="Sicherungen auflisten")
    sub.add_parser("fixes", help="alle Maßnahmen auflisten")

    m = sub.add_parser("monitor", help="Echtzeit-Wächter (Kamera, Mikrofon, Autostart, Proxy, …)")
    m.add_argument("--interval", type=float, default=3.0)
    m.add_argument("--log", metavar="DATEI")
    m.add_argument("--no-toast", action="store_true", help="keine Windows-Benachrichtigungen")

    sub.add_parser("gui", help="grafische Oberfläche starten (Standard ohne Argumente)")
    return p


def main(argv: list[str] | None = None, system: System | None = None) -> int:
    args = build_parser().parse_args(argv)
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(encoding="utf-8", errors="replace")  # type: ignore[attr-defined]
        except Exception:  # noqa: BLE001
            pass
    if args.cmd in (None, "gui"):
        from oewsec.gui import run_gui

        return run_gui()
    if args.cmd == "fixes":
        return cmd_fixes(args, system or System())
    system = system or get_system()
    if not _require_windows(system):
        return 3
    return {
        "audit": cmd_audit, "harden": cmd_harden, "restore": cmd_restore,
        "backups": cmd_backups, "monitor": cmd_monitor,
    }[args.cmd](args, system)
