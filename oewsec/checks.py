"""Die einzelnen Prüfungen. Jede Prüfung liefert eine Liste von Befunden."""

from __future__ import annotations

import datetime as dt
import hashlib
import ntpath
import re
from typing import Callable

from oewsec import knowledge as K
from oewsec.hardening import CATALOG, fix_state
from oewsec.model import Finding, Fix, PsChange, RegChange
from oewsec.system import HKCU, HKLM, Connection, Process, System


class Context:
    """Teilt teure Abfragen (Prozesse, Verbindungen) zwischen den Prüfungen."""

    def __init__(self, system: System):
        self.system = system
        self._processes: list[Process] | None = None
        self._connections: list[Connection] | None = None

    def processes(self) -> list[Process]:
        if self._processes is None:
            self._processes = self.system.processes()
        return self._processes

    def connections(self) -> list[Connection]:
        if self._connections is None:
            self._connections = self.system.tcp_connections()
        return self._connections

    def process_by_pid(self) -> dict[int, Process]:
        return {p.pid: p for p in self.processes()}


# ---------------------------------------------------------------------------
# Katalog-Einstellungen (Datenschutz, Fernzugriff, UAC, SMBv1)
# ---------------------------------------------------------------------------
def check_catalog(ctx: Context) -> list[Finding]:
    out = []
    for fix in CATALOG:
        done, evidence = fix_state(ctx.system, fix)
        if done:
            out.append(Finding(f"setting:{fix.id}", fix.category, fix.title, "ok", "Bereits umgesetzt.", evidence))
        else:
            out.append(Finding(f"setting:{fix.id}", fix.category, fix.title, fix.severity, fix.description, evidence, fix))
    return out


# ---------------------------------------------------------------------------
# Kamera & Mikrofon
# ---------------------------------------------------------------------------
_CONSENT = r"Software\Microsoft\Windows\CurrentVersion\CapabilityAccessManager\ConsentStore"
_CONSENT_LM = r"SOFTWARE\Microsoft\Windows\CurrentVersion\CapabilityAccessManager\ConsentStore"
CAPABILITIES = {"webcam": "Kamera", "microphone": "Mikrofon", "location": "Standort"}


def filetime_to_datetime(ft) -> dt.datetime | None:
    if not isinstance(ft, int) or ft <= 0:
        return None
    try:
        return dt.datetime(1601, 1, 1) + dt.timedelta(microseconds=ft // 10)
    except OverflowError:
        return None


def _app_label(subkey: str, nonpackaged: bool) -> tuple[str, str | None]:
    if nonpackaged:
        path = subkey.replace("#", "\\")
        return ntpath.basename(path), path
    return subkey.split("_")[0], None


def capability_usage(system: System, capability: str) -> list[dict]:
    """Welche Apps haben Kamera/Mikrofon wann benutzt – und wer gerade jetzt?"""
    rows = []
    for hive, base in ((HKCU, _CONSENT), (HKLM, _CONSENT_LM)):
        root = f"{base}\\{capability}"
        for sub in system.reg_subkeys(hive, root):
            if sub == "NonPackaged":
                children = [(f"{root}\\NonPackaged\\{s}", s, True) for s in system.reg_subkeys(hive, f"{root}\\NonPackaged")]
            else:
                children = [(f"{root}\\{sub}", sub, False)]
            for key, name, nonpackaged in children:
                vals = system.reg_values(hive, key)
                start = vals.get("LastUsedTimeStart")
                stop = vals.get("LastUsedTimeStop")
                if not isinstance(start, int) or start <= 0:
                    continue
                label, path = _app_label(name, nonpackaged)
                active = not isinstance(stop, int) or stop == 0 or stop < start
                rows.append({
                    "app": label, "path": path, "hive": hive, "key": name,
                    "start": filetime_to_datetime(start), "stop": filetime_to_datetime(stop),
                    "active": active, "permission": vals.get("Value"),
                })
    rows.sort(key=lambda r: r["start"] or dt.datetime.min, reverse=True)
    return rows


def check_devices(ctx: Context, now: dt.datetime | None = None) -> list[Finding]:
    system = ctx.system
    now = now or dt.datetime.now(dt.timezone.utc).replace(tzinfo=None)
    out: list[Finding] = []
    for cap in ("webcam", "microphone"):
        label = CAPABILITIES[cap]
        usage = capability_usage(system, cap)
        active = [u for u in usage if u["active"]]
        if active:
            out.append(Finding(
                f"devices:{cap}:active", "devices", f"{label} wird GERADE benutzt", "warn",
                f"Folgende Programme greifen in diesem Moment auf {label} zu. Wenn Sie das nicht selbst "
                "gestartet haben (Videoanruf, Aufnahme), schließen Sie das Programm und prüfen Sie es.",
                [f"{u['app']}" + (f"  ({u['path']})" if u["path"] else "") for u in active],
            ))
        recent = [u for u in usage if u["start"] and (now - u["start"]).days <= 30]
        odd = [u for u in recent if u["path"] and K.is_user_writable(u["path"])]
        if odd:
            sigs = system.signatures([u["path"] for u in odd])
            bad = [u for u in odd if not sigs.get(u["path"], None) or not sigs[u["path"]].valid]
            if bad:
                out.append(Finding(
                    f"devices:{cap}:suspicious", "devices",
                    f"Unsigniertes Programm aus Benutzerordner hat {label} benutzt", "risk",
                    "Programme aus AppData/Temp/Downloads ohne gültige Signatur sind typisch für Spionage-Software.",
                    [f"{u['path']} – zuletzt {u['start']:%d.%m.%Y %H:%M} UTC" for u in bad],
                ))
        if recent:
            out.append(Finding(
                f"devices:{cap}:recent", "devices", f"{label}: Zugriffe der letzten 30 Tage", "info",
                f"Diese Programme haben {label} benutzt. Prüfen Sie, ob Ihnen jedes davon bekannt ist.",
                [f"{u['app']}" + (f" ({u['path']})" if u["path"] else "") + f" – {u['start']:%d.%m.%Y %H:%M} UTC" for u in recent[:25]],
            ))
        else:
            out.append(Finding(f"devices:{cap}:recent", "devices", f"{label}: keine Zugriffe in den letzten 30 Tagen", "ok"))
        glob = system.reg_get(HKLM, f"{_CONSENT_LM}\\{cap}", "Value")
        if glob == "Deny":
            out.append(Finding(f"devices:{cap}:global", "devices", f"{label} ist für Apps gesperrt", "ok",
                               "Hinweis: Klassische Desktop-Programme mit Treiberzugriff erfasst die Sperre nicht immer."))
    return out


# ---------------------------------------------------------------------------
# Autostart
# ---------------------------------------------------------------------------
RUN_KEYS = [
    (HKCU, r"Software\Microsoft\Windows\CurrentVersion\Run"),
    (HKCU, r"Software\Microsoft\Windows\CurrentVersion\RunOnce"),
    (HKLM, r"SOFTWARE\Microsoft\Windows\CurrentVersion\Run"),
    (HKLM, r"SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce"),
    (HKLM, r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run"),
    (HKLM, r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\RunOnce"),
    (HKCU, r"Software\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run"),
    (HKLM, r"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run"),
]


def startup_folders(system: System) -> list[str]:
    out = []
    appdata = system.env("APPDATA")
    progdata = system.env("PROGRAMDATA") or system.env("ALLUSERSPROFILE")
    if appdata:
        out.append(ntpath.join(appdata, r"Microsoft\Windows\Start Menu\Programs\Startup"))
    if progdata:
        out.append(ntpath.join(progdata, r"Microsoft\Windows\Start Menu\Programs\StartUp"))
    return out


def autostart_entries(system: System) -> list[dict]:
    entries = []
    for hive, path in RUN_KEYS:
        for name, cmd in system.reg_values(hive, path).items():
            if not isinstance(cmd, str) or not name:
                continue
            exe = K.exe_from_command(system.expand(cmd))
            entries.append({"source": f"{hive}\\{path}", "hive": hive, "path": path, "name": name,
                            "command": cmd, "exe": exe})
    for folder in startup_folders(system):
        for fname in system.list_dir(folder):
            if fname.lower() == "desktop.ini":
                continue
            full = ntpath.join(folder, fname)
            entries.append({"source": folder, "hive": None, "path": folder, "name": fname,
                            "command": full, "exe": full if not fname.lower().endswith(".lnk") else None})
    return entries


def _entry_key(e: dict) -> str:
    return f"{e['source']}|{e['name']}|{e['command']}"


def check_autostart(ctx: Context) -> list[Finding]:
    system = ctx.system
    out: list[Finding] = []
    entries = autostart_entries(system)
    sigs = system.signatures([e["exe"] for e in entries if e["exe"] and not e["exe"].lower().endswith(".lnk")])
    listing = []
    for e in entries:
        exe = e["exe"]
        sig = sigs.get(exe) if exe else None
        reason = K.suspicious_command(e["command"])
        status, why = "info", ""
        if reason:
            status, why = "risk", reason
        elif sig and sig.status == "Missing":
            status, why = "info", "Programmdatei existiert nicht mehr (verwaister Eintrag)"
        elif sig and not sig.valid and (K.is_user_writable(exe) or K.is_temp_path(exe)):
            status, why = "risk", "unsigniertes Programm aus einem Benutzerordner"
        elif sig and not sig.valid and sig.status != "Unknown":
            status, why = "warn", f"keine gültige Signatur ({sig.status})"
        elif K.uses_script_host(e["command"]):
            status, why = "warn", "startet über einen Skript-Interpreter"
        signer = f" – signiert: {sig.signer[:60]}" if sig and sig.valid and sig.signer else ""
        line = f"{e['name']}: {e['command']}{signer}"
        if status == "info":
            listing.append(line)
            continue
        fix = None
        if e["hive"]:
            fix = Fix(
                f"autostart-remove:{hashlib.sha1(_entry_key(e).encode()).hexdigest()[:10]}",
                f"Autostart-Eintrag '{e['name']}' entfernen",
                "Entfernt den Eintrag (wird gesichert und kann wiederhergestellt werden). Das Programm selbst bleibt erhalten.",
                [RegChange(e["hive"], e["path"], e["name"], None, kind="sz")],
                recommended=False, category="autostart", severity=status,
            )
        out.append(Finding(f"autostart:{_entry_key(e)}", "autostart", f"Verdächtiger Autostart: {e['name']}", status,
                           f"{why}. Quelle: {e['source']}", [e["command"]], fix))
    out.append(Finding("autostart:list", "autostart", f"Autostart-Programme ({len(entries)} insgesamt)", "info",
                       "Unauffällige Einträge. Unbekannte Programme können Sie im Task-Manager unter 'Autostart' deaktivieren.",
                       listing))

    # Winlogon-Shell/Userinit: dort darf nur Windows selbst stehen.
    wl = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon"
    shell = system.reg_get(HKLM, wl, "Shell")
    if isinstance(shell, str) and shell.strip().lower() not in ("explorer.exe", ""):
        out.append(Finding("autostart:winlogon-shell", "autostart", "Windows-Shell wurde verändert", "risk",
                           "Statt nur 'explorer.exe' startet Windows bei der Anmeldung zusätzlich/anstelle etwas anderes.", [shell]))
    userinit = system.reg_get(HKLM, wl, "Userinit")
    if isinstance(userinit, str):
        parts = [p.strip().lower() for p in userinit.split(",") if p.strip()]
        if any(not p.endswith("\\system32\\userinit.exe") for p in parts):
            out.append(Finding("autostart:winlogon-userinit", "autostart", "Anmeldeprogramm 'Userinit' wurde verändert", "risk",
                               "Hier darf nur userinit.exe stehen.", [userinit]))

    # Image File Execution Options: 'Debugger' leitet Programmstarts um.
    ifeo = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options"
    hijacks = []
    for sub in system.reg_subkeys(HKLM, ifeo):
        dbg = system.reg_get(HKLM, f"{ifeo}\\{sub}", "Debugger")
        if isinstance(dbg, str) and dbg.strip():
            hijacks.append(f"{sub} → {dbg}")
    if hijacks:
        out.append(Finding("autostart:ifeo", "autostart", "Programmstarts werden umgeleitet (IFEO-Debugger)", "warn",
                           "Beim Start dieser Programme wird stattdessen ein anderes gestartet. Werkzeuge wie Process Explorer "
                           "nutzen das legitim (taskmgr.exe) – alles andere ist hochverdächtig.", hijacks))

    win = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Windows"
    dlls = system.reg_get(HKLM, win, "AppInit_DLLs")
    if isinstance(dlls, str) and dlls.strip() and system.reg_get(HKLM, win, "LoadAppInit_DLLs") == 1:
        out.append(Finding("autostart:appinit", "autostart", "AppInit_DLLs werden in jedes Programm geladen", "risk",
                           "Klassische Technik von Keyloggern und Spionage-Software.", [dlls]))
    return out


# ---------------------------------------------------------------------------
# Geplante Aufgaben und WMI-Persistenz
# ---------------------------------------------------------------------------
def check_scheduled_tasks(ctx: Context) -> list[Finding]:
    rows = ctx.system.ps_json(
        "Get-ScheduledTask | Where-Object { $_.TaskPath -notlike '\\Microsoft\\*' -and $_.State -ne 'Disabled' } | "
        "ForEach-Object { $t=$_; foreach ($a in @($t.Actions)) { [pscustomobject]@{"
        "Name=$t.TaskName; Path=$t.TaskPath; Exe=[string]$a.Execute; Args=[string]$a.Arguments; Author=[string]$t.Author} } }",
        timeout=120,
    )
    out: list[Finding] = []
    exes = [ctx.system.expand(r.get("Exe") or "").strip('"') for r in rows]
    sigs = ctx.system.signatures([e for e in exes if e])
    listing = []
    for r, exe in zip(rows, exes):
        cmd = f"{r.get('Exe') or ''} {r.get('Args') or ''}".strip()
        name = f"{r.get('Path') or ''}{r.get('Name') or ''}"
        reason = K.suspicious_command(cmd)
        sig = sigs.get(exe) if exe else None
        if not reason and sig and not sig.valid and sig.status not in ("Missing", "Unknown") and K.is_user_writable(exe):
            reason = "unsigniertes Programm aus einem Benutzerordner"
        if reason:
            out.append(Finding(f"tasks:{name}", "autostart", f"Verdächtige geplante Aufgabe: {r.get('Name')}", "risk",
                               f"{reason}. Prüfen/Löschen in der Aufgabenplanung (taskschd.msc).", [name, cmd]))
        else:
            listing.append(f"{name}: {cmd}")
    out.append(Finding("tasks:list", "autostart", f"Geplante Aufgaben von Drittanbietern ({len(rows)})", "info",
                       "Aufgaben außerhalb von \\Microsoft\\. Unbekannte Einträge in der Aufgabenplanung prüfen.", listing[:60]))
    return out


def check_wmi_persistence(ctx: Context) -> list[Finding]:
    rows = ctx.system.ps_json(
        "Get-CimInstance -Namespace root/subscription -ClassName __EventConsumer | ForEach-Object {"
        " [pscustomobject]@{Name=[string]$_.Name; Class=$_.CimClass.CimClassName;"
        " Cmd=[string]$_.CommandLineTemplate; Script=[string]$_.ScriptText} }"
    )
    suspicious = [r for r in rows if r.get("Class") in ("CommandLineEventConsumer", "ActiveScriptEventConsumer")]
    if suspicious:
        return [Finding("wmi:consumers", "autostart", "Versteckte WMI-Daueraufträge gefunden", "risk",
                        "WMI-Ereignisabonnements, die Befehle/Skripte ausführen, sind eine bekannte, schwer sichtbare "
                        "Persistenz-Technik von Spionage-Software. Wenn kein Admin-Werkzeug dafür bekannt ist: Fachmann hinzuziehen.",
                        [f"{r.get('Class')} '{r.get('Name')}': {(r.get('Cmd') or r.get('Script') or '')[:200]}" for r in suspicious])]
    return [Finding("wmi:consumers", "autostart", "Keine WMI-Daueraufträge mit Befehlen", "ok")]


# ---------------------------------------------------------------------------
# Fernzugriff & Spionage-Software
# ---------------------------------------------------------------------------
_UNINSTALL = [
    (HKLM, r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall"),
    (HKLM, r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall"),
    (HKCU, r"Software\Microsoft\Windows\CurrentVersion\Uninstall"),
]


def installed_programs(system: System) -> list[str]:
    names = set()
    for hive, path in _UNINSTALL:
        for sub in system.reg_subkeys(hive, path):
            name = system.reg_get(hive, f"{path}\\{sub}", "DisplayName")
            if isinstance(name, str) and name.strip():
                names.add(name.strip())
    return sorted(names)


def match_spyware(text: str) -> str | None:
    t = text.lower()
    for kw, label in K.SPYWARE_KEYWORDS.items():
        if kw in t:
            return label
    return None


def check_remote_tools(ctx: Context) -> list[Finding]:
    out: list[Finding] = []
    running_remote: dict[str, list[str]] = {}
    running_spy: dict[str, list[str]] = {}
    for p in ctx.processes():
        n = p.name.lower()
        if n in K.REMOTE_ACCESS_PROCESSES:
            running_remote.setdefault(K.REMOTE_ACCESS_PROCESSES[n], []).append(f"{p.name} (PID {p.pid}) {p.path or ''}".strip())
        label = K.SPYWARE_PROCESSES.get(n) or match_spyware(n)
        if label:
            running_spy.setdefault(label, []).append(f"{p.name} (PID {p.pid}) {p.path or ''}".strip())
    installed_spy = {}
    for name in installed_programs(ctx.system):
        label = match_spyware(name)
        if label:
            installed_spy.setdefault(label, []).append(name)

    for label, ev in sorted(running_spy.items()):
        out.append(Finding(f"spy:running:{label}", "remote", f"Überwachungs-Software läuft: {label}", "risk",
                           "Dieses Programm zeichnet typischerweise Tastatureingaben, Bildschirm oder Aktivitäten auf. "
                           "Wenn Sie es nicht selbst (bzw. Ihr Arbeitgeber auf einem Dienstgerät) installiert haben: "
                           "deinstallieren, Passwörter von einem sauberen Gerät aus ändern.", ev))
    for label, ev in sorted(installed_spy.items()):
        if label not in running_spy:
            out.append(Finding(f"spy:installed:{label}", "remote", f"Überwachungs-Software installiert: {label}", "risk",
                               "In 'Apps & Features' gefunden. Wenn Sie das nicht kennen: deinstallieren.", ev))
    for label, ev in sorted(running_remote.items()):
        out.append(Finding(f"remote:running:{label}", "remote", f"Fernwartungs-Programm aktiv: {label}", "warn",
                           "Damit kann jemand Ihren Bildschirm sehen und Ihren PC steuern. Wenn Sie es nicht gerade selbst "
                           "benutzen: beenden und ggf. deinstallieren. Betrüger ('Microsoft-Support') installieren genau solche Programme.",
                           ev))
    if not out:
        out.append(Finding("remote:none", "remote", "Keine bekannte Fernwartungs- oder Überwachungs-Software aktiv", "ok"))
    return out


def check_untrusted_processes(ctx: Context) -> list[Finding]:
    """Laufende, unsignierte Programme aus Benutzerordnern (typisch für Spyware/Keylogger)."""
    procs = [p for p in ctx.processes() if p.path and K.is_user_writable(p.path)]
    sigs = ctx.system.signatures([p.path for p in procs if p.path])
    bad = {}
    for p in procs:
        s = sigs.get(p.path)
        if s and not s.valid and s.status not in ("Missing", "Unknown"):
            bad.setdefault(p.path, []).append(p.pid)
    if not bad:
        return [Finding("proc:unsigned", "remote", "Keine unsignierten Programme aus Benutzerordnern aktiv", "ok")]
    status = "risk" if any(K.is_temp_path(p) for p in bad) else "warn"
    return [Finding("proc:unsigned", "remote", f"{len(bad)} unsignierte(s) Programm(e) aus Benutzerordnern laufen", status,
                    "Viele harmlose Tools laufen so – aber auch fast jede Spionage-Software. Prüfen Sie unbekannte Einträge, "
                    "z. B. mit Rechtsklick → 'Mit Microsoft Defender überprüfen' oder auf virustotal.com.",
                    [f"{path} (PID {', '.join(map(str, pids))})" for path, pids in sorted(bad.items())])]


# ---------------------------------------------------------------------------
# Netzwerk
# ---------------------------------------------------------------------------
def check_network(ctx: Context) -> list[Finding]:
    out: list[Finding] = []
    procs = ctx.process_by_pid()
    conns = ctx.connections()

    def pname(pid: int) -> str:
        p = procs.get(pid)
        return p.name if p else f"PID {pid}"

    def ppath(pid: int) -> str | None:
        p = procs.get(pid)
        return p.path if p else None

    listen = [c for c in conns if c.state.lower() == "listen" and not c.local_address.startswith(("127.", "::1"))]
    sus_ports = [c for c in listen if c.local_port in K.SUSPICIOUS_LISTEN_PORTS]
    if sus_ports:
        out.append(Finding("net:listen-suspicious", "network", "Fernzugriffs-Ports sind offen", "warn",
                           "Auf diesen Ports nimmt der PC Verbindungen von außen an – typisch für Fernsteuerung oder Hintertüren.",
                           sorted({f"Port {c.local_port} ({K.SUSPICIOUS_LISTEN_PORTS[c.local_port]}) – {pname(c.pid)}" for c in sus_ports})))
    user_listen = [c for c in listen if K.is_user_writable(ppath(c.pid))]
    if user_listen:
        out.append(Finding("net:listen-userdir", "network", "Programm aus Benutzerordner wartet auf Verbindungen", "risk",
                           "Ein Programm aus AppData/Temp/Downloads hat einen Netzwerk-Port geöffnet. Spionage- und Fernsteuerungs-"
                           "Software arbeitet so (Ausnahmen: z. B. Spiele, Spotify, Entwickler-Tools).",
                           sorted({f"Port {c.local_port} – {ppath(c.pid)}" for c in user_listen})))
    out.append(Finding("net:listen", "network", f"Offene Ports ({len({c.local_port for c in listen})})", "info",
                       "Programme, die Verbindungen aus dem Netzwerk annehmen. Die Windows-Firewall sollte diese von außen blockieren.",
                       sorted({f"{c.local_address}:{c.local_port} – {pname(c.pid)}" for c in listen})[:80]))

    est = [c for c in conns if c.state.lower() == "established" and not K.is_private_or_local(c.remote_address)]
    by_proc: dict[int, set[str]] = {}
    for c in est:
        by_proc.setdefault(c.pid, set()).add(f"{c.remote_address}:{c.remote_port}")
    paths = [ppath(pid) for pid in by_proc if ppath(pid)]
    sigs = ctx.system.signatures([p for p in paths if p and K.is_user_writable(p)])
    sending = []
    for pid, remotes in by_proc.items():
        path = ppath(pid)
        s = sigs.get(path) if path else None
        if s and not s.valid and s.status not in ("Missing", "Unknown"):
            sending.append(f"{path} → {', '.join(sorted(remotes)[:5])}")
    if sending:
        out.append(Finding("net:unsigned-outbound", "network", "Unsigniertes Programm aus Benutzerordner sendet ins Internet", "risk",
                           "Spionage-Software muss ihre Daten nach draußen schicken. Prüfen Sie diese Programme genau.", sorted(sending)))
    out.append(Finding("net:outbound", "network", f"Programme mit Internetverbindungen ({len(by_proc)})", "info",
                       "Aktuell bestehende Verbindungen ins Internet, nach Programm.",
                       sorted(f"{pname(pid)}: {len(r)} Verbindung(en)" for pid, r in by_proc.items())[:80]))
    return out


# ---------------------------------------------------------------------------
# Abhören von Verbindungen: Proxy, Zertifikate, hosts
# ---------------------------------------------------------------------------
_INET = r"Software\Microsoft\Windows\CurrentVersion\Internet Settings"


def proxy_state(system: System) -> str:
    v = system.reg_values(HKCU, _INET)
    parts = []
    if v.get("ProxyEnable") == 1 and v.get("ProxyServer"):
        parts.append(f"Proxy: {v.get('ProxyServer')}")
    if v.get("AutoConfigURL"):
        parts.append(f"Automatisches Konfigurationsskript: {v.get('AutoConfigURL')}")
    return "; ".join(parts)


def check_proxy(ctx: Context) -> list[Finding]:
    out = []
    state = proxy_state(ctx.system)
    if state:
        out.append(Finding("mitm:proxy", "mitm", "Ihr Internetverkehr läuft über einen Proxy", "warn",
                           "Ein Proxy kann alle Webseitenaufrufe mitlesen. In Firmen normal – zu Hause meist ein Zeichen "
                           "für Adware oder Spionage. Prüfen unter Einstellungen → Netzwerk → Proxy.", [state]))
    else:
        out.append(Finding("mitm:proxy", "mitm", "Kein Proxy eingerichtet", "ok"))
    rc, text = ctx.system.run(["netsh", "winhttp", "show", "proxy"])
    if rc == 0 and text and re.search(r"proxy[- ]server", text, re.I) and not re.search(r"direct access|direkter zugriff|direktzugriff", text, re.I):
        out.append(Finding("mitm:winhttp", "mitm", "System-Proxy (WinHTTP) ist gesetzt", "warn",
                           "Windows-Dienste senden über diesen Proxy.", [line.strip() for line in text.splitlines() if line.strip()][:6]))
    return out


def parse_hosts(text: str) -> list[tuple[str, str]]:
    pairs = []
    for line in text.splitlines():
        line = line.split("#", 1)[0].strip()
        if not line:
            continue
        parts = line.split()
        for host in parts[1:]:
            pairs.append((parts[0], host.lower()))
    return pairs


def hosts_path(system: System) -> str:
    root = system.env("SystemRoot") or system.env("SYSTEMROOT") or r"C:\Windows"
    return ntpath.join(root, r"System32\drivers\etc\hosts")


def check_hosts(ctx: Context) -> list[Finding]:
    text = ctx.system.read_text(hosts_path(ctx.system))
    if text is None:
        return [Finding("mitm:hosts", "mitm", "hosts-Datei nicht lesbar", "error")]
    pairs = parse_hosts(text)
    blocked_ips = ("0.0.0.0", "127.0.0.1", "::1", "::", "::0")
    redirects = [(ip, h) for ip, h in pairs if ip not in blocked_ips and h not in ("localhost", "localhost.localdomain")]
    protected = [(ip, h) for ip, h in pairs if any(h == d or h.endswith("." + d) for d in K.PROTECTED_DOMAINS)]
    out = []
    if protected:
        out.append(Finding("mitm:hosts-protected", "mitm", "hosts-Datei sperrt Updates oder Virenschutz", "risk",
                           "Schadsoftware trägt hier Update- und Antivirus-Server ein, damit sie nicht entdeckt wird.",
                           [f"{ip} {h}" for ip, h in protected]))
    if redirects:
        out.append(Finding("mitm:hosts-redirect", "mitm", "hosts-Datei leitet Webseiten um", "risk",
                           "Webseiten werden auf andere Server umgeleitet – so werden z. B. gefälschte Bank-Seiten untergeschoben. "
                           "Ausnahme: selbst eingerichtete Einträge (Entwicklung, Heimnetz).",
                           [f"{ip} {h}" for ip, h in redirects[:50]]))
    if not out:
        n = len(pairs)
        out.append(Finding("mitm:hosts", "mitm", "hosts-Datei unauffällig", "ok",
                           f"{n} Sperreinträge (z. B. Werbeblocker)." if n else ""))
    return out


def user_root_cert_thumbprints(system: System) -> list[str]:
    return sorted(system.reg_subkeys(HKCU, r"Software\Microsoft\SystemCertificates\Root\Certificates"))


def check_root_certs(ctx: Context) -> list[Finding]:
    thumbs = user_root_cert_thumbprints(ctx.system)
    if not thumbs:
        return [Finding("mitm:rootcerts", "mitm", "Keine zusätzlichen Stammzertifikate im Benutzerkonto", "ok")]
    subjects: dict[str, str] = {}
    try:
        for r in ctx.system.ps_json("Get-ChildItem Cert:\\CurrentUser\\Root | Select-Object Thumbprint,Subject,NotAfter"):
            subjects[str(r.get("Thumbprint", "")).upper()] = str(r.get("Subject", ""))
    except Exception:  # noqa: BLE001
        pass
    return [Finding("mitm:rootcerts", "mitm", f"{len(thumbs)} vom Benutzer hinzugefügte(s) Stammzertifikat(e)", "warn",
                    "Mit einem eigenen Stammzertifikat kann ein Programm auch verschlüsselte HTTPS-Verbindungen (Banking, E-Mail) "
                    "mitlesen. Legitim bei Firmen-Proxys, Fiddler oder manchen Virenscannern – sonst entfernen (certmgr.msc).",
                    [f"{t}  {subjects.get(t.upper(), '')}".strip() for t in thumbs])]


# ---------------------------------------------------------------------------
# Schutzfunktionen
# ---------------------------------------------------------------------------
def check_defender(ctx: Context) -> list[Finding]:
    try:
        rows = ctx.system.ps_json(
            "Get-MpComputerStatus | Select-Object AMServiceEnabled,AntivirusEnabled,RealTimeProtectionEnabled,"
            "BehaviorMonitorEnabled,IsTamperProtected,AntivirusSignatureAge"
        )
    except Exception:  # noqa: BLE001
        rows = []
    if not rows or not rows[0].get("AMServiceEnabled"):
        try:
            av = ctx.system.ps_json("Get-CimInstance -Namespace root/SecurityCenter2 -ClassName AntiVirusProduct | Select-Object displayName,productState")
        except Exception:  # noqa: BLE001
            av = []
        names = [str(a.get("displayName")) for a in av if a.get("displayName")]
        others = [n for n in names if "defender" not in n.lower()]
        if others:
            return [Finding("defense:av", "defense", "Virenschutz eines anderen Herstellers aktiv", "ok", "", others)]
        return [Finding("defense:av", "defense", "Kein aktiver Virenschutz gefunden", "risk",
                        "Schalten Sie Microsoft Defender ein: Windows-Sicherheit → Viren- & Bedrohungsschutz.", names)]
    s = rows[0]
    out = []
    if not s.get("RealTimeProtectionEnabled") or not s.get("AntivirusEnabled"):
        out.append(Finding("defense:realtime", "defense", "Echtzeitschutz von Microsoft Defender ist AUS", "risk",
                           "Ohne Echtzeitschutz wird Spionage-Software beim Start nicht blockiert.",
                           fix=Fix("defender-realtime", "Echtzeitschutz einschalten", "Schaltet den Defender-Echtzeitschutz ein.",
                                   [PsChange("Set-MpPreference -DisableRealtimeMonitoring $false",
                                             "Set-MpPreference -DisableRealtimeMonitoring $true",
                                             "Defender-Echtzeitschutz")],
                                   admin=True, category="defense", severity="risk")))
    else:
        out.append(Finding("defense:realtime", "defense", "Microsoft Defender Echtzeitschutz ist aktiv", "ok"))
    age = s.get("AntivirusSignatureAge")
    if isinstance(age, int) and age > 7:
        out.append(Finding("defense:signatures", "defense", f"Virensignaturen sind {age} Tage alt", "warn",
                           "Updates holen: Windows-Sicherheit → Viren- & Bedrohungsschutz → Schutzupdates."))
    if s.get("IsTamperProtected") is False:
        out.append(Finding("defense:tamper", "defense", "Manipulationsschutz ist aus", "warn",
                           "Ohne Manipulationsschutz kann Schadsoftware Defender abschalten. Einschalten unter "
                           "Windows-Sicherheit → Viren- & Bedrohungsschutz → Einstellungen verwalten."))
    return out


def check_defender_exclusions(ctx: Context) -> list[Finding]:
    rows = ctx.system.ps_json("Get-MpPreference | Select-Object ExclusionPath,ExclusionProcess,ExclusionExtension")
    if not rows:
        return []
    items = []
    for key in ("ExclusionPath", "ExclusionProcess", "ExclusionExtension"):
        vals = rows[0].get(key) or []
        if isinstance(vals, str):
            vals = [vals]
        items += [str(v) for v in vals if v]
    if any("must be an administrator" in i.lower() or "administrator sein" in i.lower() for i in items):
        return [Finding("defense:exclusions", "defense", "Defender-Ausnahmen: nur als Administrator prüfbar", "error")]
    if not items:
        return [Finding("defense:exclusions", "defense", "Keine Ausnahmen im Virenschutz", "ok")]
    status = "risk" if any(K.is_user_writable(i) or i.strip("\\").count("\\") == 0 and ":" in i for i in items) else "warn"
    return [Finding("defense:exclusions", "defense", "Virenschutz hat Ausnahmen", status,
                    "Schadsoftware trägt sich gern selbst als Ausnahme ein, um nicht gescannt zu werden.", items)]


def check_firewall(ctx: Context) -> list[Finding]:
    rows = ctx.system.ps_json("Get-NetFirewallProfile | Select-Object Name,Enabled")
    off = [str(r.get("Name")) for r in rows if r.get("Enabled") in (False, 0, "False")]
    if not off:
        return [Finding("defense:firewall", "defense", "Firewall ist für alle Netzwerkprofile aktiv", "ok")]
    names = ",".join(off)
    return [Finding("defense:firewall", "defense", "Firewall ist AUS", "risk",
                    "Ohne Firewall sind offene Ports direkt aus dem Netz erreichbar.", off,
                    Fix("firewall", "Firewall einschalten", "Schaltet die Windows-Firewall für alle Profile ein.",
                        [PsChange(f"Set-NetFirewallProfile -Profile {names} -Enabled True",
                                  f"Set-NetFirewallProfile -Profile {names} -Enabled False", "Windows-Firewall")],
                        admin=True, category="defense", severity="risk"))]


def check_bitlocker(ctx: Context) -> list[Finding]:
    drive = ctx.system.env("SystemDrive") or "C:"
    rows = ctx.system.ps_json(f"Get-BitLockerVolume -MountPoint '{drive}' | Select-Object MountPoint,@{{n='P';e={{[string]$_.ProtectionStatus}}}}")
    if not rows:
        return []
    if str(rows[0].get("P")).lower() == "on":
        return [Finding("defense:bitlocker", "defense", f"Laufwerk {drive} ist verschlüsselt (BitLocker)", "ok")]
    return [Finding("defense:bitlocker", "defense", f"Laufwerk {drive} ist nicht verschlüsselt", "info",
                    "Bei Diebstahl oder Reparatur können alle Daten ausgelesen werden. BitLocker bzw. 'Geräteverschlüsselung' "
                    "einschalten (Einstellungen → Datenschutz & Sicherheit).")]


# ---------------------------------------------------------------------------
ALL_CHECKS: list[tuple[str, Callable[[Context], list[Finding]], str]] = [
    ("Datenschutz-Einstellungen", check_catalog, "privacy"),
    ("Kamera & Mikrofon", check_devices, "devices"),
    ("Autostart", check_autostart, "autostart"),
    ("Geplante Aufgaben", check_scheduled_tasks, "autostart"),
    ("WMI-Persistenz", check_wmi_persistence, "autostart"),
    ("Fernwartungs- und Überwachungs-Software", check_remote_tools, "remote"),
    ("Unsignierte Programme", check_untrusted_processes, "remote"),
    ("Netzwerkverbindungen", check_network, "network"),
    ("Proxy", check_proxy, "mitm"),
    ("hosts-Datei", check_hosts, "mitm"),
    ("Stammzertifikate", check_root_certs, "mitm"),
    ("Virenschutz", check_defender, "defense"),
    ("Virenschutz-Ausnahmen", check_defender_exclusions, "defense"),
    ("Firewall", check_firewall, "defense"),
    ("BitLocker", check_bitlocker, "defense"),
]
