"""Wissensbasis: bekannte Programme und Heuristiken."""

from __future__ import annotations

import ntpath
import re

# Legitime Fernwartungsprogramme: nützlich, aber genau damit wird auch
# heimlich zugeschaut. Prozessname (klein) -> Produkt.
REMOTE_ACCESS_PROCESSES = {
    "teamviewer.exe": "TeamViewer",
    "teamviewer_service.exe": "TeamViewer",
    "anydesk.exe": "AnyDesk",
    "rustdesk.exe": "RustDesk",
    "ultraviewer_desktop.exe": "UltraViewer",
    "ultraviewer_service.exe": "UltraViewer",
    "srserver.exe": "Splashtop",
    "srservice.exe": "Splashtop",
    "logmein.exe": "LogMeIn",
    "lmiguardiansvc.exe": "LogMeIn",
    "screenconnect.clientservice.exe": "ConnectWise ScreenConnect",
    "screenconnect.windowsclient.exe": "ConnectWise ScreenConnect",
    "winvnc.exe": "VNC",
    "tvnserver.exe": "TightVNC",
    "vncserver.exe": "RealVNC",
    "uvnc_service.exe": "UltraVNC",
    "aa_v3.exe": "Ammyy Admin",
    "rserver3.exe": "Radmin",
    "ateraagent.exe": "Atera",
    "client32.exe": "NetSupport Manager (oft als Trojaner missbraucht)",
    "supremo.exe": "Supremo",
    "supremoservice.exe": "Supremo",
    "dwagent.exe": "DWService",
    "dwagsvc.exe": "DWService",
    "zaservice.exe": "Zoho Assist",
    "remoting_host.exe": "Chrome Remote Desktop",
    "parsecd.exe": "Parsec",
    "meshagent.exe": "MeshCentral (oft missbraucht)",
    "action1_agent.exe": "Action1",
    "rutserv.exe": "Remote Utilities (oft missbraucht)",
    "rfusclient.exe": "Remote Utilities (oft missbraucht)",
    "simplehelp.exe": "SimpleHelp",
    "remote access.exe": "SimpleHelp",
    "getscreen.exe": "Getscreen.me",
    "level.exe": "Level RMM",
    "tacticalrmm.exe": "Tactical RMM",
}

# Überwachungs-/Stalkerware und Keylogger. Werden im Namen installierter
# Programme (DisplayName) und in Prozessnamen gesucht.
SPYWARE_KEYWORDS = {
    "mspy": "mSpy",
    "flexispy": "FlexiSPY",
    "spyrix": "Spyrix",
    "refog": "Refog",
    "kidlogger": "KidLogger",
    "actual keylogger": "Actual Keylogger",
    "spytech": "Spytech SpyAgent",
    "spyagent": "Spytech SpyAgent",
    "realtime-spy": "Realtime-Spy",
    "webwatcher": "WebWatcher",
    "elite keylogger": "Elite Keylogger",
    "revealer keylogger": "Revealer Keylogger",
    "ardamax": "Ardamax Keylogger",
    "hoverwatch": "Hoverwatch",
    "best free keylogger": "Best Free Keylogger",
    "all in one keylogger": "All In One Keylogger",
    "wolfeye": "Wolfeye Keylogger",
    "spyshelter": None,  # Schutzprogramm – nicht melden
    "teramind": "Teramind (Mitarbeiterüberwachung)",
    "activtrak": "ActivTrak (Mitarbeiterüberwachung)",
    "veriato": "Veriato (Mitarbeiterüberwachung)",
    "kickidler": "Kickidler (Mitarbeiterüberwachung)",
    "hubstaff": "Hubstaff (Bildschirmfotos/Zeiterfassung)",
    "workpuls": "Insightful/Workpuls (Mitarbeiterüberwachung)",
    "insightful": "Insightful (Mitarbeiterüberwachung)",
    "currentware": "CurrentWare (Mitarbeiterüberwachung)",
    "net nanny": "Net Nanny (Jugendschutz/Überwachung)",
    "qustodio": "Qustodio (Jugendschutz/Überwachung)",
    "eyezy": "Eyezy",
    "spyzie": "Spyzie",
}

SPYWARE_PROCESSES = {
    "rvlkl.exe": "Revealer Keylogger",
    "akv.exe": "Ardamax Keylogger",
    "spyrix.exe": "Spyrix",
    "skm.exe": "Spyrix",
    "kidlogger.exe": "KidLogger",
    "mpk.exe": "Refog/Personal Monitor",
    "teramind_agent.exe": "Teramind",
    "tmagent.exe": "Teramind",
    "scthost.exe": "ActivTrak",
    "grabber.exe": "Kickidler",
}

# Ports, die typischerweise von Fernzugriffs-/Hintertür-Software geöffnet werden.
SUSPICIOUS_LISTEN_PORTS = {
    3389: "Remotedesktop (RDP)",
    5900: "VNC",
    5901: "VNC",
    5902: "VNC",
    5938: "TeamViewer",
    7070: "AnyDesk",
    5985: "WinRM (Fernverwaltung)",
    5986: "WinRM (Fernverwaltung)",
    4444: "typischer Hintertür-Port (Metasploit)",
    1337: "typischer Hintertür-Port",
    31337: "typischer Hintertür-Port (Back Orifice)",
    12345: "typischer Hintertür-Port (NetBus)",
    6666: "typischer IRC-Bot/Hintertür-Port",
    6667: "IRC (oft von Bots genutzt)",
}

# Diese Domains dürfen in der hosts-Datei nicht umgeleitet/blockiert werden –
# Schadsoftware sperrt damit Updates und Virenschutz.
PROTECTED_DOMAINS = (
    "windowsupdate.com", "update.microsoft.com", "download.microsoft.com",
    "wdcp.microsoft.com", "wd.microsoft.com", "smartscreen.microsoft.com",
    "definitionupdates.microsoft.com", "security.microsoft.com",
    "virustotal.com", "malwarebytes.com", "kaspersky.com", "eset.com",
    "avast.com", "avg.com", "bitdefender.com", "norton.com", "mcafee.com",
    "sophos.com", "f-secure.com", "gdata.de", "avira.com", "trendmicro.com",
)

# Ordner, in die ohne Adminrechte geschrieben werden kann. Unsignierte
# Programme, die von hier automatisch starten, sind verdächtig.
_USER_WRITABLE = (
    "\\appdata\\", "\\temp\\", "\\tmp\\", "\\users\\public\\", "\\downloads\\",
    "\\desktop\\", "\\$recycle.bin\\", "\\windows\\temp\\",
)


def is_user_writable(path: str | None) -> bool:
    if not path:
        return False
    p = path.lower().replace("/", "\\")
    if any(s in p for s in _USER_WRITABLE):
        return True
    # Direkt in C:\ProgramData\<Ordner>\x.exe (ohne Herstellerverzeichnis
    # von Microsoft) ist ein beliebtes Versteck.
    return bool(re.match(r"^[a-z]:\\programdata\\(?!microsoft\\)", p))


def is_temp_path(path: str | None) -> bool:
    if not path:
        return False
    p = path.lower()
    return "\\temp\\" in p or "\\tmp\\" in p or "\\$recycle.bin\\" in p


_SCRIPT_HOSTS = ("powershell", "pwsh", "wscript", "cscript", "mshta", "cmd.exe", "rundll32", "regsvr32", "bitsadmin", "certutil")


def suspicious_command(cmd: str) -> str | None:
    """Liefert einen Grund, wenn eine Befehlszeile typisch für Schadsoftware ist."""
    c = cmd.lower()[:4000]
    for needles, reason in COMMAND_PATTERNS:
        if all(n in c for n in needles):
            return reason
    if re.search(r"\s-(e|en|enc|encodedcommand)\s", c + " ") and ("powershell" in c or "pwsh" in c):
        return "verschlüsselter PowerShell-Befehl (-EncodedCommand)"
    if ("powershell" in c or "pwsh" in c) and ("-w hidden" in c or "-windowstyle hidden" in c):
        return "versteckt gestartete PowerShell"
    if ("downloadstring" in c or "invoke-webrequest" in c or "iwr " in c or "net.webclient" in c) and ("iex" in c or "invoke-expression" in c):
        return "lädt Code aus dem Internet und führt ihn aus"
    if "mshta" in c and ("http:" in c or "https:" in c or "javascript:" in c or "vbscript:" in c):
        return "mshta mit Skript/Internetadresse"
    if "regsvr32" in c and "/i:http" in c:
        return "regsvr32 lädt Skript aus dem Internet"
    if "certutil" in c and "-urlcache" in c:
        return "certutil als Downloader"
    if "rundll32" in c and ("javascript:" in c or "\\appdata\\" in c or "\\temp\\" in c):
        return "rundll32 mit DLL aus Benutzerordner/Skript"
    return None


def uses_script_host(cmd: str) -> bool:
    c = cmd.lower()
    return any(h in c for h in _SCRIPT_HOSTS)


def exe_from_command(cmd: str) -> str | None:
    """Programmpfad aus einer Autostart-Befehlszeile herauslösen."""
    if not cmd:
        return None
    s = cmd.strip()
    if s.startswith('"'):
        end = s.find('"', 1)
        return s[1:end] if end > 1 else s[1:]
    m = re.match(r"(.+?\.(exe|com|bat|cmd|vbs|js|ps1|scr|dll))(\s|,|$)", s, re.IGNORECASE)
    if m:
        return m.group(1)
    return s.split(" ")[0]


def basename(path: str) -> str:
    return ntpath.basename(path or "")


def is_private_or_local(ip: str) -> bool:
    ip = ip.lower().strip("[]")
    if ip in ("", "0.0.0.0", "::", "127.0.0.1", "::1", "*"):
        return True
    if ip.startswith(("127.", "10.", "192.168.", "169.254.", "fe80:", "fc", "fd", "::ffff:127.", "::ffff:10.", "::ffff:192.168.")):
        return True
    m = re.match(r"(?:::ffff:)?172\.(\d+)\.", ip)
    return bool(m and 16 <= int(m.group(1)) <= 31)


# ---------------------------------------------------------------------------
# Durch Bedrohungsdaten-Updates erweiterbar (siehe oewsec/intel.py).
# Updates können nur ERGÄNZEN; die eingebauten Einträge bleiben immer erhalten.
# ---------------------------------------------------------------------------
FEED_SPYWARE_NAMES: dict[str, str] = {}      # Name (klein) -> Produkt; Wortgrenzen-Treffer
STALKERWARE_DOMAINS: dict[str, str] = {}     # Domain -> Produkt
C2_DOMAINS: dict[str, str] = {}              # Domain -> Schadsoftware-Familie
C2_IPS: dict[str, str] = {}                  # IP -> Schadsoftware-Familie
BAD_HASHES: dict[str, str] = {}              # SHA-256 -> Schadsoftware
COMMAND_PATTERNS: list[tuple[tuple[str, ...], str]] = []
RMM_ARTIFACTS: list[dict] = []               # {"path", "tool", "kind"}
INTEL_INFO: dict = {"version": "eingebaut", "generated": "", "source": "eingebaut", "signed": False, "entries": 0}

# Diese Namen werden NIE als Fernwartung/Spyware gemeldet, auch wenn ein
# Feed sie enthält (Windows-Bestandteile und zu allgemeine Namen).
NEVER_FLAG = {
    "dwm.exe", "svchost.exe", "explorer.exe", "conhost.exe", "rundll32.exe", "msiexec.exe", "powershell.exe",
    "pwsh.exe", "cmd.exe", "services.exe", "lsass.exe", "winlogon.exe", "csrss.exe", "smss.exe", "taskhostw.exe",
    "sihost.exe", "ctfmon.exe", "runtimebroker.exe", "searchhost.exe", "startmenuexperiencehost.exe", "spoolsv.exe",
    "wininit.exe", "dllhost.exe", "audiodg.exe", "fontdrvhost.exe", "msedge.exe", "chrome.exe", "firefox.exe",
    "agent.exe", "client.exe", "server.exe", "service.exe", "setup.exe", "install.exe", "installer.exe",
    "update.exe", "updater.exe", "autoupdate.exe", "launcher.exe", "helper.exe", "uninstall.exe", "app.exe",
    "main.exe", "host.exe", "start.exe", "run.exe", "monitor.exe", "tray.exe", "viewer.exe", "remote.exe",
    "support.exe", "connect.exe", "node.exe", "python.exe", "pythonw.exe", "java.exe", "javaw.exe", "oewsec.exe",
    "oewsec-cli.exe", "msedgewebview2.exe", "teams.exe", "ms-teams.exe", "zoom.exe", "skype.exe",
}

# Gemeinsam genutzte Plattform-Domains: NIE als Ganzes melden (nur Unterdomains).
SHARED_DOMAINS = {
    "appspot.com", "firebaseio.com", "firebaseapp.com", "web.app", "amazonaws.com", "cloudfront.net",
    "googleapis.com", "google.com", "github.io", "github.com", "githubusercontent.com", "herokuapp.com",
    "azurewebsites.net", "windows.net", "blogspot.com", "wordpress.com", "000webhostapp.com", "ngrok.io",
    "ngrok-free.app", "duckdns.org", "no-ip.com", "ddns.net", "cloudflare.com", "workers.dev", "pages.dev",
    "vercel.app", "netlify.app", "telegram.org", "t.me", "discord.com", "discordapp.com", "dropbox.com",
    "onedrive.live.com", "live.com", "microsoft.com", "apple.com", "icloud.com", "facebook.com",
    "play.google.com", "googleusercontent.com", "gstatic.com", "akamaihd.net", "azureedge.net",
}

import copy as _copy  # noqa: E402

_BUILTIN = {
    name: _copy.deepcopy(globals()[name])
    for name in ("REMOTE_ACCESS_PROCESSES", "SPYWARE_KEYWORDS", "SPYWARE_PROCESSES", "SUSPICIOUS_LISTEN_PORTS")
}
_BUILTIN_PROTECTED = PROTECTED_DOMAINS


def reset_to_builtin() -> None:
    """Alle Feed-Ergänzungen entfernen (Container werden an Ort und Stelle geleert)."""
    global PROTECTED_DOMAINS
    for name, value in _BUILTIN.items():
        target = globals()[name]
        target.clear()
        target.update(_copy.deepcopy(value))
    PROTECTED_DOMAINS = _BUILTIN_PROTECTED
    for d in (FEED_SPYWARE_NAMES, STALKERWARE_DOMAINS, C2_DOMAINS, C2_IPS, BAD_HASHES):
        d.clear()
    COMMAND_PATTERNS.clear()
    RMM_ARTIFACTS.clear()
    INTEL_INFO.clear()
    INTEL_INFO.update({"version": "eingebaut", "generated": "", "source": "eingebaut", "signed": False, "entries": 0})


def match_feed_spyware(text: str) -> str | None:
    """Treffer auf Namen aus den Bedrohungsdaten – nur als ganzes Wort."""
    if not FEED_SPYWARE_NAMES or not text:
        return None
    t = " " + re.sub(r"[^a-z0-9]+", " ", text.lower()) + " "
    for name, label in FEED_SPYWARE_NAMES.items():
        if f" {name} " in t:
            return label
    return None


def match_domain(host: str, table: dict[str, str]) -> str | None:
    h = host.lower().rstrip(".")
    parts = h.split(".")
    for i in range(len(parts) - 1):
        label = table.get(".".join(parts[i:]))
        if label:
            return label
    return None
