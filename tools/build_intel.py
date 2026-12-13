"""Baut den Bedrohungsdaten-Feed intel/threats.json aus öffentlichen Quellen.

Läuft täglich in GitHub Actions (.github/workflows/intel.yml). Quellen:
  * LOLRMM (magicsword-io)         – Fernwartungs-Tools: Programmnamen, Spuren auf der Festplatte
  * stalkerware-indicators (Echap) – Überwachungs-Apps: Namen, Webseiten, Steuerserver
  * Feodo Tracker (abuse.ch)       – aktive Steuerserver von Schadsoftware (IPs)
  * ThreatFox (abuse.ch)           – aktuelle Indikatoren zu RATs/Spyware/Datendieben
  * intel/curated.json             – von Hand gepflegte Ergänzungen

Fällt eine Quelle aus, bleiben ihre letzten Daten erhalten (intel/history.json).
Zeitgebundene Indikatoren (IPs, Domains, Hashes) verfallen nach 90 Tagen ohne
erneute Meldung, damit sich keine Fehlalarme ansammeln.

Aufruf:  python tools/build_intel.py [--offline VERZEICHNIS]
"""

from __future__ import annotations

import argparse
import datetime as dt
import io
import json
import os
import re
import sys
import urllib.request
import zipfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from oewsec import intel as I  # noqa: E402
from oewsec import knowledge as K  # noqa: E402

SOURCES = {
    "lolrmm": "https://raw.githubusercontent.com/magicsword-io/LOLRMM/main/website/public/api/rmm_tools.json",
    "stalkerware": "https://raw.githubusercontent.com/AssoEchap/stalkerware-indicators/master/ioc.yaml",
    "feodo": "https://feodotracker.abuse.ch/downloads/ipblocklist_recommended.txt",
    "threatfox": "https://threatfox.abuse.ch/export/json/recent/",
}
EXPIRE_DAYS = 90

SHARED_DOMAINS = K.SHARED_DOMAINS
# Zu allgemeine Namen aus der Stalkerware-Liste (würden normale Programme treffen).
NAME_STOPLIST = {
    "phone tracker", "tracker", "monitor", "family", "parental control", "child monitor", "system service",
    "update service", "location", "find my phone", "mobile tracker", "cell tracker", "spy app", "android",
    "security", "backup", "sync service", "google services", "wifi", "battery", "device health",
    # bei der Durchsicht als mehrdeutig/legitim aufgefallen:
    "observer", "scream", "screentime", "clues", "fenced", "inmobi", "metasploit", "mobilebackup", "mobiletool",
    "lifecircle", "lock screen protector", "system framework", "remotecommand", "remotesecurity", "autoforward",
    "traccar", "kurulum", "cerberus", "cerberus enterprise", "cerberus kids", "cerberus personal safety",
    "intertel", "ppapp", "traca", "wisemo", "unisafe", "surepoint", "findmyphone", "trackmyphone",
}


def today() -> str:
    return dt.date.today().isoformat()


def fetch(url: str) -> bytes:
    req = urllib.request.Request(url, headers={"User-Agent": "OEWsec-intel-builder"})
    with urllib.request.urlopen(req, timeout=60) as r:  # noqa: S310
        return r.read(64 * 1024 * 1024)


# ---------------------------------------------------------------------------
# Parser (je Quelle; einzeln getestet in tests/test_intel_builder.py)
# ---------------------------------------------------------------------------
def parse_lolrmm(raw: bytes) -> tuple[dict[str, str], list[dict]]:
    procs: dict[str, str] = {}
    arts: list[dict] = []
    for tool in json.loads(raw):
        name = str(tool.get("Name") or "").strip()
        if not name:
            continue
        pe = (tool.get("Details") or {}).get("PEMetadata") or []
        if isinstance(pe, dict):
            pe = [pe]
        for p in pe:
            for key in ("Filename", "OriginalFileName"):
                fn = str((p or {}).get(key) or "").strip().lower()
                if fn.endswith(".exe") and "*" not in fn and fn not in K.NEVER_FLAG and len(fn) >= 8:
                    procs.setdefault(fn, name)
        for d in (tool.get("Artifacts") or {}).get("Disk") or []:
            path = str((d or {}).get("File") or "").strip()
            osname = str((d or {}).get("OS") or "Windows")
            desc = str((d or {}).get("Description") or "").lower()
            if "windows" not in osname.lower() or not path or any(c in path for c in "*?<>|"):
                continue
            path = re.sub(r"\\{2,}", r"\\", path)
            path = re.sub(r"%([a-z_]+)%", lambda m: "%" + m.group(1).upper() + "%", path, flags=re.I)
            # Windows-Bestandteile (z. B. termsrv.exe) sind auf jedem PC vorhanden – keine Spur.
            if re.match(r"^(%SYSTEMROOT%|%WINDIR%|[a-zA-Z]:\\Windows)\\", path, re.I) or "mstsc" in name.lower():
                continue
            if not re.match(r"^(%[A-Z_]+%|[a-zA-Z]:)\\", path):
                continue
            kind = "connection_log" if ("incoming" in desc or "connection" in desc) else "trace"
            arts.append({"path": path, "tool": name, "kind": kind})
    return procs, arts


def parse_stalkerware(raw: bytes) -> tuple[dict[str, str], dict[str, str], dict[str, str]]:
    import yaml

    names, domains, ips = {}, {}, {}
    for app in yaml.safe_load(raw) or []:
        label = str(app.get("name") or "").strip()
        if not label:
            continue
        for n in [label] + list(app.get("names") or []):
            key = re.sub(r"[^a-z0-9]+", " ", str(n).lower()).strip()
            if 5 <= len(key) <= 60 and key not in NAME_STOPLIST:
                names.setdefault(key, label)
        c2 = app.get("c2") or {}
        for d in list(app.get("websites") or []) + list(c2.get("domains") or []):
            d = str(d).strip().lower().rstrip(".")
            if d and d not in SHARED_DOMAINS:
                domains.setdefault(d, label)
        for ip in c2.get("ips") or []:
            ips.setdefault(str(ip).strip(), f"Stalkerware {label}")
    return names, domains, ips


def parse_feodo(raw: bytes) -> dict[str, str]:
    out = {}
    for line in raw.decode("utf-8", "replace").splitlines():
        line = line.strip()
        if line and not line.startswith("#") and re.match(r"^[0-9a-fA-F:.]+$", line):
            out[line] = "Botnetz-Steuerserver (Feodo Tracker)"
    return out


_TF_FAMILY_HINTS = ("rat", "stealer", "keylog", "spy", "remcos", "njrat", "asyncrat", "quasar", "darkcomet",
                    "nanocore", "agenttesla", "formbook", "redline", "lumma", "vidar", "raccoon", "warzone",
                    "dcrat", "xworm", "venom", "netwire", "orcus", "bitrat", "snake", "darkgate")


def parse_threatfox(raw: bytes) -> tuple[dict[str, str], dict[str, str], dict[str, str]]:
    if raw[:2] == b"PK":
        with zipfile.ZipFile(io.BytesIO(raw)) as z:
            raw = z.read(z.namelist()[0])
    data = json.loads(raw)
    rows = []
    if isinstance(data, dict):
        for v in data.values():
            rows.extend(v if isinstance(v, list) else [v])
    elif isinstance(data, list):
        rows = data
    ips, domains, hashes = {}, {}, {}
    for r in rows:
        if not isinstance(r, dict):
            continue
        fam = str(r.get("malware_printable") or r.get("malware") or "").strip()
        try:
            conf = int(r.get("confidence_level") or 0)
        except ValueError:
            conf = 0
        if conf < 75 or not any(h in fam.lower().replace(" ", "") for h in _TF_FAMILY_HINTS):
            continue
        typ, val = str(r.get("ioc_type") or ""), str(r.get("ioc_value") or r.get("ioc") or "").strip()
        label = f"{fam} (ThreatFox)"
        if typ == "ip:port":
            ips.setdefault(val.rsplit(":", 1)[0].strip("[]"), label)
        elif typ == "domain" and val.lower() not in SHARED_DOMAINS:
            domains.setdefault(val.lower(), label)
        elif typ == "sha256_hash":
            hashes.setdefault(val.lower(), label)
    return ips, domains, hashes


# ---------------------------------------------------------------------------
def _age(history: dict, kind: str, fresh: dict[str, str], day: str) -> dict[str, str]:
    """Indikatoren mit Datum der letzten Meldung führen; alte verfallen lassen."""
    h = history.setdefault(kind, {})
    for k, lab in fresh.items():
        h[k] = [lab, day]
    cutoff = (dt.date.fromisoformat(day) - dt.timedelta(days=EXPIRE_DAYS)).isoformat()
    for k in [k for k, (_, seen) in h.items() if seen < cutoff]:
        del h[k]
    return {k: v[0] for k, v in h.items()}


def build(get, previous: dict, history: dict, curated: dict, day: str | None = None) -> tuple[dict, list[str]]:
    day = day or today()
    log: list[str] = []
    feed = {k: dict(previous.get(k) or {}) for k in ("remote_access_processes", "spyware_names", "stalkerware_domains")}
    feed["rmm_artifacts"] = list(previous.get("rmm_artifacts") or [])
    fresh_ips: dict[str, str] = {}
    fresh_domains: dict[str, str] = {}
    fresh_hashes: dict[str, str] = {}
    ok_sources = []

    def run(name, fn):
        try:
            fn(get(name))
            ok_sources.append(name)
        except Exception as exc:  # noqa: BLE001
            log.append(f"Quelle {name} fehlgeschlagen ({exc}) – vorherige Daten bleiben")

    def lolrmm(raw):
        procs, arts = parse_lolrmm(raw)
        feed["remote_access_processes"] = procs
        feed["rmm_artifacts"] = arts
        log.append(f"LOLRMM: {len(procs)} Programmnamen, {len(arts)} Spuren")

    def stalker(raw):
        names, domains, ips = parse_stalkerware(raw)
        feed["spyware_names"] = names
        feed["stalkerware_domains"] = domains
        fresh_ips.update(ips)
        log.append(f"Stalkerware: {len(names)} Namen, {len(domains)} Domains, {len(ips)} IPs")

    def feodo(raw):
        ips = parse_feodo(raw)
        fresh_ips.update(ips)
        log.append(f"Feodo: {len(ips)} IPs")

    def threatfox(raw):
        ips, domains, hashes = parse_threatfox(raw)
        fresh_ips.update(ips)
        fresh_domains.update(domains)
        fresh_hashes.update(hashes)
        log.append(f"ThreatFox: {len(ips)} IPs, {len(domains)} Domains, {len(hashes)} Hashes")

    for name, fn in (("lolrmm", lolrmm), ("stalkerware", stalker), ("feodo", feodo), ("threatfox", threatfox)):
        run(name, fn)

    raw = {
        "schema": I.SCHEMA,
        "version": day,
        "generated": dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "min_app_version": "1.1.0",
        "sources": sorted(set(ok_sources) | {"curated"}),
        "remote_access_processes": {**feed["remote_access_processes"], **curated.get("remote_access_processes", {})},
        "spyware_processes": curated.get("spyware_processes", {}),
        "spyware_names": {**feed["spyware_names"], **curated.get("spyware_names", {})},
        "stalkerware_domains": {**feed["stalkerware_domains"], **curated.get("stalkerware_domains", {})},
        "c2_ips": {**_age(history, "c2_ips", fresh_ips, day), **curated.get("c2_ips", {})},
        "c2_domains": {**_age(history, "c2_domains", fresh_domains, day), **curated.get("c2_domains", {})},
        "bad_hashes": {**_age(history, "bad_hashes", fresh_hashes, day), **curated.get("bad_hashes", {})},
        "suspicious_ports": curated.get("suspicious_ports", {}),
        "protected_domains": curated.get("protected_domains", []),
        "command_patterns": curated.get("command_patterns", []),
        "rmm_artifacts": feed["rmm_artifacts"] + curated.get("rmm_artifacts", []),
    }
    # Durch dieselbe Prüfung schicken wie das Programm – was dort abgelehnt würde, gar nicht erst ausliefern.
    v = I.validate(raw)
    clean = v.data
    clean["min_app_version"] = raw["min_app_version"]
    log.append(f"Gesamt: {v.accepted} Einträge, {v.rejected} verworfen")
    return clean, log


def main(argv=None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", default=os.path.join(ROOT, "intel", "threats.json"))
    ap.add_argument("--history", default=os.path.join(ROOT, "intel", "history.json"))
    ap.add_argument("--curated", default=os.path.join(ROOT, "intel", "curated.json"))
    ap.add_argument("--offline", help="Verzeichnis mit lolrmm.json, stalkerware.yaml, feodo.txt, threatfox.json")
    args = ap.parse_args(argv)

    def load(path, default):
        try:
            with open(path, encoding="utf-8") as fh:
                return json.load(fh)
        except (OSError, ValueError):
            return default

    if args.offline:
        files = {"lolrmm": "lolrmm.json", "stalkerware": "stalkerware.yaml", "feodo": "feodo.txt", "threatfox": "threatfox.json"}

        def get(name):
            with open(os.path.join(args.offline, files[name]), "rb") as fh:
                return fh.read()
    else:
        def get(name):
            return fetch(SOURCES[name])

    previous = load(args.out, {})
    history = load(args.history, {})
    feed, log = build(get, previous, history, load(args.curated, {}))
    for line in log:
        print(line)

    def strip(d):
        return {k: v for k, v in d.items() if k not in ("version", "generated")}

    with open(args.history, "w", encoding="utf-8") as fh:
        json.dump(history, fh, ensure_ascii=False, sort_keys=True)
    if previous and strip(previous) == strip(feed):
        print("Keine inhaltliche Änderung – Feed bleibt unverändert.")
        return 0
    with open(args.out, "w", encoding="utf-8") as fh:
        json.dump(feed, fh, ensure_ascii=False, indent=1, sort_keys=True)
        fh.write("\n")
    print(f"Geschrieben: {args.out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
