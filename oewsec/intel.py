"""Bedrohungsdaten: laden, prüfen, aktualisieren.

Sicherheitsprinzipien:
* Der Feed enthält ausschließlich DATEN (Namen, Domains, IPs, Hashes, einfache
  Textmuster) – niemals Code oder reguläre Ausdrücke.
* Er kann Erkennungen nur ERGÄNZEN, nie eingebaute entfernen und nie Windows-
  Bestandteile (knowledge.NEVER_FLAG) als Bedrohung markieren.
* Jeder Eintrag wird einzeln geprüft; ungültige Einträge werden verworfen.
* Ist ein öffentlicher Schlüssel hinterlegt (trust.py), wird nur ein korrekt
  signierter Feed angenommen, und ältere Feeds ersetzen nie neuere (Schutz vor
  dem Zurückspielen alter Daten).
"""

from __future__ import annotations

import ipaddress
import json
import os
import re
import time
import urllib.parse
import urllib.request
from dataclasses import dataclass, field
from typing import Callable

from oewsec import __version__
from oewsec import ed25519
from oewsec import knowledge as K
from oewsec import trust
from oewsec.system import System

SCHEMA = 1
MAX_FEED_BYTES = 16 * 1024 * 1024

_EXE_RE = re.compile(r"^[a-z0-9][a-z0-9 ._()+\-]{1,78}\.exe$")
_DOMAIN_RE = re.compile(r"^(?=.{4,253}$)([a-z0-9](?:[a-z0-9\-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$")
_HASH_RE = re.compile(r"^[0-9a-f]{64}$")
_CTRL_RE = re.compile(r"[\x00-\x1f\x7f]")
_LIMITS = {
    "remote_access_processes": 5000, "spyware_processes": 5000, "spyware_names": 5000,
    "suspicious_ports": 500, "protected_domains": 2000, "stalkerware_domains": 50000,
    "c2_domains": 100000, "c2_ips": 100000, "bad_hashes": 200000, "command_patterns": 300,
    "rmm_artifacts": 5000,
}


class IntelError(Exception):
    pass


@dataclass
class Validated:
    data: dict
    accepted: int = 0
    rejected: int = 0
    notes: list[str] = field(default_factory=list)


def _label(v) -> str | None:
    if not isinstance(v, str):
        return None
    v = _CTRL_RE.sub(" ", v).strip()
    return v[:120] if v else None


def validate(raw: dict) -> Validated:
    """Feed-Inhalt prüfen und bereinigen. Wirft IntelError bei Strukturfehlern."""
    if not isinstance(raw, dict):
        raise IntelError("Feed ist kein JSON-Objekt")
    if raw.get("schema") != SCHEMA:
        raise IntelError(f"Unbekanntes Feed-Format (schema={raw.get('schema')!r})")
    version = _label(raw.get("version"))
    generated = _label(raw.get("generated"))
    if not version or not generated or not re.match(r"^\d{4}-\d{2}-\d{2}", generated):
        raise IntelError("Feed ohne gültige Version/Erstellungszeit")
    min_app = raw.get("min_app_version")
    out: dict = {"schema": SCHEMA, "version": version, "generated": generated[:32],
                 "sources": [s for s in (raw.get("sources") or []) if _label(s)][:50]}
    v = Validated(out)
    if isinstance(min_app, str) and _version_tuple(min_app) > _version_tuple(__version__):
        v.notes.append(f"Feed empfiehlt Programmversion {min_app} oder neuer")

    def take_map(name: str, key_ok: Callable[[str], str | None]):
        src = raw.get(name) or {}
        res: dict[str, str] = {}
        if not isinstance(src, dict):
            v.rejected += 1
            return res
        for k, lab in list(src.items())[: _LIMITS[name]]:
            key = key_ok(str(k)) if isinstance(k, str) else None
            lab = _label(lab)
            if key and lab:
                res[key] = lab
                v.accepted += 1
            else:
                v.rejected += 1
        v.rejected += max(0, len(src) - _LIMITS[name])
        return res

    def exe_ok(k: str):
        k = k.strip().lower()
        return k if _EXE_RE.match(k) and k not in K.NEVER_FLAG else None

    def name_ok(k: str):
        k = re.sub(r"[^a-z0-9]+", " ", k.lower()).strip()
        return k if 5 <= len(k) <= 60 else None

    def domain_ok(k: str):
        k = k.strip().lower().rstrip(".")
        return k if _DOMAIN_RE.match(k) and k not in K.SHARED_DOMAINS else None

    def ip_ok(k: str):
        try:
            ip = ipaddress.ip_address(k.strip())
        except ValueError:
            return None
        return None if (ip.is_private or ip.is_loopback or ip.is_multicast or ip.is_reserved or ip.is_unspecified
                        or ip.is_link_local) else str(ip)

    def hash_ok(k: str):
        k = k.strip().lower()
        return k if _HASH_RE.match(k) else None

    def port_ok(k: str):
        return k if k.isdigit() and 1 <= int(k) <= 65535 else None

    out["remote_access_processes"] = take_map("remote_access_processes", exe_ok)
    out["spyware_processes"] = take_map("spyware_processes", exe_ok)
    out["spyware_names"] = take_map("spyware_names", name_ok)
    out["stalkerware_domains"] = take_map("stalkerware_domains", domain_ok)
    out["c2_domains"] = take_map("c2_domains", domain_ok)
    out["c2_ips"] = take_map("c2_ips", ip_ok)
    out["bad_hashes"] = take_map("bad_hashes", hash_ok)
    out["suspicious_ports"] = take_map("suspicious_ports", port_ok)

    pd = []
    for d in (raw.get("protected_domains") or [])[: _LIMITS["protected_domains"]]:
        d = domain_ok(d) if isinstance(d, str) else None
        if d:
            pd.append(d)
            v.accepted += 1
        else:
            v.rejected += 1
    out["protected_domains"] = pd

    pats = []
    for p in (raw.get("command_patterns") or [])[: _LIMITS["command_patterns"]]:
        needles = p.get("all") if isinstance(p, dict) else None
        reason = _label(p.get("reason")) if isinstance(p, dict) else None
        if (isinstance(needles, list) and 1 <= len(needles) <= 5 and reason
                and all(isinstance(n, str) and 3 <= len(n.strip()) <= 60 for n in needles)):
            pats.append({"all": [n.strip().lower() for n in needles], "reason": reason})
            v.accepted += 1
        else:
            v.rejected += 1
    out["command_patterns"] = pats

    arts = []
    for a in (raw.get("rmm_artifacts") or [])[: _LIMITS["rmm_artifacts"]]:
        path = a.get("path") if isinstance(a, dict) else None
        tool = _label(a.get("tool")) if isinstance(a, dict) else None
        kind = a.get("kind") if isinstance(a, dict) else None
        if (isinstance(path, str) and tool and kind in ("connection_log", "trace") and len(path) <= 260
                and not any(c in path for c in "*?<>|\"") and ".." not in path
                and re.match(r"^(%[a-z_]+%|[a-z]:)\\", path, re.I)):
            arts.append({"path": path, "tool": tool, "kind": kind})
            v.accepted += 1
        else:
            v.rejected += 1
    out["rmm_artifacts"] = arts
    return v


def apply(data: dict, source: str, signed: bool) -> int:
    """Geprüften Feed in die Wissensbasis übernehmen (vorher auf Eingebautes zurücksetzen)."""
    K.reset_to_builtin()
    for exe, lab in data.get("remote_access_processes", {}).items():
        K.REMOTE_ACCESS_PROCESSES.setdefault(exe, lab)
    for exe, lab in data.get("spyware_processes", {}).items():
        K.SPYWARE_PROCESSES.setdefault(exe, lab)
    for port, lab in data.get("suspicious_ports", {}).items():
        K.SUSPICIOUS_LISTEN_PORTS.setdefault(int(port), lab)
    K.FEED_SPYWARE_NAMES.update(data.get("spyware_names", {}))
    K.STALKERWARE_DOMAINS.update(data.get("stalkerware_domains", {}))
    K.C2_DOMAINS.update(data.get("c2_domains", {}))
    K.C2_IPS.update(data.get("c2_ips", {}))
    K.BAD_HASHES.update(data.get("bad_hashes", {}))
    K.PROTECTED_DOMAINS = tuple(dict.fromkeys(K.PROTECTED_DOMAINS + tuple(data.get("protected_domains", []))))
    K.COMMAND_PATTERNS.extend((tuple(p["all"]), p["reason"]) for p in data.get("command_patterns", []))
    K.RMM_ARTIFACTS.extend(data.get("rmm_artifacts", []))
    entries = sum(len(data.get(k, ())) for k in _LIMITS)
    K.INTEL_INFO.update({"version": data["version"], "generated": data["generated"], "source": source,
                         "signed": signed, "entries": entries})
    return entries


# ---------------------------------------------------------------------------
# Speicherorte
# ---------------------------------------------------------------------------
def data_dir(system: System) -> str:
    base = system.env("LOCALAPPDATA") or os.path.join(os.path.expanduser("~"), ".local", "share")
    return os.path.join(base, "OEWsec")


def _paths(system: System):
    d = os.path.join(data_dir(system), "intel")
    return d, os.path.join(d, "threats.json"), os.path.join(d, "threats.json.sig"), os.path.join(d, "state.json")


def bundled_feed_path() -> str | None:
    here = os.path.dirname(os.path.abspath(__file__))
    for cand in (os.path.join(here, "data", "threats.json"), os.path.join(os.path.dirname(here), "intel", "threats.json")):
        if os.path.isfile(cand):
            return cand
    return None


def read_state(system: System) -> dict:
    try:
        with open(_paths(system)[3], encoding="utf-8") as fh:
            return json.load(fh)
    except (OSError, ValueError):
        return {}


def _write_state(system: System, state: dict) -> None:
    d, _, _, sp = _paths(system)
    os.makedirs(d, exist_ok=True)
    tmp = sp + ".tmp"
    with open(tmp, "w", encoding="utf-8") as fh:
        json.dump(state, fh, indent=2, ensure_ascii=False)
    os.replace(tmp, sp)


def _version_tuple(v: str) -> tuple:
    return tuple(int(x) for x in re.findall(r"\d+", v or "")[:4])


def _verify(content: bytes, sig: str | None) -> bool:
    """True = gültig signiert. Ohne hinterlegten Schlüssel: False (unsigniert, aber erlaubt)."""
    if not trust.PUBLIC_KEY_HEX:
        return False
    if not sig or not ed25519.verify_content(trust.PUBLIC_KEY_HEX, "intel", content, sig):
        raise IntelError("Signatur der Bedrohungsdaten ist ungültig – Update abgelehnt")
    return True


_loaded = False


def ensure_loaded(system: System) -> None:
    """Einmal pro Programmlauf die besten vorhandenen Bedrohungsdaten laden."""
    global _loaded
    if not _loaded:
        _loaded = True
        load_best(system)


def load_best(system: System) -> dict:
    """Beim Programmstart: neuesten gültigen Feed (mitgeliefert oder heruntergeladen) laden."""
    candidates = []
    bp = bundled_feed_path()
    if bp:
        try:
            with open(bp, "rb") as fh:
                v = validate(json.loads(fh.read()))
            candidates.append((v.data, "mitgeliefert", True))  # Teil des (signierten) Programms
        except (OSError, ValueError, IntelError):
            pass
    _, fp, sigp, _ = _paths(system)
    try:
        with open(fp, "rb") as fh:
            content = fh.read()
        sig = None
        if os.path.exists(sigp):
            with open(sigp, encoding="utf-8") as fh:
                sig = fh.read()
        signed = _verify(content, sig)
        candidates.append((validate(json.loads(content)).data, "heruntergeladen", signed))
    except (OSError, ValueError, IntelError):
        pass
    if not candidates:
        K.reset_to_builtin()
        return dict(K.INTEL_INFO)
    data, source, signed = max(candidates, key=lambda c: c[0]["generated"])
    apply(data, source, signed)
    return dict(K.INTEL_INFO)


# ---------------------------------------------------------------------------
# Herunterladen
# ---------------------------------------------------------------------------
def fetch(url: str, max_bytes: int = MAX_FEED_BYTES, timeout: int = 30) -> bytes:
    host = urllib.parse.urlparse(url).hostname or ""
    if not url.startswith("https://") or host not in trust.ALLOWED_DOWNLOAD_HOSTS:
        raise IntelError(f"Download-Adresse nicht erlaubt: {url}")
    req = urllib.request.Request(url, headers={"User-Agent": f"OEWsec/{__version__}", "Accept": "*/*"})
    with urllib.request.urlopen(req, timeout=timeout) as resp:  # noqa: S310 – nur https + feste Hosts
        final = urllib.parse.urlparse(resp.geturl()).hostname or ""
        if final not in trust.ALLOWED_DOWNLOAD_HOSTS:
            raise IntelError(f"Umleitung auf nicht erlaubten Server: {final}")
        data = resp.read(max_bytes + 1)
    if len(data) > max_bytes:
        raise IntelError("Download zu groß")
    return data


@dataclass
class UpdateResult:
    updated: bool
    message: str
    info: dict = field(default_factory=dict)


def update(system: System, force: bool = False, min_interval_h: float = 6.0,
           fetcher: Callable[[str], bytes] = fetch, url: str | None = None) -> UpdateResult:
    state = read_state(system)
    now = time.time()
    if not force and now - state.get("last_check", 0) < min_interval_h * 3600:
        return UpdateResult(False, "Bedrohungsdaten sind aktuell (zuletzt geprüft vor weniger als "
                                   f"{min_interval_h:.0f} h).", dict(K.INTEL_INFO))
    url = url or trust.INTEL_URL
    state["last_check"] = now
    try:
        content = fetcher(url)
        sig = None
        if trust.PUBLIC_KEY_HEX:
            sig = fetcher(url + ".sig").decode("ascii", "replace")
        signed = _verify(content, sig)
        v = validate(json.loads(content))
        current = K.INTEL_INFO.get("generated") or ""
        if v.data["generated"] < current:
            raise IntelError("Heruntergeladene Daten sind älter als die vorhandenen – abgelehnt")
        if v.data["generated"] == current and not force:
            state.update({"last_success": now, "error": None})
            _write_state(system, state)
            return UpdateResult(False, f"Bedrohungsdaten sind aktuell ({v.data['version']}).", dict(K.INTEL_INFO))
        d, fp, sigp, _ = _paths(system)
        os.makedirs(d, exist_ok=True)
        with open(fp + ".tmp", "wb") as fh:
            fh.write(content)
        os.replace(fp + ".tmp", fp)
        if sig:
            with open(sigp, "w", encoding="utf-8") as fh:
                fh.write(sig)
        elif os.path.exists(sigp):
            os.remove(sigp)
        n = apply(v.data, "heruntergeladen", signed)
        state.update({"last_success": now, "error": None, "version": v.data["version"], "rejected": v.rejected})
        _write_state(system, state)
        msg = f"Bedrohungsdaten aktualisiert: {v.data['version']} ({n} Einträge" + (", signiert)" if signed else ", unsigniert)")
        if v.notes:
            msg += " – " + "; ".join(v.notes)
        return UpdateResult(True, msg, dict(K.INTEL_INFO))
    except Exception as exc:  # noqa: BLE001
        state["error"] = str(exc)[:300]
        _write_state(system, state)
        return UpdateResult(False, f"Aktualisierung fehlgeschlagen: {exc}", dict(K.INTEL_INFO))
