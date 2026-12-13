"""Lokales Lernen.

1. **Normalzustand (Baseline):** In der Lernphase (Standard 7 Tage) merkt sich
   OEWsec, welche Programme auf diesem PC normal sind: Autostart-Einträge,
   Programme mit Kamera-/Mikrofonzugriff, offene Ports, Programme aus
   Benutzerordnern, Programme mit Internetverbindung. Danach wird alles
   gemeldet, was neu dazukommt.
2. **Ihre Entscheidungen:** Sie können Befunde als „vertrauenswürdig“ oder
   „verdächtig“ markieren. Für Dateien wird der SHA-256-Fingerabdruck
   gespeichert: Wird eine freigegebene Datei später ausgetauscht (typisch für
   Schadsoftware, die sich in ein bekanntes Programm einnistet), wird das als
   Gefahr gemeldet statt still ignoriert.
"""

from __future__ import annotations

import json
import os
import threading
import time

from oewsec.model import Finding, STATUS_ORDER
from oewsec.system import System

LEARN_DAYS = 7
KIND_LABELS = {
    "autostart": "Autostart-Eintrag",
    "webcam": "Programm mit Kamerazugriff",
    "microphone": "Programm mit Mikrofonzugriff",
    "listen": "offener Netzwerk-Port",
    "userprocs": "Programm aus Benutzerordner",
    "outbound": "Programm mit Internetverbindung",
    "spy": "Fernwartungs-/Überwachungs-Programm",
}
MAX_ITEMS_PER_KIND = 5000


def _now() -> float:
    return time.time()


class Learner:
    def __init__(self, system: System, path: str | None = None, clock=_now):
        from oewsec.intel import data_dir

        self.system = system
        self.path = path or os.path.join(data_dir(system), "learning.json")
        self.clock = clock
        self._lock = threading.RLock()
        self._dirty = False
        self._last_save = 0.0
        self.data = self._load()

    # --- Speicher --------------------------------------------------------
    def _load(self) -> dict:
        try:
            with open(self.path, encoding="utf-8") as fh:
                d = json.load(fh)
            if isinstance(d, dict) and "seen" in d:
                d.setdefault("verdicts", {})
                d.setdefault("learn_days", LEARN_DAYS)
                return d
        except (OSError, ValueError):
            pass
        return {"started": self.clock(), "learn_days": LEARN_DAYS, "seen": {}, "verdicts": {}}

    def save(self, force: bool = True) -> None:
        with self._lock:
            if not force and (not self._dirty or self.clock() - self._last_save < 60):
                return
            os.makedirs(os.path.dirname(self.path), exist_ok=True)
            tmp = self.path + ".tmp"
            with open(tmp, "w", encoding="utf-8") as fh:
                json.dump(self.data, fh, ensure_ascii=False)
            os.replace(tmp, self.path)
            self._dirty = False
            self._last_save = self.clock()

    # --- Lernphase -------------------------------------------------------
    def learning_until(self) -> float:
        return self.data["started"] + self.data.get("learn_days", LEARN_DAYS) * 86400

    def in_learning(self) -> bool:
        return self.clock() < self.learning_until()

    def days_left(self) -> int:
        return max(0, int((self.learning_until() - self.clock() + 86399) // 86400))

    def finish_learning(self) -> None:
        with self._lock:
            self.data["learn_days"] = 0
            self.data["started"] = self.clock()
            self._dirty = True
        self.save()

    def reset(self) -> None:
        with self._lock:
            verdicts = self.data.get("verdicts", {})
            self.data = {"started": self.clock(), "learn_days": LEARN_DAYS, "seen": {}, "verdicts": verdicts}
            self._dirty = True
        self.save()

    def observe(self, kind: str, items) -> list[str]:
        """Beobachtung verbuchen. Liefert neue, unbekannte Einträge (nur nach der Lernphase)."""
        new: list[str] = []
        now = self.clock()
        learning = self.in_learning()
        with self._lock:
            seen = self.data["seen"].setdefault(kind, {})
            for item in items:
                if not item:
                    continue
                key = str(item)[:500]
                rec = seen.get(key.lower())
                if rec is None:
                    if len(seen) >= MAX_ITEMS_PER_KIND:
                        continue
                    seen[key.lower()] = [now, now, 1, key]
                    if not learning:
                        new.append(key)
                else:
                    rec[1] = now
                    rec[2] += 1
                self._dirty = True
        self.save(force=False)
        return new

    def observe_snapshot(self, snap: dict) -> dict[str, list[str]]:
        out = {}
        for kind in KIND_LABELS:
            if kind in snap:
                new = self.observe(kind, snap[kind])
                if new:
                    out[kind] = new
        return out

    def recent_new(self, days: int = 14) -> dict[str, list[tuple[float, str]]]:
        """Einträge, die nach der Lernphase zum ersten Mal gesehen wurden."""
        cutoff = max(self.learning_until(), self.clock() - days * 86400)
        res: dict[str, list[tuple[float, str]]] = {}
        for kind, items in self.data["seen"].items():
            hits = [(rec[0], rec[3]) for rec in items.values() if rec[0] >= cutoff]
            if hits:
                res[kind] = sorted(hits, reverse=True)
        return res

    def known_count(self) -> int:
        return sum(len(v) for v in self.data["seen"].values())

    # --- Entscheidungen des Nutzers -------------------------------------
    @staticmethod
    def subject_keys(f: Finding) -> list[str]:
        return [k for k, _ in Learner._subjects(f)]

    @staticmethod
    def _subjects(f: Finding) -> list[tuple[str, str | None]]:
        """(Schlüssel, Originalpfad) – Schlüssel klein (Windows unterscheidet nicht), Pfad zum Hashen unverändert."""
        if f.subjects:
            return [(f"file:{p.lower()}", p) for p in f.subjects]
        return [(f"check:{f.check}", None)]

    def set_verdict(self, f: Finding, verdict: str) -> int:
        """verdict: 'trusted' | 'malicious' | 'forget'. Gibt Anzahl betroffener Einträge zurück."""
        assert verdict in ("trusted", "malicious", "forget")
        n = 0
        with self._lock:
            for key, path in self._subjects(f):
                if verdict == "forget":
                    n += self.data["verdicts"].pop(key, None) is not None
                    continue
                rec = {"verdict": verdict, "when": self.clock(), "title": f.title[:200]}
                if path:
                    rec["sha256"] = self.system.file_sha256(path)
                self.data["verdicts"][key] = rec
                n += 1
            self._dirty = True
        self.save()
        return n

    def apply_verdicts(self, findings: list[Finding]) -> list[Finding]:
        """Befunde anhand der gespeicherten Entscheidungen anpassen."""
        verdicts = self.data.get("verdicts", {})
        if not verdicts:
            return findings
        for f in findings:
            subjects = self._subjects(f)
            keys = [k for k, _ in subjects]
            known = [(k, path, verdicts[k]) for k, path in subjects if k in verdicts]
            if not known:
                continue
            changed, malicious, trusted = [], [], []
            for k, path, r in known:
                if r["verdict"] == "malicious":
                    malicious.append(k)
                elif path and r.get("sha256"):
                    cur = self.system.file_sha256(path)
                    if cur and cur != r["sha256"]:
                        changed.append(path)
                    else:
                        trusted.append(k)
                else:
                    trusted.append(k)
            if malicious:
                f.status = "risk"
                f.title += " – von Ihnen als VERDÄCHTIG markiert"
            elif changed:
                f.status = "risk"
                f.title += " – freigegebene Datei wurde VERÄNDERT"
                f.detail = ("Sie hatten diese Datei als vertrauenswürdig markiert, seitdem hat sich ihr Inhalt geändert. "
                            "Bei einem regulären Update ist das normal – prüfen Sie es trotzdem und geben Sie sie ggf. erneut frei. "
                            + f.detail)
                f.evidence = [f"verändert: {p}" for p in changed] + f.evidence
            elif len(trusted) == len(keys) and STATUS_ORDER.get(f.status, 9) < STATUS_ORDER["info"]:
                f.status = "info"
                f.title += " – von Ihnen als vertrauenswürdig markiert"
            elif trusted and len(trusted) < len(keys):
                f.detail = f"{len(trusted)} von {len(keys)} Einträgen haben Sie bereits freigegeben. " + f.detail
        return findings
