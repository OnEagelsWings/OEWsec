"""Datenmodell: Befunde und Maßnahmen."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Callable

# Reihenfolge = Schwere (für Sortierung und Gesamtbewertung)
STATUS_ORDER = {"risk": 0, "warn": 1, "error": 2, "info": 3, "ok": 4}
STATUS_LABEL = {
    "risk": "GEFAHR",
    "warn": "Warnung",
    "error": "Nicht prüfbar",
    "info": "Hinweis",
    "ok": "OK",
}

CATEGORIES = {
    "privacy": "Datenschutz & Telemetrie",
    "devices": "Kamera & Mikrofon",
    "autostart": "Autostart & Persistenz",
    "remote": "Fernzugriff & Spionage-Software",
    "network": "Netzwerk",
    "mitm": "Abhören von Verbindungen (Proxy, Zertifikate, hosts)",
    "defense": "Schutzfunktionen",
}


@dataclass
class RegChange:
    """Eine Registry-Änderung. ``value=None`` bedeutet: Wert löschen."""

    hive: str
    path: str
    name: str
    value: Any
    kind: str = "dword"
    # Prüfregel: wann gilt der aktuelle Zustand als sicher?
    ok: Callable[[Any], bool] | None = None
    missing_ok: bool = False

    def is_satisfied(self, current: Any) -> bool:
        if current is None:
            return self.missing_ok or self.value is None
        if self.ok is not None:
            return bool(self.ok(current))
        return current == self.value

    @property
    def location(self) -> str:
        return f"{self.hive}\\{self.path}\\{self.name}"


@dataclass
class PsChange:
    """Änderung per PowerShell mit Gegenbefehl für das Rückgängigmachen."""

    apply: str
    undo: str
    description: str


@dataclass
class Fix:
    id: str
    title: str
    description: str
    changes: list[RegChange | PsChange]
    admin: bool = False
    recommended: bool = True
    category: str = "privacy"
    severity: str = "warn"  # Status, wenn die Maßnahme noch nicht umgesetzt ist

    @property
    def needs_admin(self) -> bool:
        return self.admin or any(isinstance(c, RegChange) and c.hive == "HKLM" for c in self.changes)


@dataclass
class Finding:
    check: str
    category: str
    title: str
    status: str
    detail: str = ""
    evidence: list[str] = field(default_factory=list)
    fix: Fix | None = None
    subjects: list[str] = field(default_factory=list)  # betroffene Dateien (für Lernen/Freigaben)

    def to_dict(self) -> dict:
        return {
            "check": self.check,
            "category": self.category,
            "category_label": CATEGORIES.get(self.category, self.category),
            "title": self.title,
            "status": self.status,
            "status_label": STATUS_LABEL.get(self.status, self.status),
            "detail": self.detail,
            "evidence": list(self.evidence),
            "subjects": list(self.subjects),
            "fix": None if self.fix is None else {
                "id": self.fix.id,
                "title": self.fix.title,
                "admin": self.fix.needs_admin,
                "recommended": self.fix.recommended,
            },
        }


def sort_findings(findings: list[Finding]) -> list[Finding]:
    cat_order = {c: i for i, c in enumerate(CATEGORIES)}
    return sorted(findings, key=lambda f: (STATUS_ORDER.get(f.status, 9), cat_order.get(f.category, 99), f.title))


def overall_status(findings: list[Finding]) -> str:
    if not findings:
        return "ok"
    return min((f.status for f in findings), key=lambda s: STATUS_ORDER.get(s, 9))
