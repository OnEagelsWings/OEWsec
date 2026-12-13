"""Zugriff auf das Windows-System: Registry, PowerShell, Dateien.

Alle Prüfungen sprechen nur mit einem ``System``-Objekt. Auf Windows ist das
``WindowsSystem``; in den Tests ersetzt ``FakeSystem`` (tests/fakes.py) es,
damit die Logik auch ohne Windows geprüft werden kann.
"""

from __future__ import annotations

import base64
import json
import os
import re
import subprocess
import sys
from dataclasses import dataclass
from typing import Any, Iterable

HKCU = "HKCU"
HKLM = "HKLM"

# Registry-Werttypen, wie wir sie intern bezeichnen.
KINDS = ("sz", "expand_sz", "multi_sz", "dword", "qword", "binary")


class RegistryError(Exception):
    pass


@dataclass(frozen=True)
class Process:
    pid: int
    name: str
    path: str | None
    command_line: str | None = None


@dataclass(frozen=True)
class Connection:
    local_address: str
    local_port: int
    remote_address: str
    remote_port: int
    state: str
    pid: int


@dataclass(frozen=True)
class Signature:
    status: str  # "Valid", "NotSigned", "HashMismatch", "Missing", "Unknown", ...
    signer: str = ""

    @property
    def valid(self) -> bool:
        return self.status == "Valid"


class System:
    """Schnittstelle. Unterklassen implementieren die Primitive."""

    is_windows = False

    # --- Registry -------------------------------------------------------
    def reg_get(self, hive: str, path: str, name: str) -> Any:
        """Wert lesen; ``None`` wenn Schlüssel oder Wert fehlt."""
        raise NotImplementedError

    def reg_get_with_kind(self, hive: str, path: str, name: str) -> tuple[Any, str] | None:
        raise NotImplementedError

    def reg_values(self, hive: str, path: str) -> dict[str, Any]:
        raise NotImplementedError

    def reg_subkeys(self, hive: str, path: str) -> list[str]:
        raise NotImplementedError

    def reg_key_exists(self, hive: str, path: str) -> bool:
        raise NotImplementedError

    def reg_set(self, hive: str, path: str, name: str, value: Any, kind: str) -> None:
        raise NotImplementedError

    def reg_delete(self, hive: str, path: str, name: str) -> None:
        raise NotImplementedError

    # --- PowerShell / Prozesse -----------------------------------------
    def powershell(self, script: str, timeout: int = 60) -> tuple[int, str, str]:
        raise NotImplementedError

    def ps_json(self, script: str, timeout: int = 60) -> list[dict]:
        """PowerShell ausführen, Ausgabe als JSON-Liste zurückgeben.

        ``script`` muss ein Objekt oder eine Liste erzeugen; ``ConvertTo-Json``
        wird hier angehängt. Bei Fehlern wird ``RuntimeError`` ausgelöst.
        """
        wrapped = (
            "$ErrorActionPreference='Stop';"
            "[Console]::OutputEncoding=[Text.Encoding]::UTF8;"
            f"$r = @({script}); ConvertTo-Json -InputObject $r -Depth 4 -Compress"
        )
        rc, out, err = self.powershell(wrapped, timeout=timeout)
        if rc != 0:
            raise RuntimeError((err or out or f"PowerShell-Fehler {rc}").strip()[:500])
        out = out.strip()
        if not out:
            return []
        data = json.loads(out)
        if isinstance(data, dict):
            return [data]
        return [d for d in data if isinstance(d, dict)]

    def processes(self) -> list[Process]:
        rows = self.ps_json(
            "Get-CimInstance Win32_Process | Select-Object ProcessId,Name,ExecutablePath,CommandLine"
        )
        return [
            Process(int(r.get("ProcessId") or 0), r.get("Name") or "", r.get("ExecutablePath"), r.get("CommandLine"))
            for r in rows
        ]

    def tcp_connections(self) -> list[Connection]:
        rows = self.ps_json(
            "Get-NetTCPConnection | Select-Object LocalAddress,LocalPort,RemoteAddress,RemotePort,"
            "@{n='State';e={[string]$_.State}},OwningProcess"
        )
        return [
            Connection(
                str(r.get("LocalAddress") or ""),
                int(r.get("LocalPort") or 0),
                str(r.get("RemoteAddress") or ""),
                int(r.get("RemotePort") or 0),
                str(r.get("State") or ""),
                int(r.get("OwningProcess") or 0),
            )
            for r in rows
        ]

    _sig_cache: dict[str, Signature]

    def signatures(self, paths: Iterable[str]) -> dict[str, Signature]:
        """Authenticode-Signaturen prüfen (mit Zwischenspeicher)."""
        if not hasattr(self, "_sig_cache"):
            self._sig_cache = {}
        wanted = sorted({p for p in paths if p and p.lower() not in self._sig_cache})
        if wanted:
            for chunk_start in range(0, len(wanted), 150):
                chunk = wanted[chunk_start : chunk_start + 150]
                arr = json.dumps(chunk)
                script = (
                    f"$ps = ConvertFrom-Json @'\n{arr}\n'@; foreach ($p in $ps) {{"
                    " if (Test-Path -LiteralPath $p -PathType Leaf) {"
                    "  try { $s = Get-AuthenticodeSignature -LiteralPath $p;"
                    "   [pscustomobject]@{p=$p; s=[string]$s.Status;"
                    "    n=$(if ($s.SignerCertificate) { $s.SignerCertificate.Subject } else { '' })} }"
                    "  catch { [pscustomobject]@{p=$p; s='Unknown'; n=''} }"
                    " } else { [pscustomobject]@{p=$p; s='Missing'; n=''} } }"
                )
                try:
                    rows = self.ps_json(script, timeout=180)
                except Exception:
                    rows = []
                for r in rows:
                    self._sig_cache[str(r.get("p", "")).lower()] = Signature(str(r.get("s") or "Unknown"), str(r.get("n") or ""))
                for p in chunk:
                    self._sig_cache.setdefault(p.lower(), Signature("Unknown"))
        return {p: self._sig_cache.get(p.lower(), Signature("Unknown")) for p in paths if p}

    # --- Dateien / Umgebung --------------------------------------------
    def read_text(self, path: str) -> str | None:
        try:
            with open(path, "r", encoding="utf-8", errors="replace") as fh:
                return fh.read()
        except OSError:
            return None

    def list_dir(self, path: str) -> list[str]:
        try:
            return sorted(os.listdir(path))
        except OSError:
            return []

    def file_exists(self, path: str) -> bool:
        return os.path.isfile(path)

    def file_sha256(self, path: str, max_bytes: int = 512 * 1024 * 1024) -> str | None:
        """SHA-256 einer Datei (None, wenn nicht lesbar oder zu groß)."""
        import hashlib

        try:
            if os.path.getsize(path) > max_bytes:
                return None
            h = hashlib.sha256()
            with open(path, "rb") as fh:
                for chunk in iter(lambda: fh.read(1024 * 1024), b""):
                    h.update(chunk)
            return h.hexdigest()
        except OSError:
            return None

    def read_tail(self, path: str, max_bytes: int = 256 * 1024) -> str | None:
        try:
            with open(path, "rb") as fh:
                fh.seek(0, os.SEEK_END)
                size = fh.tell()
                fh.seek(max(0, size - max_bytes))
                return fh.read().decode("utf-8", "replace")
        except OSError:
            return None

    def env(self, name: str, default: str = "") -> str:
        return os.environ.get(name, default)

    def is_admin(self) -> bool:
        return False

    def run(self, args: list[str], timeout: int = 30) -> tuple[int, str]:
        try:
            p = subprocess.run(args, capture_output=True, text=True, timeout=timeout, errors="replace",
                               creationflags=_NO_WINDOW)
            return p.returncode, (p.stdout or "") + (p.stderr or "")
        except (OSError, subprocess.TimeoutExpired) as exc:
            return 1, str(exc)

    def expand(self, text: str) -> str:
        """%VARIABLEN% wie unter Windows auflösen (unabhängig von der Plattform)."""
        def repl(m: re.Match) -> str:
            val = self.env(m.group(1))
            return val if val else m.group(0)
        return re.sub(r"%([^%]+)%", repl, text)


_NO_WINDOW = 0x08000000 if sys.platform == "win32" else 0


class WindowsSystem(System):
    is_windows = True

    def __init__(self) -> None:
        import winreg  # noqa: F401 – nur auf Windows vorhanden

        self._winreg = winreg
        self._kind_to_reg = {
            "sz": winreg.REG_SZ,
            "expand_sz": winreg.REG_EXPAND_SZ,
            "multi_sz": winreg.REG_MULTI_SZ,
            "dword": winreg.REG_DWORD,
            "qword": winreg.REG_QWORD,
            "binary": winreg.REG_BINARY,
        }
        self._reg_to_kind = {v: k for k, v in self._kind_to_reg.items()}

    def _root(self, hive: str):
        return {HKCU: self._winreg.HKEY_CURRENT_USER, HKLM: self._winreg.HKEY_LOCAL_MACHINE}[hive]

    def _open(self, hive: str, path: str, write: bool = False):
        w = self._winreg
        access = (w.KEY_READ | w.KEY_SET_VALUE) if write else w.KEY_READ
        access |= w.KEY_WOW64_64KEY
        if write:
            return w.CreateKeyEx(self._root(hive), path, 0, access)
        return w.OpenKey(self._root(hive), path, 0, access)

    def reg_get_with_kind(self, hive, path, name):
        try:
            with self._open(hive, path) as k:
                value, typ = self._winreg.QueryValueEx(k, name)
                return value, self._reg_to_kind.get(typ, "binary")
        except OSError:
            return None

    def reg_get(self, hive, path, name):
        r = self.reg_get_with_kind(hive, path, name)
        return None if r is None else r[0]

    def reg_values(self, hive, path):
        out: dict[str, Any] = {}
        try:
            with self._open(hive, path) as k:
                i = 0
                while True:
                    try:
                        name, value, _ = self._winreg.EnumValue(k, i)
                    except OSError:
                        break
                    out[name] = value
                    i += 1
        except OSError:
            pass
        return out

    def reg_subkeys(self, hive, path):
        out: list[str] = []
        try:
            with self._open(hive, path) as k:
                i = 0
                while True:
                    try:
                        out.append(self._winreg.EnumKey(k, i))
                    except OSError:
                        break
                    i += 1
        except OSError:
            pass
        return out

    def reg_key_exists(self, hive, path):
        try:
            with self._open(hive, path):
                return True
        except OSError:
            return False

    def reg_set(self, hive, path, name, value, kind):
        try:
            with self._open(hive, path, write=True) as k:
                self._winreg.SetValueEx(k, name, 0, self._kind_to_reg[kind], value)
        except OSError as exc:
            raise RegistryError(f"{hive}\\{path}\\{name}: {exc}") from exc

    def reg_delete(self, hive, path, name):
        try:
            with self._open(hive, path, write=True) as k:
                self._winreg.DeleteValue(k, name)
        except FileNotFoundError:
            pass
        except OSError as exc:
            raise RegistryError(f"{hive}\\{path}\\{name}: {exc}") from exc

    def powershell(self, script, timeout=60):
        encoded = base64.b64encode(script.encode("utf-16-le")).decode("ascii")
        try:
            p = subprocess.run(
                ["powershell.exe", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass",
                 "-EncodedCommand", encoded],
                capture_output=True, timeout=timeout, creationflags=_NO_WINDOW,
            )
        except subprocess.TimeoutExpired:
            return 124, "", "Zeitüberschreitung"
        except OSError as exc:
            return 127, "", str(exc)
        return p.returncode, p.stdout.decode("utf-8", "replace"), p.stderr.decode("utf-8", "replace")

    def is_admin(self):
        try:
            import ctypes

            return bool(ctypes.windll.shell32.IsUserAnAdmin())
        except Exception:
            return False


def get_system() -> System:
    if sys.platform == "win32":
        return WindowsSystem()
    return System()
