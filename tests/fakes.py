"""Nachgebildetes Windows für Tests."""

from __future__ import annotations

import tempfile

from oewsec.system import Connection, Process, Signature, System


class FakeSystem(System):
    is_windows = True

    def __init__(self, admin: bool = True):
        self.keys: dict[tuple[str, str], dict[str, tuple[object, str]]] = {}
        self.ps: list[tuple[str, object]] = []  # (Teilstring im Skript, Antwort-Liste oder Exception)
        self.ps_log: list[str] = []
        self.procs: list[Process] = []
        self.conns: list[Connection] = []
        self.sigs: dict[str, Signature] = {}
        self.files: dict[str, str] = {}
        self.dirs: dict[str, list[str]] = {}
        self.environ = {"APPDATA": r"C:\Users\u\AppData\Roaming", "PROGRAMDATA": r"C:\ProgramData",
                        "SystemRoot": r"C:\Windows", "SystemDrive": "C:",
                        "LOCALAPPDATA": tempfile.mkdtemp(prefix="oewsec-test-")}
        self.admin = admin
        self.hashes: dict[str, str] = {}

    # Registry
    def _k(self, hive, path):
        return (hive, path.lower())

    def add(self, hive, path, name=None, value=None, kind="dword"):
        key = self._k(hive, path)
        self.keys.setdefault(key, {})
        # Elternschlüssel anlegen, damit reg_subkeys funktioniert
        parts = path.split("\\")
        for i in range(1, len(parts)):
            self.keys.setdefault(self._k(hive, "\\".join(parts[:i])), {})
        self._case = getattr(self, "_case", {})
        for i in range(1, len(parts) + 1):
            self._case[self._k(hive, "\\".join(parts[:i]))] = parts[i - 1]
        if name is not None:
            self.keys[key][name.lower()] = (name, value, kind)
        return self

    def reg_get_with_kind(self, hive, path, name):
        v = self.keys.get(self._k(hive, path), {}).get(name.lower())
        return None if v is None else (v[1], v[2])

    def reg_get(self, hive, path, name):
        r = self.reg_get_with_kind(hive, path, name)
        return None if r is None else r[0]

    def reg_values(self, hive, path):
        return {n: v for (n, v, _k) in self.keys.get(self._k(hive, path), {}).values()}

    def reg_subkeys(self, hive, path):
        prefix = path.lower() + "\\"
        out = []
        for (h, p) in self.keys:
            if h == hive and p.startswith(prefix) and "\\" not in p[len(prefix):]:
                out.append(self._case.get((h, p), p[len(prefix):]))
        return sorted(out)

    def reg_key_exists(self, hive, path):
        return self._k(hive, path) in self.keys

    def reg_set(self, hive, path, name, value, kind):
        self.add(hive, path, name, value, kind)

    def reg_delete(self, hive, path, name):
        self.keys.get(self._k(hive, path), {}).pop(name.lower(), None)

    # PowerShell & Co.
    def powershell(self, script, timeout=60):
        self.ps_log.append(script)
        return 0, "", ""

    def ps_json(self, script, timeout=60):
        self.ps_log.append(script)
        for needle, answer in self.ps:
            if needle in script:
                if isinstance(answer, Exception):
                    raise answer
                return list(answer)
        return []

    def processes(self):
        return list(self.procs)

    def tcp_connections(self):
        return list(self.conns)

    def signatures(self, paths):
        return {p: self.sigs.get(p, Signature("Valid", "CN=Test")) for p in paths if p}

    def read_text(self, path):
        return self.files.get(path)

    def file_exists(self, path):
        return path in self.files or path in self.hashes

    def file_sha256(self, path, max_bytes=0):
        return self.hashes.get(path)

    def read_tail(self, path, max_bytes=0):
        return self.files.get(path)

    def list_dir(self, path):
        return self.dirs.get(path, [])

    def env(self, name, default=""):
        return self.environ.get(name, default)

    def is_admin(self):
        return self.admin

    def run(self, args, timeout=30):
        return 0, "Current WinHTTP proxy settings:\n    Direct access (no proxy server)."
