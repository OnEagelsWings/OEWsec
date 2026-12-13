"""Tests für Bedrohungsdaten-Updates, Signaturen, lokales Lernen und Programm-Updates."""

import json
import os
import sys

import pytest
from fakes import FakeSystem

from oewsec import checks, cli, ed25519, intel, selfinfo, trust, updater
from oewsec import knowledge as K
from oewsec.checks import Context
from oewsec.learning import Learner
from oewsec.model import Finding
from oewsec.monitor import diff, heavy_snapshot, learning_events
from oewsec.system import HKCU, Connection, Process

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SECRET = bytes.fromhex("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")
PUB = "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a"


def feed(generated="2026-12-13T00:00:00Z", **extra):
    base = {"schema": 1, "version": generated[:10], "generated": generated}
    base.update(extra)
    return base


# --- Signaturen ------------------------------------------------------------------
def test_ed25519_rfc8032_vector():
    assert ed25519.public_key(SECRET).hex() == PUB
    sig = ed25519.sign(SECRET, b"")
    assert sig.hex().startswith("e5564300c360ac729086e2cc806e828a")
    assert ed25519.verify(bytes.fromhex(PUB), b"", sig)
    assert not ed25519.verify(bytes.fromhex(PUB), b"x", sig)


def test_signature_purpose_is_bound():
    sig = ed25519.sign_content(SECRET, "intel", b"daten")
    assert ed25519.verify_content(PUB, "intel", b"daten", sig)
    assert not ed25519.verify_content(PUB, "program", b"daten", sig)  # Feed-Signatur taugt nicht für Programme
    assert not ed25519.verify_content(PUB, "intel", b"datem", sig)
    assert not ed25519.verify_content(PUB, "intel", b"daten", "zz")


# --- Feed-Prüfung -------------------------------------------------------------------
def test_validate_filters_dangerous_entries():
    v = intel.validate(feed(
        remote_access_processes={"evilrat.exe": "EvilRAT", "svchost.exe": "Fake", "bad name": "x"},
        c2_ips={"8.8.4.4": "C2", "192.168.1.1": "privat", "kein-ip": "x"},
        stalkerware_domains={"spy.example.com": "Spy", "appspot.com": "zu breit", "x": "y"},
        bad_hashes={"a" * 64: "Mal", "zz": "kaputt"},
        command_patterns=[{"all": ["foo.exe", "bar"], "reason": "test"}, {"all": [], "reason": "leer"},
                          {"regex": ".*", "reason": "kein Regex erlaubt"}],
        rmm_artifacts=[{"path": r"%APPDATA%\Tool\log.txt", "tool": "T", "kind": "connection_log"},
                       {"path": r"..\..\x", "tool": "T", "kind": "trace"},
                       {"path": r"C:\x\<date>.log", "tool": "T", "kind": "trace"}],
    ))
    d = v.data
    assert d["remote_access_processes"] == {"evilrat.exe": "EvilRAT"}
    assert d["c2_ips"] == {"8.8.4.4": "C2"}
    assert d["stalkerware_domains"] == {"spy.example.com": "Spy"}
    assert list(d["bad_hashes"]) == ["a" * 64]
    assert len(d["command_patterns"]) == 1
    assert len(d["rmm_artifacts"]) == 1
    assert v.rejected >= 9


@pytest.mark.parametrize("bad", [[], {"schema": 2, "version": "x", "generated": "2026-01-01"}, {"schema": 1}])
def test_validate_rejects_structure(bad):
    with pytest.raises(intel.IntelError):
        intel.validate(bad)


def test_feed_only_adds_and_reset_restores():
    builtin_remote = len(K.REMOTE_ACCESS_PROCESSES)
    intel.apply(intel.validate(feed(remote_access_processes={"newtool.exe": "NewTool"},
                                    command_patterns=[{"all": ["evil.exe"], "reason": "böse"}])).data, "test", False)
    assert K.REMOTE_ACCESS_PROCESSES["newtool.exe"] == "NewTool"
    assert K.REMOTE_ACCESS_PROCESSES["anydesk.exe"] == "AnyDesk"  # eingebaut bleibt
    assert K.suspicious_command("start evil.exe now") == "böse"
    K.reset_to_builtin()
    assert len(K.REMOTE_ACCESS_PROCESSES) == builtin_remote
    assert K.suspicious_command("start evil.exe now") is None


def test_committed_feed_is_valid_and_safe():
    with open(os.path.join(ROOT, "intel", "threats.json"), encoding="utf-8") as fh:
        raw = json.load(fh)
    v = intel.validate(raw)
    assert v.rejected == 0
    assert not set(v.data["remote_access_processes"]) & K.NEVER_FLAG
    assert not set(v.data["stalkerware_domains"]) & K.SHARED_DOMAINS
    assert len(v.data["remote_access_processes"]) > 100


# --- Aktualisieren ------------------------------------------------------------------
def fetcher_for(files: dict):
    def f(url, **kw):
        if url not in files:
            raise OSError(f"404 {url}")
        return files[url]
    return f


def test_update_unsigned_without_key():
    s = FakeSystem()
    # neuer als der mitgelieferte Feed, sonst gewinnt beim Laden zu Recht der mitgelieferte
    content = json.dumps(feed("2099-01-01T00:00:00Z", remote_access_processes={"newtool.exe": "NewTool"})).encode()
    r = intel.update(s, force=True, fetcher=fetcher_for({trust.INTEL_URL: content}))
    assert r.updated and "unsigniert" in r.message
    assert K.REMOTE_ACCESS_PROCESSES["newtool.exe"] == "NewTool"
    # Beim nächsten Programmstart wird der gespeicherte Feed geladen
    K.reset_to_builtin()
    intel.load_best(s)
    assert "newtool.exe" in K.REMOTE_ACCESS_PROCESSES
    # Intervall: ohne force kein erneuter Download
    assert not intel.update(s, fetcher=fetcher_for({})).updated


def test_update_requires_valid_signature_when_key_set(monkeypatch):
    monkeypatch.setattr(trust, "PUBLIC_KEY_HEX", PUB)
    s = FakeSystem()
    content = json.dumps(feed(c2_ips={"8.8.4.4": "C2"})).encode()
    good = ed25519.sign_content(SECRET, "intel", content).encode()
    tampered = content.replace(b"8.8.4.4", b"1.1.1.1")

    r = intel.update(s, force=True, fetcher=fetcher_for({trust.INTEL_URL: tampered, trust.INTEL_URL + ".sig": good}))
    assert not r.updated and "ungültig" in r.message
    assert "1.1.1.1" not in K.C2_IPS
    r = intel.update(s, force=True, fetcher=fetcher_for({trust.INTEL_URL: content}))  # Signatur fehlt
    assert not r.updated
    r = intel.update(s, force=True, fetcher=fetcher_for({trust.INTEL_URL: content, trust.INTEL_URL + ".sig": good}))
    assert r.updated and K.INTEL_INFO["signed"] and "8.8.4.4" in K.C2_IPS


def test_update_rejects_rollback():
    s = FakeSystem()
    new = json.dumps(feed("2026-12-13T00:00:00Z")).encode()
    old = json.dumps(feed("2026-11-01T00:00:00Z", c2_ips={"8.8.4.4": "alt"})).encode()
    assert intel.update(s, force=True, fetcher=fetcher_for({trust.INTEL_URL: new})).updated
    r = intel.update(s, force=True, fetcher=fetcher_for({trust.INTEL_URL: old}))
    assert not r.updated and "älter" in r.message


def test_fetch_only_allowed_hosts():
    with pytest.raises(intel.IntelError):
        intel.fetch("https://evil.example.com/threats.json")
    with pytest.raises(intel.IntelError):
        intel.fetch("http://raw.githubusercontent.com/x")


# --- Neue Prüfungen auf Basis der Bedrohungsdaten -------------------------------------
def test_c2_dns_hash_and_rmm_checks():
    intel.apply(intel.validate(feed(
        c2_ips={"203.0.113.77": "AsyncRAT"},  # Dokumentations-Netz zählt als reserviert → wird verworfen
        stalkerware_domains={"spy.example.com": "mSpy"},
        bad_hashes={"b" * 64: "Remcos"},
        rmm_artifacts=[{"path": r"%APPDATA%\AnyDesk\connection_trace.txt", "tool": "AnyDesk", "kind": "connection_log"}],
    )).data, "test", False)
    K.C2_IPS["198.51.100.7"] = "AsyncRAT"  # direkt gesetzt, da Testnetze im Feed abgelehnt werden
    s = FakeSystem()
    evil = r"C:\Users\u\AppData\Roaming\x\svc.exe"
    s.procs = [Process(7, "svc.exe", evil)]
    s.conns = [Connection("192.168.1.2", 5000, "198.51.100.7", 443, "Established", 7)]
    s.hashes[evil] = "b" * 64
    s.ps.append(("Get-DnsClientCache", [{"e": "api.spy.example.com"}, {"e": "www.wikipedia.org"}]))
    s.files[r"C:\Users\u\AppData\Roaming\AnyDesk\connection_trace.txt"] = "Incoming 2026-12-12, 03:14 Passwd 123 123\n"
    ctx = Context(s)
    [c2] = checks.check_c2_connections(ctx)
    assert c2.status == "risk" and c2.subjects == [evil]
    [dns] = checks.check_dns_cache(ctx)
    assert dns.status == "risk" and "mSpy" in dns.evidence[0]
    [h] = checks.check_bad_hashes(ctx)
    assert h.status == "risk" and "Remcos" in h.evidence[0]
    [rmm] = checks.check_rmm_traces(ctx)
    assert rmm.status == "warn" and "03:14" in "".join(rmm.evidence)
    snap = heavy_snapshot(s)
    assert any("198.51.100.7" in x for x in snap["c2"])
    assert any(e.level == "risk" for e in diff({}, {"c2": snap["c2"]}))


def test_feed_spyware_names_match_whole_words_only():
    K.FEED_SPYWARE_NAMES.update({"hoverwatch": "Hoverwatch", "spyzie": "Spyzie"})
    assert K.match_feed_spyware("Hoverwatch Agent 2.1") == "Hoverwatch"
    assert K.match_feed_spyware("Megahoverwatchtool") is None
    s = FakeSystem()
    s.add("HKLM", r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\{Y}", "DisplayName", "Spyzie for PC", "sz")
    f = {x.check: x for x in checks.check_remote_tools(Context(s))}
    assert f["spy:installed:Spyzie"].status == "risk"


# --- Lernen ---------------------------------------------------------------------------
class Clock:
    def __init__(self, t=1_800_000_000.0):
        self.t = t

    def __call__(self):
        return self.t


def test_learning_phase_then_new_items(tmp_path):
    clock = Clock()
    learner = Learner(FakeSystem(), path=str(tmp_path / "l.json"), clock=clock)
    assert learner.in_learning() and learner.days_left() == 7
    assert learner.observe("webcam", ["C:\\Zoom\\zoom.exe"]) == []  # in der Lernphase: still merken
    clock.t += 8 * 86400
    assert not learner.in_learning()
    assert learner.observe("webcam", ["C:\\Zoom\\zoom.exe"]) == []  # bekannt
    assert learner.observe("webcam", ["C:\\Temp\\spy.exe"]) == ["C:\\Temp\\spy.exe"]
    assert learner.observe("webcam", ["C:\\Temp\\spy.exe"]) == []  # nur einmal melden
    assert "webcam" in learner.recent_new()
    learner.save()
    again = Learner(FakeSystem(), path=str(tmp_path / "l.json"), clock=clock)
    assert again.known_count() == 2
    ev = learning_events({"webcam": ["C:\\Temp\\spy.exe"]})
    assert ev[0].level == "risk"


def test_verdicts_trust_change_and_distrust(tmp_path):
    s = FakeSystem()
    path = r"C:\Users\u\AppData\Local\Tool\tool.exe"
    s.hashes[path] = "1" * 64
    learner = Learner(s, path=str(tmp_path / "l.json"))

    def finding():
        return Finding("proc:unsigned", "remote", "Unsigniert", "warn", subjects=[path])

    learner.set_verdict(finding(), "trusted")
    [f] = learner.apply_verdicts([finding()])
    assert f.status == "info" and "vertrauenswürdig" in f.title
    s.hashes[path] = "2" * 64  # Datei wurde ausgetauscht
    [f] = learner.apply_verdicts([finding()])
    assert f.status == "risk" and "VERÄNDERT" in f.title
    learner.set_verdict(finding(), "malicious")
    [f] = learner.apply_verdicts([finding()])
    assert f.status == "risk" and "VERDÄCHTIG" in f.title
    learner.set_verdict(finding(), "forget")
    [f] = learner.apply_verdicts([finding()])
    assert f.status == "warn"


def test_check_learning_reports_phase_and_new(tmp_path):
    s = FakeSystem()
    s.files[r"C:\Windows\System32\drivers\etc\hosts"] = ""
    clock = Clock()
    learner = Learner(s, path=str(tmp_path / "l.json"), clock=clock)
    [f] = checks.check_learning(Context(s, learner))
    assert f.check == "learn:status"
    clock.t += 8 * 86400
    s.add(HKCU, r"Software\Microsoft\Windows\CurrentVersion\Run", "Neu", r"C:\neu.exe", "sz")
    out = checks.check_learning(Context(s, learner))
    assert any(f.check == "learn:new:autostart" and f.status == "warn" for f in out)


# --- Eigener Autostart --------------------------------------------------------------------
def test_own_autostart_excluded_but_impostor_reported():
    s = FakeSystem()
    run = selfinfo.RUN_KEY
    s.add(HKCU, run, selfinfo.RUN_NAME, selfinfo.background_command(), "sz")
    entries = checks.autostart_entries(s)
    assert any(selfinfo.is_own_autostart(s, e) for e in entries)
    s.add(HKCU, run, selfinfo.RUN_NAME, r"powershell -w hidden -enc AAAA", "sz")  # Nachahmer
    out = checks.check_autostart(Context(s))
    assert any(f.status == "risk" and selfinfo.RUN_NAME in f.title for f in out)


# --- Programm-Updates -------------------------------------------------------------------
def release(tag, assets=()):
    return json.dumps({"tag_name": tag, "html_url": "https://github.com/x/releases/" + tag,
                       "assets": [{"name": n, "browser_download_url": f"https://github.com/dl/{n}"} for n in assets]}).encode()


def test_update_check_versions():
    assert not updater.check(fetcher_for({trust.RELEASES_API: release("v1.0.0")})).available
    info = updater.check(fetcher_for({trust.RELEASES_API: release("v9.0.0")}))
    assert info.available and info.latest == "v9.0.0"


def test_program_update_requires_key_and_valid_signature(tmp_path, monkeypatch):
    s = FakeSystem()
    target = tmp_path / "OEWsec.exe"
    target.write_bytes(b"ALT")
    new = b"NEUE VERSION"
    files = {trust.RELEASES_API: release("v9.0.0", ["OEWsec.exe", "OEWsec.exe.sig"]),
             "https://github.com/dl/OEWsec.exe": new}

    info = updater.download_and_install(s, updater.UpdateInfo(True, "v9.0.0"), fetcher_for(files), target=str(target))
    assert not info.installed and "Signierschlüssel" in info.message  # ohne Schlüssel: nur Hinweis

    monkeypatch.setattr(trust, "PUBLIC_KEY_HEX", PUB)
    files["https://github.com/dl/OEWsec.exe.sig"] = ed25519.sign_content(SECRET, "intel", new).encode()  # falscher Zweck
    info = updater.download_and_install(s, updater.UpdateInfo(True, "v9.0.0"), fetcher_for(files), target=str(target))
    assert not info.installed and target.read_bytes() == b"ALT"

    files["https://github.com/dl/OEWsec.exe.sig"] = ed25519.sign_content(SECRET, "program", new).encode()
    info = updater.download_and_install(s, updater.UpdateInfo(True, "v9.0.0"), fetcher_for(files), target=str(target))
    assert info.installed and target.read_bytes() == new
    assert (tmp_path / "OEWsec.exe.old").read_bytes() == b"ALT"


# --- Feed-Bau -----------------------------------------------------------------------------
sys.path.insert(0, os.path.join(ROOT, "tools"))


def test_builder_parsers_and_fallback():
    import build_intel as B

    lol = json.dumps([
        {"Name": "AnyDesk", "Details": {"PEMetadata": [{"Filename": "AnyDesk.exe"}, {"Filename": "agent-*.exe"}]},
         "Artifacts": {"Disk": [{"File": "%programdata%\\AnyDesk\\connection_trace.txt", "OS": "Windows",
                                 "Description": "Incoming connection log"},
                                {"File": "%SYSTEMROOT%\\System32\\termsrv.exe", "OS": "Windows", "Description": "x"}]}},
        {"Name": "Win", "Details": {"PEMetadata": {"Filename": "dwm.exe"}}, "Artifacts": {}},
    ]).encode()
    procs, arts = B.parse_lolrmm(lol)
    assert procs == {"anydesk.exe": "AnyDesk"}
    assert arts == [{"path": r"%PROGRAMDATA%\AnyDesk\connection_trace.txt", "tool": "AnyDesk", "kind": "connection_log"}]
    assert B.parse_feodo(b"# x\n1.2.3.4\n\n5.6.7.8\n") == {"1.2.3.4": "Botnetz-Steuerserver (Feodo Tracker)",
                                                          "5.6.7.8": "Botnetz-Steuerserver (Feodo Tracker)"}
    tf = json.dumps({"1": [{"ioc_value": "9.9.9.9:4444", "ioc_type": "ip:port", "malware_printable": "AsyncRAT",
                            "confidence_level": 100}],
                     "2": [{"ioc_value": "c" * 64, "ioc_type": "sha256_hash", "malware_printable": "Remcos",
                            "confidence_level": 80}],
                     "3": [{"ioc_value": "x.example.org", "ioc_type": "domain", "malware_printable": "Mirai",
                            "confidence_level": 100}]}).encode()
    ips, doms, hashes = B.parse_threatfox(tf)
    assert ips == {"9.9.9.9": "AsyncRAT (ThreatFox)"} and "c" * 64 in hashes and not doms  # Mirai ist kein Spionage-Tool

    def get(name):
        if name == "lolrmm":
            return lol
        if name == "feodo":
            return b"8.8.4.4\n"
        raise OSError("offline")
    previous = {"stalkerware_domains": {"old-spy.example.com": "Alt"}}
    history = {"c2_ips": {"9.9.9.9": ["alt", "2026-01-01"]}}
    out, log = B.build(get, previous, history, {}, day="2026-12-13")
    assert out["stalkerware_domains"] == {"old-spy.example.com": "Alt"}  # Quelle ausgefallen → alte Daten bleiben
    assert out["c2_ips"] == {"8.8.4.4": "Botnetz-Steuerserver (Feodo Tracker)"}  # 9.9.9.9 nach 90 Tagen verfallen
    assert any("fehlgeschlagen" in x for x in log)
    intel.validate(out)


# --- Kommandozeile --------------------------------------------------------------------------
def test_cli_status_learn_trust(capsys):
    s = FakeSystem()
    assert cli.main(["status"], system=s) == 0
    assert "Bedrohungsdaten" in capsys.readouterr().out
    assert cli.main(["learn", "--finish"], system=s) == 0
    assert cli.main(["trust", r"C:\Tools\x.exe"], system=s) == 0
    assert Learner(s).data["verdicts"]
    assert cli.main(["forget", r"C:\Tools\x.exe"], system=s) == 0
    assert not Learner(s).data["verdicts"]
