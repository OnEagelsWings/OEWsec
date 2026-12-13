"""Grafische Oberfläche (tkinter – in Python enthalten)."""

from __future__ import annotations

import os
import queue
import sys
import threading
import webbrowser

from oewsec import APP_NAME, __version__
from oewsec.audit import AuditResult, run_audit
from oewsec.hardening import apply_fixes, list_backups, restore
from oewsec.model import CATEGORIES, STATUS_LABEL
from oewsec.report import to_html
from oewsec.system import get_system

_COLORS = {"risk": "#b42318", "warn": "#b54708", "error": "#475467", "info": "#175cd3", "ok": "#067647"}


def relaunch_as_admin() -> bool:
    try:
        import ctypes

        if getattr(sys, "frozen", False):
            exe, params = sys.executable, "gui"
        else:
            exe, params = sys.executable, "-m oewsec gui"
        rc = ctypes.windll.shell32.ShellExecuteW(None, "runas", exe, params, os.getcwd(), 1)
        return rc > 32
    except Exception:  # noqa: BLE001
        return False


def run_gui() -> int:
    import tkinter as tk
    from tkinter import filedialog, messagebox, ttk

    from oewsec import intel, knowledge as K, selfinfo, trust, updater
    from oewsec.learning import Learner

    system = get_system()
    intel.ensure_loaded(system)
    learner = Learner(system)
    root = tk.Tk()
    root.title(f"{APP_NAME} {__version__}")
    root.geometry("1100x720")
    root.minsize(900, 560)
    ui_queue: "queue.Queue" = queue.Queue()
    state: dict = {"result": None, "monitor": None, "by_iid": {}}

    def in_ui(fn, *a):
        ui_queue.put((fn, a))

    def pump():
        try:
            while True:
                fn, a = ui_queue.get_nowait()
                fn(*a)
        except queue.Empty:
            pass
        root.after(100, pump)

    # --- Kopfbereich ----------------------------------------------------
    top = ttk.Frame(root, padding=10)
    top.pack(fill="x")
    ttk.Label(top, text=APP_NAME, font=("Segoe UI", 16, "bold")).pack(side="left")
    admin = system.is_admin()
    ttk.Label(top, text="  Administrator" if admin else "  Eingeschränkt (kein Administrator)",
              foreground="#067647" if admin else "#b54708").pack(side="left")
    if system.is_windows and not admin:
        def elevate():
            if relaunch_as_admin():
                root.destroy()
        ttk.Button(top, text="Als Administrator neu starten", command=elevate).pack(side="right")

    verdict = tk.Label(root, text="Klicken Sie auf 'System prüfen'. Die Prüfung ändert nichts an Ihrem System.",
                       anchor="w", padx=10, pady=8, bg="#eaecf0", font=("Segoe UI", 10))
    verdict.pack(fill="x", padx=10)
    status_line = ttk.Label(root, text="", padding=(12, 4), foreground="#475467")
    status_line.pack(fill="x")

    def refresh_status():
        info = K.INTEL_INFO
        learn = (f"Lernphase: noch {learner.days_left()} Tag(e)" if learner.in_learning()
                 else "Lernphase beendet – Neues wird gemeldet")
        bg = "an" if system.is_windows and selfinfo.autostart_installed(system) else "aus"
        status_line.configure(text=f"Bedrohungsdaten: {info['version']} ({info['entries']} Einträge, "
                                   f"{'signiert' if info['signed'] else 'unsigniert'})   ·   {learn} "
                                   f"({learner.known_count()} bekannt)   ·   Hintergrundschutz: {bg}")

    bar = ttk.Frame(root, padding=(10, 8))
    bar.pack(fill="x")
    progress = ttk.Label(bar, text="")

    # --- Liste + Details ---------------------------------------------------
    pane = ttk.PanedWindow(root, orient="vertical")
    pane.pack(fill="both", expand=True, padx=10, pady=(0, 10))
    upper = ttk.PanedWindow(pane, orient="horizontal")
    pane.add(upper, weight=4)

    tree_frame = ttk.Frame(upper)
    tree = ttk.Treeview(tree_frame, columns=("status", "title"), show="tree headings", selectmode="extended")
    tree.heading("#0", text="Bereich")
    tree.heading("status", text="Status")
    tree.heading("title", text="Befund")
    tree.column("#0", width=210)
    tree.column("status", width=100, anchor="center")
    tree.column("title", width=420)
    for s, c in _COLORS.items():
        tree.tag_configure(s, foreground=c)
    sb = ttk.Scrollbar(tree_frame, orient="vertical", command=tree.yview)
    tree.configure(yscrollcommand=sb.set)
    tree.pack(side="left", fill="both", expand=True)
    sb.pack(side="right", fill="y")
    upper.add(tree_frame, weight=3)

    detail = tk.Text(upper, wrap="word", font=("Segoe UI", 10), padx=8, pady=8, state="disabled")
    upper.add(detail, weight=2)

    log_frame = ttk.LabelFrame(pane, text="Echtzeit-Wächter")
    log = tk.Text(log_frame, height=7, wrap="word", font=("Consolas", 9), state="disabled")
    for s, c in _COLORS.items():
        log.tag_configure(s, foreground=c)
    log.pack(fill="both", expand=True)
    pane.add(log_frame, weight=1)

    def set_detail(text: str):
        detail.configure(state="normal")
        detail.delete("1.0", "end")
        detail.insert("1.0", text)
        detail.configure(state="disabled")

    def on_select(_evt=None):
        sel = tree.selection()
        if not sel or sel[0] not in state["by_iid"]:
            return
        f = state["by_iid"][sel[0]]
        txt = f"{f.title}\n[{STATUS_LABEL[f.status]}]\n\n{f.detail}\n"
        if f.evidence:
            txt += "\nDetails:\n" + "\n".join(f"• {e}" for e in f.evidence[:200])
        if f.subjects:
            txt += "\n\nBetroffene Dateien (für 'Vertrauen'/'Verdächtig'):\n" + "\n".join(f"• {x}" for x in f.subjects[:20])
        if f.fix:
            txt += f"\n\nBehebbar: {f.fix.title}" + (" (Administratorrechte nötig)" if f.fix.needs_admin else "")
            txt += f"\n{f.fix.description}\n→ Eintrag markieren und 'Ausgewählte beheben' klicken."
        set_detail(txt)

    tree.bind("<<TreeviewSelect>>", on_select)

    def show_result(result: AuditResult):
        state["result"] = result
        state["by_iid"] = {}
        tree.delete(*tree.get_children())
        for cat, label in CATEGORIES.items():
            items = [f for f in result.findings if f.category == cat]
            if not items:
                continue
            worst = items[0].status  # bereits nach Schwere sortiert
            parent = tree.insert("", "end", text=label, values=(STATUS_LABEL[worst], f"{len(items)} Befunde"),
                                 open=worst in ("risk", "warn"), tags=(worst,))
            for f in items:
                iid = tree.insert(parent, "end", text="", values=(STATUS_LABEL[f.status], f.title + ("  🔧" if f.fix else "")),
                                  tags=(f.status,))
                state["by_iid"][iid] = f
        c = result.counts()
        msg = {"risk": "GEFAHR – ernste Hinweise gefunden. Bitte die roten Einträge ansehen.",
               "warn": "Es gibt Punkte, die Sie absichern sollten.",
               "error": "Einige Prüfungen waren nicht möglich (Administrator?).",
               "info": "Keine Probleme gefunden.", "ok": "Keine Probleme gefunden."}[result.overall]
        verdict.configure(text=f"{msg}   (Gefahr: {c.get('risk', 0)} · Warnung: {c.get('warn', 0)} · "
                               f"Hinweis: {c.get('info', 0)} · OK: {c.get('ok', 0)})",
                          bg=_COLORS[result.overall], fg="white")
        progress.configure(text=f"Fertig in {result.duration:.0f} s")
        set_buttons(True)

    def start_audit():
        if not system.is_windows:
            messagebox.showerror(APP_NAME, "Dieses Programm läuft nur unter Windows.")
            return
        set_buttons(False)

        def work():
            res = run_audit(system, lambda label, i, n: in_ui(progress.configure, {"text": f"Prüfe {label} ({i + 1}/{n}) …"}),
                            learner=learner)
            in_ui(show_result, res)
            in_ui(refresh_status)
        threading.Thread(target=work, daemon=True).start()

    def do_apply(fixes, what: str):
        if not fixes:
            messagebox.showinfo(APP_NAME, "Nichts zu tun.")
            return
        need_admin = [f for f in fixes if f.needs_admin]
        if need_admin and not system.is_admin():
            if not messagebox.askyesno(APP_NAME, f"{len(need_admin)} Maßnahme(n) brauchen Administratorrechte und werden "
                                                 "übersprungen. Trotzdem fortfahren?\n\n(Tipp: 'Als Administrator neu starten')"):
                return
        lst = "\n".join(f"• {f.title}" for f in fixes)
        if not messagebox.askyesno(APP_NAME, f"{what}:\n\n{lst}\n\nAlle Änderungen werden gesichert und lassen sich mit "
                                             "'Rückgängig' zurücknehmen. Fortfahren?"):
            return
        res = apply_fixes(system, fixes)
        lines = [f"✔ {t}" for t in res.applied] + [f"– {t} (schon umgesetzt)" for t in res.skipped] + [f"✘ {t}" for t in res.errors]
        if res.applied:
            lines.append("\nManche Änderungen wirken erst nach Ab-/Anmeldung oder Neustart.")
        (messagebox.showwarning if res.errors else messagebox.showinfo)(APP_NAME, "\n".join(lines))
        start_audit()

    def apply_recommended():
        r = state["result"]
        if not r:
            return
        seen, fixes = set(), []
        for f in r.fixable():
            if f.fix.recommended and f.fix.id not in seen:
                seen.add(f.fix.id)
                fixes.append(f.fix)
        do_apply(fixes, "Folgende empfohlene Maßnahmen werden angewendet")

    def apply_selected():
        fixes, seen = [], set()
        for iid in tree.selection():
            f = state["by_iid"].get(iid)
            if f and f.fix and f.status != "ok" and f.fix.id not in seen:
                seen.add(f.fix.id)
                fixes.append(f.fix)
        if not fixes:
            messagebox.showinfo(APP_NAME, "Bitte einen oder mehrere Befunde mit 🔧 markieren (Strg+Klick für mehrere).")
            return
        do_apply(fixes, "Folgende Maßnahmen werden angewendet")

    def undo():
        backups = [b for b in list_backups(system) if not b.endswith(".restored.json")]
        if not backups:
            messagebox.showinfo(APP_NAME, "Keine Sicherung vorhanden.")
            return
        if not messagebox.askyesno(APP_NAME, f"Letzte Änderung rückgängig machen?\n\n{os.path.basename(backups[-1])}"):
            return
        res = restore(system, backups[-1])
        (messagebox.showwarning if res.errors else messagebox.showinfo)(
            APP_NAME, "\n".join([f"✔ {t}" for t in res.applied] + [f"✘ {t}" for t in res.errors]) or "Fertig.")
        start_audit()

    def save_report():
        r = state["result"]
        if not r:
            return
        path = filedialog.asksaveasfilename(defaultextension=".html", filetypes=[("HTML-Bericht", "*.html")],
                                            initialfile="OEWsec-Bericht.html")
        if path:
            with open(path, "w", encoding="utf-8") as fh:
                fh.write(to_html(r))
            webbrowser.open("file:///" + path.replace("\\", "/"))

    def selected_findings():
        return [state["by_iid"][i] for i in tree.selection() if i in state["by_iid"]]

    def set_verdict(verdict: str):
        fs = selected_findings()
        if not fs:
            messagebox.showinfo(APP_NAME, "Bitte zuerst einen oder mehrere Befunde markieren.")
            return
        text = {"trusted": "als VERTRAUENSWÜRDIG merken? Sie werden künftig nur noch als Hinweis angezeigt – "
                           "außer die Datei wird verändert.",
                "malicious": "als VERDÄCHTIG merken? Sie werden künftig immer als Gefahr gemeldet."}[verdict]
        if not messagebox.askyesno(APP_NAME, f"{len(fs)} Befund(e) {text}"):
            return
        for f in fs:
            learner.set_verdict(f, verdict)
        start_audit()

    def update_now():
        progress.configure(text="Aktualisiere Bedrohungsdaten …")

        def work():
            r = intel.update(system, force=True)
            info = updater.check()
            msg = r.message + "\n\n" + info.message
            if info.available and trust.PUBLIC_KEY_HEX and selfinfo.is_frozen():
                msg += "\n\nNeue Version wird beim nächsten Hintergrund-Lauf geprüft und signaturgeprüft installiert."
            elif info.available and info.url:
                msg += f"\n\nDownload: {info.url}"
            in_ui(messagebox.showinfo, APP_NAME, msg)
            in_ui(refresh_status)
            in_ui(progress.configure, {"text": ""})
        threading.Thread(target=work, daemon=True).start()

    def toggle_background():
        if not system.is_windows:
            return
        if selfinfo.autostart_installed(system):
            selfinfo.uninstall_autostart(system)
            messagebox.showinfo(APP_NAME, "Hintergrundschutz ausgeschaltet (startet nicht mehr bei der Anmeldung).")
        else:
            selfinfo.install_autostart(system)
            import subprocess

            try:
                subprocess.Popen(selfinfo.background_command(), creationflags=0x08000000)
            except OSError:
                pass
            messagebox.showinfo(APP_NAME, "Hintergrundschutz ist an: Er läuft unsichtbar ab jeder Anmeldung, aktualisiert "
                                          "die Bedrohungsdaten alle 6 Stunden, lernt den Normalzustand und meldet Auffälliges "
                                          "per Windows-Benachrichtigung.")
        refresh_status()

    def log_event(e):
        log.configure(state="normal")
        log.insert("end", f"{e.time}  {e.title}: {e.detail}\n", (e.level,))
        log.see("end")
        log.configure(state="disabled")
        if e.level == "risk":
            root.deiconify()
            root.lift()

    def toggle_monitor():
        from oewsec.monitor import Monitor

        m = state["monitor"]
        if m and m.running:
            m.stop()
            mon_btn.configure(text="Wächter starten")
            log_event(type("E", (), {"time": "", "level": "info", "title": "Wächter", "detail": "gestoppt"})())
            return
        if not system.is_windows:
            return
        m = Monitor(system, lambda e: in_ui(log_event, e), learner=learner)
        state["monitor"] = m
        m.start()
        mon_btn.configure(text="Wächter stoppen")
        log_event(type("E", (), {"time": "", "level": "info", "title": "Wächter",
                                 "detail": "läuft – meldet Kamera/Mikrofon, neue Autostarts, Proxy, Zertifikate, hosts, Fernwartung, Ports"})())

    b_audit = ttk.Button(bar, text="System prüfen", command=start_audit)
    b_rec = ttk.Button(bar, text="Empfohlene Maßnahmen anwenden", command=apply_recommended)
    b_sel = ttk.Button(bar, text="Ausgewählte beheben", command=apply_selected)
    b_undo = ttk.Button(bar, text="Rückgängig", command=undo)
    b_rep = ttk.Button(bar, text="Bericht speichern …", command=save_report)
    mon_btn = ttk.Button(bar, text="Wächter starten", command=toggle_monitor)
    for b in (b_audit, b_rec, b_sel, b_undo, b_rep, mon_btn):
        b.pack(side="left", padx=(0, 6))
    bar2 = ttk.Frame(root, padding=(10, 0, 10, 8))
    bar2.pack(fill="x", before=pane)
    b_trust = ttk.Button(bar2, text="✓ Vertrauenswürdig", command=lambda: set_verdict("trusted"))
    b_dist = ttk.Button(bar2, text="✗ Verdächtig", command=lambda: set_verdict("malicious"))
    b_upd = ttk.Button(bar2, text="Jetzt aktualisieren", command=update_now)
    b_bg = ttk.Button(bar2, text="Hintergrundschutz an/aus", command=toggle_background)
    for b in (b_trust, b_dist, b_upd, b_bg):
        b.pack(side="left", padx=(0, 6))
    progress.pack(side="left", padx=10)

    def set_buttons(enabled: bool):
        has = enabled and state["result"] is not None
        b_audit.configure(state="normal" if enabled else "disabled")
        for b in (b_rec, b_sel, b_rep, b_trust, b_dist):
            b.configure(state="normal" if has else "disabled")

    set_buttons(True)
    refresh_status()
    pump()
    if system.is_windows:
        root.after(300, start_audit)
    root.mainloop()
    m = state["monitor"]
    if m:
        m.stop()
    learner.save()
    return 0
