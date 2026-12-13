# Entwurf: OEWsec Spionageschutz

## Ziel

Ein normaler Windows-Nutzer soll erkennen und verhindern können, dass Dritte seinen PC ausspähen. Dritte sind hier
Betrüger mit Fernwartungs-Software, Stalker mit Überwachungs-Apps, Schadsoftware (Keylogger, Fernsteuerung,
Datendiebe) und die eingebaute Datensammlung von Windows selbst.

## Bedrohungsmodell → Gegenmaßnahme

| Wie spioniert wird | Woran man es erkennt | Was OEWsec tut |
|---|---|---|
| Fernsteuerung (TeamViewer, AnyDesk, RATs) | laufende Prozesse, offene Ports, RDP/Remoteunterstützung | meldet und schaltet RDP und Remoteunterstützung ab, Wächter meldet Starts |
| Keylogger, Stalkerware, Mitarbeiterüberwachung | bekannte Namen, unsignierte Programme aus Benutzerordnern | meldet als Gefahr |
| Heimliche Kamera-/Mikrofonnutzung | Windows protokolliert jeden Zugriff (CapabilityAccessManager) | listet Zugriffe auf, Wächter meldet das Einschalten sofort |
| Dauerhaftes Einnisten | Run-Schlüssel, Autostart-Ordner, Winlogon, IFEO, AppInit, Aufgaben, WMI | meldet, Autostart-Einträge lassen sich umkehrbar entfernen, Wächter meldet neue Einträge |
| Mitlesen des Internetverkehrs | Proxy, eigene Stammzertifikate, Umleitungen in der hosts-Datei | meldet, Wächter meldet Änderungen |
| Daten nach draußen schicken | unsignierte Programme aus Benutzerordnern mit Internetverbindung | meldet als Gefahr |
| Abschalten des Schutzes | Defender aus, Ausnahmen, Firewall aus, UAC aus | meldet und schaltet wieder ein |
| Datensammlung durch Windows | Telemetrie, Werbe-ID, Recall, Aktivitätsverlauf, Tipp-/Sprachdaten | stellt per Richtlinie auf das Minimum |

## Aufbau

```
oewsec/
  system.py     Zugriff auf Registry, PowerShell, Prozesse, Verbindungen, Signaturen (einzige Windows-Schnittstelle)
  model.py      Befund, Maßnahme, Registry- und PowerShell-Änderung
  knowledge.py  bekannte Programme, Ports, Domains, Heuristiken
  checks.py     15 Prüfungen, jede liefert Befunde
  hardening.py  Maßnahmenkatalog, Anwenden mit Sicherung, Wiederherstellen
  audit.py      führt die Prüfungen fehlertolerant aus
  monitor.py    Echtzeit-Wächter (Vergleich von Momentaufnahmen)
  report.py     Text-, JSON- und HTML-Bericht
  cli.py, gui.py  Kommandozeile und Oberfläche (tkinter)
```

## Grundsätze

1. **Prüfen ändert nichts.** Änderungen gibt es nur nach ausdrücklicher Bestätigung.
2. **Alles ist umkehrbar.** Vor jeder Änderung speichert das Programm den alten Wert (oder vermerkt, dass es ihn nicht
   gab). `restore` stellt genau diesen Zustand wieder her. PowerShell-Maßnahmen haben einen Gegenbefehl.
3. **Nichts erfinden, was es nicht gibt.** Steht ein Wert ohnehin auf dem sicheren Windows-Standard, legt das
   Programm keinen Registry-Eintrag an (z. B. keinen Dienstschlüssel für einen fehlenden Dienst).
4. **Nichts kaputt machen.** Was Funktionen spürbar einschränkt (Standort sperren, Autostart entfernen), ist
   *optional* und wird nicht automatisch angewendet. Kamera und Mikrofon sperrt das Programm nie pauschal, weil sonst
   Videoanrufe nicht mehr funktionieren. Stattdessen werden Zugriffe angezeigt und gemeldet.
5. **Ehrliche Bewertung.** Fernwartungs-Software ist eine *Warnung*, keine *Gefahr*, weil sie legitim sein kann.
   Eine *Gefahr* ist erst die Kombination „unsigniert + Benutzerordner + (Autostart | Netz | Kamera)“ oder eindeutige
   Malware-Muster.
6. **Keine Abhängigkeiten.** Nur die Python-Standardbibliothek sowie PowerShell und Windows-Bordmittel. So ist das
   Programm klein und prüfbar und lädt nichts nach.
7. **Fehlertolerant.** Schlägt eine Prüfung fehl (z. B. ohne Adminrechte), erscheint sie als „Nicht prüfbar“. Die
   übrigen Prüfungen laufen weiter.

## Grenzen

- Die Erkennung arbeitet mit Signaturen und Heuristiken. Umbenannte oder neue Spionage-Software fällt nur über die
  Heuristiken auf (unsigniert, Benutzerordner, Verhalten).
- Kernel-Rootkits können alle Abfragen fälschen. In diesem Fall hilft nur ein Offline-Scan (Microsoft Defender
  Offline) oder eine Neuinstallation.
- Der Wächter fragt regelmäßig ab (alle 3 s, schwere Prüfungen alle 30 s) und wird nicht vom Kernel benachrichtigt.
  Sehr kurze Kamerazugriffe sieht er trotzdem in der Liste der Zugriffe.
- Bei Windows Home/Pro lässt sich die Telemetrie nur auf „erforderliche Diagnosedaten“ senken, nicht ganz
  abschalten.

## Mögliche Erweiterungen

- Wächter als Windows-Dienst bzw. mit Symbol im Infobereich (Autostart des Wächters selbst)
- Firewall-Regeln pro Programm („Dieses Programm darf nicht ins Internet“)
- Hash-Abgleich unbekannter Programme mit VirusTotal (nur mit Zustimmung, da Daten gesendet werden)
- Prüfung von Browser-Erweiterungen (Chrome/Edge/Firefox)
- Signierte EXE (Code-Signing-Zertifikat), damit SmartScreen nicht warnt
