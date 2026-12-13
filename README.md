# OEWsec Spionageschutz für Windows

Ein Programm für Windows 10 und 11, das zeigt, wo Ihr PC ausspioniert werden kann, und diese Lücken schließt.
Es prüft, sichert ab und überwacht im Hintergrund.

| Funktion | Was sie tut |
|---|---|
| **System prüfen** | Sucht nach Spionage-Software, Fernzugriffen, heimlicher Kamera-/Mikrofonnutzung, abgehörten Verbindungen und Telemetrie. Die Prüfung **ändert nichts**. |
| **Absichern** | Schaltet Telemetrie, Werbe-ID, Recall, Aktivitätsverlauf, Fernzugriff usw. ab. **Jede Änderung wird gesichert** und lässt sich mit „Rückgängig“ zurücknehmen. |
| **Echtzeit-Wächter** | Meldet sofort per Windows-Benachrichtigung, wenn Kamera oder Mikrofon eingeschaltet werden, sich ein Programm in den Autostart einträgt, ein Proxy oder Stammzertifikat auftaucht, die hosts-Datei verändert wird oder Fernwartungssoftware startet. |
| **Bericht** | HTML- bzw. JSON-Bericht zum Aufbewahren oder Weitergeben an eine Fachperson. |
| **Lernt selbstständig** | Lernt den Normalzustand Ihres PCs und meldet danach alles Neue. Merkt sich Ihre Entscheidungen („vertrauenswürdig“ oder „verdächtig“). |
| **Passt sich neuen Bedrohungen an** | Lädt alle 6 Stunden aktuelle Bedrohungsdaten. Diese stellt GitHub täglich aus öffentlichen Quellen neu zusammen. |
| **Hintergrundschutz** | Läuft unsichtbar ab der Anmeldung: Wächter, automatische Updates, wöchentliche Vollprüfung. |

## Selbstlernend und immer aktuell

**1. Zentral: täglich neue Bedrohungsdaten.**
Ein automatischer Ablauf auf GitHub (`.github/workflows/intel.yml`) baut jeden Tag `intel/threats.json` aus diesen Quellen:

| Quelle | Liefert |
|---|---|
| [LOLRMM](https://lolrmm.io) | Über 240 Fernwartungs-Tools mit Programmnamen und Spuren auf der Festplatte, z. B. AnyDesk-Protokolle *eingehender* Verbindungen |
| [stalkerware-indicators](https://github.com/AssoEchap/stalkerware-indicators) | Namen, Webseiten und Steuerserver von über 250 Überwachungs-Apps |
| [Feodo Tracker](https://feodotracker.abuse.ch) und [ThreatFox](https://threatfox.abuse.ch) (abuse.ch) | Aktive Steuerserver und Datei-Fingerabdrücke von Trojanern, Fernsteuerungen (RATs), Keyloggern und Datendieben |
| `intel/curated.json` | Von Hand gepflegte Ergänzungen |

Fällt eine Quelle aus, bleiben ihre letzten Daten erhalten. Server-Adressen und Fingerabdrücke, die 90 Tage lang
nicht mehr gemeldet wurden, fallen automatisch heraus. So sammeln sich keine Fehlalarme an. Jedes installierte
OEWsec lädt die neuen Daten alle 6 Stunden. Damit vergleicht es zusätzlich:
- Netzwerkverbindungen mit bekannten Steuerservern von Schadsoftware
- den DNS-Verlauf mit Servern von Überwachungs-Apps
- Programme aus Benutzerordnern mit Fingerabdrücken bekannter Schadsoftware
- Fernwartungs-Protokolle mit eingehenden Zugriffen

**2. Lokal: Lernen auf Ihrem PC.**
In den ersten 7 Tagen lernt OEWsec, was auf Ihrem PC normal ist: Autostart, Programme mit Kamera- oder
Mikrofonzugriff, offene Ports, Programme aus Benutzerordnern und Programme mit Internetverbindung. Danach meldet
es alles Neue, z. B. „Unbekanntes Programm nutzt erstmals die Kamera“. Markieren Sie Befunde als
**„✓ Vertrauenswürdig“** oder **„✗ Verdächtig“**, merkt es sich das. Bei Dateien speichert es dazu den
Fingerabdruck (SHA-256): **Wird eine freigegebene Datei später ausgetauscht, schlägt OEWsec Alarm**, statt sie
weiter zu ignorieren.

**3. Programm-Updates.**
Ist eine neue Version veröffentlicht, meldet OEWsec sie. Es installiert sie nur dann selbst, wenn sie mit dem
Projektschlüssel signiert ist (siehe unten).

### Warum die Updates sicher sind
- Bedrohungsdaten enthalten **nur Daten**: Namen, Adressen und Fingerabdrücke. Sie enthalten keinen Code und keine regulären Ausdrücke.
- Sie können Erkennungen nur **ergänzen**. Eingebaute Erkennungen können sie nie abschalten, und Windows-Bestandteile (z. B. `svchost.exe`) oder große Plattformen (z. B. `appspot.com`) nie als Bedrohung markieren.
- Jeder Eintrag wird einzeln geprüft, ungültige Einträge werden verworfen.
- Downloads gibt es nur per HTTPS und nur von GitHub-Servern. Ältere Daten ersetzen nie neuere (Schutz vor Rückspiel-Angriffen).
- Mit eingerichtetem Schlüssel ist alles **Ed25519-signiert**. Eine Feed-Signatur gilt nie für ein Programm-Update und umgekehrt.

### Signierschlüssel einrichten (einmalig, empfohlen)
Ohne Schlüssel funktionieren Bedrohungsdaten-Updates (unsigniert, mit den Schutzregeln oben). Programm-Updates
müssen Sie dann aber von Hand laden. Mit Schlüssel ist beides signiert und Programm-Updates laufen automatisch:

1. Auf Ihrem PC: `py tools\keygen.py`
2. Den **privaten** Schlüssel bei GitHub hinterlegen: *Settings → Secrets and variables → Actions → New repository secret*, Name `OEWSEC_SIGNING_KEY`. Speichern Sie ihn sonst nirgends.
3. Den **öffentlichen** Schlüssel in `oewsec/trust.py` bei `PUBLIC_KEY_HEX` eintragen und committen.

## Installation

**Variante A – fertige EXE (empfohlen):**
Die EXE-Dateien werden automatisch auf GitHub gebaut (Reiter *Actions* → Lauf „Windows – Test und EXE“ → Artefakt
*OEWsec-Windows*; bei Versionen auch unter *Releases*).

- `OEWsec.exe`: Programm mit Oberfläche, per Doppelklick starten
- `oewsec-cli.exe`: dieselben Funktionen für die Kommandozeile

Die EXE ist nicht digital signiert. Windows SmartScreen meldet deshalb beim ersten Start „Der Computer wurde durch
Windows geschützt“. Starten Sie sie dann über *Weitere Informationen → Trotzdem ausführen*.

**Variante B – aus dem Quellcode:** Installieren Sie [Python 3.10+](https://www.python.org/downloads/windows/) und
starten Sie dann `START_OEWSEC.bat`. Weitere Pakete braucht das Programm nicht.

> **Tipp:** Klicken Sie im Programm auf **„Als Administrator neu starten“**. Ohne Administratorrechte kann es
> Systemeinstellungen (z. B. Telemetrie, Firewall, Defender-Ausnahmen) nur lesen oder gar nicht prüfen.

## Bedienung (Oberfläche)

1. Nach dem Start läuft die Prüfung automatisch. Rot bedeutet Gefahr, Orange eine Warnung, Blau einen Hinweis und Grün, dass alles in Ordnung ist.
2. Klicken Sie einen Eintrag an, um die Erklärung und die Details zu sehen. Einträge mit 🔧 kann das Programm selbst beheben.
3. **„Empfohlene Maßnahmen anwenden“** übernimmt alle sicheren Standard-Absicherungen.
   **„Ausgewählte beheben“** wendet nur die markierten Einträge an (mehrere mit Strg+Klick).
4. **„Rückgängig“** stellt den Zustand vor der letzten Änderung wieder her.
5. **„Wächter starten“** überwacht den PC, solange das Fenster offen ist.
6. **„Hintergrundschutz an/aus“** lässt OEWsec unsichtbar ab jeder Anmeldung laufen. Meldungen erscheinen als Windows-Benachrichtigung, das Protokoll steht in `%LOCALAPPDATA%\OEWsec\oewsec.log`.
7. **„✓ Vertrauenswürdig“ / „✗ Verdächtig“** bringt dem Programm bei, wie es markierte Befunde künftig bewerten soll.

## Bedienung (Kommandozeile)

```bat
oewsec audit                       :: prüfen (nur Probleme anzeigen)
oewsec audit --verbose --html bericht.html
oewsec fixes                       :: alle Maßnahmen auflisten
oewsec harden --recommended        :: empfohlene Maßnahmen (fragt nach)
oewsec harden --fix recall rdp     :: einzelne Maßnahmen
oewsec harden --recommended --dry-run
oewsec restore                     :: letzte Änderung rückgängig
oewsec monitor --log waechter.log  :: Echtzeit-Wächter (Strg+C beendet)
oewsec status                      :: Stand von Bedrohungsdaten, Lernen, Hintergrundschutz
oewsec update [--program]          :: Bedrohungsdaten (und Programmversion) jetzt prüfen
oewsec background install          :: Hintergrundschutz ab Anmeldung einschalten (uninstall = aus)
oewsec trust C:\Pfad\tool.exe       :: Datei als vertrauenswürdig merken (distrust / forget)
oewsec learn [--finish | --reset]  :: Lernphase anzeigen, beenden oder neu beginnen
```

Aus dem Quellcode rufen Sie dasselbe mit `py -m oewsec …` auf. Die Sicherungen liegen unter
`%LOCALAPPDATA%\OEWsec\backups`.

## Was geprüft wird

- **Spionage-Software:** bekannte Keylogger, Stalkerware und Mitarbeiterüberwachung (laufend oder installiert). Außerdem unsignierte Programme, die aus Benutzerordnern (AppData, Temp, Downloads) laufen.
- **Fernzugriff:** TeamViewer, AnyDesk, VNC, ScreenConnect, NetSupport, MeshAgent usw., dazu Remotedesktop, Remoteunterstützung und offene Fernzugriffs-Ports.
- **Kamera & Mikrofon:** welche Programme sie gerade oder in den letzten 30 Tagen benutzt haben. Unsignierte Programme aus Benutzerordnern stuft das Programm als Gefahr ein.
- **Autostart & Persistenz:** Run-Schlüssel, Autostart-Ordner, Winlogon, IFEO-Umleitungen, AppInit_DLLs, geplante Aufgaben und versteckte WMI-Abos. Erkannt werden auch typische Malware-Befehle (verschlüsselte oder versteckte PowerShell, mshta, certutil).
- **Abgehörte Verbindungen:** Proxy, WinHTTP-Proxy, vom Benutzer installierte Stammzertifikate (damit lässt sich HTTPS mitlesen), Umleitungen in der hosts-Datei und gesperrte Update- bzw. Virenschutz-Server.
- **Netzwerk:** offene Ports und Programme mit Internetverbindungen. Unsignierte Programme aus Benutzerordnern, die Daten senden, stuft das Programm als Gefahr ein.
- **Datenschutz:** Telemetrie, DiagTrack, Werbe-ID, Recall, Aktivitätsverlauf, Tipp- und Spracherkennung, Websuche im Startmenü, Zwischenablage-Verlauf und Standort.
- **Schutzfunktionen:** Defender (Echtzeitschutz, Signaturen, Manipulationsschutz, Ausnahmen), Firewall, Benutzerkontensteuerung (UAC), SMBv1 und BitLocker.

Den Entwurf und die Grenzen beschreibt [DESIGN.md](DESIGN.md).

## Wichtig

- Kein Programm findet jede Spionage-Software. Auf Kernel-Rootkits, Firmware-Implantate und Hardware-Keylogger hat dieses Programm keinen Zugriff. Es ersetzt keinen Virenschutz, sondern ergänzt Microsoft Defender.
- **Bei konkretem Verdacht auf Stalking oder Überwachung durch eine Ihnen bekannte Person** ändern Sie bitte nicht sofort alles. Die Person könnte das bemerken, und Beweise können verloren gehen. Wenden Sie sich zuerst an eine Beratungsstelle (z. B. Hilfetelefon „Gewalt gegen Frauen“ 116 016, Weisser Ring 116 006) oder an die Polizei. Ändern Sie Passwörter von einem **anderen, sauberen** Gerät aus.

## Entwicklung

```bash
python -m pytest -q
```

Die Tests bilden Windows nach und laufen deshalb auch unter Linux. Bei jedem Push prüft GitHub Actions das
Programm auf einem echten Windows-System: Unit-Tests, echte Prüfung, Absichern und Rückgängig in der echten
Registry, EXE-Bau und ein Test der EXE.
