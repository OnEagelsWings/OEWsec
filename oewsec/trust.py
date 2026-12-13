"""Vertrauensanker: Wo kommen Updates her, und wer darf sie signieren?

``PUBLIC_KEY_HEX`` ist der öffentliche Ed25519-Schlüssel des Projekts. Ist er
gesetzt, werden **nur** Bedrohungsdaten und Programm-Updates akzeptiert, die mit
dem passenden privaten Schlüssel signiert sind. Einrichtung: siehe
``tools/keygen.py`` und README, Abschnitt „Signierschlüssel einrichten“.

Solange er leer ist, werden Bedrohungsdaten ohne Signatur angenommen (nur
über HTTPS von GitHub; sie enthalten ohnehin nur Daten und können Erkennungen
lediglich ergänzen), automatische Programm-Updates bleiben aber gesperrt.
"""

PUBLIC_KEY_HEX = ""

REPO = "OnEagelsWings/OEWsec"
INTEL_URL = f"https://raw.githubusercontent.com/{REPO}/main/intel/threats.json"
RELEASES_API = f"https://api.github.com/repos/{REPO}/releases/latest"
ALLOWED_DOWNLOAD_HOSTS = (
    "raw.githubusercontent.com",
    "api.github.com",
    "github.com",
    "objects.githubusercontent.com",
    "release-assets.githubusercontent.com",
)
