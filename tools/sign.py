"""Signiert eine Datei für OEWsec. Schlüssel kommt aus der Umgebungsvariable OEWSEC_SIGNING_KEY.

    python tools/sign.py intel  intel/threats.json      → intel/threats.json.sig
    python tools/sign.py program dist/OEWsec.exe        → dist/OEWsec.exe.sig

Prüft außerdem, dass der Schlüssel zu PUBLIC_KEY_HEX in oewsec/trust.py passt –
sonst würden die Programme die Signatur ablehnen.
"""

import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from oewsec import ed25519, trust  # noqa: E402


def main() -> int:
    purpose, path = sys.argv[1], sys.argv[2]
    if purpose not in ("intel", "program"):
        print("Zweck muss 'intel' oder 'program' sein")
        return 2
    key = os.environ.get("OEWSEC_SIGNING_KEY", "").strip()
    if not key:
        print("OEWSEC_SIGNING_KEY nicht gesetzt – nichts signiert.")
        return 0
    secret = bytes.fromhex(key)
    pub = ed25519.public_key(secret).hex()
    if trust.PUBLIC_KEY_HEX and pub != trust.PUBLIC_KEY_HEX:
        print("FEHLER: Signierschlüssel passt nicht zu PUBLIC_KEY_HEX in oewsec/trust.py")
        return 1
    with open(path, "rb") as fh:
        content = fh.read()
    sig = ed25519.sign_content(secret, purpose, content)
    assert ed25519.verify_content(pub, purpose, content, sig)
    with open(path + ".sig", "w", encoding="ascii") as fh:
        fh.write(sig + "\n")
    print(f"Signiert: {path}.sig")
    return 0


if __name__ == "__main__":
    sys.exit(main())
