"""Erzeugt das Ed25519-Schlüsselpaar für signierte Updates (einmalig, auf IHREM Rechner ausführen).

    python tools/keygen.py

Danach:
  1. Den angezeigten PRIVATEN Schlüssel in GitHub als Secret hinterlegen:
     Repository → Settings → Secrets and variables → Actions → New repository secret
     Name: OEWSEC_SIGNING_KEY   Wert: <privater Schlüssel>
  2. Den ÖFFENTLICHEN Schlüssel in oewsec/trust.py bei PUBLIC_KEY_HEX eintragen und committen.
  3. Den privaten Schlüssel sonst nirgends speichern (höchstens offline als Notfallkopie).
"""

import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from oewsec import ed25519  # noqa: E402

secret = os.urandom(32)
print("PRIVATER Schlüssel (geheim halten → GitHub-Secret OEWSEC_SIGNING_KEY):")
print(secret.hex())
print()
print("ÖFFENTLICHER Schlüssel (→ oewsec/trust.py, PUBLIC_KEY_HEX):")
print(ed25519.public_key(secret).hex())
