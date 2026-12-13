import os
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))


@pytest.fixture(autouse=True)
def clean_knowledge(monkeypatch):
    """Jeder Test startet mit der eingebauten Wissensbasis und ohne Feed/Schlüssel."""
    from oewsec import intel, knowledge, trust

    knowledge.reset_to_builtin()
    monkeypatch.setattr(intel, "_loaded", True)
    monkeypatch.setattr(trust, "PUBLIC_KEY_HEX", "")
    yield
    knowledge.reset_to_builtin()
