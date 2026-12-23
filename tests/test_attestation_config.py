import subprocess
import sys


def test_attestation_period_override_at_startup(monkeypatch):
    monkeypatch.setenv("DYNACONF_TOKEN__max_lifetime_days", "45")
    monkeypatch.setenv("DYNACONF_TOKEN__attestation__period_days", "45")
    startup = [sys.executable, "-c", "import token_service.config"]
    subprocess.run(startup, check=True)

    monkeypatch.setenv("DYNACONF_TOKEN__attestation__period_days", "44")
    result = subprocess.run(startup, capture_output=True, text=True)
    assert result.returncode != 0
    assert "ValidationError: TOKEN.max_lifetime_days must not exceed" in result.stderr
