"""Every test gets its own empty audit log, so old runs cannot affect results."""
import pytest


@pytest.fixture(autouse=True)
def temporary_audit_log(tmp_path, monkeypatch):
    monkeypatch.setenv("GATEWISE_DB", str(tmp_path / "test.db"))
