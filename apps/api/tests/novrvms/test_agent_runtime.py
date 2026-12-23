"""The endpoint agent's own runtime behaviour (single instance, liveness, collection report). Runs the real module against a temp state directory."""
import importlib.util
import json
import sys
from pathlib import Path

import pytest

AGENT = Path(__file__).parents[2] / "app" / "modules" / "install" / "novrvms" / "novrvms_agent.py"


@pytest.fixture()
def agent(tmp_path, monkeypatch):
    monkeypatch.setenv("NOVRVMS_HOME", str(tmp_path / "home"))
    monkeypatch.setenv("NOVRVMS_STATE", str(tmp_path / "state"))
    monkeypatch.setenv("NOVRAGENT_CONF", str(tmp_path / "device.env"))
    spec = importlib.util.spec_from_file_location("novrvms_agent_under_test", AGENT)
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    yield mod
    if mod._LOCK:
        mod._LOCK.close()
    sys.modules.pop(spec.name, None)


def test_only_one_instance_may_hold_the_lock(agent):
    assert agent.acquire_instance_lock() is True
    first = agent._LOCK
    # a second opener (another process in production) cannot take it while the first is alive
    other = open(agent.STATE_DIR / "agent.lock", "a+")
    try:
        if agent.IS_WINDOWS:
            import msvcrt
            with pytest.raises(OSError):
                msvcrt.locking(other.fileno(), msvcrt.LK_NBLCK, 1)
        else:
            import fcntl
            with pytest.raises(OSError):
                fcntl.flock(other, fcntl.LOCK_EX | fcntl.LOCK_NB)
    finally:
        other.close()
    first.close()                       # the first dies: its lock is released and a replacement may start
    agent._LOCK = None
    assert agent.acquire_instance_lock() is True


def test_status_file_records_liveness_and_revocation_window(agent):
    agent.write_status(state="idle", version=agent.AGENT_VERSION, alive_at=agent.now_iso())
    st = json.loads(agent.STATUS_FILE.read_text())
    assert st["alive_at"] and st["version"] == agent.AGENT_VERSION
    assert agent.recently_revoked() is False
    agent.write_status(state="revoked", reason="test")
    assert agent.recently_revoked() is True


def test_agent_version_and_remediation_default_off_on_windows_config(agent):
    assert agent.AGENT_VERSION == "1.1.0"
    cfg = agent.load_config()
    assert agent.capabilities(cfg)["remediation_enabled"] in (False, None) or not agent.IS_WINDOWS
