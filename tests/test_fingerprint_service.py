import json
import os
import time

from kernel_ai.services import fingerprint as svc


def _write(tmp_path, monkeypatch, processes, units=None, age=0):
    path = tmp_path / "security-fingerprints.json"
    path.write_text(json.dumps({"ts": time.time(), "model": "stage8 markov, port tokens, by unit, threshold 6",
                                "threshold": 6.0, "window": 64, "processes": processes, "units": units or {}}))
    if age:
        os.utime(path, (time.time() - age, time.time() - age))
    monkeypatch.setattr(svc, "FINGERPRINTS", str(path))
    svc._cache.update(mtime=None, payload=None)


def test_a_fingerprint_passes_only_checked_fields(tmp_path, monkeypatch):
    _write(tmp_path, monkeypatch, {
        "42": {"unit": "nginx.service", "calls": 64, "score": 2.31, "similarity": 0.94, "unseen": 0.05, "pid": 42,
               "tokens": ["connect:lo:8000"],
               "nearest": [["nginx.service", 0.94], ["<b>", 0.5], ["chrony.service", 1.5], ["dbus.service", 0.4]],
               "steps": [["accept4", "connect", 0.5, 0.49], ["connect:lo", "accept4", 0.5, 0.5], ["clone", "execve", 0.1, 2]]},
    }, units={"nginx.service": {"drift": 0.041, "steps": 900}})

    out = svc.get_fingerprint(42)

    assert out == {
        "available": True, "pid": 42, "unit": "nginx.service", "calls": 64, "score": 2.31, "similarity": 0.94,
        "unseen": 0.05, "model": "stage8 markov, port tokens, by unit, threshold 6", "threshold": 6.0, "window": 64,
        "nearest": [{"unit": "nginx.service", "similarity": 0.94}],
        "steps": [{"from": "accept4", "to": "connect", "process": 0.5, "unit": 0.49}],
        "drift": 0.041,
    }


def test_no_fingerprint_says_why(tmp_path, monkeypatch):
    _write(tmp_path, monkeypatch, {"7": {"unit": "user.slice"}, "8": {"unit": "a b"}})
    assert svc.get_fingerprint(7)["reason"] == "session" and not svc.get_fingerprint(7)["available"]
    assert "similarity" not in svc.get_fingerprint(7)
    assert svc.get_fingerprint(8)["reason"] == "no-calls"
    assert svc.get_fingerprint(9)["reason"] == "no-calls"
    _write(tmp_path, monkeypatch, {"7": {"unit": "nginx.service"}}, age=120)
    assert svc.get_fingerprint(7) == {"available": False, "pid": 7, "reason": "stale"}
    monkeypatch.setattr(svc, "FINGERPRINTS", str(tmp_path / "missing.json"))
    assert svc.get_fingerprint(7)["reason"] == "no-broker"


def test_a_unit_never_trained_has_no_similarity_and_no_drift(tmp_path, monkeypatch):
    _write(tmp_path, monkeypatch, {"5": {"unit": "postgresql@.service", "calls": 20, "score": None,
                                         "nearest": [["kernel-ai.service", 0.31]], "steps": []}})
    out = svc.get_fingerprint(5)
    assert out["available"] and out["similarity"] is None and out["drift"] is None and out["score"] is None
    assert out["unseen"] is None
    assert out["nearest"] == [{"unit": "kernel-ai.service", "similarity": 0.31}]
