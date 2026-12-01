"""Tests for ``kernel_ai.services.process_timeline``."""

from kernel_ai.services import process_timeline as svc


class _FakeIterProc:
    def __init__(self, pid, name, cpu, rss):
        self.info = {
            "pid": pid,
            "name": name,
            "cpu_percent": cpu,
            "memory_info": type("mem", (), {"rss": rss})(),
        }


def test_get_proc_timeline_data_requires_pid():
    try:
        svc.get_proc_timeline_data(None)
        assert False, "Expected ValueError"
    except ValueError:
        assert True


def test_get_proc_timeline_data_not_found(monkeypatch):
    def _missing(pid=None, key=None):
        raise ProcessLookupError("no such life")

    monkeypatch.setattr(svc.process_life, "life", _missing)
    try:
        svc.get_proc_timeline_data(999)
        assert False, "Expected ProcessLookupError"
    except ProcessLookupError:
        assert True


def test_get_proc_timeline_data_is_the_life_at_kernel_times(monkeypatch):
    life = {
        "key": "123:5", "name": "nginx", "born": 1000.0, "born_seen": True, "seen_from": 1000.0,
        "marks": [{"t": 1000.5, "k": "exec", "name": "nginx"}, {"t": 1002.0, "k": "reach", "to": "outside"},
                  {"t": 1003.0, "k": "uid", "to": 33, "name": "www-data"}],
        "end": {"t": 1010.0, "signal": 9, "oom": True},
    }
    monkeypatch.setattr(svc.process_life, "life",
                        lambda pid=None, key=None: {"life": life, "now": 2000.0, "alive": False})
    out = svc.get_proc_timeline_data(123, window_s=5)
    assert out["pid"] == 123 and out["name"] == "nginx" and out["window_s"] == 10.0
    assert [(e["type"], e["name"], e["relative_s"]) for e in out["timeline"]] == [
        ("fork", "born", 0.0), ("exec", "nginx", 0.5), ("connect", "reach outside", 2.0),
        ("credentials", "uid www-data", 3.0), ("exit", "killed by signal 9 (OOM)", 10.0),
    ]


def test_get_proc_timeline_branches_data_basic(monkeypatch):
    monkeypatch.setattr(
        svc.psutil,
        "process_iter",
        lambda _fields: [
            _FakeIterProc(101, "nginx", 12.0, 120 * 1024 * 1024),
            _FakeIterProc(202, "python3", 8.0, 220 * 1024 * 1024),
        ],
    )

    def _fake_timeline(pid, window_s=30):
        return {
            "pid": pid,
            "name": f"p{pid}",
            "window_s": window_s,
            "timeline": [
                {"type": "syscall", "name": "exec", "timestamp": "2026-01-01T00:00:00"},
                {"type": "i/o", "name": "read_bytes", "timestamp": "2026-01-01T00:00:01"},
            ],
        }

    monkeypatch.setattr(svc, "get_proc_timeline_data", _fake_timeline)
    out = svc.get_proc_timeline_branches_data(limit=2, events=4, window_s=120)
    assert "branches" in out
    assert len(out["branches"]) == 2
    assert out["branches"][0]["event_count"] >= 1
    assert out["meta"]["window_s"] == 120
