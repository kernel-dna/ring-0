import importlib.util
from pathlib import Path

from kernel_ai.ml.collectors.base import SyscallEvent, decode_events, encode_events

COLLECTOR = Path(__file__).resolve().parents[1] / "deploy" / "ebpf" / "syscall_stream_collector.py"


def _collector():
    spec = importlib.util.spec_from_file_location("syscall_stream_collector", COLLECTOR)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class _Cgroups:
    def __init__(self, known):
        self.known, self.seen = known, {}

    def observe(self, cgroup_id, pid=None):
        if cgroup_id in self.known:
            self.seen[cgroup_id] = self.known[cgroup_id]


def _span(name, **extra):
    return {"kind": "syscall_span", "pid": 12, "uid": 33, "comm": "(python3)", "cgroup_id": 5,
            "syscall": {"name": name, **extra}}


def test_sensor_events_carry_the_unit_and_the_token_arguments():
    mod = _collector()
    cgroups = _Cgroups({5: "system.slice/nginx.service"})
    connect = mod._parse_sensor_event(
        _span("connect", sockaddr={"family": "inet", "addr": "127.0.0.1", "port": 8000, "local_port": 51000},
              args=[3, 1, 16]), cgroups)
    assert connect.context == "unit:nginx.service"
    assert connect.args == {"sockaddr": {"family": "inet", "addr": "127.0.0.1", "port": 8000}}
    execve = mod._parse_sensor_event(_span("execve", path="/tmp/x"), cgroups)
    assert execve.args == {"path": "/tmp/x"}
    accept = mod._parse_sensor_event(_span("accept4", sockaddr={"family": "inet", "port": 4}), cgroups)
    assert accept.args is None
    unknown = mod._parse_sensor_event({**_span("clone"), "cgroup_id": 6}, cgroups)
    assert unknown.context == "python"
    assert mod._parse_sensor_event(_span("read"), cgroups) is None


def test_contexts_and_arguments_survive_the_datagram_and_old_ones_still_decode():
    ev = SyscallEvent(ts=1.0, pid=2, uid=0, comm="nginx", syscall="connect", context="unit:nginx.service",
                      args={"sockaddr": {"family": "inet", "addr": "127.0.0.1", "port": 8000}})
    bare = SyscallEvent(ts=1.0, pid=2, uid=0, comm="nginx", syscall="clone")
    assert decode_events(encode_events([ev, bare])) == [ev, bare]
    assert b"context" not in encode_events([bare])
    hostile = b'{"ts":1,"pid":2,"syscall":"connect","args":{"sockaddr":{"port":"x","addr":7},"env":"A=1"}}\n'
    assert decode_events(hostile)[0].args == {"sockaddr": {}}
