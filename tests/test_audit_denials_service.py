import os

from kernel_ai.services import audit_denials as svc

T0 = 1796300000


def _log(tmp_path, monkeypatch, lines):
    path = tmp_path / "audit.log"
    path.write_bytes(b"".join(line.encode() + b"\n" for line in lines))
    monkeypatch.setattr(svc, "AUDIT_LOG", str(path))
    svc._reset(None)
    svc._state.update(checked=0.0, reason=None)
    return path


def _avc(ts, op, verdict="DENIED"):
    return (f'type=AVC msg=audit({ts}.120:7): apparmor="{verdict}" operation="{op}" '
            f'profile="/usr/sbin/secret-profile" name="/home/someone/.ssh/id_rsa" pid=4242 comm="evil"')


def _seccomp(ts, code):
    return f"type=SECCOMP msg=audit({ts}.5:9): auid=1000 uid=1000 pid=99 comm=\"x\" syscall=101 code={code}"


def test_counts_leave_and_nothing_else(tmp_path, monkeypatch):
    _log(tmp_path, monkeypatch, [
        f"type=SYSCALL msg=audit({T0}.1:1): arch=c000003e syscall=59 success=yes",
        _avc(T0 + 10, "ptrace"),
        _avc(T0 + 20, "ptrace"),
        _avc(T0 + 30, "capable"),
        _avc(T0 + 40, "open", verdict="ALLOWED"),
        _seccomp(T0 + 50, "0x80000000"),
        _seccomp(T0 + 60, "0x50001"),
        _seccomp(T0 + 70, "0x7ffc0000"),
    ])

    out = svc.get_audit_denials(now=T0 + 100)

    assert out == {"available": True, "window_s": 86400, "covered_s": 100, "apparmor_denied": 3, "seccomp": 2,
                   "by_operation": {"ptrace": 2, "capable": 1}, "last_age_s": 40, "capped": False}
    assert "secret-profile" not in repr(out) and "4242" not in repr(out) and "evil" not in repr(out)


def test_reads_on_from_the_offset_and_keeps_its_counts_over_a_rotation(tmp_path, monkeypatch):
    path = _log(tmp_path, monkeypatch, [_avc(T0, "ptrace")])
    assert svc.get_audit_denials(now=T0 + 10)["apparmor_denied"] == 1

    with open(path, "ab") as handle:
        handle.write((_avc(T0 + 20, "pivotroot") + "\n").encode() + b"type=AVC msg=audit(" + str(T0 + 30).encode())
    out = svc.get_audit_denials(now=T0 + 40)
    assert out["by_operation"] == {"ptrace": 1, "pivotroot": 1}

    # the line being written when auditd rotated is finished in audit.log.1
    with open(path, "ab") as handle:
        handle.write(b'.1:5): apparmor="DENIED" operation="mount" pid=1\n')
    os.rename(path, tmp_path / "audit.log.1")
    path.write_bytes((_avc(T0 + 50, "capable") + "\n").encode())
    out = svc.get_audit_denials(now=T0 + 60)
    assert out["by_operation"] == {"ptrace": 1, "pivotroot": 1, "mount": 1, "capable": 1}
    assert out["covered_s"] == 60


def test_a_first_read_takes_in_the_rotated_logs_inside_the_window(tmp_path, monkeypatch):
    now = T0 + 20000
    old = tmp_path / "audit.log.2"
    old.write_bytes((_avc(T0 - 90000, "ptrace") + "\n").encode())
    os.utime(old, (T0 - 90000, T0 - 90000))
    (tmp_path / "audit.log.1").write_bytes((_avc(T0, "pivotroot") + "\n" + _seccomp(T0 + 5, "0x0") + "\n").encode())
    os.utime(tmp_path / "audit.log.1", (T0 + 10000, T0 + 10000))
    _log(tmp_path, monkeypatch, [_avc(T0 + 15000, "capable")])

    out = svc.get_audit_denials(now=now)

    assert out["by_operation"] == {"pivotroot": 1, "capable": 1} and out["seccomp"] == 1
    assert out["covered_s"] == 20000


def test_a_day_old_refusal_drops_out_of_the_window(tmp_path, monkeypatch):
    _log(tmp_path, monkeypatch, [_avc(T0, "ptrace"), _avc(T0 + 90000, "capable")])

    out = svc.get_audit_denials(now=T0 + 90010)

    assert out["by_operation"] == {"capable": 1} and out["covered_s"] == 86400


def test_an_unreadable_log_says_so(tmp_path, monkeypatch):
    monkeypatch.setattr(svc, "AUDIT_LOG", str(tmp_path / "missing.log"))
    svc._reset(None)
    svc._state.update(checked=0.0, reason=None)

    assert svc.get_audit_denials(now=T0) == {"available": False, "reason": "absent"}
