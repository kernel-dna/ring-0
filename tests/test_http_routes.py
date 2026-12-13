"""Integration-style tests for HTTP route wiring."""

import os

import pytest

from kernel_ai.http.api_handlers import kernel as kernel_handlers
from kernel_ai.http.api_handlers import processes as process_handlers
from kernel_ai.state import get_state_container
from kernel_ai.webapp import create_app


@pytest.fixture
def app():
    return create_app()


@pytest.fixture
def client(app):
    return app.test_client()


def test_health_route_ok(client):
    resp = client.get("/health")
    assert resp.status_code == 200
    payload = resp.get_json()
    assert payload["status"] == "healthy"
    assert "timestamp" in payload
    assert "system_info" in payload


def test_traceroute_requires_ip(client):
    resp = client.get("/api/traceroute")
    assert resp.status_code == 400
    payload = resp.get_json()
    assert "Missing 'ip' query parameter" in payload["error"]
    assert payload["code"] == "bad_request"
    assert payload.get("request_id")


def test_frontend_logs_rejects_non_json(client):
    resp = client.post("/api/frontend-logs", data="not-json", content_type="application/text")
    assert resp.status_code == 400
    assert "Invalid JSON payload" in resp.get_json()["error"]


def test_create_app_can_be_called_multiple_times():
    app1 = create_app()
    app2 = create_app()
    assert app1 is not app2
    assert app1.test_client().get("/health").status_code == 200
    assert app2.test_client().get("/health").status_code == 200


def test_create_app_attaches_runtime_state_container():
    app = create_app()
    state = get_state_container(app)
    assert app.extensions["kernel_ai_state"] is state
    assert isinstance(state.traceroute_cache, dict)


def test_runtime_state_is_isolated_between_apps():
    app1 = create_app()
    app2 = create_app()
    state1 = get_state_container(app1)
    state2 = get_state_container(app2)
    state1.crypto_prev["active_flows"] = 999
    state1.traceroute_cache["8.8.8.8"] = {"timestamp": 1, "data": {"ok": True}}
    assert state2.crypto_prev["active_flows"] != 999
    assert "8.8.8.8" not in state2.traceroute_cache


@pytest.mark.parametrize(
    ("path", "expected"),
    [
        ("/api/kernel-data", 200),
        ("/api/processes", 200),
        ("/api/nginx-files", 200),
        ("/api/active-connections", 200),
        ("/api/network-stack-realtime", 200),
        ("/api/kernel-events?limit=2", 200),
        ("/api/devices-realtime", 200),
        ("/api/filesystem-blocks", 200),
        ("/api/slabinfo", 200),
    ],
)
def test_api_smoke_routes(client, path, expected):
    resp = client.get(path)
    assert resp.status_code == expected


def test_kernel_events_rejects_invalid_pid_filter(client):
    resp = client.get("/api/kernel-events?pids=1,not-a-pid")

    assert resp.status_code == 400


def test_kernel_events_serves_an_alert_fragment_from_the_security_stream_only(client, monkeypatch):
    from kernel_ai.services import kernel_events as kernel_events_service

    monkeypatch.setattr(kernel_events_service, "_immune_alerts", lambda: {
        "a1": {"units": ["kernel-ai.service"], "calls": [[5, "accept4", 0, 2]], "at": 5}})

    ok = client.get("/api/kernel-events?stream=security&alert=a1")
    assert ok.status_code == 200
    assert ok.get_json()["events"] == [{"seq": 5, "syscall": "accept4", "unit": "kernel-ai.service", "lane": 2}]
    assert client.get("/api/kernel-events?alert=a1").status_code == 400
    assert client.get("/api/kernel-events?stream=security&alert=a/1").status_code == 400


def test_kernel_events_tells_a_loopback_requester_its_port_and_takes_it_back(client, monkeypatch):
    from kernel_ai.services import kernel_events as kernel_events_service

    asked = []
    monkeypatch.setattr(kernel_events_service, "get_kernel_events",
                        lambda **kwargs: asked.append(kwargs["mine"]) or {"available": True, "events": []})
    nginx = {"REMOTE_ADDR": "127.0.0.1", "REMOTE_PORT": "51234"}

    ok = client.get("/api/kernel-events?stream=security&mine=51230,51232", environ_base=nginx)
    assert ok.status_code == 200
    assert ok.get_json()["you"] == 51234
    assert asked == [[51230, 51232]]
    assert "you" not in client.get("/api/kernel-events", environ_base=nginx).get_json()
    outside = {"REMOTE_ADDR": "203.0.113.9", "REMOTE_PORT": "40000"}
    assert "you" not in client.get("/api/kernel-events?stream=security", environ_base=outside).get_json()
    for mine in ("x", "0", "65536", ",".join(["1"] * 33)):
        assert client.get(f"/api/kernel-events?stream=security&mine={mine}").status_code == 400


def test_kernel_events_marks_the_connection_nginx_reports(client, monkeypatch):
    from kernel_ai.services import kernel_events as kernel_events_service

    asked = []
    monkeypatch.setattr(kernel_events_service, "get_kernel_events",
                        lambda **kwargs: asked.append(kwargs["conns"]) or {"available": True, "events": []})
    nginx = {"REMOTE_ADDR": "127.0.0.1", "REMOTE_PORT": "51234"}

    ok = client.get("/api/kernel-events?stream=security&conns=40002", environ_base=nginx,
                    headers={"X-Client-Port": "40000"})
    assert ok.status_code == 200
    assert ok.get_json()["you_conn"] == 40000
    assert asked == [[40002, 40000]]
    outside = {"REMOTE_ADDR": "203.0.113.9", "REMOTE_PORT": "40000"}
    for environ, header in [(outside, "40000")] + [(nginx, h) for h in ("", "0", "65536", "4e4", "-1", "+400", "123456")]:
        asked.clear()
        reply = client.get("/api/kernel-events?stream=security", environ_base=environ, headers={"X-Client-Port": header})
        assert "you_conn" not in reply.get_json() and asked == [[]], header
    latency = client.get("/api/kernel-events", environ_base=nginx, headers={"X-Client-Port": "40000"})
    assert "you_conn" not in latency.get_json()
    for conns in ("x", "0", "65536", ",".join(["1"] * 9)):
        assert client.get(f"/api/kernel-events?stream=security&conns={conns}").status_code == 400


def test_every_reply_behind_nginx_names_its_hop_worker_and_connection(client, monkeypatch):
    monkeypatch.setattr(process_handlers._process_life_service, "follow",
                        lambda *args, **kwargs: {"following": True, "lines": [], "asked": [kwargs["mine"], kwargs["conns"]]})
    monkeypatch.setattr(process_handlers._processes_service, "get_process_identities", lambda: [])
    nginx = {"REMOTE_ADDR": "127.0.0.1", "REMOTE_PORT": "51234"}

    reply = client.get("/api/processes?view=identity", environ_base=nginx, headers={"X-Client-Port": "40000"})
    hop, pid, name = reply.headers["X-You"].split(" ")
    assert (hop, int(pid), reply.headers["X-You-Conn"]) == ("51234", os.getpid(), "40000") and name
    follow = client.get("/api/process-life/follow?key=1_2&mine=51230", environ_base=nginx, headers={"X-Client-Port": "40000"})
    assert follow.get_json()["asked"] == [[51230, 51234], [40000]] and "you" not in follow.get_json()
    outside = client.get("/api/processes?view=identity", environ_base={"REMOTE_ADDR": "203.0.113.9", "REMOTE_PORT": "51234"},
                         headers={"X-Client-Port": "40000"})
    assert "X-You" not in outside.headers and "X-You-Conn" not in outside.headers


def test_process_lineage_reads_traits_only_when_asked(client, monkeypatch):
    asked = []
    monkeypatch.setattr(process_handlers._process_inspect_service, "get_process_lineage_info",
                        lambda pid, traits=False: asked.append((pid, traits)) or {"pid": pid, "chain": []})

    for query in ("?traits=1", "", "?traits=0", "?traits=yes"):
        assert client.get(f"/api/process/77/lineage{query}").status_code == 200
    assert asked == [(77, True), (77, False), (77, False), (77, False)]


def test_process_fingerprint_route_reads_the_brokers_file(client, monkeypatch, tmp_path):
    from kernel_ai.services import fingerprint

    monkeypatch.setattr(fingerprint, "FINGERPRINTS", str(tmp_path / "missing.json"))
    reply = client.get("/api/process/77/fingerprint")
    assert reply.status_code == 200
    assert reply.get_json()["available"] is False and reply.get_json()["reason"] == "no-broker"
    assert client.get("/api/process/x/fingerprint").status_code == 404


def test_process_identity_view_uses_lightweight_snapshot(client, monkeypatch):
    monkeypatch.setattr(
        process_handlers._processes_service,
        "get_process_identities",
        lambda: [{"pid": 7, "name": "worker"}],
    )
    monkeypatch.setattr(
        process_handlers._processes_service,
        "get_processes_basic_data",
        lambda: pytest.fail("detailed basic process scan should not run"),
    )

    resp = client.get("/api/processes?view=identity")

    assert resp.status_code == 200
    assert resp.get_json() == {"processes": [{"pid": 7, "name": "worker"}]}


def test_syscalls_snapshot_is_nonblocking_and_cached(monkeypatch):
    calls = {"sample": 0, "cpu_intervals": []}

    def sample():
        calls["sample"] += 1
        return {
            "syscalls": [{"name": "read", "count": 1}],
            "source": "test",
            "scope": "machine",
            "tasks_total": 1,
            "blocked_total": 1,
            "age": 0.1,
        }

    def cpu_percent(interval=None):
        calls["cpu_intervals"].append(interval)
        return 12.5

    monkeypatch.setattr(kernel_handlers, "_syscall_payload_cache", None)
    monkeypatch.setattr(kernel_handlers, "_syscall_payload_expires_at", 0.0)
    monkeypatch.setattr(kernel_handlers._telemetry, "get_syscall_sample", sample)
    monkeypatch.setattr(kernel_handlers._telemetry, "get_parked_by_process", lambda: {"7": {"read": 1}})
    monkeypatch.setattr(kernel_handlers.psutil, "cpu_percent", cpu_percent)
    monkeypatch.setattr(
        kernel_handlers.psutil,
        "virtual_memory",
        lambda: type("Memory", (), {"percent": 34.0})(),
    )
    monkeypatch.setattr(
        kernel_handlers._core_observability_service,
        "get_system_info",
        lambda: {"system": "test"},
    )

    first = kernel_handlers._syscalls_realtime_payload()
    second = kernel_handlers._syscalls_realtime_payload()

    assert first is second
    assert calls == {"sample": 1, "cpu_intervals": [None]}
    assert first["sample"]["scope"] == "machine"
    assert first["parked"] == {"7": {"read": 1}}


def test_metrics_endpoint_available(client):
    resp = client.get("/metrics")
    assert resp.status_code == 200
    assert "text/plain" in (resp.content_type or "")
    body = resp.get_data(as_text=True)
    assert "http_requests_total" in body
    assert "http_errors_total" in body


def test_not_found_handler_returns_json(client):
    resp = client.get("/does-not-exist")
    assert resp.status_code == 404
    assert resp.is_json
    payload = resp.get_json()
    assert payload["error"] == "Not found"
    assert payload["code"] == "not_found"
    assert payload.get("request_id")


def test_internal_error_handler_returns_json(app):
    @app.route("/__test_500")
    def _raise_error():
        raise RuntimeError("boom")

    client = app.test_client()
    resp = client.get("/__test_500")
    assert resp.status_code == 500
    assert resp.is_json
    payload = resp.get_json()
    assert payload["error"] == "Internal server error"
    assert payload["code"] == "internal_error"
    assert payload.get("request_id")


def test_request_id_header_present(client):
    resp = client.get("/health")
    assert resp.status_code == 200
    assert resp.headers.get("X-Request-ID")


def test_request_id_header_passthrough(client):
    resp = client.get("/health", headers={"X-Request-ID": "req-123"})
    assert resp.status_code == 200
    assert resp.headers.get("X-Request-ID") == "req-123"
