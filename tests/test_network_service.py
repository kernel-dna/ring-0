"""Tests for ``kernel_ai.services.network``."""

from kernel_ai.services import network as svc


def test_tcp_state_name_mapping():
    assert svc._tcp_state_name("01") == "ESTABLISHED"
    assert svc._tcp_state_name("ff") == "FF"


def test_traceroute_invalid_ip_raises_value_error():
    try:
        svc.get_traceroute_info("not-an-ip")
        assert False, "Expected ValueError for invalid IP"
    except ValueError:
        assert True


_SS_HEADER = (
    "ESTAB 0 0 172.31.25.131:443 185.115.4.162:26547 "
    "timer:(keepalive,34sec,0) uid:33 ino:41231 cgroup:/system.slice/nginx.service"
)
_SS_DETAILS = (
    " ts sack cubic wscale:7,6 rto:204 rtt:3.512/1.75 ato:40 mss:1448 pmtu:1500 "
    "rcvmss:536 advmss:1460 cwnd:10 bytes_sent:52144 bytes_acked:52144 "
    "bytes_received:9214 segs_out:71 segs_in:44 send 33.0Mbps lastsnd:912 "
    "lastrcv:940 lastack:912 delivery_rate 12.1Mbps busy:2140ms "
    "snd_wnd:64128 rcv_space:14480 minrtt:3.204"
)


def test_flow_row_reads_session_life_counters():
    row = svc._parse_ss_flow_row(_SS_HEADER, _SS_DETAILS, "TCP")
    assert row["local"] == "172.31.25.131:443"
    assert row["remote"] == "185.115.4.162:26547"
    assert row["state"] == "ESTAB"
    assert row["bytes_sent"] == 52144
    assert row["bytes_received"] == 9214
    assert row["segs_out"] == 71
    assert row["cwnd"] == 10
    assert row["rtt_ms"] == 3.512
    assert row["cc"] == "cubic"
    assert row["owner"] == "nginx"


def test_net_events_reports_why_the_collector_is_missing(tmp_path):
    out = svc.get_net_events(path=str(tmp_path / "none.json"))
    assert out["available"] is False and out["reason"] == "no-collector"
    assert isinstance(out["server_ms"], int)


def test_net_events_returns_only_bins_after_the_cursor(tmp_path):
    import json
    import os
    import time

    snap = tmp_path / "net_events.json"
    snap.write_text(json.dumps({
        "bin_ms": 50, "window_s": 1.0, "cursor": 10_500, "t0": 10_000,
        "bins": {"nic.rx": [[0, 3, [0, 0, 0, 2, 1]], [400, 1, [0, 0, 0, 1]]], "user:nginx": [[450, 2]]},
        "rate": {"nic.rx": 0.4}, "minute": {"nic.rx": 4}, "procs": [{"name": "nginx", "minute": 2}],
        "probes": {"attached": ["net:netif_receive_skb"], "failed": []},
    }))
    first = svc.get_net_events(path=str(snap))
    assert first["available"] is True and first["cursor"] == 10_500
    assert first["bins"] == {}
    assert first["rate"] == {"nic.rx": 0.4}

    # A cursor a millisecond past bin 400's start still gets bin 400: the
    # collector rebases its clock between intervals.
    later = svc.get_net_events(path=str(snap), since_ms=10_401)
    assert later["bins"] == {"nic.rx": [[400, 1, [0, 0, 0, 1]]], "user:nginx": [[450, 2]]}
    assert later["procs"][0]["name"] == "nginx"

    old = time.time() - 60
    os.utime(snap, (old, old))
    stale = svc.get_net_events(path=str(snap), since_ms=0)
    assert stale["available"] is False and stale["reason"] == "stale"


def test_net_events_pass_records_finished_since_the_cursor(tmp_path):
    import json

    stops = [{"at": "netif_rx", "t_us": 0}, {"at": "copy", "t_us": 80}]
    snap = tmp_path / "net_events.json"
    snap.write_text(json.dumps({
        "bin_ms": 50, "cursor": 20_000, "t0": 10_000, "bins": {},
        "records": [
            {"id": "1", "done_ms": 17_000, "stops": stops},
            {"id": "2", "done_ms": 19_500, "stops": stops},
            {"id": "3", "done_ms": 20_000, "stops": "broken"},
        ],
    }))
    assert [r["id"] for r in svc.get_net_events(path=str(snap))["records"]] == ["1", "2"]
    assert [r["id"] for r in svc.get_net_events(path=str(snap), since_ms=20_000)["records"]] == ["2"]


def test_retransmits_come_from_the_tcp_mib(monkeypatch):
    sections = {"Tcp": {"RetransSegs": 427031, "InSegs": 10, "OutSegs": 20}, "Ip": {}}
    monkeypatch.setattr(svc, "_parse_snmp_section", lambda name: sections.get(name, {}))
    monkeypatch.setattr(svc, "get_ip_layer_map", lambda: {})
    monkeypatch.setattr(svc, "get_net_events", lambda since_ms=None: {})
    out = svc.get_network_stack_realtime(network_stack_prev={
        "timestamp": None, "tcpext_retrans": None, "ip_in": None, "ip_out": None,
        "ip_discards": None, "iface_rx": None, "iface_tx": None, "iface_drops": None,
    })
    assert out["tcp_counters"]["retrans_segs_total"] == 427031
