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


def test_flow_row_reads_the_shape_of_a_full_segment():
    row = svc._parse_ss_flow_row(_SS_HEADER, _SS_DETAILS, "TCP")
    assert row["mss"] == 1448
    assert row["pmtu"] == 1500
    assert row["advmss"] == 1460
    assert row["snd_wnd"] == 64128
    assert row["rcv_space"] == 14480
    assert row["rto_ms"] == 204
    assert row["wscale_snd"] == 7
    assert row["wscale_rcv"] == 6


def test_flow_row_mss_is_not_confused_with_rcvmss_or_advmss():
    row = svc._parse_ss_flow_row(_SS_HEADER, _SS_DETAILS, "TCP")
    assert row["mss"] not in (536, 1460)


def test_flow_row_reads_negotiated_options():
    row = svc._parse_ss_flow_row(_SS_HEADER, _SS_DETAILS, "TCP")
    assert row["opt_ts"] is True
    assert row["opt_sack"] is True


def test_flow_row_option_words_do_not_match_inside_other_fields():
    details = " cubic wscale:7,7 rto:204 rcv_ssthresh:64088 bytes_sent:10 ato:40"
    row = svc._parse_ss_flow_row(_SS_HEADER, details, "TCP")
    assert row["opt_ts"] is False
    assert row["opt_sack"] is False
