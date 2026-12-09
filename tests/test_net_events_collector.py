"""Pure parts of deploy/ebpf/net_events_collector.py (no BPF needed)."""

import importlib.util
from pathlib import Path
from types import SimpleNamespace

_PATH = Path(__file__).resolve().parents[1] / "deploy" / "ebpf" / "net_events_collector.py"
_spec = importlib.util.spec_from_file_location("net_events_collector", _PATH)
col = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(col)


def leaf(b, n, hist=None):
    return SimpleNamespace(bin=b, n=n, h=(hist or [0] * col.HIST))


def test_program_defines_every_stream():
    text = col.program_text()
    assert f"#define NSTREAMS {len(col.STREAMS)}" in text
    assert "#define S_NIC_RX 0" in text
    assert f"#define S_SOCK_OVERFLOW {col.STREAMS.index('sock.overflow')}" in text
    assert "__" not in text.split("#define NBINS", 1)[1].split("\n", 1)[0]
    assert "#define ST_NETIF_RX 1" in text and f"#define ST_FREE {len(col.REC_STATIONS)}" in text
    for marker in ("__SAMPLE_MS__", "__NREC__", "__MAX_STOPS__", "__MAX_OBJS__"):
        assert marker not in text


def stop(station, ts, **kw):
    fields = dict(len=100, data_len=0, data_off=64, tail=164, end=512, truesize=1280,
                  mac=0xFFFF, net=0, trans=0xFFFF, gso_size=0, gso_segs=0, proto=0x0008,
                  arg=0, nr_frags=0, doff=0, dev=b"eth0".ljust(8, b"\0"), obj=0, dataref=1)
    fields.update(kw)
    code = [name for name, _v4, _v6 in col.REC_STATIONS].index(station) + 1
    return SimpleNamespace(station=code, ts=ts, **fields)


def rec(stops, rid=7, kind=1, reason=0, copied=0, comm=b"", scomm=b"", live=0):
    return SimpleNamespace(id=rid, kind=kind, n=len(stops), reason=reason, copied=copied, live=live,
                           nobj=1 + max(s.obj for s in stops if s.obj != col.NO_OBJ),
                           comm=comm.ljust(16, b"\0"), scomm=scomm.ljust(16, b"\0"),
                           stops=stops + [stop("netif_rx", 0)] * 2)


def test_record_names_stations_and_drops_unset_headers():
    clock = lambda ts: 1_000 + ts // 1_000_000
    leaf = rec([
        stop("netif_rx", 5_000_000, mac=12, net=26, trans=46, data_off=26),
        stop("nf", 5_011_000, arg=1, mac=12, net=26, trans=46, data_off=26),
        stop("tcp_rcv", 5_040_000, mac=12, net=26, trans=46, data_off=46, doff=8, proto=0xDD86),
        stop("copy", 5_112_500, mac=12, net=26, trans=46, data_off=78),
    ], copied=82, comm=b"cursor")
    out = col.parse_record(leaf, clock, {})
    assert out["kind"] == "rx" and out["end"] == "copied" and out["start_ms"] == 1_005
    assert out["comm"] == "cursor" and out["copied"] == 82
    assert [s["fn"] for s in out["stops"]] == ["netif_receive_skb", "nf_hook_slow", "tcp_v6_rcv",
                                               "skb_copy_datagram_iter"]
    assert out["stops"][1]["hook"] == "LOCAL_IN" and out["stops"][1]["out"] is False
    assert out["stops"][2]["doff"] == 8 and out["stops"][3]["t_us"] == 112.5
    assert out["stops"][0]["dev"] == "eth0" and out["stops"][0]["lo"] is False

    tx = col.parse_record(rec([stop("tcp_xmit", 0), stop("ip_queue", 2_000, trans=288),
                               stop("kfree", 9_000)], kind=2, reason=2), clock, {2: "NO_SOCKET"})
    assert tx["stops"][0]["net"] is None and tx["stops"][0]["mac"] is None
    assert tx["stops"][2] == {"at": "kfree", "fn": "kfree_skb", "obj": 0, "t_us": 9.0, "len": 100,
                              "dev": "eth0", "lite": True, "truesize": 1280}
    assert tx["end"] == "dropped" and tx["reason"] == "NO_SOCKET"

    assert col.parse_record(rec([stop("netif_rx", 0)]), clock, {}) is None
    assert col.parse_record(rec([stop("netif_rx", 0), stop("ip_rcv", 1)], rid=0), clock, {}) is None


def test_a_transmit_keeps_its_original_and_the_clone_it_sent():
    clock = lambda ts: ts // 1_000_000
    leaf = rec([
        stop("alloc", 0, arg=6, data_off=320, tail=320, end=2_048, mac=7, net=9, trans=11),
        stop("tcp_xmit", 4_000, data_off=320, tail=320),
        stop("ip_queue", 6_000, obj=1, arg=0, dataref=2, data_off=288, tail=320),
        stop("dev_xmit", 9_000, obj=1, arg=0),
        stop("free", 20_000, obj=1),
        stop("free", 900_000, obj=0),
    ], kind=2, scomm=b"nginx")
    out = col.parse_record(leaf, clock, {})
    birth = out["stops"][0]
    assert birth["fn"] == "tcp_stream_alloc_skb" and birth["mac"] is birth["net"] is birth["trans"] is None
    assert birth["data_off"] == 320 and birth["end"] == 2_048
    assert out["stops"][2]["from"] == 0 and out["stops"][2]["dataref"] == 2
    assert out["sender"] == "nginx" and out["end"] == "freed" and out["open"] is False
    assert out["objs"] == [
        {"obj": 0, "how": "alloc", "from": None, "first": 0, "last": 5, "end": "freed"},
        {"obj": 1, "how": "clone", "from": 0, "first": 2, "last": 4, "end": "freed"},
    ]
    leaf.stops[2].dataref = 1
    assert col.parse_record(leaf, clock, {})["objs"][1]["how"] == "copy"


def test_a_buffer_the_driver_frees_after_sending_it_is_not_a_drop():
    clock = lambda ts: ts
    reasons = {2: "NOT_SPECIFIED", 3: "NO_SOCKET"}
    sent = [stop("tcp_xmit", 0), stop("ip_queue", 1_000, obj=1, dataref=2),
            stop("dev_xmit", 2_000, obj=1), stop("kfree", 300_000, obj=1), stop("free", 900_000)]
    out = col.parse_record(rec(sent, kind=2, reason=2), clock, reasons)
    assert out["stops"][3]["sent"] is True and out["end"] == "freed" and "reason" not in out
    assert [o["end"] for o in out["objs"]] == ["freed", "freed"]
    out = col.parse_record(rec(sent, kind=2, reason=3), clock, reasons)
    assert "sent" not in out["stops"][3] and out["end"] == "dropped" and out["reason"] == "NO_SOCKET"
    sent[2].arg = 1
    out = col.parse_record(rec(sent, kind=2, reason=2), clock, reasons)
    assert out["end"] == "dropped"


def test_a_frame_merged_by_gro_ends_in_the_head_that_took_it():
    stops = [
        {"at": "alloc", "obj": 0}, {"at": "gro", "obj": 0},
        {"at": "gro_merge", "obj": 1, "from": 0}, {"at": "netif_rx", "obj": 1},
        {"at": "tcp_rcv", "obj": 1}, {"at": "coalesce", "obj": 2, "from": 1},
        {"at": "copy", "obj": 2}, {"at": "ip_rcv", "obj": None},
    ]
    objs = col.lineage(stops)
    assert [(o["obj"], o["how"], o["from"], o["end"], o.get("into")) for o in objs] == [
        (0, "alloc", None, "merged", 1), (1, "gro", 0, "merged", 2), (2, "coalesce", 1, "open", None)]
    assert objs[0]["last"] == 2 and objs[2]["copied"] is True


def test_a_journey_still_followed_is_open_and_ends_nowhere():
    clock = lambda ts: ts
    leaf = rec([stop("netif_rx", 0), stop("ip_rcv", 1_000, obj=col.NO_OBJ), stop("tcp_rcv", 2_000)], live=1)
    out = col.parse_record(leaf, clock, {})
    assert out["open"] is True and out["end"] is None
    assert [s["obj"] for s in out["stops"]] == [0, None, 0]
    assert out["objs"] == [{"obj": 0, "how": "picked", "from": None, "first": 0, "last": 2, "end": "open"}]


def test_records_are_published_once_and_only_when_finished():
    book = col.RecordBook(keep=2)
    ended = {"id": "1", "start_ms": 1_000, "end": "copied", "stops": [], "open": False}
    running = {"id": "2", "start_ms": 1_000, "end": None, "stops": [], "open": True}
    book.update(1_500, [ended, running, None])
    assert [r["id"] for r in book.view()] == ["1"] and book.view()[0]["done_ms"] == 1_500
    book.update(1_000 + col.REC_OPEN_MS, [ended, running])
    assert [r["id"] for r in book.view()] == ["1", "2"]


def test_drop_reasons_come_from_the_tracepoint_format(tmp_path):
    fmt = tmp_path / "format"
    fmt.write_text('print fmt: "skbaddr=%p reason: %s", REC->skbaddr, '
                   '__print_symbolic(REC->reason, { 1, "NOT_SPECIFIED" }, { 2, "NO_SOCKET" })\n')
    assert col.drop_reasons((str(tmp_path / "missing"), str(fmt))) == {1: "NOT_SPECIFIED", 2: "NO_SOCKET"}
    assert col.drop_reasons((str(tmp_path / "missing"),)) == {}


def test_bins_sum_cpus_and_skip_slots_left_from_an_older_bin():
    nbins = 4
    slots = {
        0 * nbins + 1: [leaf(5, 2, [0, 0, 0, 2, 0, 0, 0, 0]), leaf(5, 1, [0, 0, 0, 0, 1, 0, 0, 0])],
        0 * nbins + 2: [leaf(2, 9), leaf(2, 9)],  # bin 6 maps here, but nothing ran in it
        1 * nbins + 2: [leaf(6, 0), leaf(6, 4)],
    }
    out = col.collect_bins(lambda i: slots.get(i, [leaf(0, 0)]), 5, 7, nstreams=2, nbins=nbins)
    assert out == {0: [(5, 3, [0, 0, 0, 2, 1, 0, 0, 0])], 1: [(6, 4, [0] * 8)]}


def test_bins_read_after_a_long_stall_stay_inside_the_ring():
    seen = []
    col.collect_bins(lambda i: seen.append(i) or [], 0, 100, nstreams=1, nbins=8)
    assert len(seen) == 7


def test_procs_take_finished_bins_and_name_the_process():
    key = lambda name, b: SimpleNamespace(comm=name.encode().ljust(16, b"\0"), bin=b)
    val = lambda n: SimpleNamespace(n=n, h=[0, 0, 0, n, 0, 0, 0, 0])
    items = [(key("nginx", 10), val(3)), (key("nginx", 9), val(1)), (key("gunicorn", 12), val(5))]
    out, done = col.collect_procs(items, last=12)
    assert out == {"nginx": [(9, 1, [0, 0, 0, 1, 0, 0, 0, 0]), (10, 3, [0, 0, 0, 3, 0, 0, 0, 0])]}
    assert len(done) == 2


def test_view_keeps_recent_bins_and_rates_without_sizes_for_processes():
    log = col.EventLog()
    now = 100_000
    log.add(now - 9_000, {"nic.rx": [(now - 9_000, 10, [0, 0, 0, 10])]})
    log.add(now, {
        "nic.rx": [(now - 500, 2, [0, 0, 0, 1, 1, 0, 0, 0])],
        "ip.route": [(now - 450, 4, [4, 0, 0, 0, 0, 0, 0, 0])],
        "user:nginx": [(now - 400, 6, [0, 0, 6, 0, 0, 0, 0, 0])],
    })
    view = log.view(now)
    t0 = view["t0"]
    assert view["bins"]["nic.rx"] == [[now - 500 - t0, 2, [0, 0, 0, 1, 1]]]
    assert view["bins"]["ip.route"] == [[now - 450 - t0, 4]]
    assert view["bins"]["user:nginx"] == [[now - 400 - t0, 6]]
    assert view["rate"]["nic.rx"] == 1.2
    assert view["minute"]["nic.rx"] == 12
    assert view["procs"] == [{"name": "nginx", "minute": 6}]
