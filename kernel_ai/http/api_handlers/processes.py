"""Process-centric API handlers."""

from datetime import datetime
from flask import request

from kernel_ai.http.api_handlers.kernel import _connection_port, _loopback_port
from kernel_ai.http.common import api_json
from kernel_ai.services import clone_map as _clone_map_service
from kernel_ai.services import life_follow as _life_follow_service
from kernel_ai.services import process_inspect as _process_inspect_service
from kernel_ai.services import process_life as _process_life_service
from kernel_ai.services import process_metro as _process_metro_service
from kernel_ai.services import process_timeline as _process_timeline_service
from kernel_ai.services import processes as _processes_service
from kernel_ai.services import scheduler_pelt as _scheduler_pelt_service
from kernel_ai.services import task_struct_map as _task_struct_map_service
from kernel_ai.services import memory as _memory_service
from kernel_ai.services import threads as _threads_service
from kernel_ai.services import waits as _waits_service


def get_processes():
    identity_only = request.args.get("view", "").strip().lower() == "identity"
    return api_json(
        lambda: {
            "processes": (
                _processes_service.get_process_identities()
                if identity_only
                else _processes_service.get_processes_basic_data()
            )
        }
    )


def get_process_threads(pid):
    return api_json(lambda: _threads_service.describe(pid))


def get_process_memory(pid):
    return api_json(lambda: _memory_service.describe(pid))


def get_thread_wait(pid, tid):
    return api_json(lambda: _waits_service.describe(pid, tid))


def get_process_cpu(pid):
    return api_json(lambda: _process_inspect_service.get_process_cpu_info(pid))


def get_process_fds(pid):
    return api_json(lambda: _process_inspect_service.get_process_fds_info(pid))


def get_process_lineage(pid):
    traits = request.args.get("traits") == "1"
    return api_json(lambda: _process_inspect_service.get_process_lineage_info(pid, traits=traits))


def get_process_fingerprint(pid):
    from kernel_ai.services import fingerprint as fingerprint_service

    return api_json(lambda: fingerprint_service.get_fingerprint(pid))


def get_process_activity(pid):
    return api_json(lambda: _process_inspect_service.get_process_activity_counters(pid))


def get_processes_detailed():
    return api_json(lambda: {"processes": _processes_service.get_processes_detailed_data()})


def get_ipc_links():
    def _payload():
        max_pairs = request.args.get("max_pairs", default=120, type=int)
        max_nodes = request.args.get("max_nodes", default=24, type=int)
        max_pairs = max(20, min(300, max_pairs))
        max_nodes = max(8, min(64, max_nodes))
        return _process_inspect_service.get_ipc_links_summary(max_pairs=max_pairs, max_nodes=max_nodes)

    return api_json(_payload)


def get_proc_matrix():
    def _payload():
        matrix = _processes_service.get_proc_matrix_data()
        return {"matrix": matrix, "timestamp": datetime.now().isoformat()}

    return api_json(_payload)


def get_proc_timeline():
    return api_json(
        lambda: _process_timeline_service.get_proc_timeline_data(
            request.args.get("pid", type=int),
            window_s=request.args.get("window_s", default=30, type=int),
        ),
        exception_statuses=[(ValueError, 400), (ProcessLookupError, 404)],
    )


def get_process_life():
    return api_json(
        lambda: _process_life_service.life(
            pid=request.args.get("pid", type=int),
            key=request.args.get("key") or None,
        ),
        exception_statuses=[(ValueError, 400), (ProcessLookupError, 404)],
    )


def _visitor():
    """Who asks, for their one follow: the address nginx saw, or None for this machine asking
    the app straight."""
    address = request.remote_addr or ""
    if address in ("127.0.0.1", "::1"):
        address = request.headers.get("X-Real-IP", "").strip()
    return _life_follow_service.visitor(address) if address else None


def _ports(name, most):
    raw = request.args.get(name, "").strip()
    try:
        ports = [int(value) for value in raw.split(",") if value.strip()]
    except ValueError as error:
        raise ValueError(f"{name} must be comma-separated ports") from error
    if len(ports) > most or not all(0 < port < 65536 for port in ports):
        raise ValueError(f"{name} takes at most {most} ports, each 1-65535")
    return ports


def get_process_life_follow():
    """As /api/kernel-events marks the reader's own calls: ``mine`` and ``conns`` are the
    ports of their requests and connections, which every reply names in ``X-You`` and
    ``X-You-Conn`` (rest._you)."""

    def _payload():
        # this request's own hop and connection are in its own reply already
        you, you_conn = _loopback_port(), _connection_port()
        mine, conns = _ports("mine", 32), _ports("conns", 8)
        return _process_life_service.follow(
            request.args.get("key"),
            after=request.args.get("after", default=0, type=int),
            visitor=_visitor(),
            release=request.args.get("release") == "1",
            mine=mine + [you] if you else mine,
            conns=conns + [you_conn] if you_conn else conns,
        )

    return api_json(_payload, exception_statuses=[(ValueError, 400)])


def get_process_life_recorded():
    """A life's recorded follow: its spans, or with ``from`` the lines of ``seconds`` from it;
    with ``unit`` instead of ``key``, the recorded lives of a unit."""

    def _payload():
        unit = (request.args.get("unit") or "").strip()[:128]
        if unit and not request.args.get("key"):
            return _life_follow_service.recorded_lives(unit)
        key = request.args.get("key") or ""
        if not _process_life_service.LIFE_KEY.fullmatch(key):
            raise ValueError("key is <pid>:<start ticks>")
        start = request.args.get("from", type=float)
        if start is None:
            return _life_follow_service.spans(key)
        return _life_follow_service.recorded(key, start, request.args.get("seconds", default=1.0, type=float))

    return api_json(_payload, exception_statuses=[(ValueError, 400)])


def get_process_life_kinds():
    """The kinds of turn a unit has been seen making; with ``key`` instead, one life's."""

    def _payload():
        key = request.args.get("key")
        if key is not None:
            if not _process_life_service.LIFE_KEY.fullmatch(key):
                raise ValueError("key is <pid>:<start ticks>")
            return _life_follow_service.life_kinds(key)
        unit = (request.args.get("unit") or "").strip()[:128]
        if not unit:
            raise ValueError("unit or key is required")
        found = _life_follow_service.catalog(unit)
        found.pop("alias", None)
        return found

    return api_json(_payload, exception_statuses=[(ValueError, 400)])


def get_process_lives():
    return api_json(
        lambda: _process_life_service.ended(
            limit=request.args.get("limit", default=_process_life_service.ENDED_MAX, type=int),
            unit=request.args.get("unit") or None,
            q=request.args.get("q") or None,
        )
    )


def get_proc_timeline_branches():
    def _payload():
        limit = request.args.get("limit", default=6, type=int)
        events = request.args.get("events", default=10, type=int)
        window_s = request.args.get("window_s", default=30, type=int)
        return _process_timeline_service.get_proc_timeline_branches_data(
            limit=limit,
            events=events,
            window_s=window_s,
        )

    return api_json(_payload)


def processes_realtime():
    return api_json(_processes_service.collect_processes_realtime)


def process_metro():
    return api_json(_process_metro_service.describe)


def task_struct_map():
    return api_json(
        lambda: _task_struct_map_service.describe(
            pid=request.args.get("pid", type=int),
            tid=request.args.get("tid", type=int),
        ),
        exception_statuses=[(ProcessLookupError, 404), (ValueError, 400)],
    )


def clone_map():
    return api_json(
        lambda: _clone_map_service.describe(
            pid=request.args.get("pid", type=int),
            tid=request.args.get("tid", type=int),
        ),
        exception_statuses=[(ProcessLookupError, 404), (ValueError, 400)],
    )


def scheduler_pelt():
    def _payload():
        raw_pids = request.args.get("pids", "").strip()
        pids = []
        if raw_pids:
            try:
                pids = [int(value) for value in raw_pids.split(",") if value.strip()]
            except ValueError as error:
                raise ValueError("pids must be comma-separated integers") from error
        if len(pids) > _scheduler_pelt_service.TASKS_MAX:
            raise ValueError(f"at most {_scheduler_pelt_service.TASKS_MAX} pids may be requested")
        return _scheduler_pelt_service.collect_scheduler_pelt(pids=pids)

    return api_json(_payload, exception_statuses=[(ValueError, 400)])


def get_proc_graph():
    return api_json(_processes_service.get_proc_graph_data, error_extra={"nodes": [], "edges": []})


def get_process_files():
    return api_json(lambda: {"curves": [], "timestamp": datetime.now().isoformat()}, error_extra={"curves": []})
