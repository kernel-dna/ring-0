"""Kernel DNA's seccomp karyotype: each unit's calls against systemd's syscall groups."""

from flask import request

from kernel_ai.http.common import api_json


def syscall_genome():
    def _payload():
        from kernel_ai.services import syscall_genome as genome_service

        unit = request.args.get("unit", "").strip()
        if unit:
            return genome_service.get_unit(unit)
        at = request.args.get("at", "").strip()
        try:
            at = float(at) if at else None
        except ValueError as error:
            raise ValueError("at must be epoch seconds") from error
        return genome_service.get_units(at=at)

    return api_json(_payload, exception_statuses=[(ValueError, 400)])
