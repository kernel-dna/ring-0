#!/usr/bin/env bash
set -euo pipefail

output_dir="${SYSTEMD_METRICS_DIR:-/var/lib/kernel-ai/node-exporter-textfile}"
output_file="${output_dir}/systemd-cgroup.prom"
cgroup_root="${CGROUP_ROOT:-/sys/fs/cgroup/system.slice}"
unit_pattern='^(kernel-ai.*|nginx|filebeat|ElasticEndpoint|alloy)\.service$'

install -d -m 0755 "${output_dir}"
tmp_file="$(mktemp "${output_dir}/.systemd-cgroup.prom.XXXXXX")"
trap 'rm -f "${tmp_file}"' EXIT

cat >"${tmp_file}" <<'EOF'
# HELP kernel_ai_systemd_service_cpu_seconds_total CPU time consumed by a systemd service cgroup.
# TYPE kernel_ai_systemd_service_cpu_seconds_total counter
# HELP kernel_ai_systemd_service_cpu_throttled_seconds_total CPU time denied by cgroup throttling.
# TYPE kernel_ai_systemd_service_cpu_throttled_seconds_total counter
# HELP kernel_ai_systemd_service_cpu_throttled_periods_total Number of throttled CPU periods.
# TYPE kernel_ai_systemd_service_cpu_throttled_periods_total counter
# HELP kernel_ai_systemd_service_memory_current_bytes Current memory charged to a systemd service cgroup.
# TYPE kernel_ai_systemd_service_memory_current_bytes gauge
# HELP kernel_ai_systemd_service_memory_peak_bytes Peak memory charged to a systemd service cgroup since boot.
# TYPE kernel_ai_systemd_service_memory_peak_bytes gauge
# HELP kernel_ai_systemd_service_memory_oom_events_total Number of cgroup OOM events.
# TYPE kernel_ai_systemd_service_memory_oom_events_total counter
# HELP kernel_ai_systemd_service_memory_oom_kills_total Number of processes killed by the cgroup OOM killer.
# TYPE kernel_ai_systemd_service_memory_oom_kills_total counter
# HELP kernel_ai_systemd_service_io_read_bytes_total Bytes read by a systemd service cgroup.
# TYPE kernel_ai_systemd_service_io_read_bytes_total counter
# HELP kernel_ai_systemd_service_io_written_bytes_total Bytes written by a systemd service cgroup.
# TYPE kernel_ai_systemd_service_io_written_bytes_total counter
# HELP kernel_ai_systemd_service_tasks_current Current process count in a systemd service cgroup.
# TYPE kernel_ai_systemd_service_tasks_current gauge
EOF

decimal_seconds() {
	local microseconds="${1:-0}"
	printf '%d.%06d' "$((microseconds / 1000000))" "$((microseconds % 1000000))"
}

for cgroup in "${cgroup_root}"/*.service; do
	[[ -d "${cgroup}" ]] || continue
	unit="${cgroup##*/}"
	[[ "${unit}" =~ ${unit_pattern} ]] || continue

	declare -A cpu=()
	while read -r key value _; do
		cpu["${key}"]="${value}"
	done <"${cgroup}/cpu.stat"

	declare -A memory_events=()
	while read -r key value _; do
		memory_events["${key}"]="${value}"
	done <"${cgroup}/memory.events"

	declare -A io=(["rbytes"]=0 ["wbytes"]=0)
	while read -r -a fields; do
		for token in "${fields[@]:1}"; do
			key="${token%%=*}"
			value="${token#*=}"
			case "${key}" in
				rbytes | wbytes) io["${key}"]=$((io["${key}"] + value)) ;;
			esac
		done
	done <"${cgroup}/io.stat"

	memory_current="$(<"${cgroup}/memory.current")"
	memory_peak="${memory_current}"
	if [[ -r "${cgroup}/memory.peak" ]]; then
		memory_peak="$(<"${cgroup}/memory.peak")"
	fi
	tasks_current="$(<"${cgroup}/pids.current")"

	printf 'kernel_ai_systemd_service_cpu_seconds_total{service="%s"} %s\n' \
		"${unit}" "$(decimal_seconds "${cpu[usage_usec]:-0}")" >>"${tmp_file}"
	printf 'kernel_ai_systemd_service_cpu_throttled_seconds_total{service="%s"} %s\n' \
		"${unit}" "$(decimal_seconds "${cpu[throttled_usec]:-0}")" >>"${tmp_file}"
	printf 'kernel_ai_systemd_service_cpu_throttled_periods_total{service="%s"} %s\n' \
		"${unit}" "${cpu[nr_throttled]:-0}" >>"${tmp_file}"
	printf 'kernel_ai_systemd_service_memory_current_bytes{service="%s"} %s\n' \
		"${unit}" "${memory_current}" >>"${tmp_file}"
	printf 'kernel_ai_systemd_service_memory_peak_bytes{service="%s"} %s\n' \
		"${unit}" "${memory_peak}" >>"${tmp_file}"
	printf 'kernel_ai_systemd_service_memory_oom_events_total{service="%s"} %s\n' \
		"${unit}" "${memory_events[oom]:-0}" >>"${tmp_file}"
	printf 'kernel_ai_systemd_service_memory_oom_kills_total{service="%s"} %s\n' \
		"${unit}" "${memory_events[oom_kill]:-0}" >>"${tmp_file}"
	printf 'kernel_ai_systemd_service_io_read_bytes_total{service="%s"} %s\n' \
		"${unit}" "${io[rbytes]}" >>"${tmp_file}"
	printf 'kernel_ai_systemd_service_io_written_bytes_total{service="%s"} %s\n' \
		"${unit}" "${io[wbytes]}" >>"${tmp_file}"
	printf 'kernel_ai_systemd_service_tasks_current{service="%s"} %s\n' \
		"${unit}" "${tasks_current}" >>"${tmp_file}"
done

chmod 0644 "${tmp_file}"
mv -f "${tmp_file}" "${output_file}"
trap - EXIT
