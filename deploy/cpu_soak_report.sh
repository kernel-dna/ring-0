#!/bin/sh
# Reports CPU cost of the syscall feed against a baseline taken when the sensor
# bridge went live, so the 2026-09-07 rollback decision can be revisited with a
# full day of numbers instead of a three-minute window.
#
# The pre-bridge sensor averaged 0.31% of one core (1h10m30.207s over ~15.6
# days). That average is the bar: the bridge adds a second syscall class on the
# tracepoints the sensor already ran, so it should not move much.
#
# systemd's CPUUsageNSec resets on restart, so a unit restarted since the
# baseline is reported from its own start instead and flagged.

set -eu

BASELINE=${1:-/opt/ring0/kernel-ai/backups/cpu-soak-baseline.txt}
[ -r "$BASELINE" ] || { echo "no baseline at $BASELINE" >&2; exit 1; }

b_epoch=$(sed -n 's/^baseline_epoch=//p' "$BASELINE")
b_utc=$(sed -n 's/^baseline_utc=//p' "$BASELINE")
now=$(date -u +%s)

printf 'baseline %s, %s elapsed, %s core(s)\n\n' \
    "$b_utc" "$(printf '%dh%02dm' $(( (now - b_epoch) / 3600 )) $(( ((now - b_epoch) % 3600) / 60 )))" "$(nproc)"
printf '%-34s %10s %10s %8s\n' UNIT CPU WINDOW 'OF 1 CORE'

for unit in kernel-ai-sensor kernel-ai-sensor-broker kernel-ai-ml-syscall-collector kernel-ai-ml; do
    b_ns=$(sed -n "s/^$unit cpu_nsec=\([0-9]*\).*/\1/p" "$BASELINE")
    now_ns=$(systemctl show "$unit" -p CPUUsageNSec --value)
    [ -n "$now_ns" ] && [ "$now_ns" != '[not set]' ] || continue

    if [ -n "${b_ns:-}" ] && [ "$now_ns" -ge "$b_ns" ]; then
        d_ns=$((now_ns - b_ns))
        window=$((now - b_epoch))
        flag=
    else
        # Restarted since the baseline: the counter restarted with it.
        d_ns=$now_ns
        started=$(date -u -d "$(systemctl show "$unit" -p ActiveEnterTimestamp --value)" +%s 2>/dev/null || echo "$b_epoch")
        window=$((now - started))
        flag=' (restarted, measured from its own start)'
    fi

    [ "$window" -gt 0 ] || window=1
    printf '%-34s %9ss %9ss %7s%%%s\n' "$unit" \
        "$((d_ns / 1000000000))" "$window" \
        "$(awk -v d="$d_ns" -v w="$window" 'BEGIN{printf "%.2f", d/10000000/w}')" "$flag"
done

printf '\npre-bridge sensor reference: 0.31%% of one core\n'
