#!/bin/sh
# Watchdog for the ML syscall sequence feed that Stage 4 (STIDE) and Stage 8
# (Markov) score against.
#
# Written after the feed was found dead on PROD for 23 days. It failed in two
# places at once, and neither showed up as a failed unit:
#
#   1. The collector was disabled on 2026-09-07 to save broker CPU and never
#      re-enabled, which the 2026-09-13 reboot then made permanent.
#   2. /run/kernel-ai was root:root 0755, because nine root collectors declare
#      RuntimeDirectory=kernel-ai with mode 0755 and reset it on every start,
#      overriding what /etc/tmpfiles.d/kernel-ai.conf asks for. The www-data
#      worker therefore could not bind ml-syscall.sock at all, so even a live
#      collector would have fed nothing.
#
# Both states look perfectly healthy from `systemctl status`, so this checks the
# chain end to end instead: services up, both sockets present, the run directory
# still writable by the worker's group, and the collector's own sent= counter
# actually advancing. A frozen counter is the signature of failure 1 — during the
# 2026-08-11 audit outage the collector printed the same sent=453559 every 30
# seconds for 30 hours without noticing its input had stopped.
#
# It only reports. Re-arming is deliberately left out: every failure above needs
# a different repair, and a watchdog that restarts things hides the cause.

set -eu

TAG=ml-feed-watchdog
COLLECTOR=kernel-ai-ml-syscall-collector
STATE_DIR=/var/lib/kernel-ai-ml-feed-watchdog
STATE="$STATE_DIR/sent"

note() {
    logger -t "$TAG" -p "daemon.$1" -- "$2"
}

# Read the socket paths out of the collector unit rather than hardcoding them:
# they differ between the dev box (/run/kernel-ai) and PROD
# (/run/kernel-ai-sensor), and a watchdog checking the wrong path is worse than
# no watchdog.
env_of() {
    systemctl show "$COLLECTOR" -p Environment --value 2>/dev/null |
        tr ' ' '\n' | sed -n "s/^$1=//p" | tail -1
}

SENSOR_SOCK=$(env_of KERNEL_AI_ML_SENSOR_SOCKET)
WORKER_SOCK=$(env_of KERNEL_AI_ML_SEQ_SOCKET)
: "${SENSOR_SOCK:=/run/kernel-ai-sensor/sensor-security.sock}"
: "${WORKER_SOCK:=/run/kernel-ai/ml-syscall.sock}"

for unit in kernel-ai-sensor "$COLLECTOR" kernel-ai-ml; do
    state=$(systemctl is-active "$unit" 2>/dev/null || true)
    if [ "$state" != active ]; then
        note err "$unit is $state, the ML syscall feed is down"
    fi
done

[ -S "$SENSOR_SOCK" ] ||
    note err "sensor security socket $SENSOR_SOCK is missing, the sensor is not publishing the security class"

if [ ! -S "$WORKER_SOCK" ]; then
    note err "worker socket $WORKER_SOCK is missing, Stage 4 and Stage 8 are scoring nothing"
fi

# The exact defect from 2026-09-29: the directory exists but the worker's group
# cannot write into it, so the bind fails with EACCES and the only trace is one
# line in the worker journal.
RUNDIR=$(dirname "$WORKER_SOCK")
if [ -d "$RUNDIR" ]; then
    group=$(stat -c %G "$RUNDIR")
    group_write=$(stat -c %A "$RUNDIR" | cut -c6)
    if [ "$group" != www-data ] || [ "$group_write" != w ]; then
        note err "$RUNDIR is $(stat -c '%A %U:%G' "$RUNDIR"), expected group www-data with group write; the worker cannot bind $(basename "$WORKER_SOCK")"
    fi
fi

# Is the collector actually moving bytes? Its sent= counter is the only place
# where "connected but receiving nothing" becomes visible.
sent=$(journalctl -u "$COLLECTOR" --since -12min -o cat 2>/dev/null |
    sed -n 's/.*sent=\([0-9]\{1,\}\).*/\1/p' | tail -1)

if [ -z "${sent:-}" ]; then
    note warning "$COLLECTOR has not reported a sent= counter in 12 minutes"
    exit 0
fi

mkdir -p "$STATE_DIR"
prev=$(cat "$STATE" 2>/dev/null || true)
printf '%s\n' "$sent" >"$STATE"

case "${prev:-}" in
    '' | *[!0-9]*) exit 0 ;;  # first run, or a corrupt state file
esac

if [ "$sent" -lt "$prev" ]; then
    # Counter went backwards: the collector restarted. Not a stall.
    exit 0
fi

if [ "$sent" -eq "$prev" ]; then
    note err "$COLLECTOR is connected but its counter has been frozen at sent=$sent since the last check; Stage 4 and Stage 8 are receiving no events"
fi
