#!/bin/sh
# Watchdog for the kernel audit feed.
#
# On 2026-08-11 at 06:38 unattended-upgrades replaced systemd, and in the same
# minute the kernel audit switch went to 0. The rules stayed loaded, auditd kept
# running and reported no error, so everything looked healthy — but no event was
# recorded for the next 30 hours. The STIDE collector kept its counter frozen at
# sent=453559 and said nothing either.
#
# So this checks the two ways the feed dies quietly: the switch being off, and
# the switch being on while nothing gets written. It re-arms what it can and
# always leaves a line in the journal, which filebeat ships as system.syslog for
# the "Host telemetry: audit feed stopped" rule to alert on.

set -eu

TAG=audit-feed-watchdog
LOG=/var/log/audit/audit.log
# Long enough that an idle host at 3am does not cry wolf: even a quiet box writes
# a login or a cron exec well inside this window.
SILENCE_LIMIT_SEC=1800

note() {
    logger -t "$TAG" -p "daemon.$1" -- "$2"
}

enabled=$(auditctl -s 2>/dev/null | awk '/^enabled/ {print $2}')

if [ -z "${enabled:-}" ]; then
    note warning "cannot read audit status, auditctl gave nothing"
    exit 0
fi

if [ "$enabled" = "0" ]; then
    if auditctl -e 1 >/dev/null 2>&1; then
        note warning "kernel audit was disabled, watchdog re-enabled it"
    else
        note err "kernel audit is disabled and could not be re-enabled"
    fi
    exit 0
fi

# Enabled but mute: auditd wedged, disk full, or the rules were flushed.
if [ -r "$LOG" ]; then
    silent_for=$(( $(date +%s) - $(stat -c %Y "$LOG") ))
    if [ "$silent_for" -gt "$SILENCE_LIMIT_SEC" ]; then
        rules=$(auditctl -l 2>/dev/null | grep -c . || true)
        note warning "audit is enabled but nothing was written for ${silent_for}s (${rules} rules loaded)"
    fi
fi
