# Host telemetry in the SIEM

Until 2026-08-12 the SIEM saw only the web layer. Every one of the 26 rules that
had ever fired was either `Web: …` (nginx and the app's own access log) or
`SSH: multiple failed logins`. auditd was running on the app server with a rule
that covers `ptrace`, `process_vm_writev`, `memfd_create` and `userfaultfd`, but
filebeat's `auditd` module was disabled, so those records never left the host:
they were tailed by `kernel-ai-ml-syscall-collector` and fed the STIDE model
instead. Post-exploitation was therefore invisible to detection, exactly as
`docs/SIEM_WEBAPP_GUIDE_RU.md` §12 predicted.

## What is shipped, and why not everything

The full audit feed on this host is ~12 MB/hour of records. At the measured
~0.72 KB per indexed document that is roughly 600 MB/day — ten times the current
total ingest, on a single-node cluster. So `modules.d/auditd.yml` drops
everything a detection rule cannot act on and keeps:

| Records kept | Why |
|---|---|
| `ptrace`, `process_vm_readv`, `process_vm_writev` | memory tampering and credential theft |
| `memfd_create`, `userfaultfd` | fileless payloads |
| `execve`, `execveat` + `type=EXECVE` | post-exploitation, and the argv itself |
| setuid/setgid family | privilege changes |

`connect`/`accept`/`bind`, `clone`/`fork` and the file operations stay on disk
for the ML collector, which reads the same file directly and is unaffected. The
kept subset measures ~12 MB/day.

`kernel_ai.ebpf` needed no shipping work at all — it has been flowing into
Elastic all along, `labels.suspicious` included.

## Rules

`rules/*.json` are Detections API payloads with stable `rule_id`s, MITRE
mapping, triage notes and the false positives worth knowing.

| Rule | Fires on | Measured baseline |
|---|---|---|
| `host_ptrace_memory_tampering` | ptrace / process_vm_* in auditd | 0 records in a full archived log |
| `audit_feed_stopped` | the audit watchdog reporting a dead feed | new signal, see below |

Both are silent by design: the baseline is zero, so a hit means something
genuinely changed rather than a threshold being crossed.

Apply them where Kibana is reachable — it listens on localhost of the elastic
host, not on the app server:

```sh
KIBANA_URL=http://localhost:5601 KIBANA_AUTH=elastic:secret ./apply-rules.sh
```

The credentials on the app server cannot do this on purpose: `elastic.env` holds
a key scoped read-only to `.alerts-security.alerts-*`, and filebeat's key can
only write `filebeat-*` and manage its own pipelines.

### Validating the ptrace rule

```sh
sleep 60 &                        # something harmless to attach to
sudo strace -p $! -e trace=none   # generates the ptrace records
```

Measured on 2026-08-12: records at 13:45:15, alert at 13:47:15, Slack digest on
the next 5-minute tick. Remember to close it as a self-test.

## Rules that were already there

The claim above that the SIEM "saw only the web layer" came from counting alerts
that had *fired*, and that undercounted the rule set: two host rules existed and
had simply never produced an alert. Both needed work rather than replacing.

* **`Kernel: unexpected child from web stack`** already queried
  `kernel_ai.ebpf` with `labels.suspicious: true`, on a 1-minute interval — a
  strictly better version of the rule this directory originally shipped as
  `web_stack_spawned_interpreter.json`. That file was deleted; the pre-existing
  rule got the triage note and false-positive list instead.
* **`Chain: web probe then kernel unexpected exec`** (critical, EQL) had been
  failing on every run since it was created: the sequence was written as
  `[web] event.dataset == …` where EQL wants `[any where event.dataset == …]`,
  so Elasticsearch answered `parsing_exception: mismatched input ']'`. Fixed in
  place; it now reports `succeeded`. A rule that fails is worse than no rule,
  because the rule list still shows it as enabled.

One tuning change came out of the weekly review: **`Web: abnormally large
response (possible data exfiltration)`** had produced 98 alerts in 40 days and
every single one was `GET /api/siem-alerts`, the app's own SIEM page answering
with ~130 KB of JSON, from 7 different visitors. At `high` severity each one
also paged Slack. That path is now excluded; anything else over 100 KB still
alerts.

These three edits live only in Kibana — the pre-existing rules were created by
hand and were never in git. Exporting the full set into this directory would be
the next step if it is worth doing.

## Why there is a watchdog

The feed can die silently, and it did. On 2026-08-11 at 06:38
`unattended-upgrades` replaced systemd, and in that same minute the kernel audit
switch went to `0`. Rules stayed loaded, `auditd` stayed `active (running)` and
logged no error, `systemctl status` looked perfect — and not a single event was
recorded for the next 30 hours. The STIDE collector kept printing the same
`sent=453559` every 30 seconds without noticing its input had stopped.

`audit_feed_watchdog.sh` runs every 5 minutes, re-arms the switch if it is off,
and also complains if the switch is on while nothing has been written for half an
hour. It logs to the journal, filebeat ships that as `system.syslog`, and the
`audit_feed_stopped` rule turns it into an alert. This closes item 6 of the
maturity roadmap in `docs/SIEM_WEBAPP_GUIDE_RU.md` ("watchdog: the log source
went quiet") for the host feed.

## Delivery

Verified, and it does not run on the app server: `kernel-ai-slack-alerter` sits
on the elastic host on a 5-minute timer, reads `critical`/`high` alerts tagged
`kernel-ai` newer than its watermark, posts one digest to a Slack webhook and
only then advances the watermark — so a failed post is retried rather than lost
(a Gold licence would do this with a native connector). The ptrace self-test went
records 13:45:15 → alert 13:47:15 → digest 13:51:58.

Worth knowing when tuning: severity is the delivery switch. Anything set to
`high` pages Slack, which is why the 98 false positives from the large-response
rule mattered more than their count suggests.

## Still open

* The audit rules use a single key (`ml_syscall`) for both the ML feed and the
  SIEM, so the split is done by syscall number in filebeat rather than by key.
  Separate keys would be cleaner if the rule set grows.
* The pre-existing rules exist only in Kibana. Exporting all 31 into this
  directory would make them reviewable and reproducible.
