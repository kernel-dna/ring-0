# From Log to Rule: Hunting Attacks in Elastic on a Live Service

> A hands-on article about detection engineering: not about ready-made rules out of the box, but
> about how to pull a "lead" out of the telemetry you **already have** and turn it into a detection.
> Every example comes from a production service, [ring-0.sh](https://ring-0.sh), which catches real
> scanners, exploits, and brute-force attempts around the clock. The IP addresses are real (they're
> attackers — no mercy).

---

## TL;DR

- Detection engineering is a loop: **observe → hypothesize → validate → rule → tune → correlate**.
- The rookie mistake is building a rule on a **single** signal (volume, number of paths, presence
  of `../`). Live data almost always catches you on this: a legitimate crawler and a scanner look
  identical until you look at the **combination** of features.
- A good rule doesn't come from "what attacks exist" but from the question "**what in my logs
  behaves abnormally, and why**".
- At the end — how I speed up the hunting grind with MCP (LLM + Elasticsearch), and why it's
  "fast hands", not "the brain".

---

## The Mechanism: the detection engineering loop

Before diving into data, let's fix the process. A rule doesn't appear out of thin air — it goes
through the same pipeline every time:

```mermaid
flowchart LR
    A[Telemetry<br/>access/auth/app logs] --> B[Baseline<br/>what is normal]
    B --> C[Anomaly<br/>outlier in aggregation]
    C --> D[Hypothesis<br/>what is it and why]
    D --> E[Validate ES-QL<br/>how many hits / FP]
    E --> F[Rule<br/>query / threshold / EQL]
    F --> G[Tune<br/>allowlist, thresholds]
    G --> H[ATT&CK + severity]
    H --> I[Correlate + alert]
    I -.new observations.-> B
```

The key part is steps **C→D→E**. That's where you find the "lead" and validate it against real
data, **before** creating a rule. A rule written without this validation either stays silent or
drowns you in false positives.

---

## The setup: what we log and where

On `ring-0.sh` all telemetry ships to Elastic via Filebeat. Let's see which datasets exist at all
(this is "source inventory"):

```esql
FROM filebeat-*
| WHERE @timestamp > NOW() - 24 hours
| STATS c = COUNT() BY event.dataset
| SORT c DESC
```

| event.dataset | events / 24h | what it is |
|---|---|---|
| `system.syslog` | 20,164 | system journal |
| `kernel_ai.nginx` | 10,679 | **nginx access logs (real client IP)** |
| `kernel_ai.http` | 8,774 | application-level access logs (Flask) |
| `system.auth` | 1,646 | **authentication (SSH, etc.)** |
| `kernel_ai.frontend` | 163 | client-side (browser) logs |
| `kernel_ai.app` | 6 | application events |

Two immediate takeaways:

1. **Look for web attacks in `kernel_ai.nginx`**, not `kernel_ai.http`. Nginx sees the real client
   IP and every request, including those the app drops earlier (anomalous methods, junk). This is
   crucial: an "anomalous HTTP method" rule at the application level didn't fire, because such a
   request never reached the app.
2. **Password brute force is a different source** (`system.auth`), with a different field schema.
   So the rule will be different too, and correlating "web" with "auth" is a separate story
   (see Case 3).

---

## Warm-up: baseline and top sources

The first pass in any hunt is "who's even making noise". We count per source: how many requests,
how many **distinct paths**, how many **distinct statuses**.

```esql
FROM filebeat-*
| WHERE @timestamp > NOW() - 24 hours
| STATS reqs = COUNT(),
        distinct_paths = COUNT_DISTINCT(url.path),
        statuses = COUNT_DISTINCT(http.response.status_code)
    BY source.ip
| SORT reqs DESC
| LIMIT 12
```

| source.ip | reqs | distinct paths | statuses | first impression |
|---|---|---|---|---|
| `null` | 23,461 | 8 | 0 | ⚠️ normalization gap (see below) |
| `185.70.54.21` | 12,191 | 79 | 3 | lots of everything — needs digging |
| `185.70.52.206` | 2,600 | 6 | 1 | ? |
| `149.3.36.8` | 2,152 | **104** | 2 | many paths — scanner? |
| `35.204.169.245` | 480 | 1 | 1 | flat, 1 path |
| `174.49.134.228` | 266 | 0 | 0 | 0 paths?! |
| `81.17.28.130` | 252 | **126** | 1 | **126 paths, 1 status** 🚩 |
| `52.12.127.159` | 232 | 78 | 3 | many paths + varied statuses |
| `144.126.215.119` | 87 | 43 | 3 | few requests, many paths |

Already here you see the temptation I warned about: "many distinct paths" is true for both
`81.17.28.130` (126) and `149.3.36.8` (104). If you build a rule on that alone — you catch both.
But these are **different** entities, and we'll prove it now.

Note the hint-anomalies:

- `source.ip = null` (23,461) — a ton of events have **no** IP. This isn't an attack, it's a
  **normalization defect**: some events (internal healthchecks, syslog with no web context) have
  no `source.ip`. Detection engineering lesson #0: **normalize before you detect** — otherwise
  your aggregations lie. Such events must either be enriched or explicitly excluded from web
  hunting (`WHERE source.ip IS NOT NULL`).
- `174.49.134.228` — 266 requests, but **0 paths and 0 statuses**. Because it's not web at all:
  it's an SSH brute force that landed in the result set via `system.auth`. There's no `url.path`
  field there.

---

## Case 1. Secret reconnaissance: `.env` enumeration

Take suspect #1 — `81.17.28.130` (126 paths, 1 status). Classify it: break down by status and
user-agent.

```esql
FROM filebeat-*
| WHERE @timestamp > NOW() - 24 hours AND source.ip == "81.17.28.130"
| STATS reqs = COUNT(), agents = VALUES(user_agent.original)
    BY http.response.status_code
```

Result: **252 requests, all `404`**, a single user-agent `Chrome/144`. Let's see **what** exactly
was probed:

```esql
FROM filebeat-*
| WHERE @timestamp > NOW() - 24 hours AND source.ip == "81.17.28.130"
| STATS c = COUNT() BY url.path
| SORT c DESC
```

```
/.env            /.env.local        /.env.production   /.env.prod
/.env.dev        /.env.staging      /.env.test         /.env.qa
/.env.bak        /.env.backup       /.env.old          /.env.save
/.env.swp        /.env.example      /.env.dist         /public/.env
/public/.env.local   /public/.env.production   ... (126 variants total)
```

**What it is.** The bot enumerates every conceivable secret-file name (`.env` and its variations in
different directories). Every request is a new path, the response is always `404` (we have no such
file). Not a single `200` — meaning it **found nothing**, but methodically swept the surface.

**The lead for a rule.** Not "many paths" by itself, but the **combination**:

- a single `source.ip`;
- a high `COUNT_DISTINCT(url.path)` over a short window;
- a **`404` ratio close to 100%** (enumeration means misses);
- a user-agent not in the allowlist of known bots.

**Rule hypothesis** (validate on data before creating it):

```esql
FROM filebeat-*
| WHERE @timestamp > NOW() - 10 minutes AND event.dataset == "kernel_ai.nginx"
| STATS total = COUNT(),
        misses = COUNT(WHERE http.response.status_code == 404),
        paths = COUNT_DISTINCT(url.path)
    BY source.ip
| EVAL miss_ratio = misses::double / total
| WHERE paths >= 20 AND miss_ratio > 0.8
| SORT paths DESC
```

If, on historical data, this query consistently returns only scanners and does **not** catch live
users — the hypothesis holds, and we formalize it into a **threshold/ES|QL detection rule**.

**ATT&CK.** [T1595 — Active Scanning](https://attack.mitre.org/techniques/T1595/) (+ [T1083 —
File and Directory Discovery](https://attack.mitre.org/techniques/T1083/)). Severity: medium
(this is recon, not a breach — but reason enough to watchlist the IP).

In production this rule already lives as **"Web: sensitive file / dotfile probing"** and produced
146 detections in 24h.

---

## Case 2. Exploitation attempt: known-CVE probing

Now `144.126.215.119` — only 87 requests, but 43 paths and **3 distinct statuses**. Low volume ≠
uninteresting. Expand the requests with method, path, and query string:

```esql
FROM filebeat-*
| WHERE @timestamp > NOW() - 24 hours AND source.ip == "144.126.215.119"
| STATS c = COUNT()
    BY http.request.method, url.path, url.query, http.response.status_code
| SORT c DESC
```

Here it's more interesting than a "dumb" `.env` sweep:

```
GET  /vendor/phpunit/phpunit/src/Util/PHP/eval-stdin.php            404
GET  /lib/phpunit/phpunit/src/Util/PHP/eval-stdin.php               404
GET  /laravel/vendor/phpunit/phpunit/src/Util/PHP/eval-stdin.php    404
GET  /www/vendor/phpunit/phpunit/src/Util/PHP/eval-stdin.php        404
     ... (dozens of path prefixes to the same file)
POST /hello.world?%ADd+allow_url_include%3d1+%ADd+auto_prepend_file%3dphp://input   404
```

**What it is** — two distinct, recognizable exploits:

1. `eval-stdin.php` — [**CVE-2017-9841**](https://nvd.nist.gov/vuln/detail/CVE-2017-9841), RCE in
   PHPUnit. The bot tries dozens of path variants (`/vendor/…`, `/lib/…`, `/laravel/…`), because it
   doesn't know the project layout — hoping a vulnerable file sits somewhere.
2. `POST …?%ADd allow_url_include=1 %ADd auto_prepend_file=php://input` — PHP-CGI argument
   injection ([**CVE-2024-4577**](https://nvd.nist.gov/vuln/detail/CVE-2024-4577) / successor of
   CVE-2012-1823). A classic: force PHP to execute the request body as code.

We don't run PHP at all, so all of this is `404`, zero harm. But the **intent** is a whole level
above Case 1: this isn't reconnaissance, it's an attempt to **execute code**.

**The lead for a rule.** Here volume and `404` ratio are **not the point at all** (only 87
requests). The point is the **payload signature**: exploit markers in `url.path` / `url.query`:

- `eval-stdin.php`, `php://input`, `auto_prepend_file`, `allow_url_include`;
- `../`, `..%2f`, `/etc/passwd`, `/proc/self/environ` (traversal/LFI);
- `<script`, `onerror=`, `union select`, `; drop table` (XSS/SQLi).

**Rule hypothesis** — not a threshold, but a **query rule on patterns** (fires even on a single
request, because one successful RCE is already game over):

```esql
FROM filebeat-*
| WHERE event.dataset == "kernel_ai.nginx"
    AND (url.path LIKE "*eval-stdin.php*"
      OR url.query LIKE "*php://input*"
      OR url.query LIKE "*auto_prepend_file*"
      OR url.path RLIKE ".*(\\.\\./|/etc/passwd|/proc/self/).*")
| KEEP @timestamp, source.ip, http.request.method, url.path, url.query, http.response.status_code
| SORT @timestamp DESC
```

**The difference from Case 1, worth stating in the rule:**

| | Case 1 (recon) | Case 2 (exploitation) |
|---|---|---|
| rule type | threshold (volume + 404 ratio) | query (payload signature) |
| trigger threshold | many requests | **one** request |
| severity | medium | **high** |
| ATT&CK | T1595 / T1083 | [T1190 — Exploit Public-Facing Application](https://attack.mitre.org/techniques/T1190/) |

In production it's **"Web: path traversal / LFI attempt"** (high) — 5 detections in 24h.

---

## Case 3. Pivot into another source: SSH brute force

Remember `174.49.134.228` with "0 paths, 0 statuses"? Web hunting doesn't explain it — we need to
**switch the dataset** to `system.auth`.

```esql
FROM filebeat-*
| WHERE event.dataset == "system.auth" AND source.ip == "174.49.134.228"
| STATS c = COUNT() BY event.action, user.name, event.outcome
| SORT c DESC
```

| event.action | user.name | outcome | count |
|---|---|---|---|
| ssh_login | `user` | failure | 88 |
| ssh_login | `admin` | failure | 88 |
| ssh_login | `debian` | failure | 88 |
| ssh_login | `ftp` | failure | 1 |
| ssh_login | `pi` | failure | 1 |

A dictionary sweep over common logins. Now the pretty part: let's look at **all** SSH brute-forcers.

```esql
FROM filebeat-*
| WHERE event.dataset == "system.auth"
| STATS fails = COUNT() BY source.ip, event.action
| SORT fails DESC
| LIMIT 15
```

A dozen and a half IPs, each with ~260 failures — this is a **distributed** brute force (botnet).
And among them suddenly pops up `185.70.54.21` (190 failures) — that same "high-volume" web client
from the warm-up. So one host hits **both web and SSH** — multi-vector. A perfect reason for
correlation (below).

**The lead for a rule.** `event.outcome == "failure"` on `event.action == "ssh_login"`, grouped by
`source.ip`, with a per-window threshold:

```esql
FROM filebeat-*
| WHERE event.dataset == "system.auth"
    AND event.action == "ssh_login" AND event.outcome == "failure"
    AND @timestamp > NOW() - 15 minutes
| STATS fails = COUNT(), users = COUNT_DISTINCT(user.name) BY source.ip
| WHERE fails >= 20
| SORT fails DESC
```

**ATT&CK.** [T1110 — Brute Force](https://attack.mitre.org/techniques/T1110/). In production —
**"SSH: multiple failed logins"**.

The moral of the case: **one anomaly ("0 paths") is a door into another data source.** A good
detection engineer doesn't drop the thread — they follow it into the neighboring dataset.

---

## Case 7. Kernel layer: from web probe to shell (attempt → success)

Cases 1–5 look at **application and nginx logs**. The most valuable question is different: **did
the exploit work?** That shows up not as another `404`, but when `gunicorn` suddenly spawns
`/bin/bash` or `curl`. That's the kernel/process layer — a third telemetry tier.

### Source: `kernel_ai.ebpf`

A read-only collector (`kernel-ai-ebpf-collector.service`) scans `/proc` every 2s and logs **new
children** of `nginx`, `gunicorn`, and `python`. Events land in `filebeat-*` as
`event.dataset: kernel_ai.ebpf`.

After **48 hours** of Phase 1 recon:

| metric | value |
|---|---|
| total events | 510 |
| heartbeats | 488 |
| exec (web-stack children) | 22 |
| **suspicious** | **0** |

**Interpretation.** The web stack is quiet — no shell/curl/wget from workers. That's the baseline
before turning on alerts.

### What's legitimate (don't alert)

| parent | child | suspicious | notes |
|---|---|---|---|
| gunicorn | tracepath | false | network probe, not RCE |
| python3 | cloud-id, apt-esm-hook | false | Ubuntu motd/apt hooks |
| gunicorn | gunicorn | false | worker respawn |
| nginx | nginx | false | worker process |

Rules fire only on `labels.suspicious: true`.

### Phase 2: two rules

**1. Point detection (query)** → `kernelai-kernel-unexpected-exec`, **critical**, Slack.

**2. Web → kernel correlation (EQL)** → `kernelai-web-kernel-chain`, **critical**:

```eql
sequence by host.name with maxspan=30m
  [web] event.dataset == "kernel_ai.nginx" and (
    url.path like "*/.env*" or url.path like "*phpunit*" or url.path like "*eval-stdin*"
    or url.path like "*../*" or url.path like "*wp-admin*" or url.path like "*wp-login*"
  )
  [kernel] event.dataset == "kernel_ai.ebpf"
      and event.action == "web_stack_child_exec" and labels.suspicious == true
```

Dashboard: **kernel-ai — Kernel Invariants (Phase 2)** (`kai-kernel-invariants`).

**ATT&CK.** T1059 + T1190.

### proc vs eBPF — is it a blocker?

**No.** On Phase 2 it's not a blocker. The collector runs in **proc-mode** (not a kernel hook)
because BCC programs failed to load without BTF on kernel 6.8, and a 2 GB host shouldn't run a
heavy eBPF agent. But **event format and rules are identical** — same `kernel_ai.ebpf` fields,
same detection rules. Proc uses ~11 MB RAM and produced zero suspicious events in 48h — enough
for ring-0.sh.

eBPF (Phase 1b) is an **upgrade**, not a prerequisite: when BTF or 4 GB RAM is available, swap
the collector without rewriting SIEM rules.

---

## Case 4 (anti-case). Why not everything noisy is an attack

Let's return to the "scary" heroes of the warm-up that are **not** attacks. This matters more than
it seems: 90% of the work on a rule is **tuning out false positives**.

```esql
FROM filebeat-*
| WHERE @timestamp > NOW() - 24 hours
    AND source.ip IN ("149.3.36.8", "35.204.169.245")
| STATS reqs = COUNT(), agents = VALUES(user_agent.original)
    BY source.ip, http.response.status_code
```

- **`35.204.169.245`** — 480 requests, all `200`, UA = `SentryUptimeBot`. This is **uptime
  monitoring**. The rule must ignore it (allowlist by UA/subnet). Otherwise you get a false alert
  every minute.
- **`149.3.36.8`** — 104 **distinct paths**, but mostly `200`/`304`. The very twin of a scanner
  from the warm-up. The difference is in the **status**: it walks **existing** pages and gets
  content back. This is either a live active user or a well-behaved crawler. **Not** a scanner.

That's why the Case 1 rule must include `miss_ratio > 0.8`: without that condition, `149.3.36.8`
(104 paths, but 200s) would generate a false alert, and `35.204.169.245` would be background noise.

And separately, `185.70.54.21`: 12k requests with **UA rotation** (`Chrome` + `HeadlessChrome` +
`curl`) against our own valid `/api/*` endpoints, all `200`. This isn't enumeration (no 404s) and
isn't an exploit (no signatures) — it's **automation/scraping against valid endpoints**. A separate
category, which needs a different conversation (rate-limiting, not a security alert)... until you
recall it's also hammering SSH. Context decides.

**The anti-noise rule:**

```esql
// example allowlist right inside the rule
... | WHERE NOT (user_agent.original LIKE "*UptimeBot*"
              OR user_agent.original LIKE "*Googlebot*"
              OR source.ip IN ("<your monitors>"))
```

---

## Correlation: linking recon and exploitation

Individual alerts are dots. A kill chain is a line. The power of a SIEM is being able to say: "the
IP that scanned `.env` 5 minutes ago is now **sending an exploit**." In Elastic this is done with an
**EQL sequence**:

```eql
sequence by source.ip with maxspan=30m
  [ any where event.dataset == "kernel_ai.nginx" and http.response.status_code == 404 ]
  [ any where event.dataset == "kernel_ai.nginx"
      and (url.path like "*eval-stdin.php*" or url.query like "*php://input*") ]
```

Such a rule raises severity, because "recon → exploitation attempt from the same address" is a
deliberate attack, not background noise. In production it lives as `kernelai-web-attack-chain`.

---

## What actually gets detected (the payoff)

Let's check which rules actually fired in 24h — this closes the "lead → rule → alert" loop:

```esql
FROM .alerts-security.alerts-*
| WHERE @timestamp > NOW() - 24 hours
| STATS c = COUNT() BY kibana.alert.rule.name, kibana.alert.severity
| SORT c DESC
```

| rule | severity | detections |
|---|---|---|
| Web: sensitive file / dotfile probing | medium | 146 |
| Web: path traversal / LFI attempt | **high** | 5 |
| Web: scanner — many 404s from one source | medium | 3 |
| SSH: multiple failed logins | medium | 3 |
| Web (nginx edge): anomalous HTTP method | medium | 1 |

Every row here is a completed loop: observation in the logs → lead → rule → tuning → ATT&CK.

---

## Bonus: AI-accelerated hunting via MCP

Everything above I ran not by clicking through Kibana Discover, but via **MCP** (Model Context
Protocol) — an LLM with direct read-only access to Elasticsearch. The model formulates and runs
ES|QL, I read the result and think.

An important principle I've settled on (and recommend):

> **MCP is fast hands, not the brain.** It instantly writes a query and computes an aggregation.
> But the *hypothesis* ("what if one IP is enumerating `.env`?"), the *interpretation* ("this is
> recon, not exploitation"), and the *decision* ("this is signal, that's a healthcheck") — those
> are mine. The moment you hand the LLM "make me the rules" wholesale, you get a black box, and on
> production a black box means false positives and misses.

The minimal safe setup, if you want to reproduce it:

- A dedicated **read-only** API key, scoped strictly to the needed indices (`filebeat-*`,
  `.alerts-security.alerts-*`), privileges `read` + `view_index_metadata` + `monitor`. No write
  (trivially verified: a `PUT` must return `403`).
- Elasticsearch is **not** exposed to the internet — the MCP reaches the cluster over a local
  **SSH tunnel**.
- The official `docker.elastic.co/mcp/elasticsearch` image, `stdio` transport, key and endpoint —
  only in the local client config.

Then AI speeds up the grind (typing DSL, scrolling Discover) but doesn't replace engineering
thinking — which is the essence of detection engineering.

---

## Checklist: how to find a lead for a rule

1. **Inventory your sources** (`STATS BY event.dataset`) — know where everything lives.
2. **Normalize** — deal with `null` fields before building aggregations.
3. **Find the outlier** — `STATS reqs, distinct_paths, statuses BY source.ip`.
4. **Classify** — break the suspect down by status and user-agent. **Never** conclude from a
   single signal.
5. **Formulate the combination** — what exactly makes the behavior abnormal (volume + miss ratio +
   signature + not-allowlisted).
6. **Validate the hypothesis on history** — how many hits, how many FP. Only then create the rule.
7. **Choose the rule type** for the job: threshold (brute/enum), query (signature), EQL (chain).
8. **Tune** — allowlist monitors/crawlers/your own healthchecks.
9. **Tag** ATT&CK + severity.
10. **Correlate** individual detections into a kill chain.

---

*Stack: Elastic 9.4.3 (Elasticsearch + Kibana + Filebeat), nginx JSON access logs → ingest
pipeline → ECS, custom detection rules + prebuilt Linux rules, Slack alerting. All queries and data
are from the live [ring-0.sh](https://ring-0.sh).*
