# Elastic SIEM setup (Elastic Agent + Kernel AI logs)

This guide sends backend logs from this service to Elastic Cloud / SIEM.

## 1) Prepare backend logs (already implemented)

Backend now emits structured JSON logs to stdout/journald with:

- `@timestamp`
- `log.level`
- `message`
- `service.name`
- `request.id`
- `http.request.method`
- `url.path`
- `http.response.status_code`
- `event.duration`

`X-Request-ID` is accepted from client and returned in response header.

## 2) Systemd service environment

Use these environment variables in `kernel-ai.service`:

```ini
Environment=LOG_FORMAT=json
Environment=LOG_LEVEL=INFO
Environment=LOG_SERVICE_NAME=kernel-ai-backend
```

Then reload:

```bash
sudo systemctl daemon-reload
sudo systemctl restart kernel-ai
```

## 3) Install Elastic Agent on Linux host

In Kibana:

1. Go to Fleet -> Agents -> Add agent.
2. Copy your install command for Linux.

Typical command shape:

```bash
curl -L -O https://artifacts.elastic.co/downloads/beats/elastic-agent/elastic-agent-<VERSION>-linux-x86_64.tar.gz
tar xzvf elastic-agent-<VERSION>-linux-x86_64.tar.gz
cd elastic-agent-<VERSION>-linux-x86_64
sudo ./elastic-agent install \
  --url=<FLEET_URL> \
  --enrollment-token=<ENROLLMENT_TOKEN>
```

## 4) Fleet policy: collect systemd/journald logs

In the agent policy used by this server, add integration:

- `System` integration
  - enable logs input
  - include journald/system logs

Because app logs are JSON in `MESSAGE`, add processor in integration advanced YAML:

```yaml
processors:
  - decode_json_fields:
      fields: ["message"]
      target: ""
      overwrite_keys: true
      add_error_key: true
```

This makes fields queryable in SIEM (`service.name`, `request.id`, `http.*`, etc.).

## 5) Optional: dedicated stream filter

Limit to this service only (recommended) using dataset filters / journald unit filters:

- unit: `kernel-ai.service`

## 6) Quick verification

On server:

```bash
journalctl -u kernel-ai -n 20 --no-pager
```

In Kibana Discover / SIEM:

- filter `service.name: "kernel-ai-backend"`
- check fields:
  - `request.id`
  - `http.response.status_code`
  - `url.path`

## 7) Useful SIEM detections/alerts

- 5xx spike:
  - `service.name:kernel-ai-backend AND http.response.status_code:[500 TO 599]`
- suspicious request paths or scan bursts:
  - high cardinality of `url.path` per source IP
- latency anomaly:
  - percentile alert on `event.duration`

## 8) Local /dev: Kernel DNA ↔ SIEM reverse channel

The webapp **reads** Security alerts via `kernel_ai/services/siem.py`
(`GET /api/siem-alerts`). This is independent of Filebeat log shipping.

**Why local often shows `available: false`:** there is no
`/etc/kernel-ai/elastic.env` on the Cursor/dev VM (that file exists only on
PROD app host). Without `KERNEL_AI_ES_URL` + `KERNEL_AI_ES_API_KEY`, the
bridge fails soft and DNA threat feed stays empty. ML Stages 5–8 do **not**
require SIEM.

### Connect local to SIEM (read-only)

1. Create a **read-only** Elastic API key scoped to `.alerts-security.alerts-*`
   (same as PROD). Do not reuse a write/admin key.
2. Point the app at credentials (either file or env):

```bash
# Option A — env file (recommended)
mkdir -p ~/.config/kernel-ai
cp deploy/elastic.env.example ~/.config/kernel-ai/elastic.env
# edit URL + API key
export KERNEL_AI_ES_ENV_FILE=$HOME/.config/kernel-ai/elastic.env

# Option B — export directly
export KERNEL_AI_ES_URL='https://<es-host>:9200'
export KERNEL_AI_ES_API_KEY='<read-only-api-key>'
# if private CA:
# export KERNEL_AI_ES_CA=/path/to/ca.crt
```

3. Restart the local webapp (or set vars in the systemd/unit that runs it).
4. Smoke:

```bash
curl -s 'http://127.0.0.1:8000/api/siem-alerts?hours=24&limit=5' | python3 -m json.tool
# expect "available": true when URL/key/network/TLS are OK
```

Notes:

- Network path: local VM must reach ES (VPN / security group / DNS for
  `siem.ring-0.sh` or the ES IP). Kibana UI access alone is not enough —
  the app talks to the **ES HTTP API**, not the browser.
- Copying `/etc/kernel-ai/elastic.env` from PROD is fine if the key is
  already read-only and your IP is allowed; do not commit that file.
- Template: `deploy/elastic.env.example`.
