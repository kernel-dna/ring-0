# Sentry setup (backend)

## 1) Install dependency

```bash
cd /opt/ring0/kernel-ai
./venv/bin/pip install -r requirements.txt
```

## 2) Configure systemd environment

Add to `/etc/systemd/system/kernel-ai.service`:

```ini
Environment=SENTRY_DSN=https://<public_key>@<org>.ingest.<region>.sentry.io/<project_id>
Environment=SENTRY_ENVIRONMENT=production
Environment=SENTRY_RELEASE=kernel-ai@1.0.0
Environment=SENTRY_SEND_DEFAULT_PII=false
Environment=SENTRY_TRACES_SAMPLE_RATE=0.0
Environment=SENTRY_TEST_ENDPOINT_ENABLED=false
# Optional token for temporary /api/sentry-test endpoint
# Environment=SENTRY_TEST_ENDPOINT_TOKEN=change-me
```

Notes:
- Keep DSN only in environment, do not hardcode it in Python files.
- Start with `SENTRY_SEND_DEFAULT_PII=false`.
- Keep `SENTRY_TRACES_SAMPLE_RATE=0.0` unless you need performance tracing.

## 3) Reload service

```bash
sudo systemctl daemon-reload
sudo systemctl restart kernel-ai
sudo systemctl status kernel-ai
```

## 4) Verify

- Open app and trigger a controlled backend error in test route/environment.
- Check Sentry project for new issue.
- Confirm `environment` and `release` tags are present.

### Optional: temporary API check

Enable for short period only:

```ini
Environment=SENTRY_TEST_ENDPOINT_ENABLED=true
Environment=SENTRY_TEST_ENDPOINT_TOKEN=change-me
```

Then call:

```bash
curl -X POST \
  -H "X-Sentry-Test-Token: change-me" \
  "http://127.0.0.1:8000/api/sentry-test?mode=capture"
```

Disable after verification.
