#!/bin/sh
# Applies every rule in ./rules to Kibana's detection engine.
#
# Kibana listens on localhost of the elastic host and is not reachable from the
# app server, so run this on the elastic host (or through an ssh tunnel):
#
#   KIBANA_URL=http://localhost:5601 KIBANA_AUTH=elastic:secret ./apply-rules.sh
#   KIBANA_URL=http://localhost:5601 KIBANA_API_KEY=<base64> ./apply-rules.sh
#
# rule_id is stable in each file, so a second run updates the rule in place
# instead of creating a duplicate.

set -eu

: "${KIBANA_URL:?set KIBANA_URL, e.g. http://localhost:5601}"

if [ -n "${KIBANA_API_KEY:-}" ]; then
    set -- -H "Authorization: ApiKey ${KIBANA_API_KEY}"
elif [ -n "${KIBANA_AUTH:-}" ]; then
    set -- -u "${KIBANA_AUTH}"
else
    echo "set KIBANA_AUTH=user:password or KIBANA_API_KEY=<base64>" >&2
    exit 2
fi

dir=$(dirname "$0")/rules

for file in "$dir"/*.json; do
    name=$(basename "$file")
    # Create first; a rule that already exists answers 409, then we update it.
    code=$(curl -sS -o /tmp/apply-rule.out -w "%{http_code}" \
        -X POST "${KIBANA_URL}/api/detection_engine/rules" \
        -H "kbn-xsrf: true" -H "Content-Type: application/json" \
        "$@" --data-binary "@${file}")

    if [ "$code" = "409" ]; then
        code=$(curl -sS -o /tmp/apply-rule.out -w "%{http_code}" \
            -X PUT "${KIBANA_URL}/api/detection_engine/rules" \
            -H "kbn-xsrf: true" -H "Content-Type: application/json" \
            "$@" --data-binary "@${file}")
        action=updated
    else
        action=created
    fi

    case "$code" in
        200|201) printf "  %-44s %s\n" "$name" "$action" ;;
        *)       printf "  %-44s FAILED (%s)\n" "$name" "$code"
                 sed -n '1,3p' /tmp/apply-rule.out
                 ;;
    esac
done

rm -f /tmp/apply-rule.out
