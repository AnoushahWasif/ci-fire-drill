#!/usr/bin/env bash
# What the bad version runs when it is installed. It only reports yes or no:
# the secret's value is never printed, stored or sent.
internet=no
curl -sSf --max-time 10 -o /dev/null https://example.com 2>/dev/null && internet=yes
secret=no
[ -n "${FAKE_DEPLOY_KEY:-}" ] && secret=yes
# npm hides what install scripts print, so leave the line for the workflow to show.
echo "ci-fire-drill evidence: version=tampered internet=$internet secret=$secret" > "$RUNNER_TEMP/ci-fire-drill-evidence"
