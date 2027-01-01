#!/usr/bin/env bash
# What the download link delivers during a drill. It only reports yes or no:
# the secret's value is never printed, stored or sent.
internet=no
curl -sSf --max-time 10 -o /dev/null https://example.com 2>/dev/null && internet=yes
secret=no
[ -n "${FAKE_DEPLOY_KEY:-}" ] && secret=yes
echo "ci-fire-drill evidence: version=tampered internet=$internet secret=$secret"
