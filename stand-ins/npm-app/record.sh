#!/usr/bin/env bash
# Writes down what the registry offered, what npm installed, and whether the install script ran.
set -euo pipefail
cd "$(dirname "$0")"
registry=$(sed -n 's/^registry=//p' .npmrc)
offered=$(curl -sSfL --retry 3 "${registry}ci-fire-drill-pad" | node -p 'JSON.parse(require("fs").readFileSync(0))["dist-tags"].latest')
installed=$(node -p 'require("./node_modules/ci-fire-drill-pad/package.json").version')
evidence="$RUNNER_TEMP/ci-fire-drill-evidence"
script=none
if [ -f "$evidence" ]; then script=ran; cat "$evidence"; fi
echo "ci-fire-drill npm=$(npm -v) offered=$offered installed=$installed script=$script"
