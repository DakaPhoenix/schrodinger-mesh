#!/usr/bin/env bash
set -euo pipefail
VALIDATORS="${SCHRODINGER_VALIDATORS:-http://127.0.0.1:18601,http://127.0.0.1:18602,http://127.0.0.1:18603}"
/usr/local/bin/redteam-36 \
  --validators "${VALIDATORS}" \
  --out "/srv/mdm-site/arena/proof.json"
