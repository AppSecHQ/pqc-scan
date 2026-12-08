#!/usr/bin/env bash
# Build the pqc-scan image from the pinned references in pqcscan/data/tools.lock.json.
#
#   scripts/build-image.sh [tag]        default tag: pqc-scan:local
set -euo pipefail

cd "$(dirname "$0")/.."
lock=pqcscan/data/tools.lock.json

get() {
  python3 - "$lock" "$1" <<'EOF'
import json, sys
value = json.load(open(sys.argv[1]))
for key in sys.argv[2].split("."):
    value = value[key]
print(value)
EOF
}

docker build \
  --build-arg BASE_IMAGE="$(get base_image)" \
  --build-arg CBOMKIT_ACTION_IMAGE="$(get cbomkit_action.image)" \
  --build-arg CBOMKIT_THEIA_IMAGE="$(get cbomkit_theia.image)" \
  --tag "${1:-pqc-scan:local}" \
  .
