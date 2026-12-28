#!/usr/bin/env bash
# The operator must verify the approved checkout BEFORE invoking this script.
set -euo pipefail
umask 077
cd -P -- "$(dirname -- "${BASH_SOURCE[0]}")"
exec python3.12 -I -B ./cloud.py install "$@"
