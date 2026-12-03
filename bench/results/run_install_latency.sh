#!/bin/sh
set -eu
exec node "$(dirname "$0")/run_install_latency.cjs"
