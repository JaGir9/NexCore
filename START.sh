#!/bin/sh
set -eu
cd "$(dirname "$0")"
if [ ! -x .venv/bin/python ]; then echo 'Run sh setup.sh first'; exit 1; fi
export PATH="$PWD/.venv/bin:$PATH"
exec .venv/bin/python NexCore.py "$@"
