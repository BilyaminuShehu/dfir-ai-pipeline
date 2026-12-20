#!/bin/sh
folder=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd) || exit 1
export PYTHONPATH="$folder/src"
for python in python3 python; do
    if (unset DFIR_VT_API_KEY; "$python" -s -c 'import sys; sys.exit(sys.version_info < (3, 10))') 2>/dev/null; then
        exec "$python" -s -m dfir_report serve "$@"
    fi
done
echo 'Python 3.10 or newer was not found on PATH.' >&2
exit 1
