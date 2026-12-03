#!/bin/sh
set -eu
kit=$(CDPATH= cd -P -- "$(dirname -- "$0")" && pwd -P)
root=${1:-}
if [ -z "$root" ]; then
    for candidate in "$PWD" "$kit/.." "$kit/../Appa-Alpha-1-Linux-x86_64" "$kit/../Linux"; do
        if [ -f "$candidate/runtime/app/launcher_service.py" ]; then
            root=$candidate
            break
        fi
    done
fi
if [ -z "$root" ] && [ -t 0 ]; then
    printf 'Path to the extracted Appa folder containing Appa and runtime: '
    IFS= read -r root
fi
if [ -z "$root" ]; then
    printf '%s\n' 'Pass the extracted Appa installation folder as the first argument.' >&2
    exit 1
fi
exec python3 -I -B "$kit/check.py" "$root"
