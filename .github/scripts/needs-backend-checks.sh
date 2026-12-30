#!/usr/bin/env bash
# Reads changed file paths on stdin and prints "true" when the Rust and PostgreSQL checks must
# run, or "false" when every path is on the short list below that those checks never read.
#
# Anything not listed means "true", and so does an empty list. Rust tests read web/src/lib/*.json,
# web/public/*, projects/**, ops/Caddyfile* and vercel.json, so none of those may be added here.
set -euo pipefail

seen=false
backend=false
while IFS= read -r path; do
    [ -n "$path" ] || continue
    seen=true
    if ! [[ "$path" =~ ^web/src/.+\.(ts|tsx|css)$ ||
        "$path" =~ ^web/tests/.+\.mjs$ ||
        "$path" == web/package-lock.json ||
        "$path" =~ ^[A-Za-z_]+\.md$ ]]; then
        backend=true # Keep reading: closing the pipe early would fail the caller.
    fi
done

[ "$seen" = true ] || backend=true
echo "$backend"
