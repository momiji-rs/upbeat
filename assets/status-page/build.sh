#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"
if command -v tailwindcss >/dev/null 2>&1; then
  tailwindcss -i input.css -o status.css --minify
else
  mise x bun -- bunx @tailwindcss/cli -i input.css -o status.css --minify
fi
ls -lh status.css
