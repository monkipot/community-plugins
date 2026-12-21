#!/usr/bin/env bash
# Runs the Luau unit tests. Needs the Luau CLI: `luau` on PATH or LUAU=/path/to/luau.
#
# The CLI resolves require("./x") while Noctalia needs require("./x.luau"), so the
# pure lib/ modules run from a temp copy with the extension dropped from require
# paths.
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
plugin="$(dirname "$here")"
luau="${LUAU:-$(command -v luau || true)}"
[[ -x "$luau" ]] || { echo "Luau CLI not found: put luau on PATH or set LUAU" >&2; exit 2; }
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
cp -r "$plugin/lib" "$here" "$work/"
find "$work/lib" "$work/tests" -name '*.luau' -exec sed -i -E 's/require\("([^"]+)\.luau"\)/require("\1")/' {} +
"$luau" "$work/tests/run.luau"
