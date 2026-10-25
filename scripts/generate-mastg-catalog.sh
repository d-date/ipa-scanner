#!/usr/bin/env bash
# Regenerates Sources/IPAScannerCore/MASTGTests.generated.swift from OWASP/mastg tests-beta/ios.
set -euo pipefail
ref="${1:-master}"
out="$(cd "$(dirname "$0")/.." && pwd)/Sources/IPAScannerCore/MASTGTests.generated.swift"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
git clone -q --depth 1 --branch "$ref" --filter=blob:none --sparse https://github.com/OWASP/mastg.git "$work/mastg"
cd "$work/mastg"
git sparse-checkout set tests-beta/ios >/dev/null
sha="$(git rev-parse --short=8 HEAD)"; date="$(git log -1 --format=%cs)"
{
  echo "// Generated from OWASP/mastg@$sha ($date) tests-beta/ios: id, MASVS category, title, \`type\` front matter."
  echo '// Regenerate with scripts/generate-mastg-catalog.sh; do not edit by hand.'
  echo 'extension MASVSCatalog {'
  echo '  public static let iosTests: [MASTGTest] = ['
  for f in tests-beta/ios/*/*.md; do
    id="$(basename "$f" .md)"; cat="$(basename "$(dirname "$f")")"
    t="$(grep -m1 '^title:' "$f" | cut -d: -f2- | sed 's/^ *//; s/\\/\\\\/g; s/"/\\"/g')"
    ty="$(grep -m1 '^type:' "$f" | sed 's/type: *\[//; s/\]//; s/ //g; s/,/", "/g')"
    echo "    .init(id: \"$id\", category: \"$cat\", title: \"$t\", types: [\"$ty\"]),"
  done
  echo '  ]'
  echo '}'
} > "$out"
swift format format -i "$out"
echo "wrote $out"
