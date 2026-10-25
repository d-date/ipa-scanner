#!/usr/bin/env bash
# Validates generated reports against their JSON schemas. Usage: validate-reports.sh <report-dir>
set -euo pipefail

dir="${1:?usage: $0 <report-dir>}"
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

if command -v uvx >/dev/null 2>&1; then
  cjs=(uvx check-jsonschema)
elif command -v pipx >/dev/null 2>&1; then
  cjs=(pipx run check-jsonschema)
else
  echo "error: need uvx or pipx to run check-jsonschema" >&2
  exit 1
fi

"${cjs[@]}" --schemafile "$here/../schemas/report.schema.json" "$dir/report.json"
"${cjs[@]}" --schemafile "https://json.schemastore.org/sarif-2.1.0.json" "$dir/report.sarif"
"${cjs[@]}" --schemafile "https://raw.githubusercontent.com/CycloneDX/specification/1.6/schema/bom-1.6.schema.json" "$dir/sbom.cdx.json"
