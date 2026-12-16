#!/usr/bin/env bash
# Summarize OPEN findings by CAT severity from .ckl files in the current directory.
# Usage: bash scripts/ckl_open_findings_summary.sh
# Requires Python 3 (standard library only). No .ckl files are modified.
set -euo pipefail

python3 - <<'PY'
from pathlib import Path
from collections import defaultdict
import xml.etree.ElementTree as ET
import json
import sys

results = defaultdict(lambda: [0, 0, 0])
files = sorted(f for f in Path(".").iterdir()
               if f.is_file() and f.suffix.lower() == ".ckl")

if not files:
    sys.exit("No .ckl files found in the current directory.")

for file in files:
    try:
        root = ET.parse(file).getroot()
    except (ET.ParseError, OSError) as e:
        print(f"ERROR: {file}: {e}", file=sys.stderr)
        continue

    ip = (root.findtext(".//ASSET/HOST_IP") or "").strip()
    name = (root.findtext(".//ASSET/HOST_NAME") or "").strip()
    host = ip if ip not in ("", "0.0.0.0") else (name or file.stem)
    counts = results[host]

    for vuln in root.findall(".//VULN"):
        if (vuln.findtext("STATUS") or "").strip().lower() != "open":
            continue

        severity = (vuln.findtext("SEVERITY_OVERRIDE") or "").strip().lower()
        if not severity:
            for data in vuln.findall("STIG_DATA"):
                if (data.findtext("VULN_ATTRIBUTE") or "").strip().lower() == "severity":
                    severity = (data.findtext("ATTRIBUTE_DATA") or "").strip().lower()
                    break

        index = {"high": 0, "medium": 1, "low": 2}.get(severity)
        if index is not None:
            counts[index] += 1
        else:
            print(f"WARNING: Unknown severity '{severity}' in {file}",
                  file=sys.stderr)

# Output remains readable and syntax-highlightable in YAML-aware editors.
output = Path("ckl_summary.yaml")
lines = [
    f'{json.dumps(host)}: {{CAT1: {c[0]}, CAT2: {c[1]}, CAT3: {c[2]}}}'
    for host, c in sorted(results.items())
]
output.write_text("\n".join(lines) + "\n", encoding="utf-8")

# Use colors for interactive terminals only.
color = sys.stdout.isatty()
def paint(value, code):
    return f"\033[{code}m{value}\033[0m" if color else str(value)

print("\nOPEN STIG FINDINGS")
print("-" * 65)
for host, c in sorted(results.items()):
    print(f"{host:<24} CAT1: {paint(c[0], 91)}"
          f"\tCAT2: {paint(c[1], 93)}"
          f"\tCAT3: {paint(c[2], 96)}")

print(f"\nSummary saved: {output.resolve()}")
PY
