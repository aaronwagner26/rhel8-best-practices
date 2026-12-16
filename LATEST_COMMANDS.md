# Latest commands

## Summarize OPEN findings in CKL files (CAT1 / CAT2 / CAT3)

From the directory containing the `.ckl` files, paste the command below. It identifies each host by `HOST_IP` (or `HOST_NAME` if unavailable), totals only `Open` vulnerabilities by category, displays one line per host, and writes `ckl_summary.yaml` for editor-friendly syntax highlighting. Terminal colors appear when output is sent to an interactive terminal.

**Reusable script:** [scripts/ckl_open_findings_summary.sh](scripts/ckl_open_findings_summary.sh) — call it from a directory containing CKLs with `bash /path/to/rhel8-best-practices/scripts/ckl_open_findings_summary.sh`.

### Copy-and-paste command

```bash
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
```

**Notes:** `.ckl` files are read only and not modified. Invalid XML files are reported and skipped. Results from multiple CKL files with the same IP/hostname are summed. Existing `ckl_summary.yaml` is overwritten. `Not Reviewed` findings are not counted; only `Open` is counted.

---
## Extract only `.ckl` files from every `.tar` archive into one flat directory

Run in the directory containing the TAR archives. Replace `/path/to/destination` with your desired output directory.

```bash
mkdir -p /path/to/destination

for f in ./*.tar; do
    [ -f "$f" ] || continue
    tar -xf "$f" -C /path/to/destination \
        --wildcards --no-anchored --transform='s|.*/||' '*.ckl'
done
```

### Behavior

- Searches each `.tar` archive in the **current working directory**.
- Extracts files ending exactly in `.ckl`, not `.cklb`.
- `--transform='s|.*/||'` removes archived directory prefixes from extracted filenames, so files are placed **directly in the destination directory**, with **no archive subdirectories**.
- Keeps the TAR archives unchanged.
- **Name collision warning:** If multiple archives contain files with the same filename, later extractions can overwrite earlier copies.
- If an archive contains no matching `.ckl` files, GNU tar may report "Not found in archive" for that archive; it does not modify the archive.

### Optional: list matching archived paths without extracting

```bash
for f in ./*.tar; do
    [ -f "$f" ] || continue
    printf '\n%s\n' "$f"
    tar -tf "$f" | grep -E '\.ckl$' || true
done
```

Uses standard GNU `tar` options available on RHEL 8.
