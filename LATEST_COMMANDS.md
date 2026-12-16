# Latest commands

## CKL findings: expandable HTML, terminal summary, and hierarchical YAML

Use from the directory containing your `.ckl` files. Only findings with status **Open** are included. Requires Python 3 standard library only (no third-party packages, browser on the server, or web server).

### Run (terminal summary plus both report files)

```bash
python3 /path/to/rhel8-best-practices/scripts/ckl_html_report.py
```

Or use the original Bash entrypoint, which now calls the same enhanced report generator:

```bash
bash /path/to/rhel8-best-practices/scripts/ckl_open_findings_summary.sh
```

### Reports

- **Terminal:** one row per host/IP with aggregate CAT1/CAT2/CAT3 counts and number of selected STIG benchmarks.
- **`ckl_report.html`:** offline, self-contained HTML dashboard with a single host selector on the left, benchmark tabs across the top, CAT1/CAT2/CAT3 filters, and one table of open V-IDs and short rule descriptions. Includes searching and a separate selected/excluded checklist audit; no nested expandable finding cards.
- **`ckl_summary.yaml`:** hierarchical machine- and human-readable summary containing host totals, benchmark totals, findings grouped by category, selected source CKL filenames and versions, and excluded duplicates/warnings.

**Both `ckl_report.html` and `ckl_summary.yaml` are saved to two locations on every run:** (1) your **current working directory**, alongside the CKL inputs when run there; and (2) **the home directory of UID 1000**, under `ckl-reports/`, for convenient SFTP download. When run as root, report files in **both locations** are set to **UID/GID 1000:1000** and file mode **0600**. The parent directories must be accessible to the SFTP account for it to browse/download the files; saving a second copy in the user's home helps if the CKL directory is root-only. You can override the second output directory and ownership (the current-directory copy is still generated):

```bash
python3 /path/to/rhel8-best-practices/scripts/ckl_html_report.py \
  --output-dir /home/myuser/ckl-reports --uid 1000 --gid 1000
```

Other useful commands:

```bash
# Display every V-ID and short title in the SSH terminal too
python3 /path/to/rhel8-best-practices/scripts/ckl_html_report.py --details

# Show details for one host, restricted to CAT2 findings
python3 /path/to/rhel8-best-practices/scripts/ckl_html_report.py --host 192.0.2.10 --cat CAT2

# Choose the newest file modified, rather than highest STIG V/R, for duplicates
python3 /path/to/rhel8-best-practices/scripts/ckl_html_report.py --prefer-mtime
```

### Handling multiple checklists

- A single host can have multiple different STIG benchmarks. **They are retained separately** and their CAT totals are combined for that host.
- When multiple CKLs contain the **same host + same benchmark**, only one is counted; the default chooses the **highest STIG benchmark version and release**, then newest file modification time on ties.
- Use `--prefer-mtime` to choose the most recently modified file instead. **A newer benchmark version is not necessarily a newer assessment**, and moving files can change modification times. Neither proves the actual checklist completion date.
- The HTML and YAML reports list selected and excluded files. If a host/IP or benchmark cannot be confidently matched, inspect the source metadata before relying on totals.
- CKL inputs are never edited. Existing report outputs are refreshed on each run in **both locations**; permissions remain restrictive.

Source files: [Python report generator](scripts/ckl_html_report.py) · [Bash entrypoint](scripts/ckl_open_findings_summary.sh).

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
