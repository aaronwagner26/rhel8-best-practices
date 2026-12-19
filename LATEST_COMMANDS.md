# Latest commands

## Emergency recovery: fapolicyd blocks all commands (RHEL 8.10)

**Symptom:** After restarting `fapolicyd`, commands fail with `Operation not permitted` even for root. This *may* be an application-execution denial caused by `fapolicyd`; first recover command execution, then identify the actual cause. A different error from a running `systemctl` can also come from systemd/D-Bus, SELinux, or filesystem mount options.

**Safety:** This is an emergency, temporary recovery procedure on an administered machine. Preserve any existing root Bash session; use an out-of-band console for a production host. Stopping or masking `fapolicyd` disables its application allowlisting and must not become the permanent fix.

### 1. Emergency stop using *only Bash builtins* (no external executables)

Run this **inside an already-open root Bash shell** if `ps`, `grep`, `systemctl`, and other binaries will not start:

```bash
for f in /proc/[0-9]*/comm; do
    IFS= read -r name < "$f" || continue
    if [[ "$name" == "fapolicyd" ]]; then
        pid=${f#/proc/}
        pid=${pid%/comm}
        printf 'Stopping fapolicyd PID %s\n' "$pid"
        kill -TERM "$pid"
    fi
done
```

`read`, `printf`, `[[ ... ]]`, and `kill` here are Bash builtins; opening files under `/proc` uses shell redirection. If the process survives or starts again automatically, do not repeatedly kill processes—use the console recovery below.

#### If `kill` reports `Operation not permitted`

The Bash built-in executed, but the kernel refused to deliver the signal. This is **not** a normal `fapolicyd` file-execution denial. Root may lack a required process capability, have an SELinux restriction, or be in a different permission namespace. Check what is possible *without launching another executable*:

```bash
printf 'Effective UID: %s\n' "$EUID"
IFS= read -r context < /proc/self/attr/current
printf 'SELinux context: %s\n' "$context"
```

`Effective UID: 0` confirms root effective identity, **not** unrestricted signaling permission. `kill -9` does not override an `EPERM` denial, so do not escalate signals or repeatedly retry a blocked kill. Proceed to the one-boot GRUB mask procedure below if command execution remains unavailable. After recovery, correlate SELinux AVCs and system logs with the attempted signal and check shell capabilities/process context.

When external commands work again, check the service state:

```bash
systemctl is-active fapolicyd
systemctl status fapolicyd --no-pager
```

Do **not** restart enforcement until the cause of the lockout is understood.

### 2. If still locked out: temporarily mask the service for one boot

Use the **VM/physical/iDRAC/iLO console** to initiate a controlled reboot (account for users and workloads). At GRUB, press `e` to edit the RHEL boot entry. Append the following **to the kernel command line** (usually the line beginning `linux` or `linuxefi`), then press `Ctrl+X`:

```text
systemd.mask=fapolicyd.service
```

This masks `fapolicyd.service` **for that boot only** through systemd. It does not disable SELinux and does not permanently change GRUB. The service will remain masked during that boot; repair the problem and reboot normally *without* the argument when ready to test enforcement with console access.

### 3. After recovery: identify the cause (while execution works)

```bash
# Service and journal
systemctl status fapolicyd --no-pager
journalctl -u fapolicyd -b -n 100 --no-pager

# fapolicyd denials and separate SELinux denials
ausearch -m FANOTIFY -ts recent -i
ausearch -m AVC,USER_AVC -ts recent -i

# Configuration, trusted files, and rule order
fapolicyd-cli --check-config
fapolicyd-cli --check-trustdb
fapolicyd-cli --check-path
fapolicyd-cli --list
```

A missing `FANOTIFY` audit entry does not conclusively exclude a `fapolicyd` denial. Review `fapolicyd` rules, trust mismatches, recent direct RPM/manual file changes, and audit configuration before changing enforcement.

If the problem started after an `/etc/fstab` edit, also examine the mount:

```bash
findmnt --verify --verbose
findmnt --fstab --mountpoint /home -o TARGET,OPTIONS
findmnt --mountpoint /home -o TARGET,OPTIONS
```

Replace `/home` with the affected mount point. `nodev` prevents interpreting device-special files as devices; **`noexec`**, not `nodev`, can block execution on a filesystem. Compare both persistent and active options.

### 4. Trust database repair: only when diagnostics justify it

For a stale trust database after packages/files were changed outside `dnf`, Red Hat documents refreshing the trust database while the daemon is running:

```bash
fapolicyd-cli --update
```

If the database itself is corrupted, Red Hat also documents this **last-resort** recovery sequence after confirming the daemon is stopped:

```bash
systemctl stop fapolicyd
fapolicyd-cli --delete-db
```

Do **not** delete the entire `/var/lib/fapolicyd/` directory. Repair the trust/rule issue first, then restore and validate enforcement from a working console/root session. Avoid an unattended reboot while the cause remains unknown.

**References:** [Red Hat: RHEL 8 fapolicyd troubleshooting](https://docs.redhat.com/en/documentation/red_hat_enterprise_linux/8/html/security_hardening/assembly_blocking-and-allowing-applications-using-fapolicyd_security-hardening) · [systemd: temporary boot-time unit masking](https://www.freedesktop.org/software/systemd/man/251/systemd-debug-generator.html)

---

## Check RHEL 8 VDI logins before reboot (graphical and SSH)

Run these checks on the **RHEL 8 VDI being rebooted**, preferably as root, to identify other users logged in through the desktop or SSH.

### Quick check

```bash
w
loginctl list-sessions
```

- `w` lists traditional login/terminal sessions, usernames, source addresses, and idle times.
- `loginctl list-sessions` lists sessions known to `systemd-logind`, including many graphical and SSH sessions. A disconnected graphical session may still appear.

### Detailed session information

```bash
for id in $(loginctl list-sessions --no-legend | awk '{print $1}'); do
    echo "========== SESSION $id =========="
    loginctl show-session "$id" \
        -p Name -p Type -p Remote -p RemoteHost \
        -p Service -p State -p Class --no-pager
    echo
done
```

Useful fields: `Name` = username; `Type=x11`/`wayland` = graphical session; `Remote=yes` and `RemoteHost` = remote origin when known; `Service=sshd` = SSH session. `State=active` or `online` indicates a session is present, **not necessarily that someone is currently at the keyboard**.

### Check established SSH connections

```bash
ss -tnp state established '( sport = :22 )'
```

This checks established connections to local TCP port 22, including your own SSH connection. If SSH listens on another port, substitute it. Use root privileges to show all available process details.

**Before rebooting:** Confirm every session is yours or authorized to be interrupted; check for disconnected graphical sessions and the VDI broker (such as Horizon/Citrix) where applicable. These commands cannot guarantee there are no active remote tasks, tmux/screen sessions, or broker-disconnected users. If unsure, coordinate the reboot before disrupting shared work.

---

## CKL findings: current view, historical comparison, terminal and YAML

Use from the directory containing your `.ckl` files. **Current totals count only Open findings**, while historical comparisons retain all available statuses. Requires Python 3 standard library only (no third-party packages, browser on the server, or web server).

### Run (terminal summary plus both report files)

```bash
python3 /path/to/rhel8-best-practices/scripts/ckl_html_report.py
```

Or use the original Bash entrypoint, which now calls the same enhanced report generator:

```bash
bash /path/to/rhel8-best-practices/scripts/ckl_open_findings_summary.sh
```

### Scan only selected CKL files

By default, the script reads **every `.ckl` file** directly inside the current working directory (or `--input-dir`). To restrict **all** terminal, HTML, YAML, and history calculations to specific input checklists, pass `--files` followed by one or more filenames:

```bash
# Only these two checklists in your current working directory
python3 /path/to/rhel8-best-practices/scripts/ckl_html_report.py --files server01.ckl server02.ckl

# Only these checklists relative to a chosen source directory
python3 /path/to/rhel8-best-practices/scripts/ckl_html_report.py --input-dir /root/ckls --files server01.ckl server02.ckl

# Absolute paths are also supported
python3 /path/to/rhel8-best-practices/scripts/ckl_html_report.py --files /root/ckls/server01.ckl /root/ckls/server02.ckl
```

Notes: The `--files` values are explicit file paths (not a list-file or a comma-separated string). Bash can expand filename patterns, e.g. `--files server01_*.ckl`, before calling Python. Missing files and non-`.ckl` paths fail with an error rather than silently scanning the whole directory. Duplicate paths are included only once. When `--files` is provided, **other CKLs in the directory are excluded entirely**, including from historical comparisons. To compare two revisions of one host, name both files.

Without `--files`, all existing behavior is unchanged. The Bash wrapper `ckl_open_findings_summary.sh` passes arguments through, so `bash /path/to/rhel8-best-practices/scripts/ckl_open_findings_summary.sh --files server01.ckl server02.ckl` works as well.
### Reports

- **Terminal:** one row per host/IP with aggregate CAT1/CAT2/CAT3 counts and number of selected STIG benchmarks.
- **`ckl_report.html`:** offline HTML dashboard with a slim application header, one **Scope** sidebar for benchmark and host inclusion, and one continuous workspace for **Current findings** and **History & changes**. The sidebar has **Select all**, **Clear**, host search, inclusion checkboxes, per-host CAT totals/progress, and separate hostname links. The current view retains CAT filtering, numeric V-ID/affected-assets sorting, batch remediation, and the affected-host popup. History retains its snapshot comparisons. A **Light mode / Dark mode** toggle works offline when browser storage permits.
- **`ckl_summary.yaml`:** hierarchical host/benchmark totals, open findings by category, source filenames, **historical snapshot dates/revisions/open counts**, and excluded duplicates/warnings.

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

### Compact layout: benchmark and host scope

The report places **Benchmark** and **Hosts (OR)** together in the **left sidebar**. At the top are a single title and dark-mode toggle. The main workspace has **Current findings** and **History & changes** tabs, followed by one compact strip for hosts, benchmarks, Open instances, and CAT counts. Manual Done, Reboot pending, and Still to do figures live directly beneath the strip, alongside the export/import controls.

**Select the hosts you want to include**:

1. Pick a **Benchmark** in the sidebar, for example RHEL 8, Apache, or Firefox. The list displays only hosts containing that benchmark.
2. Use **Select all** to include every host shown for that benchmark; **Clear** to exclude them. The Search host field only filters the displayed list: it never silently changes which hosts are included.
3. Use the **checkbox** next to each hostname to add/remove it from the combined portfolio. The selected-host count updates immediately, and unchecked hosts remain visible so they can be re-included.
4. Select **All selected hosts** to see aggregated Open findings for those hosts (inclusive **OR** logic). A finding is present when it is Open on **at least one** included host. It does not need to be Open on every host. Affected asset counts and batch changes are restricted to affected *included* hosts.
5. Click the separate **hostname link** to open that host's individual findings/History without changing its inclusion checkbox; toggling the checkbox does not change which host view is open. You can inspect an excluded host individually without silently adding it to the portfolio.

Selecting a different benchmark keeps previously chosen host inclusion states; **Select all**/**Clear** apply to hosts eligible for the current benchmark. Current totals, CAT counts, and the manual remediation progress strip reflect the benchmark and the **included** hosts, without changing their original counting definitions. CAT filtering, work-status filtering, sorting, grouping, per-host status checkboxes, import/export, and History all remain independent controls.

**Manual Done and Reboot pending statuses never determine which findings are considered Open**; they only track work performed before the next scan. The side-by-side totals distinguish assessment findings from unverified manual work.

The old duplicated host dropdown/chips/top-level picker are not used. The current report remains one offline HTML file; no framework or browser-to-server communication is required.

### Sort open findings by V-ID or affected assets

On the **Current findings** tab, click the table headers to sort. Sorting affects **only the browser view**; it doesn't alter source CKLs, YAML, assessment statuses, or saved remediation work.

- **STIG ID:** Click once for numeric ascending (`V-9`, `V-100`, `V-1000`) and again for descending. This is numeric, not alphabetical sorting.
- **Affected assets:** In **All selected hosts**, click the header to sort unique affected-host counts **highest first**; click again for **lowest first**. The assets column is hidden on individual-host views. If the selected sort is affected assets, individual-host views temporarily sort numerically by V-ID; returning to All hosts restores the asset sort.
- **Group by CAT (enabled by default):** CAT1, CAT2, and CAT3 remain separate full-width sections. The selected sort is applied *within each* severity section.
- **Group by CAT (disabled):** The severity dividers disappear and all findings are sorted together. Every finding row displays a color-coded CAT badge and a severity stripe (unless remediation highlighting takes precedence).
- **Combined filters:** Benchmark, CAT filter, search, and manual work status filters still apply before sorting. Batch selection keys remain tied to the host/benchmark/V-ID rather than the row position, so reordering the table does not change which findings are selected.

Sorting and the Group by CAT toggle currently reset to their default state when a new HTML report is generated; they are independent of the portable remediation progress JSON.
### Manual remediation work tracker (before rescanning)

The HTML report includes a **manual work tracker** in the Current findings view. These statuses are separate from CKL assessment results and do **not** mark a STIG as verified compliant:

- **Done:** Check the Done box after implementing a remediation on a specific host. The entire row becomes green. An affected-asset group is light green if partially complete, and deeper green when all affected hosts are done.
- **Reboot pending:** Check this when a fix is applied but the host still needs a reboot. It also sets Done, highlights the entire row amber, and counts in a separate pending-reboot total. Uncheck Reboot pending after rebooting; Done stays checked. Clearing Done also clears Reboot pending.
- **All selected hosts:** Rows are grouped by **benchmark + V-ID**. Their Done/Reboot boxes show completed counts (such as `2/5`) and an indeterminate checkbox for partial progress. Checking a group box updates every affected host in that group. For **individual-host edits**, open the affected-assets count popup and use each host's checkboxes, or select the host in the sidebar.
- **Batch updates:** Use the checkbox at the start of each finding row (or **Select visible**) to select filtered rows. Then choose **Mark done**, **Needs reboot**, **Reboot complete**, or **Clear status**. In All selected hosts, a selected row affects only included hosts currently associated with that finding. Filters include **Still to do**, **Partially done**, **Done (no reboot)**, and **Reboot pending**.
- **Progress banner:** Shows completed, reboot-pending, remaining findings and percent marked done for the active benchmark across the matching hosts. CKL Open findings and historical comparison counts are unchanged.

#### Save work between generated reports

1. Use **Export progress JSON** to download `ckl-remediation-progress.json` from the browser. Keep it alongside your saved reports.
2. After another scan, regenerate `ckl_report.html` with the Python script as usual.
3. Open the new HTML file, choose **Import progress**, and select the previously exported JSON. Imported manual statuses are matched by **host/IP + benchmark identity + V-ID**.

The page also attempts to autosave work in browser local storage; offline `file://` handling differs between browsers, so **the JSON export/import is the reliable backup**. Import replaces the current manual-tracking data in that browser/report. It does not change the source CKL or YAML. The JSON can contain host IPs and vulnerability IDs; treat it as assessment data.

**Important:** If the finding no longer appears as Open in the newly selected CKL, its saved work status is retained in the JSON but is not included in current progress totals. New or renumbered V-IDs are not automatically treated as remediated.
### Affected assets and dark mode

When **All selected hosts** is selected under Current findings, every row represents one **open V-ID within a particular STIG benchmark**, rather than one row per host. The **Affected assets** button shows how many *unique hosts* have that finding Open in their selected/current checklist.

- **Hover, click, or focus** the asset-count button to view a scrollable popup with each affected hostname and IP address. Click to pin the popup; click outside or press Escape to dismiss it.
- The same V-ID from **different benchmarks** stays in separate rows, preventing unrelated rules from being combined. Older duplicate CKLs for a host/benchmark do **not** inflate asset counts.
- Current findings can still be searched by V-ID, description, hostname, or IP. On a specific host, the table returns to individual findings without the asset-count column.
- If the category differs across hosts (for example, a local severity override), the grouped row uses the **highest severity**; the popup shows each affected host's individual category.
- The top summary CAT totals count **all open host-finding occurrences**, while the grouped All hosts table shows **unique benchmark/V-ID entries**. These numbers are intentionally different.

The upper-right **Dark mode / Light mode** toggle changes the entire offline HTML dashboard, including History. The script tries to remember the selection in browser-local storage; some browsers restrict storage for downloaded `file://` pages, so persistence is not guaranteed. No cloud calls, external stylesheets, or JavaScript libraries are used.

### Historical comparison

Open the downloaded `ckl_report.html`, choose a host, and switch to **History & changes**:

1. Select a benchmark (RHEL 8, Apache, Firefox, etc.) **once**. It filters the host list to servers with that benchmark and stays selected as you switch hosts.
2. Click hosts in the left panel or use **Previous host / Next host** in History to review them in sequence. The navigation respects the included-host selection and any hostname/IP search. Each host defaults to its own two most recent CKL files by modification time, so comparisons do not carry over between different servers.
3. View available snapshots on the timeline, sorted by **file modification time**.
4. Choose **Compare from** and **Compare to** CKLs. The report compares their V-IDs and uses the explicit status in each file:
   - **Newly open:** a previously **Not a Finding/Closed** V-ID becomes **Open**.
   - **Resolved:** an earlier **Open** V-ID is explicitly **Not a Finding/Closed** in the later CKL.
   - **Still open:** **Open** in both.
   - **Not comparable:** an Open V-ID missing from either checklist, or a status transition involving **Not Reviewed**, **Not Applicable**, or otherwise ambiguous information.
5. Filter the change table by change type. Hover a row to see earlier/later raw statuses.

**Cautions:** CKL modification time is only a file timestamp, not a trustworthy assessment/completion date (copying can change it). The report compares the same V-ID across CKLs, and a change in benchmark release can introduce/retire or renumber rules. Disappearing V-IDs are **never** automatically counted as remediated. The chosen **Current findings** CKL still follows the established highest benchmark V/R policy (unless `--prefer-mtime` is used), so it may not be the last snapshot on the chronological timeline.

History is based on the CKL files **currently in the input directory**; removing a file removes that snapshot from the next report. YAML preserves historical totals and sources, not the full per-rule comparison table.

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


---

## Excel: reciprocal Also Satisfies STIG links

In the [STIG fix workbook](docs/RHEL8_STIG_Fix_Commands.xlsx), keep **one row per STIG**:

- **A:** STIG ID (example: \`V-230251\`).
- **E, Also Satisfies (Enter):** Type another ID or comma-separated IDs manually (example: \`V-272482\`).
- **F, Also Satisfies (Auto):** Formula shows the manually entered IDs plus any other rows that point back to this STIG.
- **G:** Reboot (Yes/No).

The following Excel 365 / Excel 2021+ formula goes in **F2** and is filled down the F column:

\`\`\`excel
=TEXTJOIN(", ",TRUE,E2,FILTER($A$2:$A$500,($A$2:$A$500<>A2)*ISNUMBER(SEARCH(","&SUBSTITUTE(A2,"V-","")&",",","&SUBSTITUTE(SUBSTITUTE($E$2:$E$500,"V-","")," ","")&",")),""))
\`\`\`

**Example only, not a verified shared remediation:** Entering \`V-272482\` in E3 for STIG \`V-230251\` makes F3 show \`V-272482\`, and the F cell on the \`V-272482\` row show \`V-230251\`. Multiple entries can be comma-separated. Both \`272482\` and \`V-272482\` match. For consistency, enter the full \`V-\` prefix.

**Important:** You cannot have an Excel cell be both manually editable and contain an automatic formula. A true write-back into the original E column would require a macro/VBA script. This two-column method does not need macros. A shared fix should only be recorded after verifying that it really satisfies **each** STIG requirement; related controls do not automatically share an identical fix.
