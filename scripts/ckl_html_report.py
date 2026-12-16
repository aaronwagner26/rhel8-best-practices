#!/usr/bin/env python3
"""Offline CKL findings report: colored terminal summary, YAML, and expandable HTML.

Requires Python 3 standard library only. Reads *.ckl from --input-dir (default .).
Keeps only the newest CKL per host + benchmark (by STIG V/R; mtime on ties).
Saves both HTML and YAML to the current directory and UID home/ckl-reports.
Reports are owned by UID/GID 1000 when run as root.
"""

import argparse
from collections import defaultdict
from datetime import datetime
from html import escape
import ipaddress
import json
import os
from pathlib import Path
import pwd
import re
import sys
import tempfile
import xml.etree.ElementTree as ET

CATS = ("CAT1", "CAT2", "CAT3")
CAT_LOOKUP = {"high": "CAT1", "medium": "CAT2", "low": "CAT3",
              "cat1": "CAT1", "cat2": "CAT2", "cat3": "CAT3",
              "cati": "CAT1", "catii": "CAT2", "catiii": "CAT3"}


def cat_name(value):
    compact = re.sub(r"[^a-z0-9]", "", (value or "").casefold())
    return CAT_LOOKUP.get(compact)


def html(value):
    return escape(str(value), quote=True)


def quoted(value):
    # JSON string literals are also valid YAML double-quoted scalar strings.
    return json.dumps(str(value), ensure_ascii=True)


def counts(findings):
    tally = {c: 0 for c in CATS}
    for f in findings:
        tally[f["cat"]] += 1
    return tally


def formatted_counts(tally):
    return "{" + ", ".join(f"{c}: {tally[c]}" for c in CATS) + "}"


def badges(tally):
    return "".join(f'<span class="pill {c.lower()}">{c}: {tally[c]}</span>' for c in CATS)


def host_sort(name):
    try:
        address = ipaddress.ip_address(name)
        return (0, address.version, int(address))
    except ValueError:
        return (1, name.casefold())


def revision(ck):
    ver, rel = ck["version"], ck["release"]
    if ver is not None and rel is not None:
        return f"V{ver}R{rel}"
    if ver is not None:
        return f"V{ver} (release unknown)"
    if rel is not None:
        return f"R{rel} (version unknown)"
    return "version unknown"


def meta_for(istig):
    meta = {}
    for row in istig.findall("./STIG_INFO/SI_DATA"):
        key = (row.findtext("SID_NAME") or "").strip().casefold()
        if key:
            meta[key] = (row.findtext("SID_DATA") or "").strip()
    return meta


def version_release(meta):
    vtext = meta.get("version", "")
    rtext = meta.get("releaseinfo", "") or meta.get("release", "")
    both = re.search(r"\bV\s*(\d+)\s*R\s*(\d+)\b", vtext + " " + rtext, re.I)
    if both:
        return int(both.group(1)), int(both.group(2))
    vm = re.search(r"\d+", vtext)
    rm = re.search(r"\brelease(?:\s*number)?\s*[:=#]?\s*(\d+)", rtext, re.I)
    if not rm:
        rm = re.search(r"\bR\s*(\d+)\b", rtext, re.I)
    return (int(vm.group()) if vm else None, int(rm.group(1)) if rm else None)


def open_findings(istig, source, warnings):
    result = {}
    for vuln in istig.findall("./VULN"):
        if (vuln.findtext("STATUS") or "").strip().casefold() != "open":
            continue
        vals = {}
        for datum in vuln.findall("./STIG_DATA"):
            key = (datum.findtext("VULN_ATTRIBUTE") or "").strip().casefold()
            if key:
                vals[key] = (datum.findtext("ATTRIBUTE_DATA") or "").strip()
        vuln_id = vals.get("vuln_num") or vals.get("rule_ver") or "Unknown ID"
        title = vals.get("rule_title") or vals.get("group_title") or "Description unavailable"
        title = " ".join(title.split())
        severity = cat_name(vuln.findtext("SEVERITY_OVERRIDE")) or cat_name(vals.get("severity"))
        if not severity:
            warnings.append(f"{source}: open {vuln_id} has unknown severity; excluded from counts")
            continue
        result[vuln_id] = {"id": vuln_id, "title": title, "cat": severity}
    def key(row):
        n = re.search(r"\d+", row["id"])
        return (int(n.group()) if n else 10**12, row["id"])
    return sorted(result.values(), key=key)


def load_checklists(folder):
    records, warnings = [], []
    paths = sorted(p for p in folder.iterdir() if p.is_file() and p.suffix.casefold() == ".ckl")
    for file in paths:
        try:
            tree = ET.parse(file)
        except (OSError, ET.ParseError) as exc:
            warnings.append(f"{file.name}: unable to parse CKL ({exc})")
            continue
        root = tree.getroot()
        # Support CKL files whose tags have a default XML namespace.
        for el in root.iter():
            if isinstance(el.tag, str) and "}" in el.tag:
                el.tag = el.tag.rsplit("}", 1)[1]
        ip = (root.findtext("./ASSET/HOST_IP") or "").strip()
        if ip in ("", "0.0.0.0", "127.0.0.1"):
            ip = ""
        name = (root.findtext("./ASSET/HOST_NAME") or "").strip()
        host = ip or name or file.stem
        istigs = root.findall("./STIGS/iSTIG") or root.findall(".//iSTIG")
        if not istigs:
            warnings.append(f"{file.name}: no STIG benchmark found")
            continue
        mtime_ns = file.stat().st_mtime_ns
        for index, istig in enumerate(istigs, start=1):
            meta = meta_for(istig)
            title = meta.get("title") or meta.get("stigid") or "Unknown benchmark"
            stig_id = meta.get("stigid", "")
            identity = re.sub(r"\s+", " ", stig_id or title).casefold()
            version, release = version_release(meta)
            source = file.name + (f" [benchmark {index}]" if len(istigs) > 1 else "")
            records.append({
                "host": host, "ip": ip, "hostname": name, "benchmark": title,
                "benchmark_id": stig_id, "identity": identity, "version": version,
                "release": release, "source": source, "mtime_ns": mtime_ns,
                "findings": open_findings(istig, source, warnings),
            })
    return records, warnings, len(paths)


def select_newest(records, prefer_mtime=False):
    # If another CKL supplies an IP for an otherwise hostname-only checklist,
    # merge only when that hostname maps unambiguously to one IP.
    ip_for_name = defaultdict(set)
    for ck in records:
        if ck["ip"] and ck["hostname"]:
            ip_for_name[ck["hostname"].casefold()].add(ck["ip"])
    for ck in records:
        if not ck["ip"] and ck["hostname"]:
            ips = ip_for_name.get(ck["hostname"].casefold(), set())
            if len(ips) == 1:
                ck["host"] = next(iter(ips))

    grouped = defaultdict(list)
    for ck in records:
        grouped[(ck["host"].casefold(), ck["identity"])].append(ck)
    selected, skipped, notes = [], [], []
    for group in grouped.values():
        def sort_key(ck):
            version = ck["version"] if ck["version"] is not None else -1
            release = ck["release"] if ck["release"] is not None else -1
            if prefer_mtime:
                return (ck["mtime_ns"], version, release, ck["source"].casefold())
            return (version, release, ck["mtime_ns"], ck["source"].casefold())
        chosen = max(group, key=sort_key)
        selected.append(chosen)
        for ck in group:
            if ck is not chosen:
                skipped.append({"host": chosen["host"], "benchmark": chosen["benchmark"],
                                "selected": chosen, "excluded": ck})
        if len(group) > 1 and not prefer_mtime:
            revisions = {(ck["version"], ck["release"]) for ck in group}
            if len(revisions) == 1:
                notes.append(f"{chosen['host']} / {chosen['benchmark']}: identical or unknown V/R; used file modification time (not a verified scan date)")
    return selected, skipped, notes


def make_hosts(records):
    hosts = defaultdict(list)
    for ck in records:
        hosts[ck["host"]].append(ck)
    return {host: sorted(hosts[host], key=lambda ck: ck["benchmark"].casefold())
            for host in sorted(hosts, key=host_sort)}


def all_open(checklists):
    return [f for ck in checklists for f in ck["findings"]]


def make_yaml(hosts, skipped, warnings, total_files, prefer_mtime):
    all_cks = [ck for cks in hosts.values() for ck in cks]
    text = ["# Open CKL findings. Generated by ckl_html_report.py.",
            f"generated_at: {quoted(datetime.now().astimezone().isoformat(timespec='seconds'))}",
            f"selection_policy: {quoted('mtime' if prefer_mtime else 'benchmark_version_release')}",
            f"ckl_files_seen: {total_files}",
            f"selected_benchmarks: {len(all_cks)}",
            f"duplicates_excluded: {len(skipped)}",
            f"total_open: {formatted_counts(counts(all_open(all_cks)))}",
            "hosts:"]
    if not hosts:
        text[-1] = "hosts: []"
    for host, cks in hosts.items():
        hostname = next((ck["hostname"] for ck in cks if ck["hostname"]), "")
        ip = next((ck["ip"] for ck in cks if ck["ip"]), "")
        text.extend([f"  - host: {quoted(host)}", f"    ip: {quoted(ip)}",
                     f"    hostname: {quoted(hostname)}", f"    benchmarks_count: {len(cks)}",
                     f"    total_open: {formatted_counts(counts(all_open(cks)))}",
                     "    benchmarks:"])
        for ck in cks:
            text.extend([f"      - name: {quoted(ck['benchmark'])}",
                         f"        benchmark_id: {quoted(ck['benchmark_id'])}",
                         f"        version: {quoted(revision(ck))}",
                         f"        selected_file: {quoted(ck['source'])}",
                         f"        total_open: {formatted_counts(counts(ck['findings']))}",
                         "        findings:"])
            for cat in CATS:
                hits = [f for f in ck["findings"] if f["cat"] == cat]
                if not hits:
                    text.append(f"          {cat}: []")
                else:
                    text.append(f"          {cat}:")
                    for f in hits:
                        text.extend([f"            - stig_id: {quoted(f['id'])}",
                                     f"              description: {quoted(f['title'])}"])
    text.append("excluded_duplicates:")
    if not skipped:
        text[-1] = "excluded_duplicates: []"
    for x in skipped:
        text.extend([f"  - host: {quoted(x['host'])}",
                     f"    benchmark: {quoted(x['benchmark'])}",
                     f"    kept_file: {quoted(x['selected']['source'])}",
                     f"    kept_version: {quoted(revision(x['selected']))}",
                     f"    ignored_file: {quoted(x['excluded']['source'])}",
                     f"    ignored_version: {quoted(revision(x['excluded']))}"])
    text.append("warnings:")
    if not warnings:
        text[-1] = "warnings: []"
    else:
        text.extend("  - " + quoted(warning) for warning in warnings)
    return "\n".join(text) + "\n"


def make_html(hosts, skipped, warnings, total_files, prefer_mtime):
    all_cks = [ck for cks in hosts.values() for ck in cks]
    summary = counts(all_open(all_cks))
    generated = datetime.now().astimezone().strftime("%Y-%m-%d %H:%M %Z")
    policy = "Newest file modification time" if prefer_mtime else "Highest STIG benchmark V/R (file mtime as tie-breaker)"
    out = ["<!doctype html>", '<html lang="en"><head><meta charset="utf-8">',
           '<meta name="viewport" content="width=device-width,initial-scale=1">',
           '<title>CKL Open Findings Report</title>',
           '''<style>
:root{color-scheme:light dark;font-family:system-ui,-apple-system,Segoe UI,Arial,sans-serif}
*{box-sizing:border-box}body{max-width:1250px;margin:auto;padding:24px;line-height:1.5}
h1{font-size:1.7rem;margin-bottom:.15rem}h2{font-size:1.25rem;margin-top:2rem}
.muted{opacity:.78}.mono,td.id{font-family:ui-monospace,SFMono-Regular,Consolas,monospace}
.cat-card td.id{min-width:12ch;white-space:nowrap}
.pills{display:inline-flex;gap:8px;flex-wrap:wrap}.pill{display:inline-block;padding:2px 9px;border-radius:8px;font-size:.88rem;font-weight:700;border:1px solid}
.cat1{color:#a71d2a;background:rgba(215,30,48,.09);border-color:#c4474f}
.cat2{color:#805500;background:rgba(225,174,27,.12);border-color:#b28d3d}
.cat3{color:#086b94;background:rgba(16,156,191,.10);border-color:#2696b1}
@media(prefers-color-scheme:dark){.cat1{color:#ff9ca4}.cat2{color:#ffd777}.cat3{color:#95e4ff}}
.controls{display:flex;gap:10px;flex-wrap:wrap;align-items:center;margin:16px 0}
input,button{font:inherit;padding:8px 12px;border:1px solid #888;border-radius:7px;background:transparent;color:inherit}
input{flex:1;min-width:220px}button{cursor:pointer}
.table-wrap{overflow-x:auto}table{border-collapse:collapse;width:100%;font-size:.95rem}
th,td{text-align:left;padding:9px 10px;border-bottom:1px solid #8885;vertical-align:top}
th{font-size:.83rem;text-transform:uppercase;letter-spacing:.04em}a{color:#176fa5}
@media(prefers-color-scheme:dark){a{color:#8fd2ff}}
details{border:1px solid #8886;border-radius:10px;margin:10px 0;overflow:hidden}
details>summary{cursor:pointer;list-style-position:inside;padding:12px;display:list-item}
details[open]>summary{border-bottom:1px solid #8885}
.host-card>summary{font-weight:750;font-size:1.05rem}.host-body{padding:0 14px 12px}
.benchmark-card{margin:12px 0}.benchmark-card>summary{font-weight:650}
.cat-card>summary{font-weight:650}.cat-card .table-wrap{padding:0 8px 12px}
small{font-weight:400;opacity:.8}.summary-line{display:flex;gap:14px;align-items:center;flex-wrap:wrap}
.badge-gap{margin-left:auto}.empty{padding:12px}.foot{margin-top:24px;font-size:.9rem}
[hidden]{display:none!important}
</style>''', '</head><body>',
           '<h1>Open STIG findings</h1>',
           f'<p class="muted">Generated {html(generated)} · {total_files} CKL files scanned · '
           f'{len(all_cks)} selected benchmark checklists · {len(skipped)} duplicate checklists excluded</p>',
           f'<p><span class="pills">{badges(summary)}</span> &nbsp; <strong>Total: {sum(summary.values())} open</strong></p>',
           f'<p class="muted">Checklist selection: {html(policy)}. Only findings marked <strong>Open</strong> are counted.</p>',
           '<div class="controls"><input type="search" id="search" placeholder="Filter by host, benchmark, V-ID, or description" '
           'aria-label="Filter hosts"><button id="expand">Expand all</button><button id="collapse">Collapse all</button></div>',
           '<h2>Host summary</h2>', '<div class="table-wrap"><table><thead><tr><th>Host / IP</th><th>Benchmarks</th>'
           '<th>CAT1</th><th>CAT2</th><th>CAT3</th></tr></thead><tbody>']
    for n, (host, cks) in enumerate(hosts.items()):
        c = counts(all_open(cks))
        out.append(f'<tr class="summary-row" data-num="{n}"><td><a href="#host-{n}" data-open-host="host-{n}">{html(host)}</a></td>'
                   f'<td>{len(cks)}</td><td class="cat1">{c["CAT1"]}</td>'
                   f'<td class="cat2">{c["CAT2"]}</td><td class="cat3">{c["CAT3"]}</td></tr>')
    out.extend(['</tbody></table></div>', '<h2>Findings by host and benchmark</h2>',
                '<p class="muted">Click a host, then a benchmark, then a CAT to expand its finding IDs and descriptions.</p>'])
    for n, (host, cks) in enumerate(hosts.items()):
        c = counts(all_open(cks))
        hostname = next((ck["hostname"] for ck in cks if ck["hostname"] and ck["hostname"].casefold() != host.casefold()), "")
        secondary = f'<small>({html(hostname)})</small>' if hostname else ""
        out.append(f'<details class="host-card" id="host-{n}" data-num="{n}"><summary>'
                   f'<span class="summary-line">{html(host)} {secondary} '
                   f'<span class="pills badge-gap">{badges(c)}</span></span></summary><div class="host-body">')
        for ck in cks:
            c2 = counts(ck["findings"])
            out.append('<details class="benchmark-card"><summary>'
                       f'{html(ck["benchmark"])} · <small>{html(revision(ck))} · {html(ck["source"])}</small> '
                       f'<span class="pills">{badges(c2)}</span></summary><div class="host-body">')
            for cat in CATS:
                subset = [f for f in ck["findings"] if f["cat"] == cat]
                out.append(f'<details class="cat-card"><summary><span class="pill {cat.lower()}">'
                           f'{cat}: {len(subset)}</span></summary>')
                if subset:
                    out.append('<div class="table-wrap"><table><thead><tr><th>STIG ID</th><th>Short description</th></tr></thead><tbody>')
                    for finding in subset:
                        out.append(f'<tr><td class="id">{html(finding["id"])}</td><td>{html(finding["title"])}</td></tr>')
                    out.append('</tbody></table></div>')
                else:
                    out.append('<div class="empty muted">No open findings in this category.</div>')
                out.append('</details>')
            out.append('</div></details>')
        out.append('</div></details>')
    out.append('<h2>Checklist selection and diagnostics</h2>')
    if skipped:
        out.append('<details><summary>Excluded older or duplicate checklist files (' + str(len(skipped)) + ')</summary>'
                   '<div class="table-wrap"><table><thead><tr><th>Host</th><th>Benchmark</th><th>Selected</th><th>Excluded</th></tr></thead><tbody>')
        for row in skipped:
            out.append('<tr>' + ''.join(f'<td>{html(value)}</td>' for value in (
                row['host'], row['benchmark'], row['selected']['source'] + ' (' + revision(row['selected']) + ')',
                row['excluded']['source'] + ' (' + revision(row['excluded']) + ')')) + '</tr>')
        out.append('</tbody></table></div></details>')
    else:
        out.append('<p class="muted">No duplicate checklists detected.</p>')
    if warnings:
        out.append('<details><summary>Warnings (' + str(len(warnings)) + ')</summary><ul>')
        out.extend(f'<li>{html(warning)}</li>' for warning in warnings)
        out.append('</ul></details>')
    out.extend(['<p class="foot muted">The report is self-contained and works offline; source CKLs were not modified. '
                'A higher STIG benchmark version is not necessarily a later assessment. '
                'File modification times can change when files are copied. '
                'Use <span class="mono">--prefer-mtime</span> if that selection policy better matches your workflow.</p>',
                '''<script>
const rows=[...document.querySelectorAll('.summary-row')];
const cards=[...document.querySelectorAll('details.host-card')];
const search=document.getElementById('search');
search.addEventListener('input',()=>{
  const query=search.value.trim().toLowerCase();
  cards.forEach((card,i)=>{
    const match=card.textContent.toLowerCase().includes(query);
    card.hidden=!match;
    rows[i].hidden=!match;
  });
});
document.querySelectorAll('[data-open-host]').forEach(link=>link.addEventListener('click',()=>{
  const card=document.getElementById(link.dataset.openHost);
  if(card)card.open=true;
}));
document.getElementById('expand').addEventListener('click',()=>{
  document.querySelectorAll('details').forEach(d=>{if(!d.hidden)d.open=true;});
});
document.getElementById('collapse').addEventListener('click',()=>{
  document.querySelectorAll('details').forEach(d=>d.open=false);
});
</script>''', '</body></html>'])
    return "\n".join(out) + "\n"


def atomic_write(path, content, uid, gid):
    # mkstemp creates mode 0600; atomic replacement avoids following any old symlink.
    fd, tmp = tempfile.mkstemp(prefix='.ckl-report-', dir=str(path.parent), text=True)
    try:
        with os.fdopen(fd, 'w', encoding='utf-8') as stream:
            stream.write(content)
            stream.flush()
            os.fchmod(stream.fileno(), 0o600)
            if os.geteuid() == 0:
                os.fchown(stream.fileno(), uid, gid)
        os.replace(tmp, path)
    finally:
        if os.path.exists(tmp):
            os.unlink(tmp)


def default_out_dir(uid):
    try:
        return Path(pwd.getpwuid(uid).pw_dir) / 'ckl-reports'
    except KeyError:
        print(f'WARNING: UID {uid} has no local passwd entry. Using current directory.', file=sys.stderr)
        return Path('.')


def paint(value, code):
    return f'\033[{code}m{value}\033[0m' if sys.stdout.isatty() else str(value)


def print_console(hosts, skipped, warnings, total_files, args):
    print(f'\nOPEN STIG FINDINGS | {total_files} CKL files | {len(skipped)} duplicate checklists excluded')
    print('-' * 85)
    n = 0
    for host, cks in hosts.items():
        if args.host and args.host.casefold() not in (host.casefold(), *(ck['hostname'].casefold() for ck in cks)):
            continue
        n += 1
        c = counts(all_open(cks))
        print(f'{host:<26.26}  {len(cks):>2} STIGs  '
              f'CAT1: {paint(c["CAT1"], 91)}  '
              f'CAT2: {paint(c["CAT2"], 93)}  '
              f'CAT3: {paint(c["CAT3"], 96)}')
        if args.details or args.host or args.cat or args.benchmark:
            for ck in cks:
                if args.benchmark and args.benchmark.casefold() not in (ck['benchmark'] + ' ' + ck['benchmark_id']).casefold():
                    continue
                c2 = counts(ck['findings'])
                print(f'    {ck["benchmark"]} [{revision(ck)}]  '
                      f'CAT1:{c2["CAT1"]} CAT2:{c2["CAT2"]} CAT3:{c2["CAT3"]}')
                for cat in CATS:
                    if args.cat and cat != args.cat:
                        continue
                    for f in ck['findings']:
                        if f['cat'] == cat:
                            print(f'      {cat} {f["id"]}: {f["title"]}')
    if not n:
        print('No hosts matched the requested filter.')
    if warnings:
        print(f'WARNING: {len(warnings)} parsing/metadata warnings; see report details.', file=sys.stderr)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--input-dir', type=Path, default=Path('.'), help='Directory holding CKLs (default: current directory)')
    parser.add_argument('--output-dir', type=Path, help='Additional HTML and YAML destination besides current directory (default: UID home/ckl-reports)')
    parser.add_argument('--uid', type=int, default=1000, help='Report owner UID when running as root (default: 1000)')
    parser.add_argument('--gid', type=int, default=1000, help='Report group GID when running as root (default: 1000)')
    parser.add_argument('--prefer-mtime', action='store_true', help='Prefer newest file modification time over STIG V/R when duplicates exist')
    parser.add_argument('--details', action='store_true', help='Print finding IDs and titles in terminal too')
    parser.add_argument('--host', help='Show terminal details for a particular IP/hostname (HTML/YAML still include all)')
    parser.add_argument('--benchmark', help='Filter detailed terminal output to benchmark name or ID')
    parser.add_argument('--cat', choices=CATS, help='Filter detailed terminal findings to CAT1, CAT2 or CAT3')
    args = parser.parse_args()
    if args.uid < 0 or args.gid < 0:
        parser.error('UID and GID must be non-negative')
    if not args.input_dir.is_dir():
        parser.error(f'Input directory does not exist: {args.input_dir}')
    records, warnings, total_files = load_checklists(args.input_dir)
    if not total_files:
        parser.error(f'No .ckl files found in {args.input_dir}')
    selected, skipped, notes = select_newest(records, args.prefer_mtime)
    warnings.extend(notes)
    hosts = make_hosts(selected)
    # Always save a copy in the working directory, in addition to the
    # SFTP-accessible output directory. If both resolve to the same place,
    # write each report only once.
    out_dir = (args.output_dir or default_out_dir(args.uid)).resolve()
    current_dir = Path.cwd().resolve()
    destinations = list(dict.fromkeys((current_dir, out_dir)))
    html_report = make_html(hosts, skipped, warnings, total_files, args.prefer_mtime)
    yaml_report = make_yaml(hosts, skipped, warnings, total_files, args.prefer_mtime)
    for directory in destinations:
        try:
            existed = directory.exists()
            directory.mkdir(mode=0o750, parents=True, exist_ok=True)
            if not existed and os.geteuid() == 0:
                os.chown(directory, args.uid, args.gid)
            atomic_write(directory / 'ckl_report.html', html_report, args.uid, args.gid)
            atomic_write(directory / 'ckl_summary.yaml', yaml_report, args.uid, args.gid)
        except OSError as exc:
            parser.exit(1, f'Cannot save reports in {directory}: {exc}\n')
    print_console(hosts, skipped, warnings, total_files, args)
    for directory in destinations:
        label = 'Current directory' if directory == current_dir else 'SFTP/output directory'
        print(f'\n{label}:')
        print(f'  HTML: {directory / "ckl_report.html"}')
        print(f'  YAML: {directory / "ckl_summary.yaml"}')
    if os.geteuid() == 0:
        print(f'Output ownership: {args.uid}:{args.gid} (permissions 0600)')
    else:
        print('Output ownership: current user (permissions 0600)')


if __name__ == '__main__':
    main()
