#!/usr/bin/env python3
"""Offline CKL findings report: colored terminal summary, YAML, and HTML history.

Requires Python 3 standard library only. Reads *.ckl from --input-dir (default .).
Use --files file1.ckl file2.ckl to include only specified checklist files.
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


def checklist_entries(istig):
    """Preserve all checklist rule statuses for historical comparisons."""
    entries = {}
    for vuln in istig.findall("./VULN"):
        values = {}
        for datum in vuln.findall("./STIG_DATA"):
            key = (datum.findtext("VULN_ATTRIBUTE") or "").strip().casefold()
            if key:
                values[key] = (datum.findtext("ATTRIBUTE_DATA") or "").strip()
        vuln_id = values.get("vuln_num") or values.get("rule_ver")
        if not vuln_id:
            continue
        severity = cat_name(vuln.findtext("SEVERITY_OVERRIDE")) or cat_name(values.get("severity"))
        title = values.get("rule_title") or values.get("group_title") or "Description unavailable"
        entries[vuln_id] = {
            "id": vuln_id, "title": " ".join(title.split()),
            "cat": severity or "Unknown",
            "status": (vuln.findtext("STATUS") or "").strip(),
        }
    return list(entries.values())


def load_checklists(folder, files=None):
    records, warnings = [], []
    paths = (files if files is not None else
             sorted(p for p in folder.iterdir()
                    if p.is_file() and p.suffix.casefold() == ".ckl"))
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
                "entries": checklist_entries(istig),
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
        chosen["history"] = [
            {
                "source": ck["source"], "version": ck["version"], "release": ck["release"],
                "mtime_ns": ck["mtime_ns"], "entries": ck["entries"],
                "findings": ck["findings"], "selected": ck is chosen,
            }
            for ck in sorted(group, key=lambda item: (item["mtime_ns"], item["source"].casefold()))
        ]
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
            text.append("        history:")
            for snapshot in ck.get("history", []):
                modified = datetime.fromtimestamp(
                    snapshot["mtime_ns"] / 1000000000
                ).astimezone().isoformat(timespec="seconds")
                text.extend([
                    f"          - file: {quoted(snapshot['source'])}",
                    f"            modified: {quoted(modified)}",
                    f"            version: {quoted(revision(snapshot))}",
                    f"            selected_for_current: {str(snapshot['selected']).lower()}",
                    f"            open: {formatted_counts(counts(snapshot['findings']))}",
                ])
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
    """Generate a self-contained, offline, single-table HTML dashboard."""
    report_hosts = []
    for host, cks in hosts.items():
        report_benchmarks = []
        for index, ck in enumerate(cks):
            full_name = ck["benchmark"]
            lower = full_name.casefold()
            if "red hat" in lower and ("linux 8" in lower or "rhel 8" in lower):
                short_name = "RHEL 8"
            elif "apache" in lower or "http server" in lower:
                short_name = "Apache"
            elif "firefox" in lower:
                short_name = "Firefox"
            else:
                short_name = full_name if len(full_name) <= 26 else full_name[:25] + "..."
            report_benchmarks.append({
                "key": str(index), "name": full_name, "short": short_name,
                "scope_key": ck["identity"], "benchmark_id": ck["benchmark_id"],
                "version": revision(ck), "source": ck["source"],
                "findings": ck["findings"],
                "history": [
                    {
                        "source": snapshot["source"],
                        "version": revision(snapshot),
                        "modified": datetime.fromtimestamp(
                            snapshot["mtime_ns"] / 1000000000
                        ).astimezone().isoformat(timespec="seconds"),
                        "selected": snapshot["selected"],
                        "counts": counts(snapshot["findings"]),
                        "entries": snapshot["entries"],
                    }
                    for snapshot in ck.get("history", [])
                ],
            })
        report_hosts.append({
            "host": host,
            "hostname": next((c["hostname"] for c in cks if c["hostname"]), ""),
            "ip": next((c["ip"] for c in cks if c["ip"]), ""),
            "benchmarks": report_benchmarks,
        })

    data = {
        "hosts": report_hosts,
        "excluded": [
            {
                "host": row["host"], "benchmark": row["benchmark"],
                "kept": row["selected"]["source"],
                "kept_version": revision(row["selected"]),
                "ignored": row["excluded"]["source"],
                "ignored_version": revision(row["excluded"]),
            } for row in skipped
        ],
        "warnings": warnings,
        "total_files": total_files,
        "generated": datetime.now().astimezone().strftime("%Y-%m-%d %H:%M %Z"),
        "policy": ("Newest file modification time" if prefer_mtime
                   else "Highest benchmark V/R, then file modification time"),
    }
    # Prevent CKL-controlled strings from terminating the inline JSON script.
    payload = (json.dumps(data, ensure_ascii=True)
               .replace("<", r"\u003c")
               .replace(">", r"\u003e")
               .replace("&", r"\u0026"))
    template = r'''<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>CKL Findings &amp; History Report</title>
<style>
:root{color-scheme:light;--bg:#f5f7fb;--white:#fff;--line:#dfe5ee;--soft:#f8fafc;--ink:#192535;--muted:#68778c;--accent:#2859a5;--accentbg:#edf4ff;--c1:#b52837;--c1bg:#fff1f1;--c2:#9a6905;--c2bg:#fff6dc;--c3:#127a91;--c3bg:#e7f6fa}
*{box-sizing:border-box}
[hidden]{display:none!important}
body{margin:0;background:var(--bg);color:var(--ink);font:14px/1.47 system-ui,-apple-system,Segoe UI,Arial,sans-serif}
button,input{font:inherit}button{cursor:pointer}
.shell{max-width:1510px;margin:0 auto;padding:30px 34px 44px}
.overline{font-weight:750;letter-spacing:.12em;color:#567196;font-size:11px;text-transform:uppercase}
h1{font-size:28px;line-height:1.1;letter-spacing:-.04em;margin:8px 0 8px}
.subtitle{color:var(--muted);font-size:13px;margin:0}
.overview{margin:25px 0 20px;display:grid;grid-template-columns:repeat(6,minmax(0,1fr));background:var(--white);border:1px solid var(--line);border-radius:10px;overflow:hidden}
.stat{padding:17px 18px;border-right:1px solid #edf0f5}
.stat:last-child{border:0}.statname{font-size:10px;text-transform:uppercase;letter-spacing:.06em;color:var(--muted);font-weight:750}
.statvalue{font-size:26px;font-weight:760;margin-top:5px;font-variant-numeric:tabular-nums}
.cat1{color:var(--c1)}.cat2{color:var(--c2)}.cat3{color:var(--c3)}
.workspace{display:grid;grid-template-columns:minmax(285px,340px) minmax(0,1fr);gap:17px;align-items:start}
.panel{background:var(--white);border:1px solid var(--line);border-radius:10px;min-width:0;overflow:hidden}
.panelhead{padding:20px 18px 11px;display:flex;justify-content:space-between;align-items:center}
.panelhead h2{font-size:16px;margin:0}.muted{color:var(--muted);font-size:12px}
.scope-controls{display:flex;align-items:end;gap:14px;flex-wrap:wrap;margin-top:22px}
.scope-controls .form-label{margin-bottom:6px}
.scope-controls select{min-width:230px;max-width:min(540px,100%);width:auto}
.scope-controls .scope-note{padding-bottom:7px;color:var(--muted);font-size:12px}
.hostsearch{display:block;width:calc(100% - 32px);margin:2px 16px 14px}
.all-host{border-bottom:1px solid var(--line);border-radius:0;margin-bottom:5px;padding-block:13px}
.hostcol{min-width:125px;max-width:180px;overflow-wrap:anywhere}
input[type=search]{border:1px solid var(--line);border-radius:7px;padding:9px 10px;background:var(--white);color:var(--ink)}
input:focus{outline:2px solid #9ab9e1;outline-offset:1px}
.listhead,.hostrow{display:grid;grid-template-columns:minmax(0,1fr) 34px 34px 34px;gap:7px;align-items:center}
.listhead{padding:10px 15px;background:var(--soft);font-weight:760;font-size:10px;letter-spacing:.05em;text-transform:uppercase;color:var(--muted);border-block:1px solid #edf0f5}
.listhead span:not(:first-child){text-align:center}
.hostlist{padding:5px 8px 10px}
.hostrow{border:0;border-left:3px solid transparent;background:transparent;border-radius:7px;width:100%;padding:12px 8px;text-align:left;color:var(--ink)}
.hostrow:hover{background:#f5f8fc}.hostrow.selected{background:var(--accentbg);border-left-color:var(--accent)}
.hostrow strong{display:block;font-size:13px;white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
.hostrow small{display:block;color:var(--muted);font-size:11px}
.num{text-align:center;font-weight:740;font-variant-numeric:tabular-nums}
.empty{padding:21px;color:var(--muted)}
.detailhead{padding:22px 22px 18px}
.eyebrow{color:var(--muted);font-size:10px;font-weight:750;text-transform:uppercase;letter-spacing:.08em}
.titleline{display:flex;justify-content:space-between;gap:12px;align-items:center}
.hosttitle{font-size:23px;letter-spacing:-.035em;margin:6px 0}
.chip{padding:5px 8px;background:var(--soft);border:1px solid var(--line);border-radius:6px;font-size:12px;font-weight:740}
.tabs{display:flex;gap:4px;overflow-x:auto;border-bottom:1px solid var(--line);padding:0 15px}
.tab{border:0;background:transparent;color:var(--muted);padding:11px 12px;white-space:nowrap;border-bottom:3px solid transparent;font-size:12px;font-weight:700}
.tab:hover{color:var(--ink)}.tab.active{color:var(--accent);border-bottom-color:var(--accent)}
.tabcount{font-size:11px;color:#8d99ab;margin-left:5px}
.toolbar{padding:17px 18px 12px;display:flex;align-items:center;justify-content:space-between;gap:10px}
.toolbar strong{font-size:15px}
.filters{padding:0 18px 14px;display:flex;flex-wrap:wrap;align-items:center;gap:10px}
.rulefilter{flex:1;min-width:190px}
.catfilters{display:flex;background:var(--soft);border:1px solid var(--line);padding:3px;border-radius:7px;gap:2px}
.catfilters button{border:0;background:transparent;padding:6px 9px;border-radius:5px;font-size:12px;color:var(--muted);font-weight:720}
.catfilters button.active{background:var(--white);box-shadow:0 1px 4px #0001;color:var(--ink)}
.tablescroll{overflow-x:auto}
table{border-collapse:collapse;width:100%;font-size:12.5px}
th,td{text-align:left;vertical-align:top;padding:10px 17px;border-bottom:1px solid #edf0f5}
th{background:var(--soft);font-size:10px;letter-spacing:.06em;text-transform:uppercase;color:var(--muted)}
.idcol{min-width:115px;width:115px;white-space:nowrap;font-family:Consolas,ui-monospace,monospace;font-weight:740}
.benchcol{min-width:110px;width:115px;color:#536882}
.group td{background:var(--soft);border-top:1px solid var(--line);border-bottom:1px solid var(--line);padding:10px 17px}
.group-band{display:flex;align-items:center;justify-content:space-between;gap:10px;flex-wrap:wrap}
.group-label{display:inline-flex;align-items:center;gap:9px;font-size:12px;font-weight:800;color:var(--ink);white-space:nowrap}
.group-indicator{width:4px;height:16px;border-radius:3px;background:var(--muted);display:inline-block;flex:none}
.group-indicator.cat1{background:var(--c1)}.group-indicator.cat2{background:var(--c2)}.group-indicator.cat3{background:var(--c3)}
.group-count{color:var(--muted);font-size:11px;font-weight:650;white-space:nowrap;font-variant-numeric:tabular-nums}
.detailfoot{background:var(--soft);color:var(--muted);padding:13px 18px;font-size:11px}
.auditbar{display:flex;justify-content:space-between;gap:12px;align-items:center;flex-wrap:wrap;margin-top:20px;color:var(--muted);font-size:12px}
.auditbutton{border:0;background:transparent;color:var(--accent);font-weight:730;padding:5px 0}
.auditpanel{margin-top:12px;padding:17px;background:var(--white);border:1px solid var(--line);border-radius:9px}
.auditpanel h3{margin:10px 0 7px;font-size:14px}.auditpanel ul{padding-left:22px;margin:5px 0 15px}
.auditpanel li{margin:4px 0;overflow-wrap:anywhere}.auditpanel[hidden]{display:none}
footer{color:var(--muted);font-size:11px;margin-top:22px}
@media(max-width:1020px){.overview{grid-template-columns:repeat(3,1fr)}.stat:nth-child(3){border:0}.stat:nth-child(-n+3){border-bottom:1px solid var(--line)}.workspace{grid-template-columns:285px minmax(0,1fr)}}
@media(max-width:730px){.shell{padding:16px 11px}.workspace{grid-template-columns:1fr}.overview{grid-template-columns:repeat(3,minmax(0,1fr))}.stat{padding:12px}.statvalue{font-size:22px}.tabs{padding:0 7px}th,td{padding:9px 11px}.benchcol{display:none}}

/* History mode: flat layout, one comparison table, no nested cards */
.mode-tabs{display:flex;gap:24px;padding:0 20px;border-block:1px solid var(--line);background:#fcfdff}
.mode-tab{border:0;border-bottom:3px solid transparent;background:transparent;padding:12px 2px 11px;font-size:13px;font-weight:760;color:var(--muted)}
.mode-tab.active{border-bottom-color:var(--accent);color:var(--accent)}
.history-inner{padding:20px 20px 0}
.history-top{display:flex;justify-content:space-between;align-items:end;gap:15px;flex-wrap:wrap}
.history-top h3{margin:4px 0;font-size:17px}
.history-top p{margin:0;color:var(--muted);font-size:12px}
.history-nav{display:flex;align-items:center;gap:10px;flex-wrap:wrap;margin-top:13px}
.history-nav button{border:1px solid var(--line);border-radius:6px;padding:6px 10px;background:var(--white);color:var(--accent);font-weight:700;font-size:12px}
.history-nav button:disabled{opacity:.42;cursor:not-allowed}
.form-label{color:var(--muted);display:block;font-size:10px;font-weight:760;text-transform:uppercase;letter-spacing:.07em;margin-bottom:5px}
select{font:inherit;border:1px solid var(--line);background:var(--white);color:var(--ink);border-radius:7px;padding:8px;max-width:100%}
.timeline-title{display:flex;justify-content:space-between;gap:10px;align-items:center;margin:20px 0 4px}
.timeline{display:flex;gap:8px;align-items:stretch;overflow-x:auto;padding:8px 1px 15px}
.timepoint{min-width:125px;flex:1;max-width:220px;text-align:left;border:1px solid transparent;border-radius:8px;background:transparent;padding:9px;color:var(--ink)}
.timepoint:hover{background:var(--soft)}.timepoint.active{background:var(--accentbg);border-color:#abc5e9}
.timepoint .dot{height:12px;width:12px;background:#fff;border:3px solid var(--accent);border-radius:50%;display:block;margin:0 0 10px 2px}
.timepoint .date{display:block;font-weight:770;font-size:12px}.timepoint .version{display:block;font-size:11px;color:var(--muted)}
.timepoint .amount{display:block;font-size:20px;font-weight:780;margin:8px 0 6px}
.timepoint .meter{height:6px;border-radius:4px;background:#e9edf2;display:flex;overflow:hidden}
.meter span{display:block;height:6px}.meter .cat1{background:#bf3542}.meter .cat2{background:#d9a039}.meter .cat3{background:#4fa5b7}
.compare-chooser{display:flex;align-items:end;gap:10px;flex-wrap:wrap;padding:16px 0 14px;border-top:1px solid var(--line)}
.compare-chooser select{min-width:160px;max-width:230px}.compare-arrow{font-size:18px;font-weight:750;padding-bottom:7px;color:var(--muted)}
.compare-info{font-size:11px;color:var(--muted);max-width:250px;align-self:center}
.change-stats{display:grid;grid-template-columns:repeat(4,minmax(0,1fr));border:1px solid var(--line);border-radius:8px;overflow:hidden;margin:5px 0 12px}
.change-stat{padding:12px;border-right:1px solid var(--line)}.change-stat:last-child{border:0}
.change-stat label{display:block;font-size:10px;color:var(--muted)}.change-stat strong{display:block;font-size:22px;margin-top:3px}
.change-stat.new strong{color:var(--c1)}.change-stat.closed strong{color:#2b7b54}.change-stat.persist strong{color:#4b678e}.change-stat.missing strong{color:#9f721d}
.history-explain{font-size:11px;color:var(--muted);line-height:1.5}
.change-toolbar{display:flex;justify-content:space-between;align-items:center;gap:10px;flex-wrap:wrap;padding:10px 18px 14px}
.change-filters{display:flex;gap:4px;flex-wrap:wrap}
.change-filters button{border:1px solid var(--line);border-radius:6px;padding:6px 8px;background:var(--white);font-size:11px;font-weight:730;color:var(--muted)}
.change-filters button.active{background:var(--accentbg);color:var(--accent);border-color:#aac7ee}
.statuschip{display:inline-block;white-space:nowrap;border-radius:5px;padding:3px 7px;font-size:11px;font-weight:750}
.statuschip.new{background:var(--c1bg);color:var(--c1)}.statuschip.closed{background:#e7f7ee;color:#286b49}
.statuschip.persist{background:#eef3fb;color:#4b6688}.statuschip.missing{background:var(--c2bg);color:#876320}
.history-table .idcol{min-width:115px;white-space:nowrap}.history-table .statuscol{min-width:125px;white-space:nowrap}
.history-table .catcol{min-width:64px;white-space:nowrap}.history-note{padding:12px 18px;font-size:11px;color:var(--muted);background:var(--soft)}
@media(max-width:1100px){.change-stats{grid-template-columns:repeat(2,1fr)}.change-stat:nth-child(2){border:0}.change-stat:nth-child(-n+2){border-bottom:1px solid var(--line)}}
@media(max-width:730px){.history-inner{padding:15px}.change-stats{grid-template-columns:repeat(2,1fr)}.mode-tabs{padding:0 13px}.compare-chooser select{min-width:120px}}

/* Compact asset counts and hover / click host details */
.assetcol{min-width:126px;width:126px;white-space:nowrap;text-align:center!important}
.aggregate-help{padding:0 18px 13px;font-size:11px}
.assetcount{display:inline-flex;align-items:center;gap:7px;border-radius:7px;padding:5px 9px;border:1px solid var(--line);color:var(--accent);background:var(--white);font-weight:800;font-variant-numeric:tabular-nums;font-size:12px;white-space:nowrap}
.assetcount:hover,.assetcount:focus-visible,.assetcount.is-open{background:var(--accentbg);border-color:var(--accent);outline:none}
.assetcount svg{width:13px;height:13px;stroke:currentColor;stroke-width:2;fill:none}
.asset-popover{position:fixed;z-index:1000;max-width:calc(100vw - 20px);width:306px;background:var(--white);border:1px solid var(--line);border-radius:12px;box-shadow:0 14px 40px rgba(20,36,60,.20);padding:0;overflow:hidden}
.asset-popover[hidden]{display:none!important}
.pop-header{padding:14px 16px 12px;border-bottom:1px solid var(--line);display:flex;align-items:flex-start;justify-content:space-between;gap:10px;background:var(--soft)}
.pop-kicker{color:var(--muted);text-transform:uppercase;letter-spacing:.09em;font-weight:800;font-size:10px}
.pop-title{font-size:15px;font-weight:790;margin-top:3px}
.pop-close{padding:3px 6px;background:transparent;border:0;color:var(--muted);font-size:19px;line-height:1.2;border-radius:5px}
.pop-close:hover{background:var(--accentbg);color:var(--ink)}
.pop-list{list-style:none;margin:0;padding:7px 14px 9px;max-height:min(285px,50vh);overflow-y:auto}
.pop-list li{padding:9px 2px;display:flex;gap:11px;align-items:center;border-bottom:1px solid var(--line)}
.pop-list li:last-child{border:0}
.pop-avatar{width:32px;height:32px;flex:0 0 32px;border-radius:9px;color:var(--accent);background:var(--accentbg);display:grid;place-items:center;font-size:12px;font-weight:850}
.pop-assetname{font-weight:710;font-size:12px;line-height:1.15;overflow-wrap:anywhere}
.pop-assetip{font-family:ui-monospace,Consolas,monospace;color:var(--muted);font-size:11px;margin-top:3px}
.pop-foot{padding:10px 15px;font-size:10.5px;color:var(--muted);background:var(--soft);border-top:1px solid var(--line)}
@media(max-width:730px){.assetcol{min-width:103px;width:103px}.assetcount{padding:4px 6px}.pop-list{max-height:220px}}

/* Color variables used for a self-contained, offline light/dark mode. */
:root{--divider:#edf0f5;--hover:#f5f8fc;--benchtext:#536882;--shadow:0 14px 40px rgba(20,36,60,.20)}
:root[data-theme="dark"]{
 color-scheme:dark;
 --bg:#0b1422;--white:#131f30;--soft:#19283b;--line:#304157;
 --divider:#25374b;--ink:#eaf2fb;--muted:#9fb1c6;--accent:#9abfff;
 --accentbg:#203953;--hover:#1e3046;--benchtext:#a2b7d0;
 --c1:#ff9ea5;--c1bg:#4b242f;--c2:#f4ce76;--c2bg:#433820;
 --c3:#91d8e9;--c3bg:#184451;--shadow:0 15px 50px rgba(0,0,0,.45)
}
header{display:flex;align-items:flex-start;justify-content:space-between;gap:18px}
.theme-toggle{display:inline-flex;align-items:center;gap:9px;white-space:nowrap;padding:9px 12px;border:1px solid var(--line);border-radius:8px;background:var(--white);color:var(--ink);font-weight:690;font-size:12px}
.theme-toggle:hover,.theme-toggle:focus-visible{background:var(--hover)}
.theme-toggle svg{height:16px;width:16px;stroke:currentColor;fill:none;stroke-width:1.7;stroke-linecap:round;stroke-linejoin:round}
:root[data-theme="dark"] .overline{color:#b7c7dd}
:root[data-theme="dark"] .stat{border-right-color:var(--divider)}
:root[data-theme="dark"] .listhead{border-color:var(--divider)}
:root[data-theme="dark"] .hostrow:hover{background:var(--hover)}
:root[data-theme="dark"] .tabcount{color:#aabbd0}
:root[data-theme="dark"] th,:root[data-theme="dark"] td{border-bottom-color:var(--divider)}
:root[data-theme="dark"] .benchcol{color:var(--benchtext)}
:root[data-theme="dark"] .mode-tabs{background:var(--soft)}
:root[data-theme="dark"] .timepoint:hover{background:var(--hover)}
:root[data-theme="dark"] .timepoint.active{border-color:#6283ac}
:root[data-theme="dark"] .timepoint .dot{background:var(--white)}
:root[data-theme="dark"] .timepoint .meter{background:#2d4055}
:root[data-theme="dark"] .change-filters button.active{border-color:var(--accent)}
:root[data-theme="dark"] .change-stat.closed strong{color:#9ad8b7}
:root[data-theme="dark"] .change-stat.persist strong{color:#aac5ed}
:root[data-theme="dark"] .change-stat.missing strong{color:#f2d58a}
:root[data-theme="dark"] .statuschip.closed{background:#204537;color:#9ad8b7}
:root[data-theme="dark"] .statuschip.persist{background:#29415b;color:#a9c3ed}
:root[data-theme="dark"] .statuschip.missing{background:#443721;color:#f2d58a}
:root[data-theme="dark"] .asset-popover{box-shadow:var(--shadow)}
:root[data-theme="dark"] input,:root[data-theme="dark"] select{color:var(--ink);background:var(--white)}
@media(max-width:730px){header{flex-wrap:wrap}.theme-toggle{padding:7px 10px}}

/* Manual remediation tracker, status indications and batch editing */
:root{--work-done:#eaf7ed;--work-reboot:#fff4df;--work-partial:#f1f9f0;--work-green:#3b9d69;--work-amber:#c79136;--work-ink:#256e46;--work-amber-ink:#97621d}
:root[data-theme="dark"]{--work-done:#19392c;--work-reboot:#44351e;--work-partial:#24392d;--work-green:#6ec392;--work-amber:#e3b66c;--work-ink:#a4e8be;--work-amber-ink:#f1d39a}
.work-banner{background:var(--white);border:1px solid var(--line);border-radius:10px;padding:18px 22px;margin:0 0 20px}
.work-title{display:flex;align-items:baseline;gap:12px;flex-wrap:wrap;margin-bottom:13px}.work-title strong{font-size:16px}
.work-kicker{background:var(--work-done);color:var(--work-ink);border-radius:5px;padding:3px 7px;font-size:10px;letter-spacing:.05em;font-weight:820}
.work-layout{display:grid;grid-template-columns:minmax(260px,1.3fr) minmax(250px,1fr) auto;align-items:center;gap:24px}
.work-totals{display:flex;justify-content:space-between;margin-bottom:7px;gap:10px;font-size:13px}.work-track{height:9px;border-radius:9px;background:var(--line);overflow:hidden}
.work-fill{height:100%;background:linear-gradient(90deg,#329660,#7fce9d);width:0;transition:width .15s}
.work-foot{color:var(--muted);font-size:11px;margin-top:7px}
.work-metrics{display:grid;grid-template-columns:repeat(3,minmax(75px,1fr));gap:8px}
.work-metrics>div{display:grid;grid-template-columns:9px 1fr;column-gap:7px;align-items:center}
.work-metrics strong{font-size:20px;font-variant-numeric:tabular-nums}.work-metrics small{grid-column:2;color:var(--muted);font-size:10px}
.work-dot{width:8px;height:8px;border-radius:50%}.work-dot.done{background:#54a87a}.work-dot.reboot{background:var(--work-amber)}.work-dot.todo{background:#9daabc}
.work-actions{display:flex;align-items:center;justify-content:flex-end;gap:7px;max-width:270px;flex-wrap:wrap}
.work-action,.bulk-actions button{background:var(--white);color:var(--ink);border:1px solid var(--line);border-radius:7px;padding:8px 10px;font-size:11px;font-weight:710}
.work-action:hover,.bulk-actions button:hover:not(:disabled){background:var(--accentbg);border-color:var(--accent)}
.work-save-status{font-size:10.5px;color:var(--muted);width:100%;text-align:right}
.work-note{font-weight:500;color:var(--muted);font-size:11px}
.work-filter{min-width:148px;font-size:11px;padding:8px}
.bulk-toolbar{display:flex;align-items:center;gap:11px;flex-wrap:wrap;background:var(--soft);padding:9px 18px;border-block:1px solid var(--line)}
.select-visible{display:inline-flex;align-items:center;gap:6px;cursor:pointer;font-size:11px;font-weight:730;white-space:nowrap}
.bulk-count{color:var(--muted);font-size:11px}.bulk-actions{margin-left:auto;display:flex;gap:6px;flex-wrap:wrap}
.bulk-actions button{padding:6px 8px}.bulk-actions button:disabled{opacity:.4;cursor:not-allowed}
input[type=checkbox]{accent-color:#2f9663;width:16px;height:16px;vertical-align:middle;cursor:pointer}
.selectcol{width:38px;min-width:38px;text-align:center!important;padding-inline:8px!important}
.donecol{width:113px;min-width:105px;white-space:nowrap;text-align:center!important}
.rebootcol{width:128px;min-width:115px;white-space:nowrap;text-align:center!important}
.status-toggle{display:inline-flex;align-items:center;justify-content:center;gap:6px;font-size:11px;white-space:nowrap;cursor:pointer}
.status-toggle span{color:var(--muted);font-size:11px;font-variant-numeric:tabular-nums;font-weight:720}
tr.work-done>td{background:var(--work-done)!important}
tr.work-reboot>td{background:var(--work-reboot)!important}
tr.work-partial>td{background:var(--work-partial)!important}
tr.work-done>td:first-child{box-shadow:inset 4px 0 var(--work-green)}
tr.work-reboot>td:first-child{box-shadow:inset 4px 0 var(--work-amber)}
tr.work-partial>td:first-child{box-shadow:inset 4px 0 #93bd91}
.pop-checks{display:flex;gap:14px;align-items:center;flex-wrap:wrap;margin:8px 0 0 43px;font-size:11px}
.pop-checks label{display:inline-flex;align-items:center;gap:5px;cursor:pointer}
.pop-checks input[type=checkbox]{width:15px;height:15px}
.pop-list li{display:block}.pop-identity{display:flex;align-items:center;gap:11px}
.pop-assetstate{margin-left:43px;font-size:10px;color:var(--muted);margin-top:3px}
.asset-popover{width:340px}
.sr-only{position:absolute;width:1px;height:1px;overflow:hidden;clip:rect(0,0,0,0);white-space:nowrap}
@media(max-width:1350px){.work-layout{grid-template-columns:1fr 1fr}.work-actions{grid-column:1/-1;max-width:none;justify-content:flex-start}.work-save-status{width:auto;text-align:left}}
@media(max-width:750px){.work-banner{padding:14px}.work-layout{grid-template-columns:1fr}.work-actions{grid-column:auto}.bulk-actions{margin-left:0}th,td{padding-inline:10px}.donecol{min-width:100px}.rebootcol{min-width:110px}}

/* Sortable findings: categorical grouping or a globally sorted severity-labeled table. */
.sort-toolbar{padding:10px 18px;display:flex;align-items:center;gap:12px;flex-wrap:wrap;border-top:1px solid var(--line);border-bottom:1px solid var(--line);background:var(--soft)}
.sort-toolbar .group-toggle{display:inline-flex;align-items:center;gap:8px;font-size:12px;font-weight:780;white-space:nowrap;cursor:pointer}
.group-toggle input{accent-color:var(--accent);width:16px;height:16px;cursor:pointer}
.sort-help{flex:1;min-width:190px;color:var(--muted);font-size:11px}
.sort-status{display:inline-flex;align-items:center;border:1px solid var(--line);border-radius:6px;background:var(--white);padding:5px 9px;color:var(--accent);font-size:10.5px;font-weight:740;white-space:nowrap}
table thead th.sortable-th{padding:0!important}
.sort-head{display:inline-flex;justify-content:space-between;align-items:center;gap:8px;width:100%;height:100%;padding:11px 13px 11px 17px;background:transparent;border:0;text-align:left;color:inherit;text-transform:uppercase;letter-spacing:inherit;font-size:inherit;font-weight:inherit;cursor:pointer;white-space:nowrap}
.sort-head:hover{color:var(--accent);background:var(--accentbg)}
.sort-head:focus-visible{outline:2px solid var(--accent);outline-offset:-3px}
.sort-arrow{display:inline-block;min-width:13px;text-align:right;font-weight:900;font-size:15px;line-height:1;color:var(--muted)}
th[aria-sort="ascending"] .sort-arrow,th[aria-sort="descending"] .sort-arrow{color:var(--accent)}
th.severitycol,td.severitycol{min-width:69px;width:69px;padding-inline:10px;white-space:nowrap;text-align:center!important}
.sev-tag{display:inline-flex;align-items:center;justify-content:center;border-radius:5px;padding:4px 7px;font-size:10px;font-weight:850;line-height:1.2;white-space:nowrap}
.sev-tag.cat1{color:var(--c1);background:var(--c1bg)}
.sev-tag.cat2{color:var(--c2);background:var(--c2bg)}
.sev-tag.cat3{color:var(--c3);background:var(--c3bg)}
tr.flat-cat1:not(.work-done):not(.work-reboot):not(.work-partial)>td:first-child{box-shadow:inset 3px 0 var(--c1)}
tr.flat-cat2:not(.work-done):not(.work-reboot):not(.work-partial)>td:first-child{box-shadow:inset 3px 0 var(--c2)}
tr.flat-cat3:not(.work-done):not(.work-reboot):not(.work-partial)>td:first-child{box-shadow:inset 3px 0 var(--c3)}
@media(max-width:1000px){.sort-toolbar{padding-inline:12px}.sort-head{padding-inline:10px}}

/* Compact application shell: one sidebar for scope and one continuous workspace. */
.shell{max-width:none;margin:0;padding:0}
.shell>header{min-height:60px;padding:11px 22px;border-bottom:1px solid var(--line);background:var(--white);align-items:center}
.shell>header h1{font-size:23px;letter-spacing:-.025em;line-height:1.2;margin:0}
.app-layout{display:grid;grid-template-columns:minmax(275px,340px) minmax(0,1fr);min-height:calc(100vh - 60px)}
.scope-sidebar{min-width:0;border-right:1px solid var(--line);background:var(--white);padding:18px 13px 20px;position:sticky;top:0;align-self:start;max-height:calc(100vh - 60px);overflow-y:auto;scrollbar-width:thin}
.scope-title{font-size:18px;letter-spacing:-.025em;margin:0 7px 16px}
.scope-field{margin:0 6px 16px}
.scope-field .form-label{font-size:11px;margin-bottom:5px}
.scope-field select{width:100%;max-width:100%;padding:10px 12px}
.scope-host-heading{display:flex;align-items:center;flex-wrap:wrap;gap:6px;margin:0 5px 10px;font-size:12px}
.scope-host-heading>strong{font-size:12px}
.scope-selected-count{color:var(--muted);font-size:11px;margin-left:auto}
.scope-host-actions{display:flex;gap:9px;align-items:center;flex:0 0 auto}
.scope-host-actions button{padding:2px 1px;background:transparent;border:0;color:var(--accent);font-size:11px;cursor:pointer}
.scope-host-actions button:hover:not(:disabled){text-decoration:underline}
.scope-host-actions button:focus-visible,.host-open:focus-visible,.all-host-view:focus-visible{outline:2px solid var(--accent);outline-offset:2px}
.scope-host-actions button:disabled{opacity:.38;cursor:default}
.scope-sidebar .hostsearch{width:calc(100% - 12px);margin:0 6px 12px;display:block}
.scope-sidebar .hostlist{padding:0;margin:0}
.all-host-view{display:flex;width:100%;align-items:center;justify-content:space-between;gap:12px;padding:11px 12px;text-align:left;background:transparent;color:var(--ink);border:0;border-left:4px solid transparent;border-radius:3px;font-size:12px;font-weight:760}
.all-host-view small{font-size:10px;color:var(--muted);font-weight:550;white-space:nowrap}
.all-host-view.selected{background:var(--accentbg);border-left-color:var(--accent)}
.all-host-view:hover{background:var(--hover)}
.host-table-labels,.host-entry{display:grid;grid-template-columns:21px minmax(0,1fr) repeat(3,26px);gap:5px;align-items:center}
.host-table-labels{color:var(--muted);font-size:9px;font-weight:780;letter-spacing:.04em;padding:11px 4px 8px;border-bottom:1px solid var(--line)}
.host-table-labels>span:first-child{grid-column:1 / 3;text-align:left}
.host-table-labels>span:not(:first-child){text-align:center;white-space:nowrap}
.host-entry{min-height:83px;border-bottom:1px solid var(--line);padding:11px 4px}
.host-entry.viewing{background:var(--accentbg);box-shadow:inset 3px 0 var(--accent)}
.host-entry.excluded:not(.viewing){opacity:.64}
.host-include{margin:0;justify-self:center;accent-color:var(--accent)}
.host-open{min-width:0;max-width:100%;text-align:left;display:block;border:0;background:transparent;color:var(--ink);padding:0 2px;cursor:pointer}
.host-open strong{display:block;font-size:12px;color:var(--accent);text-decoration:underline;text-underline-offset:2px;overflow-wrap:anywhere;line-height:1.3}
.host-open small{display:block;color:var(--muted);font-size:11px;line-height:1.5;overflow-wrap:anywhere}
.host-open .host-progress{font-size:10px}
.host-cat{font-size:13px;text-align:center;font-weight:800;font-variant-numeric:tabular-nums}
.host-cat.cat1{color:var(--c1)}.host-cat.cat2{color:var(--c2)}.host-cat.cat3{color:var(--c3)}
.scope-footer{font-size:10px;line-height:1.5;color:var(--muted);margin:14px 6px 0}
.work-area{min-width:0;padding:0 18px 30px}
.work-area .mode-tabs{border:0;border-bottom:1px solid var(--line);padding:0 6px;background:transparent;gap:18px}
.work-area .mode-tab{font-size:13px;font-weight:750;padding:14px 5px 12px;line-height:1.3}
.work-area .detailhead{padding:8px 10px 7px;display:flex;align-items:center;gap:10px;flex-wrap:wrap;border-bottom:1px solid var(--line)}
.work-area .detailhead .eyebrow{font-size:10px;line-height:1.2}
.work-area .detailhead .titleline{gap:8px;align-items:baseline}
.work-area .detailhead .hosttitle{margin:0;font-size:14px;letter-spacing:0}
.work-area .detailhead .chip{border:0;background:transparent;padding:0;font-size:11px;color:var(--muted);font-weight:650}
.work-area .detailhead .muted{font-size:11px}
.work-area .overview{display:grid;grid-template-columns:repeat(6,minmax(0,1fr));gap:0;margin:0;padding:6px 0 8px;border:0;border-bottom:1px solid var(--line);border-radius:0;background:transparent}
.work-area .stat{min-width:0;display:flex;justify-content:center;align-items:baseline;gap:10px;border:0;border-right:1px solid var(--line);padding:9px 12px}
.work-area .stat:last-child{border-right:0}
.work-area .statname{font-size:11px;white-space:nowrap;text-transform:none;letter-spacing:0;font-weight:680}
.work-area .statvalue{font-size:19px;margin:0;line-height:1.15}
.work-area .work-banner{margin:0;border:0;border-bottom:1px solid var(--line);border-radius:0;padding:12px 10px 14px;background:transparent}
.work-area .work-title{gap:9px;align-items:baseline;margin-bottom:9px}
.work-area .work-title strong{font-size:14px}
.work-area .work-kicker{font-size:9px;letter-spacing:.015em;padding:3px 6px}
.work-area .work-layout{display:grid;grid-template-columns:minmax(210px,1.35fr) minmax(240px,1fr) auto;gap:17px;align-items:center}
.work-area .work-totals{font-size:12px;margin-bottom:7px}
.work-area .work-track{height:8px}
.work-area .work-metrics{gap:9px;grid-template-columns:repeat(3,minmax(65px,1fr))}
.work-area .work-metrics strong{font-size:16px}
.work-area .work-metrics small{font-size:10px;line-height:1.3}
.work-area .work-actions{grid-column:auto;max-width:340px;justify-content:flex-end}
.work-area .work-action{font-size:11px;padding:6px 9px;white-space:nowrap}
.work-area .work-save-status{font-size:10px;max-width:340px}
.work-area .tabs{margin:0;border-bottom:1px solid var(--line);padding:0 8px}
.work-area .tab{padding:9px 10px}
.work-area .aggregate-help{padding:8px 10px 4px;font-size:11px;color:var(--muted)}
.work-area .filters{padding:10px 8px 8px;gap:10px;display:flex;align-items:center;flex-wrap:wrap}
.work-area .rulefilter{flex:1 1 280px;min-width:210px}
.work-area .work-filter{min-width:160px}
.work-area .catfilters{flex:0 0 auto}
.work-area .sort-toolbar{border-top:0;border-bottom:1px solid var(--line);background:transparent;padding:8px 10px;gap:12px}
.work-area .sort-status{font-size:10px;padding:4px 9px}
.work-area .results-count{margin-left:auto;font-size:11px}
.work-area .bulk-toolbar{background:transparent;padding:8px 10px;gap:10px}
.work-area .bulk-actions{gap:6px}
.work-area .bulk-actions button{padding:6px 9px}
.work-area .tablescroll{overflow-x:auto;min-width:0}
.work-area table{table-layout:auto;width:100%;border-collapse:collapse}
.work-area th,.work-area td{padding:9px 10px}
.work-area th{font-size:10px;vertical-align:middle}
.work-area td{font-size:12px;line-height:1.45}
.work-area td.idcol,.work-area th.idcol{min-width:110px;width:110px;white-space:nowrap}
.work-area th.selectcol,.work-area td.selectcol{min-width:34px;width:34px;padding-inline:6px!important}
.work-area th.assetcol,.work-area td.assetcol{min-width:118px;width:118px}
.work-area th.donecol,.work-area td.donecol{min-width:94px;width:94px}
.work-area th.rebootcol,.work-area td.rebootcol{min-width:120px;width:120px}
.work-area th.benchcol,.work-area td.benchcol{min-width:90px;width:98px}
.work-area table td:not(.idcol):not(.assetcol):not(.donecol):not(.rebootcol):not(.benchcol):not(.selectcol):not(.severitycol):not(.catcol):not(.statuscol){overflow-wrap:break-word;min-width:210px}
.work-area .sort-head{padding:10px 9px}
.work-area .group td{padding:7px 11px}
.work-area .group-band{gap:12px}
.work-area .group-label{font-size:11px}
.work-area .group-indicator{height:13px}
.work-area .group-count{font-size:10px}
.work-area .detailfoot{display:none}
.work-area .history-inner{padding:16px 10px 0}
.work-area .history-top p{margin:0}
.work-area .auditbar{border-top:1px solid var(--line);padding:11px 5px 0}
.work-area .auditbar .muted{font-size:10px}
.work-area footer{padding:0 6px;font-size:10px}
@media(max-width:1350px){
 .work-area .work-layout{grid-template-columns:1.15fr 1fr}
 .work-area .work-actions{grid-column:1/-1;max-width:none;justify-content:flex-start}
 .work-area .work-save-status{width:auto;text-align:left}
 .work-area .overview{grid-template-columns:repeat(3,minmax(0,1fr))}
 .work-area .stat:nth-child(3){border-right:0}
 .work-area .stat:nth-child(-n+3){border-bottom:1px solid var(--line)}
}
@media(max-width:940px){
 .app-layout{grid-template-columns:275px minmax(0,1fr)}
 .work-area{padding-inline:10px}
 .work-area .overview{grid-template-columns:repeat(2,minmax(0,1fr))}
 .work-area .stat:nth-child(3){border-right:1px solid var(--line)}
 .work-area .stat:nth-child(even){border-right:0}
 .work-area .stat:nth-child(-n+4){border-bottom:1px solid var(--line)}
 .work-area .work-layout{grid-template-columns:1fr}
 .work-area .work-actions{grid-column:auto;justify-content:flex-start}
}
@media(max-width:720px){
 .shell>header{padding:12px 14px}
 .app-layout{grid-template-columns:minmax(0,1fr)}
 .scope-sidebar{position:static;max-height:340px;overflow-y:auto;border-right:0;border-bottom:1px solid var(--line);padding:12px}
 .work-area{padding:0 10px 24px}
 .work-area .work-layout{grid-template-columns:1fr}
 .work-area .overview{grid-template-columns:repeat(3,minmax(0,1fr))}
 .work-area .stat:nth-child(3){border-right:0}
 .work-area .stat:nth-child(2n){border-right:1px solid var(--line)}
 .work-area .stat:nth-child(3n){border-right:0}
 .work-area .stat:nth-child(-n+3){border-bottom:1px solid var(--line)}
}
/* Keep all findings columns available on narrow screens with horizontal scroll. */
@media(max-width:730px){
 .work-area th.benchcol,.work-area td.benchcol{display:table-cell}
 .work-area table td:not(.idcol):not(.assetcol):not(.donecol):not(.rebootcol):not(.benchcol):not(.selectcol):not(.severitycol):not(.catcol):not(.statuscol){min-width:245px}
}

/* Final density pass: keep context beside tabs; prioritize the findings table. */
.work-area .mode-tabs{display:flex;align-items:center;flex-wrap:wrap;gap:16px;min-height:50px;padding:0 6px}
.work-area .mode-tab{padding:13px 4px 11px}
.work-area .detailhead{margin-left:auto;display:flex;flex-wrap:wrap;align-items:baseline;gap:7px;border:0;padding:0 0 2px;max-width:55%}
.work-area .detailhead .eyebrow{font-size:9px}
.work-area .detailhead .hosttitle{font-size:13px}
.work-area .detailhead .chip{font-size:10px}
.work-area .detailhead .muted{font-size:10px}
.work-area .overview{padding:1px 0 4px}
.work-area .stat{padding:7px 9px}
.work-area .statvalue{font-size:18px}
.work-area .work-banner{padding:8px 9px 10px}
.work-area .work-title{margin-bottom:5px}
.work-area .work-title strong{font-size:13px}
.work-area .work-metrics strong{font-size:15px}
.work-area .aggregate-help{padding:4px 9px 2px}
.work-area .filters{padding:7px 8px 6px}
.work-area .sort-toolbar{padding:5px 10px}
.work-area .bulk-toolbar{padding:5px 10px}
.work-area table th,.work-area table td{padding-top:8px;padding-bottom:8px}
.work-area .group td{padding-top:5px;padding-bottom:5px}
@media(max-width:950px){
 .work-area .detailhead{margin-left:0;max-width:100%;flex-basis:100%;padding:4px 1px}
}
</style></head><body>
<div class="shell">
<header><div><h1>CKL findings &amp; history</h1></div>
<button type="button" id="themeToggle" class="theme-toggle" aria-label="Switch to dark mode" aria-pressed="false">
 <svg viewBox="0 0 24 24" aria-hidden="true"><path d="M20 15.4A8.5 8.5 0 0 1 8.6 4 8.5 8.5 0 1 0 20 15.4Z"/></svg>
 <span id="themeToggleLabel">Dark mode</span>
</button></header>
<div class="app-layout">
 <aside class="scope-sidebar" aria-label="Benchmark and host scope">
  <h2 class="scope-title">Scope</h2>
  <div class="scope-field"><label class="form-label" for="globalBenchmark">Benchmark</label>
   <select id="globalBenchmark" aria-label="Filter hosts and findings by STIG benchmark"></select>
  </div>
  <span class="sr-only" id="scopeHint"></span>
  <div class="scope-host-heading">
   <strong>Hosts (OR)</strong>
   <span id="includedCount" class="scope-selected-count">0 selected</span>
   <div class="scope-host-actions">
    <button type="button" id="selectAllHosts" title="Include every host matching the benchmark">Select all</button>
    <button type="button" id="clearHosts" title="Exclude every host from the combined findings view">Clear</button>
   </div>
  </div>
  <input id="hostsearch" class="hostsearch" type="search" placeholder="Filter hostname or IP…" aria-label="Search host list without changing included hosts">
  <div class="hostlist" id="hostlist"></div>
  <div class="scope-footer"><span id="hostcount"></span> displayed · Inclusion checkboxes affect the portfolio; hostnames open individual views.</div>
 </aside>
 <main class="work-area">
 <div class="mode-tabs" role="tablist" aria-label="Report view">
  <button class="mode-tab active" id="modeCurrent" type="button" role="tab" aria-selected="true">Current findings</button>
  <button class="mode-tab" id="modeHistory" type="button" role="tab" aria-selected="false">History &amp; changes</button>
  <div class="detailhead"><div class="eyebrow" id="selectionLabel">Selected host</div>
  <div class="titleline"><h2 class="hosttitle" id="hosttitle"></h2><span class="chip" id="totalopen"></span></div>
  <div class="muted" id="hostmeta"></div>
 </div>
 </div>
 <div class="overview" id="overview"></div>
 <section class="work-banner" aria-label="Manual remediation progress">
 <div class="work-title"><span class="work-kicker">MANUAL WORK TRACKER · REQUIRES RESCAN TO VERIFY</span>
 <strong>Remediation progress</strong><span class="muted" id="workScope">All hosts and benchmarks</span></div>
 <div class="work-layout">
  <div><div class="work-totals"><strong id="workValue">0 / 0 marked done</strong><span class="muted" id="workPercent">0%</span></div>
   <div class="work-track"><div class="work-fill" id="workFill"></div></div>
   
  </div>
  <div class="work-metrics">
   <div><span class="work-dot done"></span><strong id="workCompleted">0</strong><small>Done, no reboot</small></div>
   <div><span class="work-dot reboot"></span><strong id="workReboots">0</strong><small>Reboot pending</small></div>
   <div><span class="work-dot todo"></span><strong id="workRemaining">0</strong><small>Still to do</small></div>
  </div>
  <div class="work-actions">
   <button type="button" id="exportWork" class="work-action">Export progress JSON</button>
   <button type="button" id="importWork" class="work-action">Import progress</button>
   <input id="workImportFile" type="file" accept=".json,application/json" hidden>
   <div class="work-save-status" id="workSaveStatus" role="status" aria-live="polite">Offline · saved in this browser when permitted</div>
  </div>
 </div>
</section>
 <div id="currentView">
 <nav class="tabs" id="benchtabs" aria-label="STIG benchmarks"></nav>
  <div class="aggregate-help muted" id="aggregateHelp" hidden>A finding appears if it is Open on any selected host (OR). Done and Reboot Pending are manual work flags, not scan results.</div>
 <div class="filters"><input class="rulefilter" type="search" id="rulefilter" placeholder="Search V-ID, hostname, IP or description" aria-label="Search findings"><div class="catfilters" id="catfilters"></div>
  <select id="workFilter" class="work-filter" aria-label="Filter remediation status">
   <option value="all">All work statuses</option><option value="todo">Still to do</option>
   <option value="partial">Partially done</option><option value="done">Done (no reboot)</option>
   <option value="reboot">Reboot pending</option>
  </select></div>
 <div class="sort-toolbar" aria-label="Sorting and severity grouping">
  <label class="group-toggle" for="groupByCat"><input id="groupByCat" type="checkbox" checked> Group by CAT</label>
  <span class="sort-help sr-only" id="sortHelp">CAT1, CAT2, CAT3 stay separate; sort within each category.</span>
  <span class="sort-status" id="sortStatus" role="status" aria-live="polite">V-ID: lowest first · Within CAT</span>
  <span class="muted results-count" id="showing"></span>
 </div>
 <div class="bulk-toolbar"><label class="select-visible"><input type="checkbox" id="selectVisible"> Select visible</label>
  <span id="selectedRowsCount" class="bulk-count">0 rows selected</span>
  <div class="bulk-actions"><button type="button" id="batchDone" disabled>Mark done</button>
   <button type="button" id="batchReboot" disabled>Needs reboot</button>
   <button type="button" id="batchRebootComplete" disabled>Reboot complete</button>
   <button type="button" id="batchClear" disabled>Clear status</button></div>
 </div>
 <div class="tablescroll"><table aria-label="Sortable open STIG findings"><thead><tr>
 <th class="selectcol"><span class="sr-only">Batch selection</span></th>
 <th class="idcol sortable-th" id="stigSortHead" aria-sort="ascending"><button type="button" class="sort-head" id="sortById" title="Sort STIG V-ID numerically, click to reverse">STIG ID <span class="sort-arrow" id="idSortArrow">↑</span></button></th>
 <th class="severitycol" id="severityHead" hidden>CAT</th>
 <th>Rule description</th>
 <th class="assetcol sortable-th" id="assetsHead" hidden aria-sort="none"><button type="button" class="sort-head" id="sortByAssets" title="Sort by number of unique affected hosts">Affected assets <span class="sort-arrow" id="assetsSortArrow">↕</span></button></th>
 <th class="donecol">Done</th>
 <th class="rebootcol">Reboot pending</th>
 <th class="benchcol">Benchmark</th>
 </tr></thead><tbody id="findingrows"></tbody></table></div>
 <div class="detailfoot" id="detailfoot"></div>
 </div>
 <div id="historyView" hidden>
  <div class="history-inner">
   <div class="history-top">
    <div><div class="eyebrow">Review changes over time</div><h3>Checklist history</h3>
     <p>Choose a benchmark once; it stays selected as you move between hosts.</p></div>
    <div><label class="form-label" for="historyBenchmark">STIG benchmark · all hosts</label><select id="historyBenchmark"></select></div>
   </div>
   <div class="history-nav">
    <button type="button" id="historyPrevHost">&#8592; Previous host</button>
    <span class="muted" id="historyHostPosition"></span>
    <button type="button" id="historyNextHost">Next host &#8594;</button>
   </div>
   <div class="timeline-title"><strong>Open findings over time</strong><span class="muted">CKL file modification dates, not verified scan dates</span></div>
   <div class="timeline" id="historyTimeline" aria-label="Checklist timeline"></div>
   <div class="compare-chooser">
    <div><label class="form-label" for="olderSelect">Compare from</label><select id="olderSelect"></select></div>
    <span class="compare-arrow" aria-hidden="true">→</span>
    <div><label class="form-label" for="newerSelect">Compare to</label><select id="newerSelect"></select></div>
    <span class="compare-info" id="compareInfo"></span>
   </div>
   <div class="change-stats" id="historyStats"></div>
   <p class="history-explain">“Resolved” means the same V-ID was Open in the earlier CKL and explicitly marked Not a Finding or Closed in the later one. Missing, renumbered, or Not Reviewed findings are not automatically treated as resolved.</p>
  </div>
  <div class="change-toolbar"><strong>Changes by STIG ID</strong><div class="change-filters" id="changeFilters"></div></div>
  <div class="tablescroll"><table class="history-table" aria-label="Historical finding comparison">
    <thead><tr><th class="idcol">STIG ID</th><th>Rule description</th><th class="catcol">CAT</th><th class="statuscol">Change</th></tr></thead><tbody id="historyRows"></tbody>
  </table></div>
  <div class="history-note" id="historyNote"></div>
 </div>
 <div class="auditbar"><span id="generated" class="muted"></span>
<span class="auditmeta" id="selectionpolicy"></span><button type="button" class="auditbutton" id="audittoggle" aria-expanded="false">View selected / excluded CKLs</button></div>
<section class="auditpanel" id="auditpanel" hidden><h3>Selected checklist files</h3><ul id="selectedfiles"></ul><h3>Excluded duplicates</h3><ul id="excludedfiles"></ul><h3>Warnings</h3><ul id="warnings"></ul></section>
<footer><strong>Manual work statuses do not change the CKL or verify STIG compliance.</strong> Export progress JSON before regenerating a report, then import the JSON into the new report. Source CKLs are never modified. No external requests or libraries.</footer>
 </main>
</div>
</div>
<aside id="assetPopover" class="asset-popover" role="dialog" aria-label="Affected assets" hidden>
 <div class="pop-header"><div><div class="pop-kicker" id="popKicker">STIG ID</div><div class="pop-title" id="popTitle">Affected assets</div></div>
 <button type="button" id="popClose" class="pop-close" aria-label="Close asset list">×</button></div>
 <ul class="pop-list" id="popList"></ul>
 <div class="pop-foot">Change Done or Reboot pending for individual hosts here. These controls stay synchronized with the main findings table.</div>
</aside>
<script type="application/json" id="report-data">__PAYLOAD__</script>
<script>
(function(){
'use strict';
var data=JSON.parse(document.getElementById('report-data').textContent);
var hosts=data.hosts, cats=['CAT1','CAT2','CAT3'];
var selected=-1, benchmark='all', severity='all', globalBenchmark='all';
var includedHosts=new Set(hosts.map(function(h){return h.host.toLowerCase();}));
var sortKey='id',sortDirection='asc',groupByCat=true;
var reportMode='current', historyBenchmarkKey=null, previousIndex=0, nextIndex=0, changeFilter='all', lastHistoryHost=-1;
function byid(id){return document.getElementById(id);}
function node(tag,cls,value){var n=document.createElement(tag);if(cls)n.className=cls;if(value!==undefined)n.textContent=String(value);return n;}
function tally(rows){var result={CAT1:0,CAT2:0,CAT3:0};rows.forEach(function(f){if(result[f.cat]!==undefined)result[f.cat]++;});return result;}
function matchingBenchmarks(host){
 return host.benchmarks.filter(function(b){return globalBenchmark==='all'||b.scope_key===globalBenchmark;});
}
function isHostIncluded(h){return includedHosts.has(h.host.toLowerCase());}
function eligibleHosts(){return hosts.filter(function(h){return matchingBenchmarks(h).length>0;});}
function scopedHosts(){return eligibleHosts().filter(isHostIncluded);}
function refreshIncludedScope(){
 clearWorkSelection();renderOverview();renderWorkSummary();renderHosts();renderDetails();
 if(reportMode==='history')updateHistoryNavigation();
}
function items(host,bench){
 var result=[];
 matchingBenchmarks(host).forEach(function(b){
  if(bench!=='all'&&b.key!==bench)return;
  b.findings.forEach(function(f){
   result.push({cat:f.cat,id:f.id,title:f.title,short:b.short,
                scope_key:b.scope_key,host:host.host,ip:host.ip||host.host,
                hostname:host.hostname||host.host});
  });
 });
 return result;
}
function renderGlobalBenchmarkOptions(){
 var options=new Map();
 hosts.forEach(function(h){h.benchmarks.forEach(function(b){
  if(!options.has(b.scope_key))options.set(b.scope_key,b);
 });});
 var select=byid('globalBenchmark');select.replaceChildren();
 var allOption=node('option','','All benchmarks');allOption.value='all';select.appendChild(allOption);
 [...options.values()].sort(function(a,b){return a.name.localeCompare(b.name);}).forEach(function(b){
  var opt=node('option','',b.name);
  opt.value=b.scope_key;
  select.appendChild(opt);
 });
 select.value=globalBenchmark;
}
function stat(title,val,cls){var d=node('div','stat');d.appendChild(node('div','statname',title));d.appendChild(node('div','statvalue '+(cls||''),val));return d;}
function renderOverview(){
 var filtered=scopedHosts(), rows=[];
 filtered.forEach(function(h){rows=rows.concat(items(h,'all'));});
 var count=tally(rows),benchCount=filtered.reduce(function(n,h){return n+matchingBenchmarks(h).length;},0);
 byid('overview').replaceChildren(
  stat('Hosts',filtered.length),stat('Benchmarks',benchCount),stat('Open instances',rows.length),
  stat('CAT 1',count.CAT1,'cat1'),stat('CAT 2',count.CAT2,'cat2'),stat('CAT 3',count.CAT3,'cat3')
 );
 byid('generated').textContent='Generated '+data.generated+' · '+data.total_files+' CKL files scanned · '+data.excluded.length+' duplicates excluded';
 byid('selectionpolicy').textContent='Checklist selection: '+data.policy+' · '+data.excluded.length+' duplicates excluded';
 var entry=byid('globalBenchmark').selectedOptions[0];
 byid('scopeHint').textContent=globalBenchmark==='all'?
  'All benchmarks and hosts. Choose one benchmark to filter every host.':
  'Showing '+(entry?entry.textContent:'selected benchmark')+' across '+filtered.length+' hosts.';
}
function renderHosts(){
 var out=byid('hostlist'),term=byid('hostsearch').value.trim().toLowerCase(),
     eligible=eligibleHosts(),included=scopedHosts(),visible=0;
 out.replaceChildren();
 byid('includedCount').textContent=included.length+' selected';
 byid('selectAllHosts').disabled=eligible.length>0&&included.length===eligible.length;
 byid('clearHosts').disabled=included.length===0;
 // Portfolio navigation never changes the included-host set.
 var allButton=node('button','all-host-view'+(selected===-1?' selected':''));
 allButton.type='button';allButton.setAttribute('aria-pressed',selected===-1?'true':'false');
 allButton.appendChild(node('span','','All selected hosts'));
 allButton.appendChild(node('small','',included.length+' included'));
 allButton.addEventListener('click',function(){
  selected=-1;benchmark='all';severity='all';clearWorkSelection();
  byid('rulefilter').value='';renderHosts();renderDetails();
 });
 out.appendChild(allButton);
 var labels=node('div','host-table-labels');
 labels.appendChild(node('span','','HOST'));
 cats.forEach(function(cat){labels.appendChild(node('span','',cat.replace('CAT','CAT ')));});
 out.appendChild(labels);
 // The checkbox edits inclusion; the distinct name button opens the host view.
 hosts.forEach(function(h,i){
  if(matchingBenchmarks(h).length===0)return;
  if((h.host+' '+h.hostname+' '+h.ip).toLowerCase().indexOf(term)===-1)return;
  visible++;
  var checked=isHostIncluded(h),t=tally(items(h,'all'));
  var row=node('div','host-entry'+(i===selected?' viewing':'')+(checked?'':' excluded'));
  var toggle=document.createElement('input');toggle.type='checkbox';
  toggle.checked=checked;toggle.className='host-include';
  toggle.setAttribute('aria-label',(checked?'Exclude ':'Include ')+(h.hostname||h.host)+' from combined findings');
  toggle.setAttribute('title','Include host in All selected hosts');
  toggle.addEventListener('change',function(){
   if(toggle.checked)includedHosts.add(h.host.toLowerCase());
   else includedHosts.delete(h.host.toLowerCase());
   refreshIncludedScope();
  });
  row.appendChild(toggle);
  var open=node('button','host-open');
  open.type='button';open.setAttribute('aria-pressed',i===selected?'true':'false');
  open.setAttribute('aria-label','Open findings and history for '+(h.hostname||h.host));
  open.appendChild(node('strong','',h.hostname||h.host));
  if(h.hostname&&h.host!==h.hostname)open.appendChild(node('small','host-ip',h.host));
  var progress=workCounts(items(h,'all').map(function(f){return {host:f.host,bench:f.scope_key,id:f.id};}));
  if(progress.total)open.appendChild(node('small','host-progress',
   progress.done+'/'+progress.total+' done'+(progress.reboot?' · '+progress.reboot+' reboot':'')
  ));
  open.addEventListener('click',function(){
   selected=i;benchmark='all';severity='all';clearWorkSelection();
   byid('rulefilter').value='';renderHosts();renderDetails();
  });
  row.appendChild(open);
  cats.forEach(function(cat){row.appendChild(node('span','host-cat '+cat.toLowerCase(),t[cat]));});
  out.appendChild(row);
 });
 if(!visible)out.appendChild(node('div','empty','No hosts match the search and benchmark.'));
 byid('hostcount').textContent=visible+' of '+eligible.length;
}
function renderTabs(host){
 var nav=byid('benchtabs');nav.replaceChildren();
 // The global scope selector already chooses a benchmark when active.
 nav.hidden=(selected===-1||globalBenchmark!=='all');
 if(nav.hidden)return;
 var options=[{key:'all',short:'All benchmarks',findings:items(host,'all')}];
 matchingBenchmarks(host).forEach(function(b){options.push({key:b.key,short:b.short,findings:b.findings});});
 options.forEach(function(b){
  var button=node('button','tab'+(b.key===benchmark?' active':''),b.short+'  '+b.findings.length);
  button.type='button';button.setAttribute('aria-pressed',b.key===benchmark?'true':'false');
  button.addEventListener('click',function(){clearWorkSelection();benchmark=b.key;renderDetails();});
  nav.appendChild(button);
 });
}
function renderCats(){
 var bar=byid('catfilters');bar.replaceChildren();
 [{key:'all',text:'All'},{key:'CAT1',text:'CAT1'},{key:'CAT2',text:'CAT2'},{key:'CAT3',text:'CAT3'}].forEach(function(x){
   var btn=node('button',x.key===severity?'active':'',x.text);
   btn.type='button';btn.setAttribute('aria-pressed',x.key===severity?'true':'false');
   btn.addEventListener('click',function(){clearWorkSelection();severity=x.key;renderDetails();});
   bar.appendChild(btn);
 });
}
// Progress is keyed by asset (host/IP) + benchmark identity + V-ID.
// Manual work is not the scanner's compliance status and never edits the CKL.
var WORK_STORAGE_KEY='ckl-remediation-progress-v1';
var workProgress=Object.create(null),selectedWorkRows=new Set(),visibleWorkRows=new Map(),workFilter='all';
function workKey(host,bench,id){
 return JSON.stringify([String(host||'').trim().toLowerCase(),
                        String(bench||'').trim().toLowerCase(),
                        String(id||'').trim().toUpperCase()]);
}
function parseWorkStates(raw){
 if(!raw||typeof raw!=='object'||Array.isArray(raw))throw Error('Progress states must be a JSON object.');
 var entries=Object.entries(raw);
 if(entries.length>50000)throw Error('Progress file has too many entries.');
 var cleaned=Object.create(null);
 entries.forEach(function(entry){
  var tuple;
  try{tuple=JSON.parse(entry[0]);}catch(e){return;}
  if(!Array.isArray(tuple)||tuple.length!==3||
     tuple.some(function(v){return typeof v!=='string'||!v.trim()||v.length>255;}))return;
  var status=entry[1];
  if(!status||typeof status!=='object'||Array.isArray(status))return;
  var done=status.done===true,reboot=status.reboot===true;
  if(reboot)done=true;
  if(done)cleaned[workKey(tuple[0],tuple[1],tuple[2])]={done:done,reboot:reboot};
 });
 return cleaned;
}
try{
 var stored=localStorage.getItem(WORK_STORAGE_KEY);
 if(stored)workProgress=parseWorkStates(JSON.parse(stored));
}catch(e){workProgress=Object.create(null);}
function workState(host,bench,id){
 var state=workProgress[workKey(host,bench,id)];
 return state||{done:false,reboot:false};
}
function setWorkState(host,bench,id,done,reboot){
 var key=workKey(host,bench,id);
 if(!done&&!reboot)delete workProgress[key];
 else workProgress[key]={done:!!done||!!reboot,reboot:!!reboot};
}
function workTargets(f,aggregate){
 return aggregate?
  f.assets.map(function(a){return {host:a.ip,bench:f.scope_key,id:f.id};}):
  [{host:f.host,bench:f.scope_key,id:f.id}];
}
function workCounts(targets){
 var unique=new Map();
 targets.forEach(function(t){unique.set(workKey(t.host,t.bench,t.id),t);});
 var done=0,reboot=0;
 unique.forEach(function(t){
  var s=workState(t.host,t.bench,t.id);
  if(s.done)done++;
  if(s.reboot)reboot++;
 });
 return {total:unique.size,done:done,reboot:reboot,todo:unique.size-done};
}
function workRowClass(c){
 if(c.reboot>0)return 'work-reboot';
 if(c.done===c.total&&c.total>0)return 'work-done';
 if(c.done>0)return 'work-partial';
 return '';
}
function workMatchesFilter(c){
 return workFilter==='all'||workFilter==='todo'&&c.todo>0||
  workFilter==='partial'&&c.done>0&&c.done<c.total||
  workFilter==='done'&&c.done===c.total&&c.reboot===0||
  workFilter==='reboot'&&c.reboot>0;
}
function workRowKey(f,aggregate){
 return JSON.stringify([aggregate?'all':'host',aggregate?'':f.host,f.scope_key,f.id]);
}
function saveWork(){
 try{
  localStorage.setItem(WORK_STORAGE_KEY,JSON.stringify(workProgress));
  byid('workSaveStatus').textContent='Autosaved in this browser · export JSON for your next scan';
 }catch(e){byid('workSaveStatus').textContent='Browser storage unavailable · export JSON to keep your progress';}
}
function renderWorkSummary(){
 var targets=[];
 scopedHosts().forEach(function(h){
  items(h,'all').forEach(function(f){targets.push({host:f.host,bench:f.scope_key,id:f.id});});
 });
 var count=workCounts(targets),percent=count.total?Math.round(count.done/count.total*100):0;
 byid('workValue').textContent=count.done+' / '+count.total+' marked done';
 byid('workPercent').textContent=percent+'%';
 byid('workFill').style.width=percent+'%';
 byid('workCompleted').textContent=count.done-count.reboot;
 byid('workReboots').textContent=count.reboot;
 byid('workRemaining').textContent=count.todo;
 var opts=byid('globalBenchmark').selectedOptions;
 byid('workScope').textContent=globalBenchmark==='all'?'Selected hosts · all benchmarks':
  (opts.length?opts[0].textContent:globalBenchmark)+' · selected hosts';
}
function updateWorkSelection(){
 var present=[...visibleWorkRows.keys()],chosen=present.filter(function(k){return selectedWorkRows.has(k);});
 var count=chosen.length;
 byid('selectedRowsCount').textContent=count+' '+(count===1?'row':'rows')+' selected';
 var check=byid('selectVisible');
 check.checked=present.length>0&&count===present.length;
 check.indeterminate=count>0&&count<present.length;
 ['batchDone','batchReboot','batchRebootComplete','batchClear'].forEach(function(id){
  byid(id).disabled=!count;
 });
}
function clearWorkSelection(){selectedWorkRows.clear();}
function updateAfterWork(popupRecord){
 saveWork();
 renderWorkSummary();
 renderHosts();
 renderDetails();
 if(popupRecord&&selected===-1){
  // Re-open the per-host editor after the row is refreshed.
  var groupId=String(popupRecord.scope_key)+'|'+String(popupRecord.id).toUpperCase();
  var buttons=[...document.querySelectorAll('#findingrows .assetcount')];
  var button=buttons.find(function(b){return b.dataset.workgroup===groupId;});
  var records=[];
  scopedHosts().forEach(function(h){records=records.concat(items(h,'all'));});
  var group=groupOpenFindings(records).find(function(r){
   return String(r.scope_key)+'|'+String(r.id).toUpperCase()===groupId;
  });
  if(button&&group)showAssetPopup(button,group,true);
 }
}
function workStatusCheckbox(f,aggregate,kind){
 var targets=workTargets(f,aggregate),count=workCounts(targets);
 var label=node('label','status-toggle'),box=document.createElement('input');
 box.type='checkbox';
 box.checked=kind==='done'?count.done===count.total&&count.total>0:
  count.reboot===count.total&&count.total>0;
 box.indeterminate=kind==='done'?count.done>0&&count.done<count.total:
  count.reboot>0&&count.reboot<count.total;
 box.setAttribute('aria-label',kind==='done'?'Mark done for '+f.id:'Reboot pending for '+f.id);
 label.appendChild(box);
 if(aggregate){
  label.appendChild(node('span','',kind==='done'?count.done+'/'+count.total:count.reboot+'/'+count.total));
 }
 box.addEventListener('change',function(){
  targets.forEach(function(t){
   var previous=workState(t.host,t.bench,t.id);
   if(kind==='done')setWorkState(t.host,t.bench,t.id,box.checked,box.checked&&previous.reboot);
   else setWorkState(t.host,t.bench,t.id,box.checked||previous.done,box.checked);
  });
  updateAfterWork();
 });
 return label;
}
function makeWorkSelector(f,aggregate){
 var key=workRowKey(f,aggregate),cell=node('td','selectcol'),input=document.createElement('input');
 input.type='checkbox';input.checked=selectedWorkRows.has(key);
 input.setAttribute('aria-label','Select '+f.id+' from '+f.short+' for batch update');
 input.addEventListener('change',function(){
  if(input.checked)selectedWorkRows.add(key);else selectedWorkRows.delete(key);
  updateWorkSelection();
 });
 cell.appendChild(input);return cell;
}
function groupOpenFindings(rows){
 // Group within benchmark identity + V-ID; count each host once per rule.
 var grouped=new Map();
 rows.forEach(function(f){
  var key=String(f.scope_key||f.short).toLowerCase()+'\u0000'+String(f.id).trim().toUpperCase();
  var group=grouped.get(key);
  if(!group){
   group={id:f.id,title:f.title,short:f.short,cat:f.cat,
          assets:new Map(),severities:new Set(),scope_key:f.scope_key};
   grouped.set(key,group);
  }
  var hostKey=String(f.host).trim().toLowerCase();
  group.assets.set(hostKey,{name:f.hostname||f.host,ip:f.ip||f.host,cat:f.cat});
  group.severities.add(f.cat);
  // If local severity overrides differ, show the highest CAT level.
  if(cats.indexOf(f.cat)<cats.indexOf(group.cat))group.cat=f.cat;
 });
 return [...grouped.values()].map(function(g){
  return {id:g.id,title:g.title,short:g.short,cat:g.cat,scope_key:g.scope_key,
          mixedSeverity:g.severities.size>1,
          assets:[...g.assets.values()].sort(function(a,b){
           return a.name.localeCompare(b.name)||a.ip.localeCompare(b.ip);
          })};
 }).sort(function(a,b){return a.id.localeCompare(b.id,undefined,{numeric:true});});
}
let popupTimer=null,popupPinned=false,popupAnchor=null,suppressAssetFocus=false;
function clearPopupTimer(){if(popupTimer!==null){clearTimeout(popupTimer);popupTimer=null;}}
function closeAssetPopup(){
 clearPopupTimer();popupPinned=false;
 if(popupAnchor){
  popupAnchor.setAttribute('aria-expanded','false');
  popupAnchor.classList.remove('is-open');popupAnchor=null;
 }
 byid('assetPopover').hidden=true;
}
function schedulePopupClose(){
 clearPopupTimer();
 if(!popupPinned)popupTimer=setTimeout(closeAssetPopup,160);
}
function positionAssetPopup(){
 var pop=byid('assetPopover');
 if(pop.hidden||!popupAnchor||!popupAnchor.isConnected)return;
 var r=popupAnchor.getBoundingClientRect(),width=pop.offsetWidth||306,height=pop.offsetHeight||220;
 var vw=document.documentElement.clientWidth||window.innerWidth;
 var vh=window.innerHeight;
 var x=Math.max(10,Math.min(vw-width-12,r.left+r.width/2-width/2));
 var below=r.bottom+12,y=below+height>vh-12?Math.max(10,r.top-height-12):below;
 pop.style.left=x+'px';pop.style.top=y+'px';
}
function showAssetPopup(anchor,record,pin){
 clearPopupTimer();
 if(popupAnchor&&popupAnchor!==anchor){
  popupAnchor.classList.remove('is-open');
  popupAnchor.setAttribute('aria-expanded','false');
 }
 popupAnchor=anchor;popupPinned=!!pin;
 anchor.classList.add('is-open');anchor.setAttribute('aria-expanded','true');
 byid('popKicker').textContent=record.id+' · '+record.short;
 var groupCounts=workCounts(workTargets(record,true));
 byid('popTitle').textContent=record.assets.length+' affected · '+groupCounts.done+' done · '+groupCounts.reboot+' reboot';
 var list=byid('popList');list.replaceChildren();
 record.assets.forEach(function(asset){
  var li=node('li',''),identity=node('div','pop-identity');
  var initials=node('span','pop-avatar',asset.name.slice(0,2).toUpperCase());
  var info=node('div','');
  info.appendChild(node('div','pop-assetname',asset.name));
  info.appendChild(node('div','pop-assetip',asset.ip+(record.mixedSeverity?' · '+asset.cat:'')));
  identity.appendChild(initials);identity.appendChild(info);li.appendChild(identity);
  var controls=node('div','pop-checks'),doneLabel=node('label',''),rebootLabel=node('label','');
  var doneBox=document.createElement('input'),rebootBox=document.createElement('input');
  doneBox.type='checkbox';rebootBox.type='checkbox';
  var existing=workState(asset.ip,record.scope_key,record.id);
  doneBox.checked=existing.done;rebootBox.checked=existing.reboot;
  doneBox.setAttribute('aria-label','Done for '+record.id+' on '+asset.name);
  rebootBox.setAttribute('aria-label','Reboot pending for '+record.id+' on '+asset.name);
  doneLabel.appendChild(doneBox);doneLabel.appendChild(document.createTextNode('Done'));
  rebootLabel.appendChild(rebootBox);rebootLabel.appendChild(document.createTextNode('Reboot pending'));
  controls.appendChild(doneLabel);controls.appendChild(rebootLabel);li.appendChild(controls);
  doneBox.addEventListener('change',function(){
   var before=workState(asset.ip,record.scope_key,record.id);
   setWorkState(asset.ip,record.scope_key,record.id,doneBox.checked,doneBox.checked&&before.reboot);
   updateAfterWork(record);
  });
  rebootBox.addEventListener('change',function(){
   var before=workState(asset.ip,record.scope_key,record.id);
   setWorkState(asset.ip,record.scope_key,record.id,rebootBox.checked||before.done,rebootBox.checked);
   updateAfterWork(record);
  });
  list.appendChild(li);
 });
 byid('assetPopover').hidden=false;positionAssetPopup();
}
function assetButton(record){
 var btn=node('button','assetcount');btn.type='button';
 btn.dataset.workgroup=String(record.scope_key)+'|'+String(record.id).toUpperCase();
 btn.setAttribute('aria-label',record.assets.length+' affected assets for '+record.id+'; hover or click to view hostnames and IPs');
 btn.setAttribute('aria-haspopup','dialog');btn.setAttribute('aria-expanded','false');
 btn.appendChild(node('span','',record.assets.length+' '+(record.assets.length===1?'asset':'assets')));
 var arrow=document.createElementNS('http://www.w3.org/2000/svg','svg');
 arrow.setAttribute('viewBox','0 0 24 24');arrow.setAttribute('aria-hidden','true');
 var path=document.createElementNS('http://www.w3.org/2000/svg','path');
 path.setAttribute('d','m6 9 6 6 6-6');arrow.appendChild(path);btn.appendChild(arrow);
 btn.addEventListener('mouseenter',function(){showAssetPopup(btn,record,false);});
 btn.addEventListener('mouseleave',schedulePopupClose);
 btn.addEventListener('focus',function(){if(!suppressAssetFocus)showAssetPopup(btn,record,false);});
 btn.addEventListener('blur',schedulePopupClose);
 btn.addEventListener('click',function(e){
  e.stopPropagation();
  if(popupAnchor===btn&&popupPinned)closeAssetPopup();
  else showAssetPopup(btn,record,true);
 });
 return btn;
}
function numericVId(id){
 var match=String(id||'').match(/^V-(\d+)$/i);
 return match?Number(match[1]):Number.MAX_SAFE_INTEGER;
}
function compareVId(a,b){
 var na=numericVId(a.id),nb=numericVId(b.id);
 if(na!==nb)return na-nb;
 return String(a.id).localeCompare(String(b.id),undefined,{numeric:true});
}
function effectiveSortKey(aggregate){
 return (!aggregate&&sortKey==='assets')?'id':sortKey;
}
function effectiveSortDirection(aggregate){
 return (!aggregate&&sortKey==='assets')?'asc':sortDirection;
}
function orderedFindings(findings,aggregate){
 var key=effectiveSortKey(aggregate);
 var sign=effectiveSortDirection(aggregate)==='asc'?1:-1;
 return findings.slice().sort(function(a,b){
  if(key==='assets'&&aggregate){
   var ac=a.assets.length,bc=b.assets.length;
   if(ac!==bc)return sign*(ac-bc);
   return compareVId(a,b)||String(a.short).localeCompare(String(b.short));
  }
  var comparison=compareVId(a,b);
  return sign*comparison||String(a.short).localeCompare(String(b.short));
 });
}
function updateSortControls(aggregate){
 var key=effectiveSortKey(aggregate),dir=effectiveSortDirection(aggregate);
 byid('stigSortHead').setAttribute('aria-sort',key==='id'?(dir==='asc'?'ascending':'descending'):'none');
 byid('assetsHead').setAttribute('aria-sort',key==='assets'?(dir==='asc'?'ascending':'descending'):'none');
 byid('idSortArrow').textContent=key==='id'?(dir==='asc'?'↑':'↓'):'↕';
 byid('assetsSortArrow').textContent=key==='assets'?(dir==='asc'?'↑':'↓'):'↕';
 var kind=key==='id'?'V-ID':'Affected assets';
 var order=key==='id'?(dir==='asc'?'lowest first':'highest first'):
                           (dir==='asc'?'fewest first':'most first');
 byid('sortStatus').textContent=kind+': '+order+(groupByCat?' · Within CAT':' · Across all CATs');
 byid('sortHelp').textContent=groupByCat?
  'CAT1, CAT2 and CAT3 remain separate; sorting happens within each category.':
  'Global sorting across categories; each row shows its CAT severity.';
 byid('groupByCat').checked=groupByCat;
 byid('severityHead').hidden=groupByCat;
}
function renderTable(){
 closeAssetPopup();
 var body=byid('findingrows');body.replaceChildren();
 var aggregate=selected===-1,chosen=aggregate?scopedHosts():[hosts[selected]],all=[];
 chosen.forEach(function(h){all=all.concat(items(h,aggregate?'all':benchmark));});
 var records=aggregate?groupOpenFindings(all):all;
 var query=byid('rulefilter').value.toLowerCase().trim();
 var visible=records.filter(function(f){
  var assetText=aggregate?f.assets.map(function(a){return a.name+' '+a.ip;}).join(' '):f.host+' '+f.hostname;
  return (severity==='all'||f.cat===severity)&&
   (f.id+' '+f.title+' '+f.short+' '+assetText).toLowerCase().indexOf(query)!==-1&&
    workMatchesFilter(workCounts(workTargets(f,aggregate)));
 });
 byid('assetsHead').hidden=!aggregate;
 byid('aggregateHelp').hidden=!aggregate;
 updateSortControls(aggregate);
 byid('showing').textContent=aggregate?
  visible.length+' of '+records.length+' grouped rules · '+visible.reduce(function(n,g){return n+g.assets.length;},0)+' affected host occurrences':
  visible.length+' of '+records.length+' open findings';
 visibleWorkRows=new Map();
 function addFinding(f){
  var key=workRowKey(f,aggregate),targets=workTargets(f,aggregate),count=workCounts(targets);
  visibleWorkRows.set(key,targets);
  var row=node('tr',workRowClass(count));row.dataset.workrow=key;
  if(!groupByCat)row.classList.add('flat-'+f.cat.toLowerCase());
  row.appendChild(makeWorkSelector(f,aggregate));
  row.appendChild(node('td','idcol',f.id));
  if(!groupByCat){
   var catCell=node('td','severitycol');
   catCell.appendChild(node('span','sev-tag '+f.cat.toLowerCase(),f.cat));
   row.appendChild(catCell);
  }
  row.appendChild(node('td','',f.title));
  if(aggregate){
   var affected=node('td','assetcol');affected.appendChild(assetButton(f));row.appendChild(affected);
  }
  var done=node('td','donecol');done.appendChild(workStatusCheckbox(f,aggregate,'done'));row.appendChild(done);
  var reboot=node('td','rebootcol');reboot.appendChild(workStatusCheckbox(f,aggregate,'reboot'));row.appendChild(reboot);
  row.appendChild(node('td','benchcol',f.short));
  body.appendChild(row);
 }
 if(groupByCat){
  cats.forEach(function(cat){
   var matches=visible.filter(function(f){return f.cat===cat;});
   if(!matches.length)return;
   var heading=node('tr','group'),td=node('td');td.colSpan=aggregate?7:6;
   var band=node('div','group-band'),label=node('span','group-label');
   label.appendChild(node('span','group-indicator '+cat.toLowerCase()));
   label.appendChild(node('span','',cat));band.appendChild(label);
   var text=aggregate?'grouped findings':'open findings';
   band.appendChild(node('span','group-count',matches.length+' '+text));
   td.appendChild(band);heading.appendChild(td);body.appendChild(heading);
   orderedFindings(matches,aggregate).forEach(addFinding);
  });
 }else{
  orderedFindings(visible,aggregate).forEach(addFinding);
 }
 if(!visible.length){
  var row=node('tr'),cell=node('td','empty','No findings match the selected filters.');
  cell.colSpan=(aggregate?7:6)+(groupByCat?0:1);row.appendChild(cell);body.appendChild(row);
 }
 updateWorkSelection();
}
function renderDetails(){
 if(!hosts.length){
  byid('hosttitle').textContent='No valid checklists';
  byid('totalopen').textContent='0 open';byid('hostmeta').textContent='Review parsing warnings below.';
  byid('benchtabs').replaceChildren();byid('catfilters').replaceChildren();
  byid('findingrows').replaceChildren();byid('showing').textContent='0 findings';
  byid('detailfoot').textContent='No data';return;
 }
 var aggregate=selected===-1;
 var subset=aggregate?scopedHosts():[hosts[selected]];
 var all=[];subset.forEach(function(h){all=all.concat(items(h,'all'));});
 var name=aggregate?'All selected hosts':(hosts[selected].hostname||hosts[selected].host);
 var benchCount=subset.reduce(function(n,h){return n+matchingBenchmarks(h).length;},0);
 byid('selectionLabel').textContent=aggregate?'Portfolio':'Individual host';
 byid('hosttitle').textContent=name;
 byid('totalopen').textContent=aggregate?groupOpenFindings(all).length+' grouped findings':all.length+' open';
 byid('hostmeta').textContent=aggregate?
   subset.length+' hosts · '+benchCount+' selected checklists':
   (hosts[selected].ip||hosts[selected].host)+' · '+benchCount+' STIG benchmarks';
 renderTabs(aggregate?null:hosts[selected]);renderCats();renderTable();
 if(reportMode==='history')renderHistory();
 byid('detailfoot').textContent=aggregate?
  'Aggregated by benchmark and STIG ID · Unique affected hosts counted once per row · Select a host to compare history':
  benchCount+' selected checklists for this host · See selection details below';
}
function audit(){
 var chosen=byid('selectedfiles'),excluded=byid('excludedfiles'),warning=byid('warnings');
 function add(list,str){list.appendChild(node('li','',str));}
 hosts.forEach(function(h){h.benchmarks.forEach(function(b){add(chosen,h.host+' · '+b.name+' · '+b.version+' · '+b.source);});});
 if(!chosen.children.length)add(chosen,'No valid checklists.');
 data.excluded.forEach(function(s){add(excluded,s.host+' · '+s.benchmark+' · kept '+s.kept+' ('+s.kept_version+'), excluded '+s.ignored+' ('+s.ignored_version+')');});
 if(!excluded.children.length)add(excluded,'No duplicate checklists.');
 data.warnings.forEach(function(w){add(warning,w);});
 if(!warning.children.length)add(warning,'No warnings.');
}

function normStatus(value){return String(value||'').toLowerCase().replace(/[^a-z0-9]/g,'');}
function isOpenStatus(row){return !!row&&normStatus(row.status)==='open';}
function isClosedStatus(row){return !!row&&['notafinding','closed'].indexOf(normStatus(row.status))!==-1;}
function selectedHistory(){
 if(!hosts.length||selected<0)return [];
 var host=hosts[selected],bench=host.benchmarks.find(function(b){return b.key===historyBenchmarkKey;});
 return bench?(bench.history||[]):[];
}
function resetComparison(){
 var arr=selectedHistory();
 previousIndex=Math.max(0,arr.length-2);
 nextIndex=Math.max(0,arr.length-1);
 changeFilter='all';
}
function changeBenchForHost(){
 if(!hosts.length||selected<0)return;
 var options=matchingBenchmarks(hosts[selected]);
 if(lastHistoryHost!==selected){
  // Benchmark keys are local indexes; carry the global benchmark identity,
  // not the previous host's key, when switching hosts.
  var preferred=options.find(function(b){return b.scope_key===globalBenchmark;});
  historyBenchmarkKey=(preferred||options[0]||{}).key||null;
  lastHistoryHost=selected;
  resetComparison();
 }else if(!options.some(function(b){return b.key===historyBenchmarkKey;})){
  historyBenchmarkKey=options.length?options[0].key:null;
  resetComparison();
 }
}
function navigableHostIndices(){
 var query=byid('hostsearch').value.trim().toLowerCase();
 return hosts.reduce(function(result,host,i){
  if(!matchingBenchmarks(host).length||!isHostIncluded(host))return result;
  if((host.host+' '+host.hostname+' '+host.ip).toLowerCase().indexOf(query)!==-1)result.push(i);
  return result;
 },[]);
}
function updateHistoryNavigation(){
 var indices=navigableHostIndices(),position=indices.indexOf(selected);
 byid('historyPrevHost').disabled=position<=0;
 byid('historyNextHost').disabled=position<0||position>=indices.length-1;
 byid('historyHostPosition').textContent=position>=0?
  'Host '+(position+1)+' of '+indices.length:
  'Select a host ('+indices.length+' matching)';
}
function moveHistoryHost(direction){
 var indices=navigableHostIndices(),position=indices.indexOf(selected);
 if(position<0||!Number.isInteger(indices[position+direction]))return;
 selected=indices[position+direction];
 benchmark='all';severity='all';byid('rulefilter').value='';
 renderHosts();renderDetails();
}
function displaySnapshotDate(s){
 if(!s||!s.modified)return 'Unknown date';
 var d=new Date(s.modified);
 return isNaN(d.getTime())?s.modified:d.toLocaleDateString('en-US',{month:'short',day:'numeric',year:'numeric'});
}
function buildHistoricalDiff(arr){
 if(arr.length<2||previousIndex>=nextIndex)return [];
 var previous=new Map(),current=new Map();
 arr[previousIndex].entries.forEach(function(entry){previous.set(entry.id.trim().toUpperCase(),entry);});
 arr[nextIndex].entries.forEach(function(entry){current.set(entry.id.trim().toUpperCase(),entry);});
 var ids=new Set([...previous.keys(),...current.keys()]);
 var result=[];
 ids.forEach(function(id){
  var p=previous.get(id),n=current.get(id),wasOpen=isOpenStatus(p),nowOpen=isOpenStatus(n),kind=null;
  if(wasOpen&&nowOpen)kind='persist';
  else if(wasOpen&&isClosedStatus(n))kind='closed';
  else if(isClosedStatus(p)&&nowOpen)kind='new';
  else if(wasOpen||nowOpen)kind='missing';
  if(!kind)return;
  var entry=n||p;
  result.push({
   id:entry.id,title:entry.title,cat:entry.cat,kind:kind,
   earlier:p?p.status||'Unreviewed':'Not in CKL',
   later:n?n.status||'Unreviewed':'Not in CKL',
  });
 });
 result.sort(function(a,b){return a.id.localeCompare(b.id,undefined,{numeric:true});});
 return result;
}
function renderHistory(){
 updateHistoryNavigation();
 if(!hosts.length||selected<0){
  byid('historyTimeline').replaceChildren(node('div','empty',selected<0?
   'Select an individual host from the left to compare its checklist history.':'No usable CKLs loaded.'));
  byid('historyBenchmark').replaceChildren();
  byid('olderSelect').replaceChildren();byid('newerSelect').replaceChildren();
  byid('historyStats').replaceChildren();byid('historyRows').replaceChildren();
  byid('compareInfo').textContent='Choose a host to compare CKLs.';
  byid('historyNote').textContent='Historical comparisons are performed per host and benchmark.';
  byid('changeFilters').replaceChildren();
  return;
 }
 if(!hosts.length){
  byid('historyTimeline').replaceChildren(node('div','empty','No usable CKLs loaded.'));
  return;
 }
 changeBenchForHost();
 var host=hosts[selected],selector=byid('historyBenchmark'),arr=selectedHistory();
 selector.replaceChildren();
 matchingBenchmarks(host).forEach(function(b){
  var opt=node('option','',b.short+' · '+b.name);
  opt.value=b.key;selector.appendChild(opt);
 });
 if(historyBenchmarkKey!==null)selector.value=historyBenchmarkKey;
 if(arr.length){
  previousIndex=Math.min(previousIndex,arr.length-1);
  nextIndex=Math.min(nextIndex,arr.length-1);
  if(arr.length>1&&previousIndex>=nextIndex){previousIndex=arr.length-2;nextIndex=arr.length-1;}
 }else{previousIndex=0;nextIndex=0;}
 var timeline=byid('historyTimeline');timeline.replaceChildren();
 var maxCount=Math.max(1,...arr.map(function(s){return s.counts.CAT1+s.counts.CAT2+s.counts.CAT3;}));
 arr.forEach(function(s,i){
  var count=s.counts.CAT1+s.counts.CAT2+s.counts.CAT3;
  var b=node('button','timepoint'+(i===nextIndex?' active':''));
  b.type='button';b.title=s.source+' · '+s.version+' · modified '+s.modified;
  b.setAttribute('aria-label','File '+s.source+', '+count+' open');
  b.appendChild(node('span','dot'));
  b.appendChild(node('span','date',displaySnapshotDate(s)));
  b.appendChild(node('span','version',s.version+(s.selected?' · current':'')));
  b.appendChild(node('span','amount',count+' open'));
  var meter=node('div','meter');
  cats.forEach(function(cat){
   var segment=node('span',cat.toLowerCase());
   segment.style.width=(100*s.counts[cat]/maxCount)+'%';
   meter.appendChild(segment);
  });
  b.appendChild(meter);
  b.addEventListener('click',function(){
   if(i===0&&arr.length>1){previousIndex=0;nextIndex=1;}
   else {nextIndex=i;previousIndex=Math.max(0,nextIndex-1);}
   renderHistory();
  });
  timeline.appendChild(b);
 });
 if(!arr.length)timeline.appendChild(node('div','empty','No checklist history for this benchmark.'));
 var first=byid('olderSelect'),second=byid('newerSelect');
 first.replaceChildren();second.replaceChildren();
 arr.forEach(function(s,i){
  var label=displaySnapshotDate(s)+' · '+s.version+' · '+s.source;
  var one=node('option','',label),two=node('option','',label);
  one.value=i;two.value=i;first.appendChild(one);second.appendChild(two);
 });
 first.value=String(previousIndex);second.value=String(nextIndex);
 first.disabled=arr.length<2;second.disabled=arr.length<2;
 byid('compareInfo').textContent=arr.length<2?'Only one CKL available — add another to compare.':
   arr.length+' CKLs available; dates are file modification times.';
 var diff=buildHistoricalDiff(arr);
 var metrics=byid('historyStats');metrics.replaceChildren();
 [
  {key:'new',label:'Newly open'},{key:'closed',label:'Resolved'},
  {key:'persist',label:'Still open'},{key:'missing',label:'Not comparable'}
 ].forEach(function(metric){
  var pane=node('div','change-stat '+metric.key);
  pane.appendChild(node('label','',metric.label));
  pane.appendChild(node('strong','',diff.filter(function(f){return f.kind===metric.key;}).length));
  metrics.appendChild(pane);
 });
 var bar=byid('changeFilters');bar.replaceChildren();
 [{key:'all',name:'All'},{key:'new',name:'New'},{key:'closed',name:'Resolved'},
  {key:'persist',name:'Still open'},{key:'missing',name:'Not comparable'}].forEach(function(x){
   var b=node('button',x.key===changeFilter?'active':'',x.name);
   b.type='button';b.setAttribute('aria-pressed',x.key===changeFilter?'true':'false');
   b.addEventListener('click',function(){changeFilter=x.key;renderHistory();});
   bar.appendChild(b);
  });
 var table=byid('historyRows');table.replaceChildren();
 var labels={new:'Newly open',closed:'Resolved',persist:'Still open',missing:'Not comparable'};
 var filtered=diff.filter(function(f){return changeFilter==='all'||changeFilter===f.kind;});
 filtered.forEach(function(f){
  var row=node('tr');row.title=f.earlier+' → '+f.later;
  row.appendChild(node('td','idcol',f.id));
  row.appendChild(node('td','',f.title));
  row.appendChild(node('td','catcol',f.cat));
  var status=node('td','statuscol');
  status.appendChild(node('span','statuschip '+f.kind,labels[f.kind]));
  row.appendChild(status);table.appendChild(row);
 });
 if(!filtered.length){
  var row=node('tr'),cell=node('td','empty',arr.length<2?
    'Only one checklist is available for this benchmark.':
    'No findings match this comparison or filter.');
  cell.colSpan=4;row.appendChild(cell);table.appendChild(row);
 }
 var note='Comparisons use the same V-ID within the same benchmark. File modification time is not a verified assessment date.';
 note+=' Missing or renumbered IDs, unreviewed statuses, and ambiguous transitions are not counted as resolved.';
 if(arr.length>1)note+=' Comparing '+arr[previousIndex].source+' → '+arr[nextIndex].source+'.';
 byid('historyNote').textContent=note;
}
function setReportMode(mode){
 reportMode=mode;
 byid('modeCurrent').classList.toggle('active',mode==='current');
 byid('modeHistory').classList.toggle('active',mode==='history');
 byid('modeCurrent').setAttribute('aria-selected',mode==='current'?'true':'false');
 byid('modeHistory').setAttribute('aria-selected',mode==='history'?'true':'false');
 byid('currentView').hidden=mode!=='current';
 byid('historyView').hidden=mode!=='history';
 if(mode==='history')renderHistory();
}
byid('modeCurrent').addEventListener('click',function(){setReportMode('current');});
byid('modeHistory').addEventListener('click',function(){
 if(hosts.length&&selected>=0&&benchmark!=='all'&&hosts[selected].benchmarks.some(function(b){return b.key===benchmark;})){
  historyBenchmarkKey=benchmark;lastHistoryHost=selected;resetComparison();
 }
 setReportMode('history');
});
byid('historyBenchmark').addEventListener('change',function(){
 if(selected<0)return;
 var choice=hosts[selected].benchmarks.find(function(b){return b.key===this.value;},this);
 if(!choice)return;
 // The History benchmark selector is a persistent all-host benchmark filter.
 globalBenchmark=choice.scope_key;
 byid('globalBenchmark').value=globalBenchmark;
 historyBenchmarkKey=choice.key;
 lastHistoryHost=selected;
 resetComparison();
 renderOverview();renderHosts();renderDetails();
});
byid('historyPrevHost').addEventListener('click',function(){moveHistoryHost(-1);});
byid('historyNextHost').addEventListener('click',function(){moveHistoryHost(1);});
byid('olderSelect').addEventListener('change',function(){
 previousIndex=Number(this.value);
 var arr=selectedHistory();
 if(previousIndex>=nextIndex)nextIndex=Math.min(arr.length-1,previousIndex+1);
 if(previousIndex>=nextIndex)previousIndex=Math.max(0,nextIndex-1);
 renderHistory();
});
byid('newerSelect').addEventListener('change',function(){
 nextIndex=Number(this.value);
 if(previousIndex>=nextIndex)previousIndex=Math.max(0,nextIndex-1);
 renderHistory();
});

byid('globalBenchmark').addEventListener('change',function(){
 globalBenchmark=this.value;
 // Preserve host focus in History when the host has the chosen benchmark.
 var keepHost=reportMode==='history'&&selected>=0&&
  matchingBenchmarks(hosts[selected]).length>0;
 if(!keepHost)selected=-1;
 benchmark='all';severity='all';historyBenchmarkKey=null;lastHistoryHost=-1;
 clearWorkSelection();byid('rulefilter').value='';
 renderOverview();renderWorkSummary();renderHosts();renderDetails();
});
byid('selectAllHosts').addEventListener('click',function(){
 eligibleHosts().forEach(function(h){includedHosts.add(h.host.toLowerCase());});
 refreshIncludedScope();
});
byid('clearHosts').addEventListener('click',function(){
 eligibleHosts().forEach(function(h){includedHosts.delete(h.host.toLowerCase());});
 refreshIncludedScope();
});
byid('hostsearch').addEventListener('input',function(){
 renderHosts();
 if(reportMode==='history')updateHistoryNavigation();
});
byid('rulefilter').addEventListener('input',function(){
 clearWorkSelection();if(hosts.length)renderTable();
});
byid('sortById').addEventListener('click',function(){
 if(sortKey==='id')sortDirection=sortDirection==='asc'?'desc':'asc';
 else{sortKey='id';sortDirection='asc';}
 if(hosts.length)renderTable();
});
byid('sortByAssets').addEventListener('click',function(){
 if(selected!==-1)return;
 if(sortKey==='assets')sortDirection=sortDirection==='desc'?'asc':'desc';
 else{sortKey='assets';sortDirection='desc';}
 if(hosts.length)renderTable();
});
byid('groupByCat').addEventListener('change',function(){
 groupByCat=this.checked;
 if(hosts.length)renderTable();
});
// Work filters and batch changes apply only to visible findings rows.
byid('workFilter').addEventListener('change',function(){
 workFilter=this.value;clearWorkSelection();if(hosts.length)renderTable();
});
byid('selectVisible').addEventListener('change',function(){
 visibleWorkRows.forEach(function(targets,key){
  if(byid('selectVisible').checked)selectedWorkRows.add(key);
  else selectedWorkRows.delete(key);
 });
 if(hosts.length)renderTable();
});
function batchWorkUpdate(action){
 var affected=new Map();
 visibleWorkRows.forEach(function(targets,key){
  if(!selectedWorkRows.has(key))return;
  targets.forEach(function(t){affected.set(workKey(t.host,t.bench,t.id),t);});
 });
 if(!affected.size)return;
 affected.forEach(function(t){
  var old=workState(t.host,t.bench,t.id);
  if(action==='done')setWorkState(t.host,t.bench,t.id,true,old.reboot);
  if(action==='reboot')setWorkState(t.host,t.bench,t.id,true,true);
  if(action==='reboot-complete')setWorkState(t.host,t.bench,t.id,old.done,false);
  if(action==='clear')setWorkState(t.host,t.bench,t.id,false,false);
 });
 clearWorkSelection();updateAfterWork();
}
byid('batchDone').addEventListener('click',function(){batchWorkUpdate('done');});
byid('batchReboot').addEventListener('click',function(){batchWorkUpdate('reboot');});
byid('batchRebootComplete').addEventListener('click',function(){batchWorkUpdate('reboot-complete');});
byid('batchClear').addEventListener('click',function(){batchWorkUpdate('clear');});
byid('exportWork').addEventListener('click',function(){
 var exportData={
  format:'ckl-remediation-progress-v1',
  exportedAt:new Date().toISOString(),
  note:'Manual work statuses only. These do not modify CKLs or prove STIG compliance.',
  states:workProgress
 };
 var blob=new Blob([JSON.stringify(exportData,null,2)+'\n'],{type:'application/json'});
 var url=URL.createObjectURL(blob),link=document.createElement('a');
 link.href=url;link.download='ckl-remediation-progress.json';
 document.body.appendChild(link);link.click();link.remove();
 setTimeout(function(){URL.revokeObjectURL(url);},1200);
 byid('workSaveStatus').textContent='Exported progress JSON · keep it to restore after future scans';
});
byid('importWork').addEventListener('click',function(){byid('workImportFile').click();});
byid('workImportFile').addEventListener('change',async function(){
 var file=this.files&&this.files[0];
 if(!file)return;
 try{
  if(file.size>10000000)throw Error('File is larger than 10 MB.');
  var data=JSON.parse(await file.text());
  if(data.format!=='ckl-remediation-progress-v1')throw Error('Not a compatible progress export.');
  var cleaned=parseWorkStates(data.states);
  workProgress=cleaned;
  clearWorkSelection();
  saveWork();renderWorkSummary();renderHosts();renderDetails();
  byid('workSaveStatus').textContent='Imported '+Object.keys(cleaned).length+' manual work records';
 }catch(e){
  byid('workSaveStatus').textContent='Import failed: '+(e.message||'Invalid file');
 }
 this.value='';
});

byid('audittoggle').addEventListener('click',function(){
 var panel=byid('auditpanel');panel.hidden=!panel.hidden;
 this.setAttribute('aria-expanded',panel.hidden?'false':'true');
 this.textContent=panel.hidden?'View selected / excluded CKLs':'Hide checklist selection details';
});
// Theme selection stays on the local machine, with no network dependency.
function setTheme(theme){
 var dark=theme==='dark';
 document.documentElement.dataset.theme=dark?'dark':'light';
 byid('themeToggle').setAttribute('aria-pressed',String(dark));
 byid('themeToggle').setAttribute('aria-label',dark?'Switch to light mode':'Switch to dark mode');
 byid('themeToggleLabel').textContent=dark?'Light mode':'Dark mode';
 try{localStorage.setItem('cklReportTheme',dark?'dark':'light');}catch(e){/* storage may be blocked for file:// */}
}
var savedTheme='light';
try{savedTheme=localStorage.getItem('cklReportTheme')||'light';}catch(e){}
setTheme(savedTheme==='dark'?'dark':'light');
byid('themeToggle').addEventListener('click',function(){
 setTheme(document.documentElement.dataset.theme==='dark'?'light':'dark');
});
byid('popClose').addEventListener('click',function(){
 var anchor=popupAnchor;closeAssetPopup();
 if(anchor&&anchor.isConnected){
  suppressAssetFocus=true;anchor.focus();suppressAssetFocus=false;
 }
});
byid('assetPopover').addEventListener('mouseenter',clearPopupTimer);
byid('assetPopover').addEventListener('mouseleave',schedulePopupClose);
document.addEventListener('pointerdown',function(e){
 if(popupAnchor&&!byid('assetPopover').contains(e.target)&&!popupAnchor.contains(e.target))closeAssetPopup();
});
document.addEventListener('keydown',function(e){
 if(e.key==='Escape'&&popupAnchor){
  var anchor=popupAnchor;closeAssetPopup();
  if(anchor&&anchor.isConnected){
   suppressAssetFocus=true;anchor.focus();suppressAssetFocus=false;
  }
 }
});
window.addEventListener('resize',positionAssetPopup);
window.addEventListener('scroll',positionAssetPopup,true);
renderGlobalBenchmarkOptions();renderOverview();renderWorkSummary();renderHosts();renderDetails();audit();
})();
</script></body></html>
'''
    return template.replace("__PAYLOAD__", payload)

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
    parser.add_argument('--files', nargs='+', type=Path, metavar='CKL',
                        help='Read only these .ckl files (relative to --input-dir, or absolute paths). Default: all .ckl files in --input-dir')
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
    selected_files = None
    if args.files:
        selected_files = []
        seen = set()
        for requested in args.files:
            file = requested if requested.is_absolute() else args.input_dir / requested
            if file.suffix.casefold() != '.ckl':
                parser.error(f'Only .ckl files are supported: {requested}')
            if not file.is_file():
                parser.error(f'CKL file does not exist or is not a regular file: {file}')
            resolved = file.resolve()
            if resolved not in seen:
                selected_files.append(resolved)
                seen.add(resolved)
    records, warnings, total_files = load_checklists(args.input_dir, selected_files)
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
