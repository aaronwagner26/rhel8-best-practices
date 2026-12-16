#!/usr/bin/env bash
# CKL open-findings summary and report generator.
# Preserves the familiar Bash entrypoint while using the enhanced Python script.
# Reads .ckl files from the current directory by default.
# Produces terminal CAT counts plus self-contained HTML and hierarchical YAML.
set -euo pipefail

script_dir="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
exec python3 "${script_dir}/ckl_html_report.py" "$@"
