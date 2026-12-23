#!/usr/bin/env python3
"""Agent hook: allows only sources.py and writing the report. Exit code 2 blocks the call."""
import json, re, sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent
REPORTS = ROOT / "docs" / "security" / "reports"
CMD = re.compile(r"python3 \.claude/security/sources\.py (find|read|osv|check)( [^;&|`$<>(){}\\\n\r]+)?")

try:
    data = json.load(sys.stdin)
    tool, args = data["tool_name"], data["tool_input"]
    if tool == "Bash":
        ok = CMD.fullmatch(args["command"].strip()) is not None
    elif tool in ("Write", "Edit"):
        p = (ROOT / args["file_path"]).resolve()
        ok = p.is_relative_to(REPORTS.resolve()) and p.suffix == ".md"
    else:
        ok = False
except Exception:
    ok = False
if not ok:
    print("Blocked: the agent may only run .claude/security/sources.py "
          "and write .md files in docs/security/reports/", file=sys.stderr)
    sys.exit(2)
