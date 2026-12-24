#!/usr/bin/env python3
"""Joins two or more reports about the same area into one. No model. Standard library only.

  merge.py OUT.md REPORT.md REPORT.md [REPORT.md]     all in docs/security/reports/

One run can miss a bug that the next run finds, so nothing is dropped silently:
- the same line and the same CWE in two reports is one finding, and it says how many runs saw it;
- the same line with another CWE, or the same CWE elsewhere in the file, stays separate, marked as a possible duplicate;
- a finding that one run confirmed and another only suspected stays confirmed, and says so.
A person or security-verifier decides about the marked ones.
"""
import sys
sys.path.append(sys.path.pop(0))  # a file planted next to this one must not replace a standard module
import re  # noqa: E402
from pathlib import Path  # noqa: E402

HERE = Path(__file__).resolve().parent
REPORTS = HERE.parent.parent / "docs" / "security" / "reports"
sys.dont_write_bytecode = True
import sources  # noqa: E402  the same report parser that `check` uses

SECTIONS = {"confirmed": "Confirmed vulnerabilities", "suspect": "Suspicions"}


def section(md, title):
    m = re.search(rf"(?ms)^## {re.escape(title)}[^\n]*\n(.*?)(?=^## |\Z)", md)
    return m[1].strip() if m else ""


def findings(md, run):
    """The text of each finding, with what is needed to compare it."""
    fields = {sid: (bucket, f) for bucket, sid, f in sources.parse(md)}
    out = []
    for m in re.finditer(r"(?ms)^### (SEC-\d+):?([^\n]*)\n(.*?)(?=^### |^## |\Z)", md):
        bucket, f = fields[m[1]]
        if bucket is None:
            raise ValueError(f"report {run}: {m[1]} is not under 'Confirmed vulnerabilities' or 'Suspicions'")
        cwe = re.search(r"CWE-(\d+)", f.get("CWE", ""))
        lines = {(p.removeprefix("./"), int(n)) for p, n in re.findall(r"`([^`\n]+?):(\d+)`", f.get("Location", ""))}
        out.append({"run": run, "id": m[1], "bucket": bucket, "title": m[2].strip(), "body": m[3].strip(),
                    "cwe": cwe[1] if cwe else None, "lines": lines, "seen": {run}, "notes": []})
    return out


def join(reports):
    """reports: the texts. Returns the joined findings, confirmed first."""
    kept = []
    every = [f for run, md in enumerate(reports, 1) for f in findings(md, run)]
    for f in sorted(every, key=lambda f: f["bucket"] != "confirmed"):  # stable: a confirmed one is met first
        others = [k for k in kept if k["run"] != f["run"]]
        same = next((k for k in others if k["lines"] & f["lines"] and k["cwe"] == f["cwe"]), None)
        near = [k for k in others if k["lines"] & f["lines"]
                or k["cwe"] == f["cwe"] and {p for p, _ in k["lines"]} & {p for p, _ in f["lines"]}]
        if same:
            same["seen"].add(f["run"])
            if same["bucket"] != f["bucket"]:
                same["notes"].append(f"run {f['run']} only suspected this ({f['id']} there)")
            continue
        f["near"] = near
        kept.append(f)
    for n, f in enumerate(kept, 1):
        f["new"] = f"SEC-{n:03}"
    for f in kept:
        f["notes"] += [f"possible duplicate of {k['new']}: the same line, or the same CWE in the same file" for k in f["near"]]
    return kept


def render(names, reports):
    kept, total = join(reports), len(reports)
    out = [f"# Security report: {' + '.join(names)}", "", f"- Joined from: {', '.join(names)}",
           "- Not verified yet: run security-verifier on this file", "", "## Map", ""]
    for name, md in zip(names, reports):
        out += [f"### From {name}", "", re.sub(r"(?m)^#{2,}", "####", section(md, "Map")) or "No map.", ""]
    for bucket, title in SECTIONS.items():
        out += [f"## {title}", ""]
        for f in (f for f in kept if f["bucket"] == bucket):
            # References to other findings use the old numbers, so they name the report they came from
            body = re.sub(r"SEC-\d+", lambda m: f"{m[0]} of {names[f['run'] - 1]}", f["body"])
            out += [f"### {f['new']}: {f['title']}", "", body,
                    f"- Seen by: {len(f['seen'])} of {total} runs" + "".join(f"; {n}" for n in f["notes"]), ""]
    for title in ("Coverage", "Not checked"):
        out += [f"## {title}", ""]
        for name, md in zip(names, reports):
            out += [f"### From {name}", "", re.sub(r"(?m)^#{2,}", "####", section(md, title)) or "Nothing written.", ""]
    return "\n".join(out).rstrip() + "\n", kept


def main(a):
    if len(a) < 3:
        print(__doc__)
        return 2
    paths = [Path(p).resolve() for p in a]
    for p in paths:
        if p.parent != REPORTS.resolve() or p.suffix != ".md":
            print(f"ERROR: {p.name} must be a .md file in docs/security/reports/")
            return 1
    out, *given = paths
    if out.exists():
        print(f"ERROR: {out.name} already exists")
        return 1
    try:
        text, kept = render([p.stem for p in given], [p.read_text("utf-8") for p in given])
    except (OSError, ValueError) as e:
        print(f"ERROR: {e}")
        return 1
    out.write_text(text, "utf-8")
    once = sum(len(f["seen"]) == 1 for f in kept)
    print(f"JOINED: {len(kept)} findings, {once} of them seen by one run only, "
          f"{sum(bool(f['near']) for f in kept)} possible duplicates. Saved in {out.name}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
