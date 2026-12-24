#!/usr/bin/env python3
"""Agent hook: decides which commands and files an agent may use. Exit code 2 blocks the call.

  guard.py           reviewer and verifier: sources.py, code.py, and .md reports in docs/security/reports/
  guard.py tester    tester: also evals/*.py, test cases and .md files in evals/reports/. Never the agent itself

Read is limited too: only files of this project, and never .env files or keys.
"""
import sys
sys.path.append(sys.path.pop(0))  # a json.py or re.py planted next to this file must not replace the real one
import json, os, re, shlex  # noqa: E402
from pathlib import Path  # noqa: E402

from kit_paths import secret  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent.parent
REPORTS = ROOT / "docs" / "security" / "reports"
TESTER = sys.argv[1:] == ["tester"]
# Claude Code saves a long tool result here and lets the same project read it back
SAVED = Path(os.environ.get("CLAUDE_CONFIG_DIR") or Path.home() / ".claude") / "projects" / re.sub(r"[^A-Za-z0-9]", "-", str(ROOT))

# One plain word, or a quoted one. Nothing here can start a second command.
ARG = r"""(?: (?:[^\s;&|`$<>(){}\\'"*?~#!]+|'[^'\n\r]*'|"[^"$`\\!\n\r]*"))"""
COMMANDS = [r"\.claude/security/sources\.py (?:find|read|osv|check)" + ARG + "+",
            r"\.claude/security/code\.py (?:files|search)" + ARG + "+"]
WRITE = [(REPORTS, {".md"})]
if TESTER:
    COMMANDS += [r"evals/(?:run|show|test_kit)\.py" + ARG + "*"]
    # Case files may be in any language. None of them is ever executed.
    WRITE = [(ROOT / "evals/reports", {".md"}), (ROOT / "evals/cases", None), (ROOT / "evals/cases.json", {".json"})]
CMD = re.compile("python3 (?:" + "|".join(COMMANDS) + ")")
# What a tester may pass to run.py: no other folders, and a limit on what one command can spend
RUN = {"--case": r"[a-z0-9-]+", "--set": r"[a-z]+", "--hard": None, "--runs": r"[1-5]", "--jobs": r"[1-9]|10",
       "--model": r"claude-[a-z0-9.-]+", "--label": r".{0,80}", "--rescore": r"evals/results/[\w-]+/?"}


def run_ok(words):
    words = iter(words)
    for w in words:
        if w not in RUN or RUN[w] and not re.fullmatch(RUN[w], next(words, "")):
            return False
    return True


def command_ok(command):
    command = command.strip()
    if not CMD.fullmatch(command):
        return False
    words = shlex.split(command)
    if words[1].endswith("sources.py") and words[2] == "check":
        # `check` prints the links it finds, so it must not be pointed at other files, such as .env
        return report_ok(words[3])
    return run_ok(words[2:]) if words[1] == "evals/run.py" else True


def inside(path, folder):
    """The folder is not resolved on purpose: if the project made it a link, nothing is inside it."""
    return path.is_relative_to(folder)


def report_ok(path):
    p = (ROOT / path).resolve()
    return inside(p, REPORTS) and p.suffix == ".md"


def write_ok(path):
    p = (ROOT / path).resolve()
    return any(inside(p, d) and (kinds is None or p.suffix in kinds) for d, kinds in WRITE)


def read_ok(path):
    given, p = ROOT / path, (ROOT / path).resolve()
    if secret(given.name) or secret(p.name):
        return False
    return inside(p, ROOT) or inside(p, SAVED.resolve()) and "tool-results" in p.parts


def main():
    try:
        data = json.load(sys.stdin)
        tool, args = data["tool_name"], data["tool_input"]
        ok = (command_ok(args["command"]) if tool == "Bash"
              else write_ok(args["file_path"]) if tool in ("Write", "Edit")
              else read_ok(args["file_path"]) if tool == "Read" else False)
    except Exception:
        ok = False
    if not ok:
        print("Blocked: the agent may only run "
              + ("evals/run.py, evals/show.py, evals/test_kit.py, " if TESTER else "")
              + ".claude/security/sources.py and .claude/security/code.py, one plain command at a time, read files of "
              "this project except .env files and keys, and write in "
              + ("evals/cases/, evals/cases.json and evals/reports/*.md" if TESTER else "docs/security/reports/*.md"),
              file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
