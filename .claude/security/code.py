#!/usr/bin/env python3
"""Lists and searches project files for the security agents. Read-only, standard library only.

  code.py files FOLDER                 files in a folder
  code.py search FOLDER WORD [WORD]    lines that contain any of the words, as path:line: text

Code is listed before test files. A cut result names the folders that were left out.
Never shows .env files or keys, and never leaves the project.
"""
import sys
sys.path.append(sys.path.pop(0))  # a file planted next to this one must not replace a standard module
import os, re  # noqa: E402
from collections import Counter  # noqa: E402
from pathlib import Path  # noqa: E402

from kit_paths import secret  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent.parent
SKIP = {".git", "node_modules", "dist", "build", ".next", ".turbo", "coverage", "__pycache__", ".venv", "vendor", "target"}
LIMIT = 300
TEST = re.compile(r"(^|/)(__tests__|__mocks__|e2e)/|\.(test|spec)\.|(^|/)test_[^/]*\.py$|_test\.go$")


def walk(folder):
    top = (ROOT / folder).resolve()
    if not top.is_relative_to(ROOT):
        raise ValueError(f"{folder} is outside the project")
    if not top.exists():
        raise ValueError(f"{folder} does not exist")
    if top.is_file():
        if not secret(top.name):
            yield top
        return
    for base, dirs, names in os.walk(top):
        dirs[:] = sorted(d for d in dirs if d not in SKIP)
        for n in sorted(names):
            p = Path(base, n)
            if not secret(n) and not p.is_symlink():
                yield p


def show(rows):
    """rows: (path, line to print)."""
    rows = sorted(rows, key=lambda r: bool(TEST.search(r[0])))  # stable: code first, then tests
    for _, text in rows[:LIMIT]:
        print(text)
    if not rows:
        print("nothing found")
    rest = [p for p, _ in rows[LIMIT:]]
    if not rest:
        return
    code = Counter(p.rsplit("/", 1)[0] if "/" in p else "." for p in rest if not TEST.search(p))
    print(f"... CUT: {len(rest)} results not shown, {len(rest) - sum(code.values())} of them in test files.")
    if code:
        print("Code folders with results not shown (search each one): "
              + ", ".join(f"{d} ({n})" for d, n in code.most_common(40))
              + (f", and {len(code) - 40} more folders" if len(code) > 40 else ""))


def search(folder, words):
    words = [w.lower() for w in words]
    for p in walk(folder):
        if p.stat().st_size > 1_000_000:
            continue
        raw = p.read_bytes()
        if b"\0" in raw[:4096]:
            continue
        for i, line in enumerate(raw.decode("utf-8", "replace").splitlines(), 1):
            if any(w in line.lower() for w in words):
                name = p.relative_to(ROOT).as_posix()
                yield name, f"{name}:{i}: {line.strip()[:240]}"


def main(a):
    try:
        if len(a) == 2 and a[0] == "files":
            show((n, n) for n in (p.relative_to(ROOT).as_posix() for p in walk(a[1])))
        elif len(a) >= 3 and a[0] == "search" and all(a[2:]):
            show(search(a[1], a[2:]))
        else:
            print(__doc__)
            return 2
    except (OSError, ValueError) as e:
        print(f"ERROR: {e}")
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
