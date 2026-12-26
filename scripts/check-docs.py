#!/usr/bin/env python3
"""Check the configuration reference and local file links in current docs."""
from pathlib import Path
import re
import subprocess
import sys
from urllib.parse import unquote, urlsplit

root = Path(__file__).resolve().parent.parent


def current_paths():
    """Return tracked and untracked non-ignored paths, or None outside git."""
    if not (root / ".git").exists():
        return None
    try:
        proc = subprocess.run(
            ["git", "-C", str(root), "ls-files", "-z", "--cached", "--others", "--exclude-standard"],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=True,
        )
    except (OSError, subprocess.CalledProcessError) as err:
        print(f"Cannot list repository files: {err}", file=sys.stderr)
        sys.exit(2)
    return {p for p in proc.stdout.decode("utf-8", "surrogateescape").split("\0") if p}


paths = current_paths()


def is_current(path):
    if not path.is_file():
        return False
    return paths is None or path.relative_to(root).as_posix() in paths


missing = []
readmes = [p for p in sorted(root.glob("README*.md")) if is_current(p)]
if not any(p.name == "README.md" for p in readmes):
    missing.append("missing README.md")

config = (root / "internal/config/config.go").read_text()
tags = sorted(set(re.findall(r'json:"([a-z_0-9]+)(?:,[^"]*)?"', config)))
link = (root / "internal/config/link.go").read_text()
params = sorted(set(re.findall(r'q\.(?:Set|Get)\("([a-z]+)"', link)))
flags = []
for main in sorted((root / "cmd").glob("*/main.go")):
    if not is_current(main):
        continue
    for flag in re.findall(r'\bflag\.(?:String|Bool|Int|Int64|Uint|Uint64|Float64|Duration)(?:Var)?\(\s*(?:&[\w.]+\s*,\s*)?"([a-z-]+)"', main.read_text()):
        flags.append((main.parent.name, flag))

for path, text in ((p, p.read_text()) for p in readmes):
    for tag in tags:
        if f"`{tag}`" not in text and not re.search(rf"`[a-z_.]*\b{tag}\b`", text):
            missing.append(f"{path.name}: config field {tag}")
    for param in params:
        if f"`{param}`" not in text and f"{param}=" not in text:
            missing.append(f"{path.name}: link parameter {param}")
    for program, flag in flags:
        if f"-{flag}" not in text:
            missing.append(f"{path.name}: {program} flag -{flag}")

docs = list(readmes)
for doc in sorted((root / "docs").glob("*.md")):
    if is_current(doc):
        docs.append(doc)

for doc in docs:
    for target in re.findall(r'\]\(([^()\s]+)\)', doc.read_text()):
        dest = urlsplit(target)
        if not dest.scheme and not dest.netloc and dest.path:
            linked = doc.parent / unquote(dest.path)
            if not linked.exists():
                missing.append(f"{doc.relative_to(root)} links to missing file {dest.path}")
            elif paths is not None and linked.is_file():
                try:
                    rel = linked.resolve().relative_to(root).as_posix()
                except ValueError:
                    missing.append(f"{doc.relative_to(root)} links outside repository {dest.path}")
                else:
                    if rel not in paths:
                        missing.append(f"{doc.relative_to(root)} links to non-current file {dest.path}")

if missing:
    print("Documentation issues:\n  " + "\n  ".join(missing))
    sys.exit(1)
print("README covers config fields, link parameters and flags. Local file links resolve.")
