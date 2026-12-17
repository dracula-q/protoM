#!/usr/bin/env python3
"""Check the configuration reference and local file links in the documentation."""
from pathlib import Path
import re
import sys
from urllib.parse import unquote, urlsplit

root = Path(__file__).resolve().parent.parent
readme = (root / "README.md").read_text()
missing = []

config = (root / "internal/config/config.go").read_text()
for tag in sorted(set(re.findall(r'json:"([a-z_0-9]+)(?:,[^"]*)?"', config))):
    if f"`{tag}`" not in readme and not re.search(rf"`[a-z_.]*\b{tag}\b`", readme):
        missing.append(f"config field {tag}")

link = (root / "internal/config/link.go").read_text()
for param in sorted(set(re.findall(r'q\.(?:Set|Get)\("([a-z]+)"', link))):
    if f"`{param}`" not in readme and f"{param}=" not in readme:
        missing.append(f"link parameter {param}")

for main in sorted((root / "cmd").glob("*/main.go")):
    for flag in re.findall(r'\bflag\.(?:String|Bool|Int|Int64|Uint|Uint64|Float64|Duration)(?:Var)?\((?:&[\w.]+, )?"([a-z-]+)"', main.read_text()):
        if f"-{flag}" not in readme:
            missing.append(f"{main.parent.name} flag -{flag}")

for doc in [root / "README.md", *sorted((root / "docs").glob("*.md"))]:
    for target in re.findall(r'\]\(([^()\s]+)\)', doc.read_text()):
        link = urlsplit(target)
        if not link.scheme and not link.netloc and link.path:
            if not (doc.parent / unquote(link.path)).exists():
                missing.append(f"{doc.relative_to(root)} links to missing file {link.path}")

if missing:
    print("Documentation issues:\n  " + "\n  ".join(missing))
    sys.exit(1)
print("README covers config fields, link parameters and flags. Local file links resolve.")
