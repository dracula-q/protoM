#!/usr/bin/env python3
"""Checks that README documents every config field and command flag."""
import re, sys, pathlib

root = pathlib.Path(__file__).resolve().parent.parent
readme = (root / "README.md").read_text()
missing = []

config = (root / "internal/config/config.go").read_text()
for tag in sorted(set(re.findall(r'json:"([a-z_0-9]+)"', config))):
    if f"`{tag}`" not in readme and not re.search(rf"`[a-z_.]*\b{tag}\b`", readme):
        missing.append(f"config field {tag}")

link = (root / "internal/config/link.go").read_text()
for param in sorted(set(re.findall(r'q\.(?:Set|Get)\("([a-z]+)"', link))):
    if f"`{param}`" not in readme and f"{param}=" not in readme:
        missing.append(f"link parameter {param}")

for main in sorted((root / "cmd").glob("*/main.go")):
    for flag in re.findall(r'flag\.\w+(?:Var)?\((?:&[\w.]+, )?"([a-z-]+)"', main.read_text()):
        if f"-{flag}" not in readme:
            missing.append(f"{main.parent.name} flag -{flag}")

if missing:
    print("README does not mention:\n  " + "\n  ".join(missing))
    sys.exit(1)
print("README covers every config field, link parameter and flag")
