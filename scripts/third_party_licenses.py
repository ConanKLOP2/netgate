"""Prints the licence of every crate in Cargo.lock (name, version, SPDX expression, repository).

Used by CI and the release job: the release zip carries this list as THIRD_PARTY_LICENSES.txt.
It lists identifiers and sources; the full licence texts are in each crate's own source package.
Needs cargo on PATH and the repository root as the working directory.
"""
import json
import subprocess
import sys

raw = subprocess.run(
    ["cargo", "metadata", "--format-version", "1", "--locked"],
    check=True,
    capture_output=True,
    text=True,
).stdout
meta = json.loads(raw)
ours = {p["id"] for p in meta["packages"] if p["name"].startswith("netgate")}
rows = sorted(
    (p["name"], p["version"], p.get("license") or "NO LICENSE FIELD", p.get("repository") or "")
    for p in meta["packages"]
    if p["id"] not in ours
)
print("netgate third-party components (generated from Cargo.lock)")
print("Licence identifiers are SPDX expressions as declared by each crate; full texts are in the crates' sources.")
print()
missing = 0
for name, version, lic, repo in rows:
    print(f"{name} {version}\t{lic}\t{repo}")
    if lic == "NO LICENSE FIELD":
        missing += 1
print()
print(f"{len(rows)} crates, {missing} without a licence field")
sys.exit(0)
