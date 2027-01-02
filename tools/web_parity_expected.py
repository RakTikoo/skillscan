"""Generate expected quick-check results (CPython) for the web parity run.

The web checker (docs/check.html) checks ONE file: it stages the file as
SKILL.md in a one-file folder and runs the real scan_folder() on it.
This script does exactly that staging under CPython for every shipped
sample's SKILL.md plus the webcheck fixtures, and prints the results.

Usage: python3 tools/web_parity_expected.py > /tmp/skillscan-expected.json
The Node script tools/web_parity.mjs runs the same staging through the
browser package (docs/py/, via Pyodide) and compares exactly.
"""
import glob
import json
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from skillscan.scanner import scan_folder  # noqa: E402


def staged_result(data: bytes) -> dict:
    with tempfile.TemporaryDirectory() as td:
        p = Path(td) / "SKILL.md"
        p.write_bytes(data)
        result = scan_folder(Path(td)).to_dict()
    result.pop("target", None)
    return result


items = []
for src in sorted(glob.glob("samples/*/*/SKILL.md")):
    items.append({"name": src, "src": src})
for src in sorted(glob.glob("tests/webcheck-fixtures/*.md")):
    items.append({"name": src, "src": src})

out = []
for item in items:
    out.append({
        "name": item["name"],
        "src": item["src"],
        "result": staged_result(Path(item["src"]).read_bytes()),
    })
print(json.dumps(out))
