// Web parity: run the shipped browser package (docs/py/) under Pyodide
// (Node) over the same one-file staging as tools/web_parity_expected.py
// and compare results exactly against CPython.
// Usage: PYODIDE_DIR=/path/to/node_modules/pyodide node tools/web_parity.mjs /tmp/skillscan-expected.json
import { readFileSync } from "node:fs";
import { pathToFileURL } from "node:url";

const dir = process.env.PYODIDE_DIR;
if (!dir) { console.error("set PYODIDE_DIR to the pyodide npm package dir"); process.exit(2); }
const { loadPyodide } = await import(pathToFileURL(dir + "/pyodide.mjs").href);
const pyodide = await loadPyodide({ indexURL: dir + "/" });

const manifest = JSON.parse(readFileSync("docs/py/manifest.json", "utf8"));
pyodide.FS.mkdir("/pkg");
for (const rel of manifest) {
  const parts = rel.split("/");
  let cur = "/pkg";
  for (const part of parts.slice(0, -1)) {
    cur += "/" + part;
    try { pyodide.FS.mkdir(cur); } catch (e) { /* already exists */ }
  }
  pyodide.FS.writeFile("/pkg/" + rel, readFileSync("docs/py/" + rel, "utf8"));
}
pyodide.runPython("import sys; sys.path.insert(0, '/pkg')");

const expected = JSON.parse(readFileSync(process.argv[2], "utf8"));
let fail = 0;
for (let i = 0; i < expected.length; i++) {
  const item = expected[i];
  const bytes = new Uint8Array(readFileSync(item.src));
  pyodide.FS.mkdir("/work" + i);
  pyodide.globals.set("inp", bytes);
  pyodide.globals.set("wdir", "/work" + i);
  const got = JSON.parse(pyodide.runPython([
    "import json",
    "from pathlib import Path",
    "from skillscan.scanner import scan_folder",
    "_p = Path(wdir) / 'SKILL.md'",
    "_p.write_bytes(bytes(inp.to_py()))",
    "_d = scan_folder(Path(wdir)).to_dict()",
    "_d.pop('target', None)",
    "json.dumps(_d)",
  ].join("\n")));
  if (JSON.stringify(got) !== JSON.stringify(item.result)) {
    fail++; console.log("MISMATCH " + item.name);
    console.log("  cpython:", JSON.stringify(item.result));
    console.log("  pyodide:", JSON.stringify(got));
  }
}
console.log(`web parity: ${expected.length - fail}/${expected.length} files match`);
process.exit(fail ? 1 : 0);
