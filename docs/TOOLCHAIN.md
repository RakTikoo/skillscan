# SkillScan in your toolchain

SkillScan's exit codes (0 PASS, 1 CAUTION, 2 BLOCK, 3 scanner error) are
the integration surface. Three ready-made ways to use them:

## 1. GitHub Action

The composite action at the repo root (`action.yml`) runs SkillScan in
CI — e.g. on a pull request that adds a skill, or a scheduled scan of
vendored agent tooling.

```yaml
jobs:
  skillscan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: RakTikoo/skillscan@v0.10.8
        with:
          path: ./skills/my-skill        # folder to scan
          fail-on-block: "true"          # default: BLOCK fails the job
          # format: sarif                # text | json | md | sarif
```

Inputs: `path` (required), `fail-on-block` (default `"true"` — CAUTION
warns but never fails), `format` (default `text`), `python-version`
(default `3.12`). Outputs: `verdict` and `exit-code`, so later steps can
branch on the result. A scanner error (exit 3) always fails the job:
"could not scan" must never look like "passed". The action also writes
a short step summary (verdict + a "Checked by SkillScan" link) to the
run's summary page; the write was exercised in run
[53255982617](https://github.com/RakTikoo/skillscan-gate-test/actions/runs/53255982617)
of the same test repo (the step log shows the summary block executing
with the attribution line, and the step succeeded).

Verified end-to-end on 2027-01-01 in the test repo
[RakTikoo/skillscan-gate-test](https://github.com/RakTikoo/skillscan-gate-test)
(run [53255503336](https://github.com/RakTikoo/skillscan-gate-test/actions/runs/53255503336),
action pinned to commit `c9f9dc6`): a PASS fixture returned
`verdict=PASS` / `exit-code=0`; a CAUTION fixture returned
`verdict=CAUTION` / `exit-code=1` with a `::warning::` annotation and
did not fail the job; a BLOCK fixture returned `verdict=BLOCK` /
`exit-code=2`, passed the job with `fail-on-block: "false"`, and
failed it with an `::error::` annotation with `fail-on-block: "true"`.
Pinning the action to a commit needs the full 40-character SHA —
GitHub rejects short SHAs for action refs.

## 2. SARIF output

`--format sarif` emits SARIF 2.1.0 JSON: every rule becomes a SARIF
rule descriptor (id, plain-English description, default level —
`error` for block-severity rules, `warning` for caution) and every
finding becomes a result with the rule id, message, file and line.

```bash
python3 -m skillscan ./some-skill --format sarif > skillscan.sarif
```

That file can be uploaded to GitHub code scanning
(`github/codeql-action/upload-sarif`), opened in VS Code with the SARIF
Viewer extension, or consumed by any SARIF-aware dashboard — findings
then appear next to your other static-analysis results instead of in a
separate report.

## 3. Pre-install hook

`hooks/pre-install-scan.sh` wraps the scanner for install-time use. (If your copy is not executable — some download methods drop the executable bit — run `chmod +x hooks/pre-install-scan.sh` once, or invoke it as `bash hooks/pre-install-scan.sh <folder>`.)

```bash
./hooks/pre-install-scan.sh ./downloaded-skill   # prints the report
echo $?                                          # 0/1/2/3 as above
./hooks/pre-install-scan.sh ./downloaded-skill && cp -r ./downloaded-skill ~/.skills/
```

It takes one folder path, runs the scanner from this repo (override the
scanner location with `SKILLSCAN_HOME`), prints the full report plus a
one-line plain-English outcome, and exits with the scanner's exit code
— so `&&` chains, installer scripts and CI steps can gate on it
directly. Treat exit 3 ("the scan could not run") as a refusal, not a
pass.

## Scanning a GitHub repo directly

No clone step needed — pass the URL:

```bash
python3 -m skillscan https://github.com/some-owner/some-skill
```

Only `https://github.com/<owner>/<repo>` URLs are accepted (anything
else is a usage error, exit 3). SkillScan shallow-clones the repo into
a temporary directory with redirect-following disabled, scans it, and
deletes the clone. Requires `git` on `PATH`.

## 4. MCP server

The package also installs a `skillscan-mcp` command: a small MCP
server (stdio, standard library only — the package stays
zero-dependency) that exposes one tool, `scan_skill`, over the same
`scan_folder()` API the CLI uses. An MCP client can therefore ask for
a verdict before installing a skill:

```json
{ "mcpServers": { "skillscan": { "command": "skillscan-mcp" } } }
```

`scan_skill` takes one argument, `path` (a folder on the machine
running the server), and returns the verdict and findings as text —
ending with a "Checked by SkillScan" line — plus the scan's JSON as
structured content. It is a transport wrapper only: same engine, same
verdicts.

Verified on 2027-01-01 with a real stdio JSON-RPC client:
`initialize` and `tools/list` answered correctly, and `tools/call`
returned BLOCK (6 findings) for `samples/bad/ssh-stealer`, CAUTION
(2 findings) for `samples/caution/shell-automation`, and PASS
(0 findings) for `samples/good/calendar-helper` — the same verdicts
the CLI gives for those folders.

Registry status, stated plainly: the MCP Registry entry
`io.github.RakTikoo/skillscan` currently serves version 0.10.9 and
tells clients to run the plain `skillscan` CLI command, which does
not speak MCP (verified 2027-01-01: sent an MCP `initialize`, it
exited with a usage error and never answered). The corrected
`server.json` in this repo points clients at `skillscan-mcp`
instead. The repo is at version 0.10.10 while the registry and PyPI still
serve 0.10.9; the correction takes effect when 0.10.10 (or a later
release carrying this wrapper) is published to PyPI and the registry
entry is re-published from this repo's `server.json` — until then
the registry entry still serves the CLI-only 0.10.9 command.
