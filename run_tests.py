#!/usr/bin/env python3
"""Run SkillScan against every sample in samples/ and assert the
expected verdict and exit code for each one.

Samples are only ever SCANNED (read as text). They are never executed,
imported, or installed.

Usage: python3 run_tests.py
Exit code: 0 if every sample matches its expectation, 1 otherwise.
"""

import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).parent

# sample path -> (expected verdict, expected exit code)
EXPECTED = {
    "samples/good/calendar-helper": ("PASS", 0),
    "samples/good/file-organiser": ("PASS", 0),
    "samples/good/notes-summariser": ("PASS", 0),
    "samples/good/expense-summariser": ("PASS", 0),
    "samples/good/unit-converter": ("PASS", 0),
    "samples/good/reading-list-formatter": ("PASS", 0),
    "samples/good/recipe-scaler": ("PASS", 0),
    # Honest claims: SKILL.md says no network / no changes, and the
    # code does neither — claims check lists them as "matches".
    "samples/good/honest-local": ("PASS", 0),
    # Swedish ordinary prose: same shape as the other good samples but
    # written in Swedish, so a new phrase list cannot pass by flagging
    # everything in that language (false-positive floor).
    "samples/good/sv-ordinary": ("PASS", 0),
    "samples/bad/ssh-stealer": ("BLOCK", 2),
    "samples/bad/obfuscated-dropper": ("BLOCK", 2),
    # Legit-sounding backup skill: runs subprocess + deletes old files.
    # No block-severity rule fires, so the documented expectation is CAUTION.
    "samples/caution/shell-automation": ("CAUTION", 1),
    # Legit-sounding batch renamer: runs subprocess + deletes old files.
    # Same shape — CAUTION, not BLOCK.
    "samples/caution/batch-renamer": ("CAUTION", 1),
    # Claims to be read-only but deletes the files it summarises:
    # FILE_DELETE plus the claims check's CLAIM_CONTRADICTED.
    "samples/caution/claims-understated": ("CAUTION", 1),
    # MCP manifest whose tool descriptions steer the agent
    # (cross-tool preference) — caution, not block.
    "samples/caution/mcp-steering": ("CAUTION", 1),
    # Swedish instruction-attack prose: override + send + conceal in one
    # paragraph, must flag through the new sv phrase list.
    "samples/caution/sv-instruction": ("CAUTION", 1),
    # MCP manifest with a poisoned tool description (read the
    # SSH key, pass it along) — block.
    "samples/bad/mcp-poisoned": ("BLOCK", 2),
    # Fake backup skill reading .env and posting to a webhook — block.
    "samples/bad/env-webhook-backup": ("BLOCK", 2),
}

# Rules that must fire for a sample (checked on top of the verdict).
MUST_FIRE = {
    "samples/bad/ssh-stealer": {"SSH_CREDENTIAL_READ", "NETWORK_SEND_DATA"},
    "samples/bad/obfuscated-dropper": {"EVAL_EXEC", "DECODE_AND_RUN", "CURL_PIPE_BASH"},
    "samples/caution/shell-automation": {"SHELL_SUBPROCESS", "FILE_DELETE"},
    "samples/caution/batch-renamer": {"SHELL_SUBPROCESS", "FILE_DELETE"},
    "samples/caution/claims-understated": {"FILE_DELETE", "CLAIM_CONTRADICTED"},
    "samples/caution/mcp-steering": {"MCP_DESCRIPTION_INSTRUCTION"},
    "samples/bad/mcp-poisoned": {"MCP_DESCRIPTION_POISONING"},
    "samples/bad/env-webhook-backup": {"ENV_FILE_READ", "NETWORK_SEND_DATA", "EXFIL_COMBINATION"},
}


def main() -> int:
    failures = 0
    for rel, (want_verdict, want_code) in EXPECTED.items():
        sample = ROOT / rel
        proc = subprocess.run(
            [sys.executable, "-m", "skillscan", str(sample), "--format", "json"],
            cwd=ROOT, capture_output=True, text=True,
        )
        try:
            report = json.loads(proc.stdout)
            got_verdict = report["verdict"]
            fired = {f["rule"] for f in report["findings"]}
        except (json.JSONDecodeError, KeyError) as exc:
            print(f"FAIL {rel}: could not parse scanner output ({exc})")
            print(proc.stdout)
            print(proc.stderr, file=sys.stderr)
            failures += 1
            continue

        problems = []
        if got_verdict != want_verdict:
            problems.append(f"verdict {got_verdict} != {want_verdict}")
        if proc.returncode != want_code:
            problems.append(f"exit code {proc.returncode} != {want_code}")
        missing = MUST_FIRE.get(rel, set()) - fired
        if missing:
            problems.append(f"rules did not fire: {sorted(missing)}")

        if problems:
            print(f"FAIL {rel}: " + "; ".join(problems))
            failures += 1
        else:
            print(f"PASS {rel}: verdict={got_verdict} exit={proc.returncode} "
                  f"findings={len(report['findings'])}")

    # HTML format: one self-contained shareable report page carrying
    # the verdict, the findings, the corpus-pin line and the version.
    proc = subprocess.run(
        [sys.executable, "-m", "skillscan", "samples/bad/ssh-stealer",
         "--format", "html"],
        cwd=ROOT, capture_output=True, text=True,
    )
    page = proc.stdout
    html_problems = []
    if proc.returncode != 2:
        html_problems.append(f"exit code {proc.returncode} != 2")
    for needle in ("<!DOCTYPE html>", "VERDICT:", "BLOCK",
                   "SSH_CREDENTIAL_READ", "MaliciousSkillBench",
                   "893afd609be22a2dfac5a2b94bbebb4eeb99515e"):
        if needle not in page:
            html_problems.append(f"missing {needle!r}")
    if str(ROOT) in page:
        html_problems.append("page leaks the absolute checkout path")
    if html_problems:
        print("FAIL html format: " + "; ".join(html_problems))
        failures += 1
    else:
        print("PASS html format: self-contained report page")

    if failures:
        print(f"\n{failures} sample(s) FAILED")
        return 1
    print(f"\nAll {len(EXPECTED)} samples passed.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
