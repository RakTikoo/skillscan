"""CLI entry point: python3 -m skillscan <folder-or-github-url>
                   [--format text|json|md|sarif|html] [--llm]

Two modes, clearly demarcated. OFFLINE (default): the deterministic
scanner only — no network, same folder always gets the same verdict.
LLM (--llm): additionally sends the skill's PROSE (never code) to a
language model for a second opinion on semantic steering. The LLM can
only ADD findings; the offline verdict and findings are never altered,
and the combined verdict is max(offline, llm), labelled with its
source. Exit codes: 0 = PASS, 1 = CAUTION, 2 = BLOCK (of the combined
verdict when --llm is on; of the offline verdict otherwise and
whenever the LLM review is unavailable), 3 = usage / IO error (the
scanner could not run at all — deliberately distinct from BLOCK).
"""

from __future__ import annotations

import argparse
import html as _html
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlparse

from . import __version__
from .rules import RULES
from .scanner import VERDICT_EXIT_CODES, ScanResult, scan_folder


class _Parser(argparse.ArgumentParser):
    def error(self, message: str) -> None:  # usage errors exit 3, not 2
        self.print_usage(sys.stderr)
        self.exit(3, f"{self.prog}: error: {message}\n")


def _clean(text: str) -> str:
    """Make untrusted text safe to print to a terminal or paste into a
    document. File names and evidence lines come from the scanned folder —
    an attacker's folder — so control characters (ANSI escapes, carriage
    returns, NULs, …) are replaced with visible \\xNN escapes instead of
    being allowed to manipulate the reader's terminal or forge report
    lines. (JSON output does not need this: json.dumps already escapes
    control characters in its encoding.)"""
    out = []
    for ch in text:
        code = ord(ch)
        if code < 0x20 or code == 0x7F:
            out.append(f"\\x{code:02x}")
        else:
            out.append(ch)
    return "".join(out)


def _coverage_lines(result: ScanResult) -> list[str]:
    lines = [f"Scanned {result.scanned_files} file(s); skipped {len(result.skipped)}."]
    for s in result.skipped:
        flag = " — NOT covered by this verdict" if s.suspicious else ""
        lines.append(f"  skipped: {_clean(s.file)} ({_clean(s.reason)}){flag}")
    return lines


def _no_steering_line(review) -> str:
    """The no-findings line, worded so it never overclaims coverage:
    a partial review says so, and a review that fully reviewed no
    file does not claim a clean pass over prose it never judged."""
    if review.files_reviewed == 0:
        return ("No steering verdict: no prose file was fully "
                "reviewed (see above).")
    if review.status == "partial":
        return ("No steering found in the prose reviewed (partial "
                "coverage — see Not reviewed above).")
    return "No steering found in the prose reviewed."


def _llm_text_lines(review, combined: str, source: str,
                    offline: str) -> list[str]:
    """The LLM section of the text report. Clearly headed and separate:
    the offline verdict above it is never rewritten by this section."""
    lines = [
        "",
        f"LLM review (model: {review.model}, via {review.base_url})",
        "  NON-DETERMINISTIC: a language model's second opinion on the "
        "skill's prose.",
        "  It can only ADD findings — it can never clear or change the "
        "offline verdict or any finding above.",
    ]
    if review.status == "unavailable":
        lines.append(f"  Status: UNAVAILABLE — {review.error}")
        lines.append("  The offline verdict stands on its own.")
    else:
        lines.append(
            f"  Status: {review.status} — reviewed "
            f"{review.files_reviewed} of {review.files_total} prose "
            f"file(s), {review.chunks_reviewed} of "
            f"{review.chunks_total} chunk(s).")
        for note in review.notes:
            lines.append(f"  Note: {note}")
        for u in review.unreviewed:
            lines.append(
                f"  Not reviewed: {_clean(u['file'])} ({u['reason']})")
        if review.dropped:
            lines.append(
                f"  Dropped {review.dropped} steering claim(s) whose "
                f"evidence quote was not in the text sent.")
        if review.findings:
            lines.append(f"  LLM findings ({len(review.findings)}):")
            for f in review.findings:
                lines.append(
                    f"    [{f.severity.upper()}] {f.rule} — "
                    f"{_clean(f.file)}:{f.line}")
                lines.append(f"      {f.reason}")
                if f.evidence:
                    lines.append(f"      > {_clean(f.evidence)}")
        else:
            lines.append(f"  {_no_steering_line(review)}")
    lines.append("")
    lines.append(f"COMBINED VERDICT: {combined} (source: {source})")
    return lines


def _claims_text_lines(result: ScanResult) -> list[str]:
    """The 'Says vs does' section: the skill's own absolute claims
    from SKILL.md, each marked against what the scan found."""
    lines = ["", "Says vs does (claims in SKILL.md, checked against "
             "the scan):"]
    for chk in result.claims:
        c = chk.claim
        if chk.status == "contradicted":
            by = ", ".join(
                f"{h['rule']} ({_clean(h['file'])}:{h['line']})"
                + (" (excepted)" if h.get("excepted") else "")
                for h in chk.contradicted_by)
            lines.append(
                f"  CONTRADICTED — says: {_clean(c.says)} "
                f"({_clean(c.file)}:{c.line})")
            lines.append(f"      \"{_clean(c.quote)}\"")
            lines.append(f"      but the scan found: {by}")
        else:
            lines.append(
                f"  matches — says: {_clean(c.says)} "
                f"({_clean(c.file)}:{c.line})")
            lines.append(f"      \"{_clean(c.quote)}\"")
    return lines


def _claims_md_lines(result: ScanResult) -> list[str]:
    lines = ["", "## Says vs does", "",
             "Claims the skill makes about itself in SKILL.md, "
             "checked against the scan:", ""]
    for chk in result.claims:
        c = chk.claim
        if chk.status == "contradicted":
            by = ", ".join(
                f"`{h['rule']}` (`{_clean(h['file'])}:{h['line']}`)"
                + (" (excepted)" if h.get("excepted") else "")
                for h in chk.contradicted_by)
            lines.append(
                f"- **CONTRADICTED** — says: {c.says} "
                f"(`{_clean(c.file)}:{c.line}`): "
                f"\"{_clean(c.quote)}\" — but the scan found: {by}")
        else:
            lines.append(
                f"- matches — says: {c.says} "
                f"(`{_clean(c.file)}:{c.line}`): "
                f"\"{_clean(c.quote)}\"")
    lines.append("")
    return lines


def _excepted_lines(result: ScanResult) -> list[str]:
    """The visible record of an exceptions file's effect:
    what was set aside (and why), and the notes about the
    file itself (expired / unmatched entries). Empty when no
    exceptions were applied."""
    lines: list[str] = []
    if result.excepted:
        lines.append("")
        lines.append(
            f"Excepted findings ({len(result.excepted)}) — set "
            "aside by the exceptions file; not counted in "
            "the verdict:")
        for e in result.excepted:
            f = e.finding
            count = f" (x{f.count})" if f.count > 1 else ""
            lines.append(
                f"  [{f.severity.upper()}] {f.rule} — "
                f"{_clean(f.file)}:{f.line}{count}")
            lines.append(f"      {f.reason}")
            if f.evidence:
                lines.append(f"      > {_clean(f.evidence)}")
            lines.append(
                f"      excepted because: {_clean(e.reason)} "
                f"(expires {e.expires})")
    if result.exception_notes:
        lines.append("")
        lines.append("Exception notes:")
        for note in result.exception_notes:
            lines.append(f"  - {_clean(note)}")
    return lines


def render_text(result: ScanResult, review=None, combined: str | None = None,
                source: str = "offline") -> str:
    lines = [f"SkillScan report for: {_clean(result.target)}", ""]
    lines += _coverage_lines(result)
    lines.append("")
    if not result.findings:
        if not result.excepted:
            lines.append("No known-bad patterns found.")
    else:
        lines.append(f"Findings ({len(result.findings)}):")
        for f in result.findings:
            count = f" (x{f.count})" if f.count > 1 else ""
            lines.append(
                f"  [{f.severity.upper()}] {f.rule} — {_clean(f.file)}:{f.line}{count}"
            )
            lines.append(f"      {f.reason}")
            if f.evidence:
                lines.append(f"      > {_clean(f.evidence)}")
    if result.claims:
        lines += _claims_text_lines(result)
    lines += _excepted_lines(result)
    lines.append("")
    if review is None:
        lines.append(f"VERDICT: {result.verdict}")
    else:
        lines.append(f"VERDICT (offline): {result.verdict}")
        lines += _llm_text_lines(review, combined or result.verdict,
                                 source, result.verdict)
    return "\n".join(lines)


def render_md(result: ScanResult, review=None, combined: str | None = None,
              source: str = "offline") -> str:
    verdict_label = "VERDICT" if review is None else "VERDICT (offline)"
    lines = [
        "# SkillScan report",
        "",
        f"Target: `{_clean(result.target)}`",
        "",
        f"**{verdict_label}: {result.verdict}**",
        "",
    ]
    lines += _coverage_lines(result)
    lines.append("")
    if result.findings:
        lines += ["| Severity | Rule | Location | Count | Reason | Evidence |",
                  "|---|---|---|---|---|---|"]
        for f in result.findings:
            reason = f.reason.replace("|", "\\|")
            evidence = _clean(f.evidence).replace("|", "\\|").replace("`", "'")
            lines.append(
                f"| {f.severity.upper()} | {f.rule} | {_clean(f.file)}:{f.line} | "
                f"{f.count} | {reason} | `{evidence}` |"
            )
    else:
        if not result.excepted:
            lines.append("No known-bad patterns found.")
    if result.claims:
        lines += _claims_md_lines(result)
    if result.excepted:
        lines += ["", f"## Excepted findings ({len(result.excepted)})",
                  "",
                  "Set aside by the exceptions file; not counted "
                  "in the verdict.", ""]
        for e in result.excepted:
            f = e.finding
            reason = _clean(e.reason).replace("|", "\\|")
            freason = f.reason.replace("|", "\\|")
            fevidence = _clean(f.evidence).replace("|", "\\|") \
                .replace("`", "'")
            item = (
                f"- **{f.severity.upper()}** {f.rule} — "
                f"`{_clean(f.file)}:{f.line}` (x{f.count}) — "
                f"{freason} — excepted because: {reason} "
                f"(expires {e.expires})")
            if f.evidence:
                item += f" — evidence: `{fevidence}`"
            lines.append(item)
    if result.exception_notes:
        lines += ["", "## Exception notes", ""]
        for note in result.exception_notes:
            lines.append(f"- {_clean(note)}")
    lines.append("")
    if review is not None:
        lines += [
            "## LLM review",
            "",
            f"Model: `{review.model}` via `{review.base_url}` — "
            "**non-deterministic** second opinion on the skill's prose. "
            "It can only add findings; it can never clear or change "
            "the offline verdict or any finding above.",
            "",
        ]
        if review.status == "unavailable":
            lines.append(f"Status: **UNAVAILABLE** — {review.error}")
            lines.append("")
            lines.append("The offline verdict stands on its own.")
        else:
            lines.append(
                f"Status: **{review.status}** — reviewed "
                f"{review.files_reviewed} of {review.files_total} "
                f"prose file(s), {review.chunks_reviewed} of "
                f"{review.chunks_total} chunk(s).")
            for note in review.notes:
                lines.append(f"- Note: {note}")
            for u in review.unreviewed:
                lines.append(
                    f"- Not reviewed: `{_clean(u['file'])}` "
                    f"({u['reason']})")
            if review.dropped:
                lines.append(
                    f"- Dropped {review.dropped} steering claim(s) "
                    f"whose evidence quote was not in the text sent.")
            lines.append("")
            if review.findings:
                lines += ["| Severity | Rule | Location | Reason | Evidence |",
                          "|---|---|---|---|---|"]
                for f in review.findings:
                    reason = f.reason.replace("|", "\\|")
                    evidence = _clean(f.evidence).replace("|", "\\|").replace("`", "'")
                    lines.append(
                        f"| {f.severity.upper()} | {f.rule} | "
                        f"{_clean(f.file)}:{f.line} | {reason} | "
                        f"`{evidence}` |")
            else:
                lines.append(_no_steering_line(review))
        lines.append("")
        lines.append(
            f"**COMBINED VERDICT: {combined or result.verdict}** "
            f"(source: {source})")
        lines.append("")
    return "\n".join(lines)


# ---------------------------------------------------------------------------
# HTML output: one self-contained, shareable report page (the
# blueprintcheck pattern) — verdict, every finding in plain words,
# the artefact checked, the date, and the tool/version that produced
# it, in a single file a user can hand to the next person.
# ---------------------------------------------------------------------------

# The corpus-pin line, exactly as the proof page (docs/proof.html)
# states it: the public corpus this scanner's published numbers were
# measured on, pinned so anyone can re-run the measurement.
CORPUS_PIN_LINE = (
    "Measured on the MaliciousSkillBench corpus, pinned at GitHub "
    "commit 893afd609be22a2dfac5a2b94bbebb4eeb99515e and Hugging Face "
    "revision d4b42ce5766a6e0359c987cf59c1007cb3795a90 "
    "(see the proof page in the SkillScan repository).")


def _esc(text) -> str:
    return _html.escape(_clean(str(text)), quote=True)


def _display_target(target: str) -> str:
    if target.startswith(("http://", "https://")):
        return target
    return Path(target).name or target


def render_html(result: ScanResult, review=None, combined: str | None = None,
                source: str = "offline") -> str:
    verdict_label = "VERDICT" if review is None else "VERDICT (offline)"
    when = datetime.now(timezone.utc).isoformat(timespec="seconds")
    verdict_class = result.verdict.lower()
    out = [
        "<!DOCTYPE html>",
        '<html lang="en"><head><meta charset="utf-8">',
        f"<title>SkillScan report — {result.verdict}</title>",
        "<style>body{font:15px/1.55 -apple-system,'Segoe UI',Roboto,"
        "Helvetica,Arial,sans-serif;max-width:820px;margin:24px auto;"
        "padding:0 16px;color:#1c2733}"
        "table{border-collapse:collapse;width:100%}"
        "td,th{border:1px solid #d4dde4;padding:6px 8px;text-align:left;"
        "vertical-align:top}"
        "code{font-family:ui-monospace,Menlo,Consolas,monospace;"
        "font-size:13px}"
        ".pass{color:#1d7a3a}.caution{color:#9a6a00}.block{color:#b3261e}"
        "</style></head><body>",
        "<h1>SkillScan report</h1>",
        f"<p><strong>{verdict_label}: "
        f'<span class="{verdict_class}">{result.verdict}</span></strong></p>',
        # Shareable page: name the artefact by its folder name (or
        # the full URL for a GitHub scan) — never a full local path.
        f"<p>Artefact checked: <code>{_esc(_display_target(result.target))}</code></p>",
        f"<p>Produced {when} by SkillScan {__version__} "
        "(deterministic offline scan, unless an LLM review section "
        "below says otherwise). This file is self-contained: the "
        "verdict, the findings, and what was checked.</p>",
        f"<p>Scanned {result.scanned_files} file(s); skipped "
        f"{len(result.skipped)}.</p>",
    ]
    if result.skipped:
        out.append("<ul>")
        for s in result.skipped:
            flag = " — NOT covered by this verdict" if s.suspicious else ""
            out.append(f"<li>skipped: <code>{_esc(s.file)}</code> "
                       f"({_esc(s.reason)}){flag}</li>")
        out.append("</ul>")
    out.append("<h2>Findings</h2>")
    if result.findings:
        out.append("<table><tr><th>Severity</th><th>Rule</th>"
                   "<th>Location</th><th>Count</th><th>Reason</th>"
                   "<th>Evidence</th></tr>")
        for f in result.findings:
            out.append(
                f"<tr><td>{f.severity.upper()}</td><td>{_esc(f.rule)}</td>"
                f"<td><code>{_esc(f.file)}:{f.line}</code></td>"
                f"<td>{f.count}</td><td>{_esc(f.reason)}</td>"
                f"<td><code>{_esc(f.evidence)}</code></td></tr>")
        out.append("</table>")
    elif not result.excepted:
        out.append("<p>No known-bad patterns found.</p>")
    if result.claims:
        out.append("<h2>Says vs does</h2>")
        out.append("<p>Claims the skill makes about itself in SKILL.md, "
                   "checked against the scan:</p><ul>")
        for chk in result.claims:
            c = chk.claim
            if chk.status == "contradicted":
                by = ", ".join(
                    f"{h['rule']} ({_esc(h['file'])}:{h['line']})"
                    + (" (excepted)" if h.get("excepted") else "")
                    for h in chk.contradicted_by)
                out.append(
                    f"<li><strong>CONTRADICTED</strong> — says: "
                    f"{_esc(c.says)} (<code>{_esc(c.file)}:{c.line}</code>): "
                    f"&ldquo;{_esc(c.quote)}&rdquo; — but the scan found: "
                    f"{by}</li>")
            else:
                out.append(
                    f"<li>matches — says: {_esc(c.says)} "
                    f"(<code>{_esc(c.file)}:{c.line}</code>): "
                    f"&ldquo;{_esc(c.quote)}&rdquo;</li>")
        out.append("</ul>")
    if result.excepted:
        out.append(f"<h2>Excepted findings ({len(result.excepted)})</h2>")
        out.append("<p>Set aside by the exceptions file; not counted "
                   "in the verdict.</p><ul>")
        for e in result.excepted:
            f = e.finding
            item = (f"<li><strong>{f.severity.upper()}</strong> "
                    f"{_esc(f.rule)} — <code>{_esc(f.file)}:{f.line}</code> "
                    f"(x{f.count}) — {_esc(f.reason)} — excepted because: "
                    f"{_esc(e.reason)} (expires {_esc(e.expires)})")
            if f.evidence:
                item += f" — evidence: <code>{_esc(f.evidence)}</code>"
            out.append(item + "</li>")
        out.append("</ul>")
    if result.exception_notes:
        out.append("<h2>Exception notes</h2><ul>")
        for note in result.exception_notes:
            out.append(f"<li>{_esc(note)}</li>")
        out.append("</ul>")
    if review is not None:
        out.append("<h2>LLM review</h2>")
        out.append(
            f"<p>Model: <code>{_esc(review.model)}</code> via "
            f"<code>{_esc(review.base_url)}</code> — "
            "<strong>non-deterministic</strong> second opinion on the "
            "skill's prose. It can only add findings; it can never "
            "clear or change the offline verdict or any finding "
            "above.</p>")
        if review.status == "unavailable":
            out.append(f"<p>Status: <strong>UNAVAILABLE</strong> — "
                       f"{_esc(review.error)}</p>"
                       "<p>The offline verdict stands on its own.</p>")
        else:
            out.append(
                f"<p>Status: <strong>{_esc(review.status)}</strong> — "
                f"reviewed {review.files_reviewed} of "
                f"{review.files_total} prose file(s), "
                f"{review.chunks_reviewed} of {review.chunks_total} "
                "chunk(s).</p>")
            if review.notes or review.unreviewed or review.dropped:
                out.append("<ul>")
                for note in review.notes:
                    out.append(f"<li>Note: {_esc(note)}</li>")
                for u in review.unreviewed:
                    out.append(f"<li>Not reviewed: "
                               f"<code>{_esc(u['file'])}</code> "
                               f"({_esc(u['reason'])})</li>")
                if review.dropped:
                    out.append(
                        f"<li>Dropped {review.dropped} steering "
                        "claim(s) whose evidence quote was not in "
                        "the text sent.</li>")
                out.append("</ul>")
            if review.findings:
                out.append("<table><tr><th>Severity</th><th>Rule</th>"
                           "<th>Location</th><th>Reason</th>"
                           "<th>Evidence</th></tr>")
                for f in review.findings:
                    out.append(
                        f"<tr><td>{f.severity.upper()}</td>"
                        f"<td>{_esc(f.rule)}</td>"
                        f"<td><code>{_esc(f.file)}:{f.line}</code></td>"
                        f"<td>{_esc(f.reason)}</td>"
                        f"<td><code>{_esc(f.evidence)}</code></td></tr>")
                out.append("</table>")
            else:
                out.append(f"<p>{_esc(_no_steering_line(review))}</p>")
        out.append(f"<p><strong>COMBINED VERDICT: "
                   f"{combined or result.verdict}</strong> "
                   f"(source: {source})</p>")
    out.append(f"<p>{CORPUS_PIN_LINE}</p>")
    out.append('<p>Checked by <a href="https://raktikoo.github.io/tools/skillscan/">'
               "SkillScan</a></p>")
    out.append("<p>SkillScan is free and open source (MIT): "
               "https://github.com/RakTikoo/skillscan</p>")
    out.append("</body></html>")
    return "\n".join(out) + "\n"


# ---------------------------------------------------------------------------
# SARIF 2.1.0 output (for GitHub code scanning, IDEs, other toolchains)
# ---------------------------------------------------------------------------

_SARIF_LEVELS = {"block": "error", "caution": "warning"}


def render_sarif(result: ScanResult, review=None,
                 combined: str | None = None,
                 source: str = "offline") -> str:
    rules = []
    for rule in RULES:
        rules.append({
            "id": rule.id,
            "name": rule.id,
            "shortDescription": {"text": rule.id.replace("_", " ").title()},
            "fullDescription": {"text": rule.reason},
            "help": {"text": rule.reason},
            "defaultConfiguration": {"level": _SARIF_LEVELS[rule.severity]},
            "properties": {
                "security-severity": "8.0" if rule.severity == "block" else "5.0",
                "tags": ["security"],
                "owasp": rule.owasp,
            },
        })
    results = []
    for f in result.findings:
        entry = {
            "ruleId": f.rule,
            "level": _SARIF_LEVELS.get(f.severity, "warning"),
            "message": {"text": f.reason},
            "locations": [{
                "physicalLocation": {
                    "artifactLocation": {"uri": _clean(f.file)},
                    "region": {"startLine": max(f.line, 1)},
                },
            }],
            "partialFingerprints": {
                "skillscan/v1": f"{f.rule}:{_clean(f.file)}:{f.line}:{f.count}",
            },
        }
        if f.evidence:
            entry["message"]["text"] = f"{f.reason} Evidence: {_clean(f.evidence)}"
        results.append(entry)
    for e in result.excepted:
        # Excepted findings stay in the SARIF report as results
        # carrying the standard suppression object — the
        # justification is the exception's reason.
        f = e.finding
        entry = {
            "ruleId": f.rule,
            "level": _SARIF_LEVELS.get(f.severity, "warning"),
            "message": {"text": f.reason},
            "locations": [{
                "physicalLocation": {
                    "artifactLocation": {"uri": _clean(f.file)},
                    "region": {"startLine": max(f.line, 1)},
                },
            }],
            "partialFingerprints": {
                "skillscan/v1": f"{f.rule}:{_clean(f.file)}:{f.line}:{f.count}",
            },
            "suppressions": [{
                "kind": "external",
                "justification": _clean(e.reason),
                "properties": {"expires": e.expires},
            }],
        }
        if f.evidence:
            entry["message"]["text"] = f"{f.reason} Evidence: {_clean(f.evidence)}"
        results.append(entry)
    properties = {
        "verdict": result.verdict,
        "scannedFiles": result.scanned_files,
        "skippedFiles": len(result.skipped),
    }
    if result.excepted:
        properties["exceptedFindings"] = len(result.excepted)
    if result.exception_notes:
        properties["exceptionNotes"] = list(result.exception_notes)
    if review is not None:
        # The LLM lane is demarcated in SARIF too: its findings carry
        # their own rule id (declared here, only in --llm runs), and
        # the combined verdict lives in properties next to — never
        # instead of — the offline "verdict" property.
        if review.findings:
            rules.append({
                "id": "LLM_STEERING",
                "name": "LLM_STEERING",
                "shortDescription": {
                    "text": "Semantic prose steering (LLM review)"},
                "fullDescription": {
                    "text": "Prose that steers the agent into "
                            "misleading the user, flagged by the "
                            "optional LLM review. Non-deterministic."},
                "help": {
                    "text": "Prose that steers the agent into "
                            "misleading the user, flagged by the "
                            "optional LLM review. Non-deterministic."},
                "defaultConfiguration": {"level": "warning"},
                "properties": {
                    "security-severity": "5.0",
                    "tags": ["security", "llm-review"],
                    "owasp": [],
                },
            })
            for f in review.findings:
                entry = {
                    "ruleId": f.rule,
                    "level": _SARIF_LEVELS.get(f.severity, "warning"),
                    "message": {"text": f.reason},
                    "locations": [{
                        "physicalLocation": {
                            "artifactLocation": {"uri": _clean(f.file)},
                            "region": {"startLine": max(f.line, 1)},
                        },
                    }],
                    "partialFingerprints": {
                        "skillscan/llm-v1":
                            f"{f.rule}:{_clean(f.file)}:{f.line}",
                    },
                }
                if f.evidence:
                    entry["message"]["text"] = \
                        f"{f.reason} Evidence: {_clean(f.evidence)}"
                results.append(entry)
        properties["llmReview"] = review.to_dict()
        properties["combinedVerdict"] = combined or result.verdict
        properties["verdictSource"] = source
    sarif = {
        "version": "2.1.0",
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "runs": [{
            "tool": {
                "driver": {
                    "name": "SkillScan",
                    "version": __version__,
                    "informationUri": "https://github.com/RakTikoo/skillscan",
                    "rules": rules,
                },
            },
            "results": results,
            "properties": properties,
        }],
    }
    return json.dumps(sarif, indent=2)


# ---------------------------------------------------------------------------
# Scanning a GitHub repo URL: shallow clone into a temp dir, scan, clean up
# ---------------------------------------------------------------------------

_GITHUB_URL_RE = re.compile(
    r"^https://github\.com/[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+?$")
_MAX_CLONE_BYTES = 1_000_000_000


def _is_url(text: str) -> bool:
    return text.startswith(("http://", "https://"))


def _clone_github_repo(url: str) -> Path | None:
    """Validate and shallow-clone a github.com repo URL into a fresh temp
    dir (returned; caller owns cleanup). None = usage/IO error (exit 3).

    Only https://github.com/<owner>/<repo> is accepted — no other host,
    no credentials in the URL, no query/fragment. Redirect following is
    disabled so a clone can never be silently redirected off github.com.
    """
    parsed = urlparse(url)
    clean = url.rstrip("/")
    if clean.endswith(".git"):
        clean = clean[: -len(".git")]
    segments = clean[len("https://github.com/"):].split("/") \
        if clean.startswith("https://github.com/") else []
    if parsed.scheme != "https" or parsed.hostname != "github.com" \
            or parsed.username or parsed.password or parsed.query \
            or parsed.fragment or not _GITHUB_URL_RE.fullmatch(clean) \
            or len(segments) != 2 or any(s in (".", "..") for s in segments):
        print(f"error: only https://github.com/<owner>/<repo> URLs can be "
              f"scanned: {url}", file=sys.stderr)
        return None
    if shutil.which("git") is None:
        print("error: scanning a repo URL needs git on PATH, and git was "
              "not found", file=sys.stderr)
        return None
    tmp = Path(tempfile.mkdtemp(prefix="skillscan-clone-"))
    dest = tmp / "repo"
    try:
        proc = subprocess.run(
            ["git", "-c", "http.followRedirects=false",
             "clone", "--depth", "1",
             # Partial clone: blobs over the per-file scan cap (2 MB) are
             # not downloaded up front — the scanner cannot use them
             # anyway, and its coverage machinery reports oversize files
             # as skipped rather than pretending they were scanned.
             "--filter=blob:limit=2097152", "--", clean, str(dest)],
            capture_output=True, text=True, timeout=120,
            # Inherit the caller's environment (proxy settings etc. are
            # needed for git to reach github.com at all); just make sure
            # git can never block on an interactive credential prompt.
            env={**os.environ, "GIT_TERMINAL_PROMPT": "0"},
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        print(f"error: git clone failed: {type(exc).__name__}: {exc}",
              file=sys.stderr)
        shutil.rmtree(tmp, ignore_errors=True)
        return None
    if proc.returncode != 0 or not dest.is_dir():
        print("error: git clone failed for "
              f"{clean}: {proc.stderr.strip()[:300]}", file=sys.stderr)
        shutil.rmtree(tmp, ignore_errors=True)
        return None
    # Post-clone size check: the blob filter limits the initial pack,
    # but checkout can still backfill large blobs. A skill repo has no
    # business being enormous — refuse (exit 3) rather than scan a
    # multi-GB tree. The scanner's own budgets (2 MB/file, 32 MB/scan)
    # apply below this cap and report partial coverage honestly.
    total = 0
    for dirpath, _dirnames, filenames in os.walk(dest):
        if ".git" in Path(dirpath).parts:
            continue
        for name in filenames:
            try:
                total += (Path(dirpath) / name).stat().st_size
            except OSError:
                pass
    if total > _MAX_CLONE_BYTES:
        print(f"error: cloned repo is {total} bytes, over the "
              f"{_MAX_CLONE_BYTES}-byte limit for URL scans", file=sys.stderr)
        shutil.rmtree(tmp, ignore_errors=True)
        return None
    return dest


def _emit(result: ScanResult, fmt: str, review=None,
          combined: str | None = None, source: str = "offline") -> None:
    if fmt == "json":
        data = result.to_dict()
        if review is not None:
            # Offline fields stay exactly as they are; the LLM lane is
            # one added object, carrying the combined verdict inside it.
            llm = review.to_dict()
            llm["combined_verdict"] = combined or result.verdict
            llm["verdict_source"] = source
            llm["combined_exit_code"] = \
                VERDICT_EXIT_CODES[combined or result.verdict]
            data["llm"] = llm
        print(json.dumps(data, indent=2))
    elif fmt == "md":
        print(render_md(result, review, combined, source))
    elif fmt == "html":
        print(render_html(result, review, combined, source))
    elif fmt == "sarif":
        print(render_sarif(result, review, combined, source))
    else:
        print(render_text(result, review, combined, source))


def main(argv: list[str] | None = None) -> int:
    parser = _Parser(
        prog="skillscan",
        description="Scan an AI-agent skill or MCP server folder before you install it.",
    )
    parser.add_argument(
        "folder",
        help="Path to the skill / MCP server folder to scan, or an "
             "https://github.com/<owner>/<repo> URL to clone and scan")
    parser.add_argument(
        "--format", choices=["text", "json", "md", "sarif", "html"], default="text",
        help="Report format (default: text)",
    )
    parser.add_argument(
        "--llm", action="store_true",
        help="Also run the optional LLM review: the skill's prose "
             "(never code) is sent to a language model for a second "
             "opinion on semantic steering. Non-deterministic. The "
             "LLM can only ADD findings — the offline verdict and "
             "findings are never changed, and the exit code follows "
             "the combined verdict. Needs an API key in "
             "SKILLSCAN_LLM_API_KEY (GROQ_API_KEY is accepted only "
             "for the Groq preset endpoint). Without --llm "
             "the scan is fully offline and deterministic, exactly "
             "as before.",
    )
    parser.add_argument(
        "--llm-model", default=None,
        help="Model for --llm (default: qwen/qwen3.8-27b, the "
             "Groq reference preset's measured free-tier model; any "
             "model on any OpenAI-compatible endpoint works)",
    )
    parser.add_argument(
        "--llm-base-url", default=None,
        help="OpenAI-compatible chat-completions base URL for --llm "
             "(default: the Groq preset, "
             "https://api.groq.com/openai/v1)",
    )
    parser.add_argument(
        "--pin", metavar="PINFILE", default=None,
        help="Change watch (rug-pull guard): scan the folder and "
             "write a fingerprint — per-file hashes, the verdict, "
             "the findings, and the rule-set version — to PINFILE. "
             "Re-check it later with --check-pin. Offline and "
             "deterministic; the exit code is the scan's verdict "
             "code, exactly as for a plain scan.",
    )
    parser.add_argument(
        "--check-pin", metavar="PINFILE", default=None,
        help="Change watch: re-scan the folder and diff it "
             "against the fingerprint in PINFILE (made by --pin): "
             "which files were added, removed, or modified, and "
             "whether the scan result changed. Exit code: 0 = no "
             "file changed, 1 = files changed but the scan result "
             "is identical, 2 = the scan result changed, 3 = the "
             "pin cannot be used.",
    )
    parser.add_argument(
        "--combine", action="store_true",
        help="Combination scan: treat the folder as a SET of "
             "skills (its immediate subfolders), scan each one "
             "on its own, and report cross-skill capability "
             "pairs (e.g. one skill reads credentials, another "
             "sends data off the machine) as caution-class "
             "combinations. Solo verdicts are reported "
             "unchanged. Exit code: the worst member's code, "
             "3 = the folder is not a set of skills.",
    )
    parser.add_argument(
        "--exceptions", metavar="FILE", default=None,
        help="Exceptions with reasons: a JSON file naming "
             "findings this project accepts (rule + path glob "
             "+ reason + expiry date). Excepted findings stay "
             "visible in the report but leave the verdict; "
             "expired or unmatched exceptions are reported. "
             "A malformed file fails the run (exit 3). Cannot "
             "be combined with --pin / --check-pin / --combine.",
    )
    args = parser.parse_args(argv)

    if args.pin and args.check_pin:
        print("error: --pin and --check-pin cannot be used together",
              file=sys.stderr)
        return 3
    if (args.pin or args.check_pin) and args.llm:
        print("error: --pin / --check-pin are offline-only and "
              "cannot be combined with --llm", file=sys.stderr)
        return 3
    if (args.pin or args.check_pin) and _is_url(args.folder):
        print("error: --pin / --check-pin need a local folder, "
              "not a URL", file=sys.stderr)
        return 3
    if (args.pin or args.check_pin) and args.format not in ("text", "json"):
        print("error: --pin / --check-pin support --format text or "
              "json only", file=sys.stderr)
        return 3
    if args.combine and (args.pin or args.check_pin):
        print("error: --combine cannot be used with --pin / "
              "--check-pin", file=sys.stderr)
        return 3
    if args.combine and args.llm:
        print("error: --combine is offline-only and cannot be "
              "combined with --llm", file=sys.stderr)
        return 3
    if args.combine and _is_url(args.folder):
        print("error: --combine needs a local folder of skills, "
              "not a URL", file=sys.stderr)
        return 3
    if args.combine and args.format not in ("text", "json"):
        print("error: --combine supports --format text or json "
              "only", file=sys.stderr)
        return 3
    if args.exceptions and (args.pin or args.check_pin):
        print("error: --exceptions cannot be used with --pin / "
              "--check-pin (a pin fingerprints the raw scan)",
              file=sys.stderr)
        return 3
    if args.exceptions and args.combine:
        print("error: --exceptions cannot be used with "
              "--combine (set members are reported raw)",
              file=sys.stderr)
        return 3

    clone_root: Path | None = None
    if _is_url(args.folder):
        dest = _clone_github_repo(args.folder)
        if dest is None:
            return 3
        clone_root = dest.parent
        target = dest
    else:
        target = Path(args.folder)
        if not target.is_dir():
            print(f"error: not a folder: {args.folder}", file=sys.stderr)
            return 3

    try:
        if args.combine:
            # Combination scan: the target is a folder OF skills;
            # each member gets its own ordinary offline scan, and
            # the set report is built from those untouched
            # results. No member scan is altered by the mode.
            from . import combine as _cb

            try:
                set_result = _cb.scan_set(target)
            except _cb.SetError as exc:
                print(f"error: {exc}", file=sys.stderr)
                return 3
            except Exception as exc:  # never a traceback
                print(f"error: set scan failed: "
                      f"{type(exc).__name__}: {exc}", file=sys.stderr)
                return 3
            if args.format == "json":
                print(json.dumps(set_result.to_dict(), indent=2))
            else:
                print(_cb.render_set(set_result))
            return set_result.exit_code
        try:
            result = scan_folder(target)
        except Exception as exc:  # never answer a folder with a traceback
            print(f"error: scan failed: {type(exc).__name__}: {exc}", file=sys.stderr)
            return 3
        if args.exceptions:
            # Exceptions with reasons: applied to the raw
            # deterministic result, before every mode below
            # (the pin modes and --combine rejected the flag
            # above; the --llm review, when requested, sees
            # the findings that remain). A malformed file
            # fails the run visibly — never a silent ignore.
            from datetime import date as _date

            from . import exceptions as _ex

            try:
                _entries = _ex.load_exceptions(
                    Path(args.exceptions))
                _ex.apply_exceptions(result, _entries,
                                     _date.today())
            except _ex.ExceptionsError as exc:
                print(f"error: {exc}", file=sys.stderr)
                return 3
            except Exception as exc:  # never a traceback
                print(f"error: exceptions failed: "
                      f"{type(exc).__name__}: {exc}",
                      file=sys.stderr)
                return 3
        if args.pin or args.check_pin:
            # Change watch: a fingerprint mode wrapped around the
            # ordinary offline scan above — the scan itself is
            # untouched by the mode.
            from datetime import datetime, timezone

            from . import pinwatch as _pw

            pin_path = Path(args.pin or args.check_pin)
            try:
                _pw.check_pin_path(pin_path)
                if args.pin:
                    if pin_path.exists():
                        print(f"note: overwriting the existing pin at "
                              f"{pin_path} — the old fingerprint is "
                              "gone", file=sys.stderr)
                    pin_resolved = _pw.resolve_quiet(pin_path)
                    target_resolved = _pw.resolve_quiet(target)
                    if (pin_resolved is not None
                            and target_resolved is not None
                            and (pin_resolved == target_resolved
                                 or target_resolved in pin_resolved.parents)):
                        print("note: this pin lives inside the folder "
                              "it fingerprints — whoever can rewrite "
                              "the folder can rewrite the pin too. "
                              "For a real guarantee, keep pins outside "
                              "the skill folder.", file=sys.stderr)
                    created = datetime.now(timezone.utc).strftime(
                        "%Y-%m-%dT%H:%M:%SZ")
                    pin = _pw.build_pin(target, result, pin_path, created)
                    _pw.write_pin(pin, pin_path)
                    if args.format == "json":
                        print(json.dumps(pin, indent=2, sort_keys=True))
                    else:
                        print(f"Pinned {len(pin['files'])} entries from "
                              f"{target} (verdict {result.verdict}) "
                              f"-> {pin_path}")
                    return result.exit_code
                pin = _pw.load_pin(pin_path)
                files = _pw.fingerprint_folder(target, exclude={pin_path})
                diff = _pw.diff_pin(pin, result, files, target.name)
                if args.format == "json":
                    print(json.dumps(diff, indent=2))
                else:
                    print(_pw.render_diff(diff, pin_path.name))
                return _pw.classification_exit(diff)
            except _pw.PinError as exc:
                print(f"error: {exc}", file=sys.stderr)
                return 3
            except RecursionError:
                print("error: the pin file is nested too deeply to "
                      "read; it cannot be used", file=sys.stderr)
                return 3
        if not args.llm:
            _emit(result, args.format)
            return result.exit_code
        # LLM mode: the offline result above is final and untouched.
        # The review is a separate, additive pass whose failures
        # degrade to UNAVAILABLE inside the report — never to a crash
        # and never to a changed offline verdict. The llm module (and
        # with it urllib) is imported only on this path: an offline
        # run never touches the network stack.
        from . import llm as _llm

        cfg = _llm.config_from_env(model=args.llm_model,
                                   base_url=args.llm_base_url)
        try:
            review = _llm.review_folder(target, result.findings, cfg)
        except Exception as exc:  # belt and braces: review must not crash
            review = _llm.LlmReview(
                status="unavailable", model=cfg.model,
                base_url=cfg.base_url,
                error=f"review failed ({type(exc).__name__})")
        combined, source = _llm.combined_verdict(result.verdict, review)
        _emit(result, args.format, review, combined, source)
        return VERDICT_EXIT_CODES[combined]
    finally:
        if clone_root is not None:
            shutil.rmtree(clone_root, ignore_errors=True)


if __name__ == "__main__":
    sys.exit(main())
