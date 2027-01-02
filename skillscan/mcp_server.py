"""Minimal MCP server for SkillScan (stdio, standard library only).

Exposes the scanner's existing ``scan_folder()`` API as one MCP tool
so an MCP client can ask for a verdict before installing a skill.
This is a transport wrapper only: it adds no rules and changes no
verdicts — the same folder scanned by the CLI returns the same
verdict here.

Protocol subset implemented (newline-delimited JSON-RPC 2.0 over
stdio, per the MCP stdio transport): ``initialize``,
``notifications/initialized``, ``ping``, ``tools/list`` and
``tools/call``. Zero third-party dependencies, like the rest of the
package.

Run it with:  skillscan-mcp
"""

import json
import sys
from pathlib import Path

from . import __version__
from .scanner import scan_folder

PROTOCOL_VERSION = "2024-11-05"
ATTRIBUTION = "Checked by SkillScan — https://raktikoo.github.io/tools/skillscan/"

TOOL = {
    "name": "scan_skill",
    "description": (
        "Scan a local folder (an AI-agent skill, MCP server, or package) "
        "with SkillScan before installing it. Returns a PASS, CAUTION or "
        "BLOCK verdict with the findings behind it."
    ),
    "inputSchema": {
        "type": "object",
        "properties": {
            "path": {
                "type": "string",
                "description": "Path to the folder to scan, on the machine running this server.",
            }
        },
        "required": ["path"],
    },
}


def _result(id_, result):
    return {"jsonrpc": "2.0", "id": id_, "result": result}


def _error(id_, code, message):
    return {"jsonrpc": "2.0", "id": id_, "error": {"code": code, "message": message}}


def _scan_text(result) -> str:
    lines = [
        f"SkillScan verdict: {result.verdict} (exit code {result.exit_code})",
        f"Target: {result.target}",
        f"Files scanned: {result.scanned_files}; findings: {len(result.findings)}",
    ]
    for f in result.findings:
        lines.append(
            f"- [{f.severity.upper()}] {f.rule} at {f.file}:{f.line} — {f.reason}"
        )
    lines.append(ATTRIBUTION)
    return "\n".join(lines)


def _handle(msg):
    """Return the response object for one parsed message, or None."""
    method = msg.get("method")
    id_ = msg.get("id")
    if id_ is None:
        return None  # notification: never answered
    if method == "initialize":
        params = msg.get("params") or {}
        return _result(id_, {
            "protocolVersion": params.get("protocolVersion", PROTOCOL_VERSION),
            "capabilities": {"tools": {}},
            "serverInfo": {"name": "skillscan", "version": __version__},
        })
    if method == "ping":
        return _result(id_, {})
    if method == "tools/list":
        return _result(id_, {"tools": [TOOL]})
    if method == "tools/call":
        params = msg.get("params") or {}
        if params.get("name") != TOOL["name"]:
            return _error(id_, -32602, f"unknown tool: {params.get('name')!r}")
        args = params.get("arguments") or {}
        path = args.get("path")
        if not isinstance(path, str) or not path:
            return _result(id_, {
                "content": [{"type": "text",
                             "text": "scan_skill needs a 'path' argument: the folder to scan."}],
                "isError": True,
            })
        root = Path(path)
        if not root.is_dir():
            return _result(id_, {
                "content": [{"type": "text",
                             "text": f"Not a folder (or not readable): {path}"}],
                "isError": True,
            })
        result = scan_folder(root)
        return _result(id_, {
            "content": [{"type": "text", "text": _scan_text(result)}],
            "structuredContent": result.to_dict(),
            "isError": False,
        })
    return _error(id_, -32601, f"method not found: {method!r}")


def main() -> int:
    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue
        try:
            msg = json.loads(line)
        except json.JSONDecodeError:
            continue  # not JSON-RPC; nothing defined to answer with
        if not isinstance(msg, dict) or "method" not in msg:
            continue
        response = _handle(msg)
        if response is not None:
            sys.stdout.write(json.dumps(response) + "\n")
            sys.stdout.flush()
    return 0


if __name__ == "__main__":
    sys.exit(main())
