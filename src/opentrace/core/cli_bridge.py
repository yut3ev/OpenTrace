"""Sandboxed, allowlisted Local CLI Tool Bridge for optional OSINT binaries."""

from __future__ import annotations

import asyncio
import re
import shutil
from typing import Any

_SAFE_TARGET_RE = re.compile(r"^[A-Za-z0-9@._+\-]{2,120}$")

CLI_TOOLS: dict[str, dict[str, Any]] = {
    "holehe": {
        "binary": "holehe",
        "label": "Holehe (Email Registration)",
        "target_type": "email",
        "args": lambda t: ["--only-used", "--no-color", t],
    },
    "phoneinfoga": {
        "binary": "phoneinfoga",
        "label": "PhoneInfoga (Phone OSINT)",
        "target_type": "phone",
        "args": lambda t: ["scan", "-n", t],
    },
    "theHarvester": {
        "binary": "theHarvester",
        "label": "theHarvester (Domain/Email)",
        "target_type": "domain",
        "args": lambda t: ["-d", t, "-b", "crtsh,dnsdumpster"],
    },
    "maigret": {
        "binary": "maigret",
        "label": "Maigret (Username Search)",
        "target_type": "username",
        "args": lambda t: [t, "--timeout", "8", "--no-progressbar"],
    },
}


def list_cli_tools() -> list[dict[str, Any]]:
    """Detect which allowlisted OSINT CLI binaries are installed locally."""
    out: list[dict[str, Any]] = []
    for tool_id, spec in CLI_TOOLS.items():
        bin_path = shutil.which(spec["binary"])
        out.append(
            {
                "id": tool_id,
                "label": spec["label"],
                "target_type": spec["target_type"],
                "installed": bin_path is not None,
                "binary_path": bin_path or "",
            }
        )
    return out


async def run_cli_tool(tool_id: str, target: str, timeout: float = 20.0) -> dict[str, Any]:
    """Execute an allowlisted local CLI OSINT tool safely without shell=True."""
    if tool_id not in CLI_TOOLS:
        raise ValueError(f"Unsupported CLI tool: {tool_id}")
    clean = target.strip()
    if not _SAFE_TARGET_RE.match(clean):
        raise ValueError("Target contains invalid characters for CLI execution.")

    spec = CLI_TOOLS[tool_id]
    bin_path = shutil.which(spec["binary"])
    if not bin_path:
        return {
            "tool": tool_id,
            "target": clean,
            "status": "not_installed",
            "lines": [],
            "message": f"Binary '{spec['binary']}' is not installed on this host.",
        }

    argv = [bin_path, *spec["args"](clean)]
    proc = await asyncio.create_subprocess_exec(
        *argv,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
    )
    try:
        stdout_b, stderr_b = await asyncio.wait_for(proc.communicate(), timeout=timeout)
    except TimeoutError:
        proc.kill()
        await proc.wait()
        return {
            "tool": tool_id,
            "target": clean,
            "status": "timeout",
            "lines": [],
            "message": f"{tool_id} timed out after {timeout:.0f}s.",
        }

    text = stdout_b[:65536].decode("utf-8", errors="replace")
    err_text = stderr_b[:8192].decode("utf-8", errors="replace")
    lines = [ln.strip() for ln in text.splitlines() if ln.strip()][:120]
    return {
        "tool": tool_id,
        "target": clean,
        "status": "completed" if proc.returncode == 0 else "error",
        "exit_code": proc.returncode,
        "lines": lines,
        "stderr": err_text.strip() if proc.returncode != 0 else "",
    }
