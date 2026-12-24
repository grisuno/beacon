#!/usr/bin/env python3
"""Render a beacon C template with explicit environment values."""

from __future__ import annotations

import os
import re
import sys
from pathlib import Path

_DOLLAR_ESCAPE = "\x00LZ_ESCAPED_DOLLAR\x00"
_BACKTICK_ESCAPE = "\x00LZ_ESCAPED_BACKTICK\x00"
_BRACED = re.compile(r"\$\{([A-Za-z_][A-Za-z0-9_]*):-([^}]*)\}")
_VAR = re.compile(r"\$([A-Za-z_][A-Za-z0-9_]*)")


def render(template: str, environ: dict[str, str]) -> str:
    """Render one template, failing closed on unresolved variables."""
    text = template.replace("\\$", _DOLLAR_ESCAPE).replace("\\`", _BACKTICK_ESCAPE)
    text = text.replace("\\\\", "\\")

    def braced(match: re.Match[str]) -> str:
        name, default = match.group(1), match.group(2)
        value = environ.get(name, "")
        return value if value else default

    text = _BRACED.sub(braced, text)

    def variable(match: re.Match[str]) -> str:
        name = match.group(1)
        if name not in environ:
            raise KeyError(f"unresolved template variable: {name}")
        return environ[name]

    text = _VAR.sub(variable, text)
    return text.replace(_DOLLAR_ESCAPE, "$").replace(_BACKTICK_ESCAPE, "`")


def main(argv: list[str]) -> int:
    """Render template path argv[1] to argv[2] using the process environment."""
    if len(argv) != 3:
        print("usage: render_template.py <template> <output>", file=sys.stderr)
        return 2
    source = Path(argv[1]).read_text(encoding="utf-8")
    try:
        rendered = render(source, dict(os.environ))
    except KeyError as exc:
        print(f"render failed: {exc}", file=sys.stderr)
        return 1
    Path(argv[2]).write_text(rendered, encoding="utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
