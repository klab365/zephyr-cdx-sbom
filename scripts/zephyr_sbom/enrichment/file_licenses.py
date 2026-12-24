"""File-level SPDX declarations, not component or distribution conclusions."""
from pathlib import Path
import re

from packaging.licenses import canonicalize_license_expression

from ..models import FileLicenseEvidence
from ..ninja_deps import ModuleDependencies

_MARKER = re.compile(r'^\s*(?://|/\*+|\*|#)\s*SPDX-License-Identifier:\s*(.*?)\s*$')


def scan_file(path: Path) -> tuple[str | None, int | None, str]:
    """Return a validated SPDX expression and line, or missing/invalid status."""
    try:
        text = path.read_text(encoding="utf-8")
    except (OSError, UnicodeError):
        return None, None, "unreadable"
    declarations = []
    for line_number, line in enumerate(text.splitlines(), 1):
        match = _MARKER.match(line)
        if match:
            raw = match.group(1).removesuffix("*/").strip()
            try:
                expression = canonicalize_license_expression(raw)
            except ValueError:
                return None, None, "invalid"
            declarations.append((expression, line_number))
    if not declarations:
        return None, None, "missing"
    if len({expression for expression, _ in declarations}) != 1:
        return None, None, "invalid"
    return declarations[0][0], declarations[0][1], "valid"


def scan_module(root: Path, deps: ModuleDependencies) -> tuple[list[FileLicenseEvidence], dict[str, int]]:
    root = root.resolve()
    findings = []
    counts = {"missing": 0, "invalid": 0, "unreadable": 0}
    for kind, paths in (("header", deps.headers), ("source", deps.sources)):
        for path in sorted(paths):
            try:
                relative = path.relative_to(root).as_posix()
            except ValueError:
                continue
            expression, line, status = scan_file(path)
            if status == "valid":
                findings.append(FileLicenseEvidence(relative, expression, line, kind))
            else:
                counts[status] += 1
    return findings, counts
