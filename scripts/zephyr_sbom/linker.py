"""Portable, conservative linker-map helpers."""
from pathlib import Path
import re

_ARCHIVE_MEMBER = re.compile(r"([^\s()]+\.a)\(([^()]+)\)")

def archive_members(map_file: Path) -> set[tuple[str, str]]:
    """Return archive/member pairs explicitly printed in a linker map.

    This is evidence of a map reference, not proof that all member sections
    survived garbage collection or LTO.
    """
    try: text = map_file.read_text(errors="replace")
    except OSError: return set()
    return {(match.group(1), match.group(2)) for match in _ARCHIVE_MEMBER.finditer(text)}
