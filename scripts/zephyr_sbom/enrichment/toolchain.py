"""Metadata available from the toolchain that supplied a linked archive."""
from pathlib import Path
import re


def picolibc_version(archive: str, image_dir: Path | None) -> str | None:
    path = Path(archive)
    if not path.is_absolute():
        if image_dir is None:
            return None
        path = image_dir / path
    path = path.resolve()
    if not path.is_file():
        return None
    for parent in path.parents:
        if parent.name.lower() != "picolibc":
            continue
        try:
            text = (parent / "include/picolibc.h").read_text(errors="replace")
        except OSError:
            return None
        versions = set(re.findall(r'^\s*#\s*define\s+(?:_PICOLIBC_VERSION|__PICOLIBC_VERSION__)\s+"([0-9]+(?:\.[0-9]+){1,3})"\s*$', text, re.M))
        return next(iter(versions)) if len(versions) == 1 else None
    return None
