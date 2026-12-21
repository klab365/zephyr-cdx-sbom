"""Conservative header evidence from Ninja's local dependency database."""
from collections import defaultdict
from dataclasses import dataclass
from pathlib import Path
import re
import shutil
import subprocess


_HEADER = re.compile(r"^(.*): #deps [0-9]+, deps mtime [0-9]+ \((VALID|STALE)\)$")
_HEADER_SUFFIXES = {".h", ".hh", ".hpp", ".hxx", ".inc"}
_SOURCE_SUFFIXES = {".c", ".cc", ".cpp", ".cxx", ".s", ".asm"}


@dataclass(frozen=True)
class ModuleDependencies:
    headers: frozenset[Path]
    sources: frozenset[Path]
    object_count: int


def parse_deps(text: str) -> dict[str, list[str]]:
    """Return dependencies of VALID records only; do not infer final-link use here."""
    records: dict[str, list[str]] = {}
    current = None
    for line in text.splitlines():
        match = _HEADER.fullmatch(line)
        if match:
            current = match.group(1) if match.group(2) == "VALID" else None
            if current is not None:
                records[current] = []
        elif line.startswith("    ") and current is not None:
            records[current].append(line.strip())
        elif line and not line[0].isspace():
            current = None
    return records


def parse_query(text: str) -> dict[str, list[str]]:
    """Extract explicit archive inputs from `ninja -t query` output."""
    archives: dict[str, list[str]] = {}
    current = None
    in_inputs = False
    for line in text.splitlines():
        if line and not line[0].isspace() and line.endswith(":"):
            current = line[:-1]
            archives[current] = []
            in_inputs = False
        elif line.startswith("  input:"):
            in_inputs = True
        elif line.startswith("  outputs:"):
            in_inputs = False
        elif current is not None and in_inputs and line.startswith("    "):
            value = line.strip()
            if not value.startswith(("|", "||")):
                archives[current].append(value)
    return archives


def linked_headers(text: str, build: Path, members: set[tuple[str, str]],
                   module_roots: dict[str, Path], excluded_roots: list[Path],
                   query_text: str) -> dict[str, ModuleDependencies]:
    """Map compiler dependencies of matched archive members to most-specific modules.

    A map reference and a header inclusion are evidence only; neither proves that
    sections survive GC/LTO or that a header contributes runtime code.
    """
    build = build.resolve()
    records = {}
    for output, deps in parse_deps(text).items():
        target = Path(output)
        target = (target if target.is_absolute() else build / target).resolve()
        if target.is_relative_to(build) and target.is_file():
            records[target] = deps
    member_names: dict[Path, set[str]] = defaultdict(set)
    for archive, member in members:
        archive_path = Path(archive.replace("\\", "/"))
        archive_path = (archive_path if archive_path.is_absolute() else build / archive_path).resolve()
        if archive_path.is_relative_to(build):
            member_names[archive_path].add(Path(member.replace("\\", "/")).name)
    matched: dict[Path, list[str]] = {}
    for archive, inputs in parse_query(query_text).items():
        archive_path = Path(archive)
        archive_path = (archive_path if archive_path.is_absolute() else build / archive_path).resolve()
        if archive_path not in member_names:
            continue
        by_name: dict[str, set[Path]] = defaultdict(set)
        for entry in inputs:
            target = Path(entry)
            target = (target if target.is_absolute() else build / target).resolve()
            if target.is_relative_to(build) and target.name in member_names[archive_path]:
                by_name[target.name].add(target)
        for candidates in by_name.values():
            if len(candidates) == 1:
                target = next(iter(candidates))
                if target in records:
                    matched[target] = records[target]

    roots = [(name, root.resolve()) for name, root in module_roots.items()]
    exclusions = [build, *(path.resolve() for path in excluded_roots)]
    headers: dict[str, set[Path]] = defaultdict(set)
    sources: dict[str, set[Path]] = defaultdict(set)
    objects: dict[str, set[Path]] = defaultdict(set)
    for target, dependencies in matched.items():
        for entry in dependencies:
            path = Path(entry)
            path = (path if path.is_absolute() else build / path).resolve()
            suffix = path.suffix.lower()
            if suffix not in _HEADER_SUFFIXES | _SOURCE_SUFFIXES or not path.is_file():
                continue
            matches = [(len(root.parts), name) for name, root in roots if path.is_relative_to(root)]
            matches.extend((len(root.parts), None) for root in exclusions if path.is_relative_to(root))
            if not matches:
                continue
            depth = max(item[0] for item in matches)
            names = {name for length, name in matches if length == depth}
            if len(names) != 1 or None in names:
                continue
            name = names.pop()
            (headers if suffix in _HEADER_SUFFIXES else sources)[name].add(path)
            objects[name].add(target)
    return {name: ModuleDependencies(frozenset(headers[name]), frozenset(sources[name]), len(targets))
            for name, targets in objects.items()}


def read_ninja_deps(build: Path, members: set[tuple[str, str]]) -> tuple[str | None, str | None, str | None]:
    """Run Ninja's read-only deps tool; never execute a path read from the build."""
    if not (build / "build.ninja").is_file() or not (build / ".ninja_deps").is_file():
        return None, None, None
    ninja = shutil.which("ninja")
    if not ninja:
        return None, None, "Ninja dependency database exists but ninja is unavailable"
    try:
        result = subprocess.run([ninja, "-C", str(build), "-t", "deps"],
                                capture_output=True, text=True, errors="replace", timeout=30, check=True)
        build = build.resolve()
        archives = set()
        for archive, _ in members:
            path = Path(archive.replace("\\", "/"))
            path = (path if path.is_absolute() else build / path).resolve()
            if path.is_relative_to(build) and path.is_file():
                archives.add(path.relative_to(build).as_posix())
        if not archives:
            return result.stdout, "", None
        query = subprocess.run([ninja, "-C", str(build), "-t", "query", *sorted(archives)],
                               capture_output=True, text=True, errors="replace", timeout=30)
        # Query can fail on an unknown target after returning useful earlier results.
        warning = "some archives could not be queried from Ninja" if query.returncode else None
        return result.stdout, query.stdout, warning
    except (OSError, subprocess.SubprocessError) as exc:
        return None, None, f"Ninja dependency database could not be read: {type(exc).__name__}"
