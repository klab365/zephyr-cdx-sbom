"""Git checkout identity and conservative root license detection."""
from pathlib import Path
import re
from urllib.parse import quote, urlsplit

from ..models import Component
from ..workspace import git_info, release_tag, source_fingerprint


def github_purl(repository: str | None, version: str | None = None) -> str | None:
    if not repository:
        return None
    if repository.startswith("git@github.com:"):
        path = repository[len("git@github.com:"):]
    else:
        parsed = urlsplit(repository)
        if parsed.scheme not in {"https", "http", "ssh", "git"} or parsed.hostname != "github.com":
            return None
        path = parsed.path.lstrip("/")
    parts = path.rstrip("/").removesuffix(".git").split("/")
    if len(parts) != 2 or not all(re.fullmatch(r"[A-Za-z0-9_.-]+", part) for part in parts):
        return None
    purl = f"pkg:github/{parts[0]}/{parts[1]}"
    return purl + "@" + quote(version, safe="") if version else purl


def declared_license(root: Path) -> str | None:
    found = set()
    for name in ("LICENSE", "LICENSE.txt", "LICENSE.md", "COPYING"):
        try:
            text = (root / name).read_text(errors="replace")
        except OSError:
            continue
        for match in re.finditer(r"(?m)^\s*(?:[#*]|//)?\s*SPDX-License-Identifier:\s*([A-Za-z0-9.+-]+)\s*$", text):
            identifier = match.group(1)
            if identifier in {"Apache-2.0", "MIT", "BSD-2-Clause", "BSD-3-Clause", "ISC", "Zlib", "MPL-2.0"}:
                found.add(identifier)
        if re.search(r"Apache License\s+Version 2\.0, January 2004", text):
            found.add("Apache-2.0")
        if 'Permission is hereby granted, free of charge, to any person obtaining a copy' in text and 'THE SOFTWARE IS PROVIDED "AS IS"' in text:
            found.add("MIT")
    return next(iter(found)) if len(found) == 1 else None


def component_for_root(root: Path, name: str, evidence: list[str]) -> Component:
    commit, dirty, url = git_info(root)
    patch_fingerprint = source_fingerprint(root) if dirty else None
    tag = release_tag(root) if commit else None
    tagged_version = tag[1:] if tag and tag.startswith("v") else tag
    base_revision = tagged_version or commit
    source_revision = commit
    if dirty and commit:
        source_revision = f"{commit}+dirty.{patch_fingerprint or 'unknown'}"
    version = base_revision
    if dirty and base_revision:
        version = f"{base_revision}+dirty.{(patch_fingerprint or 'unknown')[:16]}"
    return Component(
        name=name, version=version, purl=github_purl(url, (tag or commit) if not dirty else None),
        license_id=declared_license(root),
        metadata_reasons={"version": "no exact release tag or Git commit available",
                          "purl": "no supported GitHub repository URL available",
                          "license_id": "no single supported license identified in root license files"},
        commit=commit, source_revision=source_revision, source_fingerprint=patch_fingerprint,
        repository=url, confidence="confirmed", evidence=evidence,
        release_tag=tag, checkout_dirty=dirty if commit else None,
    )
