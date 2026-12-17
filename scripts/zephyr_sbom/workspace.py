from pathlib import Path
import hashlib
import subprocess


def _run(path: Path, *args: str, binary: bool = False):
    try:
        result = subprocess.run(
            ["git", "-C", str(path), *args], check=True, capture_output=True,
            timeout=30,
        )
        return result.stdout if binary else result.stdout.decode(errors="replace").strip()
    except (OSError, subprocess.SubprocessError):
        return None


def git_info(path: Path) -> tuple[str | None, bool, str | None]:
    if not (path / ".git").exists():
        return None, False, None
    commit = _run(path, "rev-parse", "HEAD")
    status = _run(path, "status", "--porcelain", "--untracked-files=all") or ""
    dirty = bool(status)
    url = _run(path, "config", "--get", "remote.origin.url")
    if not url:
        remotes = _run(path, "remote") or ""
        for remote in remotes.splitlines():
            url = _run(path, "remote", "get-url", remote)
            if url:
                break
    return commit, dirty, url


def source_fingerprint(path: Path) -> str | None:
    """Fingerprint tracked patches and untracked files in a Git checkout."""
    if not (path / ".git").exists():
        return None
    diff = _run(path, "diff", "HEAD", "--binary", "--submodule=diff", binary=True)
    untracked = _run(path, "ls-files", "--others", "--exclude-standard", "-z", binary=True)
    if diff is None or untracked is None:
        return None
    digest = hashlib.sha256()
    digest.update(diff)
    for raw_name in sorted(filter(None, untracked.split(b"\0"))):
        name = raw_name.decode(errors="surrogateescape")
        digest.update(raw_name)
        candidate = path / name
        try:
            if candidate.is_file():
                digest.update(candidate.read_bytes())
            elif candidate.is_symlink():
                digest.update(str(candidate.readlink()).encode())
        except OSError:
            digest.update(b"<unreadable>")
    return digest.hexdigest()


def release_version(path: Path) -> str | None:
    tag = _run(path, "describe", "--tags", "--exact-match", "HEAD")
    if not tag:
        return None
    return tag[1:] if tag.startswith("v") else tag
