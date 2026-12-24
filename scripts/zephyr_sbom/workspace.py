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


def _is_checkout_root(path: Path) -> bool:
    """Require this exact directory to be a Git worktree root, not a parent checkout."""
    if not (path / ".git").exists():
        return False
    root = _run(path, "rev-parse", "--show-toplevel")
    if not root:
        return False
    try:
        return Path(root).resolve() == path.resolve()
    except (OSError, RuntimeError):
        return False


def git_info(path: Path) -> tuple[str | None, bool, str | None]:
    if not _is_checkout_root(path):
        return None, False, None
    commit = _run(path, "rev-parse", "HEAD")
    status = _run(path, "status", "--porcelain", "--untracked-files=all")
    # A failed status check cannot establish a clean checkout.
    dirty = status is None or bool(status)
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
    if not _is_checkout_root(path):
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


def release_tag(path: Path) -> str | None:
    """Return an exact local HEAD tag only for the specified checkout root."""
    if not _is_checkout_root(path):
        return None
    return _run(path, "describe", "--tags", "--exact-match", "HEAD") or None
