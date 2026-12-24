"""Check module-local tags without inheriting an enclosing checkout's identity."""
import subprocess

from zephyr_sbom.enrichment.git import component_for_root
from zephyr_sbom.workspace import git_info, release_tag, source_fingerprint


def git(path, *args):
    return subprocess.run(["git", "-C", str(path), *args], check=True, capture_output=True, text=True).stdout.strip()


def init_repo(path, tag):
    path.mkdir()
    git(path, "init", "-q")
    git(path, "config", "user.name", "Test")
    git(path, "config", "user.email", "test@example.com")
    (path / "source.c").write_text("int value = 1;\n")
    git(path, "add", "source.c")
    git(path, "commit", "-qm", "initial")
    git(path, "tag", tag)


def test_nested_directory_does_not_inherit_parent_tag(tmp_path):
    parent = tmp_path / "parent"; init_repo(parent, "v9.0.0")
    module = parent / "vendored"; module.mkdir()
    assert release_tag(parent) == "v9.0.0"
    assert release_tag(module) is None
    assert git_info(module) == (None, False, None)
    assert source_fingerprint(module) is None
    component = component_for_root(module, "vendored", [])
    assert component.version is None and component.release_tag is None and component.commit is None


def test_real_submodule_uses_own_tag_and_exact_commit(tmp_path):
    upstream = tmp_path / "upstream"; init_repo(upstream, "v1.2.3")
    parent = tmp_path / "parent"; init_repo(parent, "v9.0.0")
    git(parent, "-c", "protocol.file.allow=always", "submodule", "add", "-q", str(upstream), "module")
    module = parent / "module"
    assert (module / ".git").is_file()
    assert release_tag(module) == "v1.2.3"
    component = component_for_root(module, "module", [])
    assert component.version == "1.2.3"
    assert component.commit == git(module, "rev-parse", "HEAD")
    assert component.release_tag == "v1.2.3"
    assert component.checkout_dirty is False
    # A module commit without its own local tag must not use its parent's tag.
    git(module, "config", "user.name", "Test")
    git(module, "config", "user.email", "test@example.com")
    (module / "source.c").write_text("int value = 2;\n")
    git(module, "add", "source.c")
    git(module, "commit", "-qm", "untagged")
    component = component_for_root(module, "module", [])
    assert component.release_tag is None
    assert component.version == git(module, "rev-parse", "HEAD")
    assert release_tag(parent) == "v9.0.0"
