from pathlib import Path

import pytest
import yaml

from zephyr_sbom.cli import main
from zephyr_sbom.enrichment.cpe import DEFAULT_CATALOG, _apply, load_catalog, normalize_repository
from zephyr_sbom.models import Component


def rule(product="example", repository="https://github.com/acme/example"):
    return {"id": "example", "match": {"component": "example", "repository": repository, "tag_format": "v-semver"},
            "cpe": {"part": "a", "vendor": "acme", "product": product},
            "references": ["https://example.org/cpe-evidence"]}


def component(**changes):
    values = dict(name="example", repository="git@github.com:acme/example.git", commit="abc",
                  release_tag="v1.2.3", checkout_dirty=False)
    values.update(changes)
    return Component(**values)


def test_custom_mapping_and_source(tmp_path):
    path = tmp_path / "mapping.yml"
    path.write_text(yaml.safe_dump({"version": 1, "mappings": [rule()]}))
    mappings = load_catalog(path)
    c = component(); diagnostics = []
    _apply(c, "image", diagnostics, mappings)
    assert c.cpe == "cpe:2.3:a:acme:example:1.2.3:*:*:*:*:*:*:*"
    assert any("example.org/cpe-evidence" in e for e in c.evidence)
    assert not diagnostics
    for changes in ({"checkout_dirty": True}, {"checkout_dirty": None}, {"commit": None},
                    {"release_tag": None}, {"release_tag": "v1.2.3-rc1"},
                    {"repository": "https://github.com/other/example"}, {"name": "other"}):
        c = component(**changes); _apply(c, "image", [], mappings)
        assert c.cpe is None


def test_conflicts_are_not_resolved_by_precedence(tmp_path):
    path = tmp_path / "mapping.yml"
    a, b = rule(), rule("other")
    b["id"] = "other"
    path.write_text(yaml.safe_dump({"version": 1, "mappings": [a, b]}))
    c = component(); diagnostics = []
    _apply(c, "image", diagnostics, load_catalog(path))
    assert c.cpe is None and "conflicting CPE mappings" in diagnostics[0]
    assert c.metadata_reasons["cpe"] == "conflicting CPE mappings"


def test_repository_normalization():
    assert normalize_repository("git@github.com:Acme/Example.git") == normalize_repository("https://github.com/acme/example/")
    assert normalize_repository("https://github.com.evil/acme/example") != normalize_repository("https://github.com/acme/example")
    assert normalize_repository("https://github.com:8443/acme/example") is None
    assert normalize_repository("https://github.com/acme/../example") is None


@pytest.mark.parametrize("content", [
    "version: 1\nversion: 1\nmappings: []\n", "version: 2\nmappings: []\n", "[not a mapping]",
    "version: 1\nmappings: [{id: incomplete}]\n", "version: 1\nmappings: [\n",
])
def test_invalid_catalog_fails_without_output(tmp_path, capsys, content):
    path = tmp_path / "bad.yml"; path.write_text(content)
    build = tmp_path / "build"; build.mkdir()
    assert main([str(build), "--cpe-mappings", str(path)]) == 2
    assert not (build / "sbom.cdx.json").exists()
    assert "CPE mappings" in capsys.readouterr().err


def test_builtin_catalog_is_packaged_and_valid():
    assert load_catalog(DEFAULT_CATALOG)[0]["id"] == "zephyr-official"
