import json
from pathlib import Path

import pytest

from zephyr_sbom.collector import collect
from zephyr_sbom.enrichment.file_licenses import scan_file, scan_module
from zephyr_sbom.exporter import _component
from zephyr_sbom.ninja_deps import ModuleDependencies


@pytest.mark.parametrize(("text", "expression", "line", "status"), [
    ("/* SPDX-License-Identifier: Apache-2.0 */\n", "Apache-2.0", 1, "valid"),
    ("/*\n * SPDX-License-Identifier: MIT OR BSD-3-Clause\n */\n", "MIT OR BSD-3-Clause", 2, "valid"),
    ("// SPDX-License-Identifier: GPL-2.0-only WITH Classpath-exception-2.0\n", "GPL-2.0-only WITH Classpath-exception-2.0", 1, "valid"),
    ("// SPDX-License-Identifier: Not-A-License\n", None, None, "invalid"),
    ("// SPDX-License-Identifier: BSD-3-Clause\\n\n", None, None, "invalid"),
    ("// SPDX-License-Identifier: MIT\n// SPDX-License-Identifier: Apache-2.0\n", None, None, "invalid"),
    ("char *s = \"SPDX-License-Identifier: MIT\";\n", None, None, "missing"),
    ("/* no SPDX marker */\n", None, None, "missing"),
])
def test_scan_file_requires_valid_explicit_spdx(tmp_path, text, expression, line, status):
    path = tmp_path / "file.h"; path.write_text(text)
    assert scan_file(path) == (expression, line, status)


def test_scan_module_separates_file_findings_from_component_licenses(tmp_path):
    root = tmp_path / "module"; root.mkdir()
    h = root / "a.h"; h.write_text("// SPDX-License-Identifier: Apache-2.0\n")
    source = root / "b.c"; source.write_text("// SPDX-License-Identifier: BSD-3-Clause\n")
    missing = root / "none.h"; missing.write_text("// no license\n")
    invalid = root / "invalid.h"; invalid.write_text("// SPDX-License-Identifier: INVALID-ID\n")
    gone = root / "gone.h"
    deps = ModuleDependencies(frozenset({h, missing, invalid, gone}), frozenset({source}), 1)
    findings, counts = scan_module(root, deps)
    assert [(item.path, item.expression, item.kind, item.line) for item in findings] == [
        ("a.h", "Apache-2.0", "header", 1), ("b.c", "BSD-3-Clause", "source", 1)]
    assert counts == {"missing": 1, "invalid": 1, "unreadable": 1}
    from zephyr_sbom.models import Component
    result = _component(Component("mixed", file_license_evidence=findings,
                                  file_license_scan={"valid": len(findings), **counts}))
    assert "licenses" not in result
    file_properties = [json.loads(p["value"]) for p in result["properties"] if p["name"] == "zephyr-sbom:license:file"]
    assert {p["expression"] for p in file_properties} == {"Apache-2.0", "BSD-3-Clause"}
    assert all(not Path(p["path"]).is_absolute() and p["line"] == 1 for p in file_properties)
    assert all("final-map" in p["evidence"] for p in file_properties)


def test_collect_scans_only_matched_files_and_keeps_inventory_license_unset(tmp_path, monkeypatch):
    build = tmp_path / "build"; (build / "zephyr").mkdir(parents=True)
    module = tmp_path / "module"; module.mkdir()
    (module / "api.h").write_text("// SPDX-License-Identifier: MIT\n")
    (module / "used.c").write_text("// SPDX-License-Identifier: BSD-3-Clause\n")
    (module / "unused.h").write_text("// SPDX-License-Identifier: Apache-2.0\n")
    target = build / "CMakeFiles/app.dir/src/main.c.obj"; target.parent.mkdir(parents=True); target.touch()
    (build / "zephyr_modules.txt").write_text(f'"example":"{module}":"unused"\n')
    (build / "zephyr/.config").write_text("CONFIG_TEST=y\n")
    (build / "zephyr/zephyr_final.map").write_text("app/libapp.a(main.c.obj)\n")
    deps = f"{target}: #deps 2, deps mtime 1 (VALID)\n    {module / 'api.h'}\n    {module / 'used.c'}\n"
    query = f"app/libapp.a:\n  input: C_STATIC_LIBRARY_LINKER\n    {target}\n  outputs:\n"
    monkeypatch.setattr("zephyr_sbom.collector.read_ninja_deps", lambda *_: (deps, query, None))
    image = collect(build).images[0]
    c = next(c for c in image.components if c.name == "example")
    assert c.license_id is None
    assert {(e.path, e.expression) for e in c.file_license_evidence} == {("api.h", "MIT"), ("used.c", "BSD-3-Clause")}
    assert c.file_license_scan == {"valid": 2, "invalid": 0, "missing": 0, "unreadable": 0}
