from pathlib import Path

from zephyr_sbom.collector import collect
from zephyr_sbom.ninja_deps import linked_headers, parse_deps, read_ninja_deps


def record(target, dependencies, status="VALID"):
    return f"{target}: #deps {len(dependencies)}, deps mtime 123 ({status})\n" + "".join(f"    {p}\n" for p in dependencies)


def query(archive, *objects):
    return f"{archive}:\n  input: C_STATIC_LIBRARY_LINKER\n" + "".join(f"    {obj}\n" for obj in objects) + "  outputs:\n    not-an-input.o\n"


def touch(path):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.touch()
    return path


def test_parse_valid_and_stale_records():
    text = record("one.o", ["/a.h"]) + record("two.o", ["/b.h"], "STALE")
    assert parse_deps(text) == {"one.o": ["/a.h"]}


def test_linked_headers_filters_and_uses_most_specific_checkout(tmp_path):
    build = tmp_path / "build"; build.mkdir()
    outer = tmp_path / "outer"; nested = outer / "nested"
    header = touch(nested / "include/a.h")
    app = outer / "app"; app_header = touch(app / "private.h")
    generated = touch(build / "generated.h")
    unused = touch(outer / "unused.h")
    target = touch(build / "app/CMakeFiles/app.dir/src/main.c.obj")
    other = touch(build / "app/CMakeFiles/app.dir/src/other.c.obj")
    text = record(str(target), [str(header), str(app_header), str(generated)]) + record(str(other), [str(unused)])
    members = {("app/libapp.a", "main.c.obj")}
    inputs = query("app/libapp.a", target, other)
    result = linked_headers(text, build, members, {"outer": outer, "nested": nested}, [app], inputs)
    assert set(result) == {"nested"}
    assert result["nested"].headers == frozenset({header})
    assert result["nested"].object_count == 1
    stale = record(str(target), [str(header)], "STALE")
    assert linked_headers(stale, build, members, {"nested": nested}, [], inputs) == {}
    # A basename collision within a target makes archive membership ambiguous.
    duplicate = touch(build / "app/CMakeFiles/app.dir/other/main.c.obj")
    ambiguous = text + record(str(duplicate), [str(header)])
    assert linked_headers(ambiguous, build, members, {"nested": nested}, [], query("app/libapp.a", target, duplicate)) == {}
    assert linked_headers(text, build, members, {"a": nested, "b": nested}, [app], inputs) == {}


def test_collect_adds_header_only_module_from_final_linked_object(tmp_path, monkeypatch):
    build = tmp_path / "build"; (build / "zephyr").mkdir(parents=True)
    module = tmp_path / "module"; header = touch(module / "include/api.h")
    # Zephyr writes app/libapp.a, but app objects live at the build root.
    target = touch(build / "CMakeFiles/app.dir/src/main.c.obj")
    (build / "zephyr_modules.txt").write_text(f'"headerlib":"{module}":"unused"\n')
    (build / "zephyr/.config").write_text("CONFIG_TEST=y\n")
    (build / "zephyr/zephyr_final.map").write_text("app/libapp.a(main.c.obj)\n")
    text = record(str(target), [str(header)])
    monkeypatch.setattr("zephyr_sbom.collector.read_ninja_deps", lambda _build, _members: (text, query("app/libapp.a", target), None))
    analysis = collect(build)
    component = next(c for c in analysis.images[0].components if c.name == "headerlib")
    assert component.confidence == "probable"
    assert "1 module headers" in component.evidence[0]
    assert "not proof of shipped code" in component.evidence[0]
    # An intermediate map does not establish final-map attribution.
    (build / "zephyr/zephyr_final.map").rename(build / "zephyr/zephyr.map")
    assert not any(c.name == "headerlib" for c in collect(build).images[0].components)


def test_missing_ninja_is_nonfatal(tmp_path, monkeypatch):
    (tmp_path / "build.ninja").touch(); (tmp_path / ".ninja_deps").touch()
    monkeypatch.setattr("zephyr_sbom.ninja_deps.shutil.which", lambda _: None)
    text, queries, error = read_ninja_deps(tmp_path, set())
    assert text is None and queries is None and "unavailable" in error
