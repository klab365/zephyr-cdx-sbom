import json
from pathlib import Path
import yaml
from zephyr_sbom.collector import collect, _github_purl, _configured_modules, _component_for_root
from zephyr_sbom.exporter import write
from zephyr_sbom.validation import validate
from zephyr_sbom.sysbuild import discover_images
from zephyr_sbom.identity import assign_ref
from zephyr_sbom.vex import apply_decisions, component_revision, merge_vulnerabilities
from zephyr_sbom.models import Analysis, Component, Vulnerability
from zephyr_sbom.workspace import source_fingerprint
from zephyr_sbom.cli import main, vex_output_path
import subprocess


def fixture(tmp_path):
    b=tmp_path/"build"; (b/"app/zephyr").mkdir(parents=True); (b/"boot/zephyr").mkdir(parents=True)
    (b/"domains.yaml").write_text(yaml.safe_dump({"default":"app","build_dir":str(b),"domains":[{"name":"app","build_dir":"app"},{"name":"mcuboot","build_dir":"boot"}],"flash_order":["mcuboot","app"]}))
    for name in ("app","boot"):
        d=b/name
        (d/"zephyr/.config").write_text("CONFIG_FOO=y\n")
        (d/"zephyr/zephyr.map").write_text("libcrypto.a(foo.c.obj)\n")
        (d/"zephyr/zephyr.elf").write_bytes(b"fixture ELF")
    return b

def test_verbose_metadata_report_and_default_output(tmp_path, capsys):
    build = fixture(tmp_path)
    assert main([str(build), "--verbose"]) == 0
    captured = capsys.readouterr()
    assert "Image app (analyzed):" in captured.err
    assert "Version: 0/" in captured.err
    assert "PURL: 0/" in captured.err
    assert "License: 0/" in captured.err
    assert "Missing metadata" in captured.err
    assert "not established from available build evidence" in captured.err
    assert "SBOM written:" in captured.out
    assert main([str(build)]) == 0
    assert "Missing metadata" not in capsys.readouterr().err


def test_metadata_report_empty_and_partial():
    from zephyr_sbom.cli import _metadata_report
    from zephyr_sbom.models import Image
    analysis = Analysis(images=[Image("empty", "/tmp", status="unavailable"),
                                Image("app", "/tmp", components=[Component("lib", version="1")])])
    report = "\n".join(_metadata_report(analysis))
    assert "Image empty (unavailable): 0 components" in report
    assert "Version: 1/1" in report
    assert "lib: PURL, CPE, License" in report


def test_sysbuild_one_product_document(tmp_path):
    build=fixture(tmp_path)
    images, is_sysbuild=discover_images(build)
    assert is_sysbuild and {x[0] for x in images}=={"app","mcuboot"}
    assert images[0][0] == "app"  # Zephyr's declared default image is analyzed first.
    analysis=collect(build)
    assert len(analysis.images)==2
    out=build/"sbom.cdx.json"; write(analysis,out)
    assert validate(out)==[]
    doc=json.loads(out.read_text())
    assert doc["specVersion"]=="1.6" and len(doc["components"])==2
    assert doc["metadata"]["component"]["type"]=="firmware"
    assert all(image["type"]=="firmware" for image in doc["components"])
    assert "vulnerabilities" not in doc
    assert len({c["bom-ref"] for c in doc["components"]})==2

def test_regular_build(tmp_path):
    build=tmp_path/"build"; (build/"zephyr").mkdir(parents=True)
    (build/"zephyr/.config").write_text("CONFIG_TEST=y\n")
    (build/"zephyr/zephyr.elf").write_bytes(b"fixture ELF")
    analysis=collect(build)
    assert len(analysis.images)==1
    assert analysis.images[0].artifact_sha256

def test_firmware_version_and_logical_linked_components(tmp_path):
    app=tmp_path/"app"; app.mkdir()
    (app/"CMakeLists.txt").write_text("""cmake_minimum_required(VERSION 3.20)
project(sensor_node VERSION 2.3.4)
""")
    build=tmp_path/"build"; (build/"zephyr/include/generated/zephyr").mkdir(parents=True)
    (build/"zephyr/.config").write_text("CONFIG_TEST=y\n")
    (build/"CMakeCache.txt").write_text(f"""APPLICATION_SOURCE_DIR:PATH={app}
CMAKE_HOME_DIRECTORY:INTERNAL={app}
CMAKE_PROJECT_NAME:STATIC=sensor_node
BOARD:STRING=qemu_cortex_m3
""")
    (build/"zephyr/include/generated/zephyr/version.h").write_text('#define KERNEL_VERSION_STRING "3.7.0"\n')
    (build/"zephyr/zephyr_final.map").write_text("""app/libapp.a(main.c.obj)
zephyr/libzephyr.a(printk.c.obj)
zephyr/kernel/libkernel.a(thread.c.obj)
zephyr/modules/mbedtls/libmbedcrypto.a(mbedtls.c.obj)
/opt/sdk/lib/gcc/arm-zephyr-eabi/12.2.0/thumb/libgcc.a(foo.o)
/opt/sdk/picolibc/libc.a(memcpy.o)
""")
    analysis=collect(build)
    assert analysis.product_name=="sensor_node" and analysis.product_version=="2.3.4"
    image=analysis.images[0]
    assert image.name=="qemu_cortex_m3"
    assert {c.name for c in image.components}=={"Zephyr","Picolibc","GCC runtime","mbedtls"}
    assert next(c for c in image.components if c.name=="Zephyr").version=="3.7.0"

def test_picolibc_version_requires_linked_archive_and_matching_header(tmp_path):
    from zephyr_sbom.collector import _archive_components
    root = tmp_path / "picolibc"
    archive = root / "arm/lib/libc.a"; archive.parent.mkdir(parents=True); archive.touch()
    header = root / "include/picolibc.h"; header.parent.mkdir()
    header.write_text('#define _PICOLIBC_VERSION "1.8.6"\n#define __PICOLIBC_VERSION__ "1.8.6"\n')
    components, _ = _archive_components({str(archive)}, "final linker map", "confirmed")
    assert len(components) == 1 and components[0].version == "1.8.6"
    assert any("picolibc.h" in item for item in components[0].evidence)
    header.write_text('#define _PICOLIBC_VERSION "1.8.6"\n#define __PICOLIBC_VERSION__ "1.9.0"\n')
    assert _archive_components({str(archive)}, "final linker map", "confirmed")[0][0].version is None
    archive.unlink()
    assert _archive_components({str(archive)}, "final linker map", "confirmed")[0][0].version is None
    assert not _archive_components({'zephyr/lib/libc/picolibc/liblib__libc__picolibc.a'}, "final linker map", "confirmed")[0]


def test_component_properties_evidence_and_paths():
    from zephyr_sbom.exporter import _component
    component = Component("sample", confidence="confirmed", commit="abc", source_revision="abc+dirty.123",
                          source_fingerprint="123", evidence=["archive at /home/user/private/lib.a"])
    properties = _component(component)["properties"]
    values = {entry["name"]: entry["value"] for entry in properties}
    assert values["zephyr-sbom:confidence"] == "confirmed"
    assert values["zephyr-sbom:source:commit"] == "abc"
    assert values["zephyr-sbom:source:revision"] == "abc+dirty.123"
    assert values["zephyr-sbom:source:dirty-fingerprint"] == "123"
    assert values["zephyr-sbom:evidence"] == "archive at [absolute path redacted]"


def test_linked_module_uses_generated_module_mapping_and_merges_kconfig(tmp_path):
    module = tmp_path / "hal"; module.mkdir()
    build = tmp_path / "build"; (build / "zephyr").mkdir(parents=True)
    (build / "zephyr_modules.txt").write_text(f'"hal_nordic":"{module}":"unused"\n')
    (build / "zephyr/.config").write_text(f'# hal_nordic ({module})\nCONFIG_NRFX=y\n# end of hal_nordic ({module})\n')
    (build / "zephyr/zephyr_final.map").write_text('modules/hal_nordic/nrfx/libmodules__hal_nordic__nrfx.a(foo.o)\n')
    image = collect(build).images[0]
    modules = [c for c in image.components if c.name == "hal_nordic"]
    assert len(modules) == 1
    assert modules[0].confidence == "confirmed"
    assert any("final linker map" in evidence for evidence in modules[0].evidence)
    assert any("CONFIG_NRFX" in evidence for evidence in modules[0].evidence)
    assert not any(c.name == "modules__hal_nordic__nrfx" for c in image.components)
    (build / "zephyr/zephyr_final.map").write_text('zephyr/libzephyr.a(foo.o)\n')
    configured = next(c for c in collect(build).images[0].components if c.name == "hal_nordic")
    assert configured.confidence == "probable"
    (build / "zephyr/zephyr_final.map").write_text('modules/hal_nordic/nrfx/libmodules__hal_nordic__nrfx.a(foo.o)\n')
    (build / "zephyr/.config").write_text('CONFIG_OTHER=y\n')
    assert any(c.name == "hal_nordic" for c in collect(build).images[0].components)
    (build / "zephyr_modules.txt").unlink()
    assert any(c.name == "modules__hal_nordic__nrfx" for c in collect(build).images[0].components)


def test_fallback_map_is_not_claimed_as_final(tmp_path):
    build=tmp_path/"build"; (build/"zephyr").mkdir(parents=True)
    (build/"zephyr/.config").write_text("CONFIG_TEST=y\\n")
    (build/"zephyr/zephyr.map").write_text("libcrypto.a(foo.c.obj)\\n")
    image=collect(build).images[0]
    assert "non-final linker map zephyr.map inspected" in image.evidence
    assert image.components[0].confidence == "probable"
    assert "non-final linker map" in image.components[0].evidence[0]

def test_vex_output_path_tracks_custom_sbom_name():
    assert vex_output_path(Path("tmp/test.cdx.json")) == Path("tmp/test.vex.json")
    assert vex_output_path(Path("tmp/custom.json")) == Path("tmp/custom.vex.json")

def test_vex_is_written_separately_from_inventory_sbom(tmp_path):
    build=fixture(tmp_path)
    image=collect(build).images[0]; component=image.components[0]
    decisions=tmp_path/"decisions.yml"
    decisions.write_text(yaml.safe_dump({"decisions":[{
        "vulnerability":"CVE-2025-4444","component":component.name,
        "revision":component_revision(component),"image":image.name,
        "image_sha256":image.artifact_sha256,"state":"not_affected",
        "justification":"Vulnerable code is not present","evidence":["review-42"],
    }]}))
    assert main([str(build),"--vex-config",str(decisions)]) == 0
    sbom=json.loads((build/"sbom.cdx.json").read_text())
    vex=json.loads((build/"sbom.vex.json").read_text())
    assert "vulnerabilities" not in sbom
    assert vex["vulnerabilities"][0]["analysis"]["state"] == "not_affected"
    assert validate(build/"sbom.cdx.json") == []
    assert validate(build/"sbom.vex.json") == []

def test_missing_map_is_transparent(tmp_path):
    build=tmp_path/"build"; (build/"zephyr").mkdir(parents=True)
    (build/"zephyr/.config").write_text("CONFIG_TEST=y\n")
    analysis=collect(build)
    assert any("cannot be fully established" in x for x in analysis.diagnostics)

def test_image_scoped_vex_and_schema(tmp_path):
    analysis=collect(fixture(tmp_path)); image=analysis.images[0]; component=image.components[0]
    ref=assign_ref(component,image.name)
    decisions={"version":1,"decisions":[{"vulnerability":"CVE-2025-1234","component":component.name,"revision":component_revision(component),"image":image.name,"image_sha256":image.artifact_sha256,"state":"in_triage","justification":"Review pending","evidence":["SEC-1"]}]}
    path=tmp_path/"vex.yml"; path.write_text(yaml.safe_dump(decisions))
    apply_decisions(analysis,path)
    assert analysis.vulnerabilities[0].affected_ref==ref
    out=tmp_path/"vex.cdx.json"; write(analysis,out)
    assert validate(out)==[]

def test_vex_rejects_changed_image_hash(tmp_path):
    build=fixture(tmp_path)
    analysis=collect(build); image=analysis.images[0]; component=image.components[0]
    decision={"decisions":[{"vulnerability":"CVE-2025-1","component":component.name,"revision":component_revision(component),"image":image.name,"image_sha256":image.artifact_sha256,"state":"not_affected","justification":"reviewed","evidence":["SEC-1"]}]}
    path=tmp_path/"vex.yml"; path.write_text(yaml.safe_dump(decision))
    (build/"app/zephyr/zephyr.elf").write_bytes(b"changed firmware")
    changed=collect(build)
    apply_decisions(changed,path)
    assert not changed.vulnerabilities
    assert any("stale" in item for item in changed.diagnostics)

def test_stale_vex_is_ignored(tmp_path):
    analysis=collect(fixture(tmp_path)); image=analysis.images[0]; component=image.components[0]
    path=tmp_path/"vex.yml"
    path.write_text(yaml.safe_dump({"decisions":[{"vulnerability":"CVE-2025-1","component":component.name,"revision":"wrong","image":image.name,"image_sha256":image.artifact_sha256,"state":"not_affected","justification":"reason","evidence":["ticket"]}]}))
    apply_decisions(analysis,path)
    assert not analysis.vulnerabilities
    assert any("stale" in x for x in analysis.diagnostics)

def test_kconfig_module_presence_is_not_usage_evidence(tmp_path):
    cmsis=tmp_path/"cmsis"; cmsis.mkdir()
    config=f'''# cmsis ({cmsis})
CONFIG_ZEPHYR_CMSIS_MODULE=y
CONFIG_HAS_CMSIS_CORE=y
# end of cmsis ({cmsis})
# zcbor ({tmp_path}/zcbor)
CONFIG_ZEPHYR_ZCBOR_MODULE=y
# CONFIG_ZCBOR is not set
# end of zcbor ({tmp_path}/zcbor)
# zephyr-sbom ({tmp_path}/zephyr-sbom)
CONFIG_ZEPHYR_SBOM=y
CONFIG_ZEPHYR_ZEPHYR_SBOM_MODULE=y
# end of zephyr-sbom ({tmp_path}/zephyr-sbom)
'''
    modules=_configured_modules(config)
    assert len(modules)==1 and modules[0][0]=="cmsis"
    assert modules[0][2]==["CONFIG_HAS_CMSIS_CORE"]

def test_enriched_component_export(tmp_path):
    from zephyr_sbom.collector import _declared_license
    from zephyr_sbom.exporter import _component

    (tmp_path / "LICENSE").write_text("SPDX-License-Identifier: Apache-2.0\n")
    component = Component(name="example", version="1.2.3", bom_ref="example",
                          purl=_github_purl("https://github.com/example-org/example.git", "1.2.3"),
                          license_id=_declared_license(tmp_path),
                          repository="https://github.com/example-org/example")
    exported = _component(component)
    assert exported["purl"] == "pkg:github/example-org/example@1.2.3"
    assert exported["licenses"] == [{"license": {"id": "Apache-2.0"}}]
    assert exported["externalReferences"] == [{"type": "vcs", "url": component.repository}]
    (tmp_path / "COPYING").write_text("SPDX-License-Identifier: MIT\n")
    assert _declared_license(tmp_path) is None
    assert _github_purl("https://evil.example/github.com/org/repo", "1") is None
    assert _github_purl("git@github.com:org/repo.git", "v1/test") == "pkg:github/org/repo@v1%2Ftest"


def test_github_purl_only_for_known_github_origin():
    assert _github_purl("https://github.com/zephyrproject-rtos/zephyr.git") == "pkg:github/zephyrproject-rtos/zephyr"
    assert _github_purl("https://example.org/vendor/lib.git") is None

def test_duplicate_manual_vex_decisions_are_merged(tmp_path):
    ref="component-ref"
    analysis=Analysis(images=[],vulnerabilities=[
        Vulnerability("CVE-2025-1234",affected_ref=ref,state="not_affected",detail="reviewed",source="manual"),
        Vulnerability("CVE-2025-1234",affected_ref=ref,state="not_affected",detail="reviewed again",source="manual"),
    ])
    merge_vulnerabilities(analysis)
    assert len(analysis.vulnerabilities)==1
    assert analysis.vulnerabilities[0].state=="not_affected"

def test_zephyr_cpe_only_for_official_clean_release(tmp_path):
    from zephyr_sbom.exporter import _component
    repo = tmp_path / "zephyr"; repo.mkdir()
    def git(*args):
        subprocess.run(["git", "-C", str(repo), *args], check=True, capture_output=True)
    git("init", "-q")
    git("config", "user.email", "test@example.com")
    git("config", "user.name", "Test")
    (repo / "source.c").write_text("initial\n")
    git("add", "source.c"); git("commit", "-qm", "initial")
    git("tag", "v3.7.0")
    git("remote", "add", "origin", "https://github.com/zephyrproject-rtos/zephyr.git")
    from zephyr_sbom.enrichment.cpe import DEFAULT_CATALOG, _apply, load_catalog
    mappings = load_catalog(DEFAULT_CATALOG)
    def enriched(name="Zephyr"):
        component = _component_for_root(repo, name, [])
        _apply(component, "test", [], mappings)
        return component
    component = enriched()
    assert _component(component)["cpe"] == "cpe:2.3:o:zephyrproject:zephyr:3.7.0:*:*:*:*:*:*:*"
    assert enriched("Other").cpe is None
    git("remote", "set-url", "origin", "https://github.com/other/zephyr.git")
    assert enriched().cpe is None
    git("remote", "set-url", "origin", "https://github.com/zephyrproject-rtos/zephyr.git")
    (repo / "source.c").write_text("modified\n")
    assert enriched().cpe is None
    git("checkout", "--", "source.c")
    git("tag", "-d", "v3.7.0"); git("tag", "v3.7.0-rc1")
    assert enriched().cpe is None
    git("tag", "-d", "v3.7.0-rc1")
    assert enriched().cpe is None


def test_dirty_source_revision_changes_with_local_patch(tmp_path):
    repo=tmp_path/"module"; repo.mkdir()
    subprocess.run(["git","init","-q",str(repo)],check=True)
    subprocess.run(["git","-C",str(repo),"config","user.email","test@example.com"],check=True)
    subprocess.run(["git","-C",str(repo),"config","user.name","Test"],check=True)
    source=repo/"source.c"; source.write_text("int value = 1;\\n")
    subprocess.run(["git","-C",str(repo),"add","source.c"],check=True)
    subprocess.run(["git","-C",str(repo),"commit","-qm","initial"],check=True)
    subprocess.run(["git", "-C", str(repo), "remote", "add", "origin", "https://github.com/example/example.git"], check=True)
    subprocess.run(["git", "-C", str(repo), "tag", "v1.2.3"], check=True)
    clean=_component_for_root(repo,"example",["test evidence"])
    assert clean.version == "1.2.3"
    assert clean.purl == "pkg:github/example/example@v1.2.3"
    source.write_text("int value = 2;\\n")
    dirty=_component_for_root(repo,"example",["test evidence"])
    assert clean.source_revision != dirty.source_revision
    assert dirty.purl == "pkg:github/example/example"
    assert clean.source_fingerprint is None and dirty.source_fingerprint == source_fingerprint(repo)

def test_image_bom_ref_does_not_depend_on_build_path(tmp_path):
    first=collect(fixture(tmp_path/"one")); second=collect(fixture(tmp_path/"two"))
    first_doc=json.loads(json.dumps(__import__("zephyr_sbom.exporter",fromlist=["document"]).document(first)))
    second_doc=__import__("zephyr_sbom.exporter",fromlist=["document"]).document(second)
    assert [c["bom-ref"] for c in first_doc["components"]] == [c["bom-ref"] for c in second_doc["components"]]
    assert all("properties" not in image for image in first_doc["components"])
    assert all("properties" in component for image in first_doc["components"] for component in image["components"])
    assert "properties" not in first_doc["metadata"]["component"]
